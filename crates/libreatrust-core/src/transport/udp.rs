//! Multiplex UDP on the session's L3 connections. The protocol is implicit
//! in this table. Local ports rotate so late replies do not immediately
//! reach a new flow to the same destination.
use super::*;
use std::collections::hash_map::Entry;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
struct Flow {
    local: Ipv4Addr,
    port: u16,
    peer: Ipv4Addr,
    service: u16,
}

impl Flow {
    fn track(self) -> String {
        conn_track_key(&PacketMeta {
            atype: 4,
            protocol: ProtocolKind::Udp,
            src_ip: self.local,
            src_port: self.port,
            dst_ip: self.peer,
            dst_port: self.service,
        })
    }
}

#[derive(Default, Debug)]
struct Table {
    next: u16,
    flows: HashMap<Flow, flume::Sender<Vec<u8>>>,
    // At most one recent mapping per synthetic source port. Late datagrams
    // must not be injected into the host via the raw L3 fallback.
    retired: HashMap<u16, (Flow, Instant)>,
}

#[derive(Clone, Debug)]
pub(super) struct PacketSink {
    raw: mpsc::SyncSender<Vec<u8>>,
    table: Arc<Mutex<Table>>,
}

impl PacketSink {
    pub(super) fn new(raw: mpsc::SyncSender<Vec<u8>>) -> Self {
        Self {
            raw,
            table: Arc::default(),
        }
    }

    pub(super) fn clear(&self) {
        self.table.lock().unwrap().flows.clear();
    }

    fn register(
        &self,
        peer: Ipv4Addr,
        service: u16,
        closed: &AtomicBool,
    ) -> AtrResult<(Flow, flume::Receiver<Vec<u8>>)> {
        let mut table = self.table.lock().unwrap();
        if closed.load(Ordering::Acquire) {
            return Err(AtrError::InvalidState("l3 tunnel closed".into()));
        }
        for _ in 0..20000 {
            let port = 40000 + table.next;
            table.next = (table.next + 1) % 20000;
            let key = Flow {
                local: pick_local_ip(peer),
                port,
                peer,
                service,
            };
            if table
                .retired
                .get(&port)
                .is_some_and(|(old, at)| *old == key && at.elapsed() < Duration::from_secs(60))
            {
                continue;
            }
            if let Entry::Vacant(slot) = table.flows.entry(key) {
                let (tx, rx) = flume::bounded(128);
                slot.insert(tx);
                return Ok((key, rx));
            }
        }
        Err(AtrError::NetworkFailed(
            "no UDP source ports available".into(),
        ))
    }

    fn unregister(&self, key: Flow) {
        let mut table = self.table.lock().unwrap();
        if table.flows.remove(&key).is_some() {
            table.retired.insert(key.port, (key, Instant::now()));
        }
    }

    pub(super) fn dispatch(&self, packet: Vec<u8>) -> AtrResult<()> {
        if packet.get(9) == Some(&17)
            && let Ok((peer, local, service, port, data)) = parse_ipv4_udp_packet(&packet)
        {
            let key = Flow {
                local,
                port,
                peer,
                service,
            };
            let table = self.table.lock().unwrap();
            if table
                .retired
                .get(&port)
                .is_some_and(|(old, at)| *old == key && at.elapsed() < Duration::from_secs(60))
            {
                return Ok(());
            }
            if let Some(tx) = table.flows.get(&key) {
                // A slow datagram reader must not block control frames or siblings.
                let _ = tx.try_send(data);
                return Ok(());
            }
        }
        if let Err(mpsc::TrySendError::Disconnected(_)) = self.raw.try_send(packet) {
            return Err(AtrError::NetworkFailed("l3 packet receiver stopped".into()));
        }
        Ok(())
    }
}

#[derive(Debug)]
pub struct UdpTunnel {
    l3: Arc<L3Tunnel>,
    key: Flow,
    incoming: flume::Receiver<Vec<u8>>,
    closed: AtomicBool,
}

impl L3Tunnel {
    pub fn open_udp(self: &Arc<Self>, peer: Ipv4Addr, service: u16) -> AtrResult<UdpTunnel> {
        if self
            .state
            .client
            .ipv4_resource(peer, service, ProtocolKind::Udp)
            .is_none()
        {
            return Err(AtrError::NotFound(format!(
                "resource not managed for {peer}:{service}"
            )));
        }
        let (key, incoming) =
            self.state
                .incoming_tx
                .register(peer, service, &self.state.close_flag)?;
        Ok(UdpTunnel {
            l3: self.clone(),
            key,
            incoming,
            closed: AtomicBool::new(false),
        })
    }
}

impl UdpTunnel {
    pub fn connect(client: &AtrClient, host: &str, port: u16) -> AtrResult<Self> {
        if !matches!(client.route_udp(host, port), RouteDecision::Managed(_)) {
            return Err(AtrError::NotFound(format!(
                "resource not managed for {host}:{port}"
            )));
        }
        let peer = resolve_ipv4(host)?;
        let mut pool = client.udp_pool.lock().unwrap();
        let l3 = match pool.upgrade() {
            Some(l3) => l3,
            None => {
                let l3 = Arc::new(L3Tunnel::new(client.clone())?);
                *pool = Arc::downgrade(&l3);
                l3
            }
        };
        l3.open_udp(peer, port)
    }

    pub fn read(&self, buf: &mut [u8]) -> AtrResult<usize> {
        self.check_open()?;
        let payload = self
            .incoming
            .recv()
            .map_err(|_| AtrError::NetworkFailed("udp tunnel closed".into()))?;
        let n = buf.len().min(payload.len());
        buf[..n].copy_from_slice(&payload[..n]);
        Ok(n)
    }

    pub async fn recv_datagram(&self) -> AtrResult<Vec<u8>> {
        self.check_open()?;
        self.incoming
            .recv_async()
            .await
            .map_err(|_| AtrError::NetworkFailed("udp tunnel closed".into()))
    }

    fn check_open(&self) -> AtrResult<()> {
        if self.closed.load(Ordering::Acquire) || self.l3.state.close_flag.load(Ordering::Acquire) {
            return Err(AtrError::InvalidState("udp tunnel closed".into()));
        }
        Ok(())
    }

    pub fn write(&self, data: &[u8]) -> AtrResult<usize> {
        self.check_open()?;
        let k = self.key;
        let packet = build_udp_ipv4_packet(k.local, k.port, k.peer, k.service, data)?;
        self.l3.write_packet(&packet)?;
        Ok(data.len())
    }

    /// Only connection establishment and the first per-flow authorization
    /// need the blocking pool. Established flows await bounded writer capacity.
    pub async fn send_datagram(self: &Arc<Self>, data: Vec<u8>) -> AtrResult<usize> {
        self.check_open()?;
        let k = self.key;
        let state = &self.l3.state;
        let hit = state
            .client
            .ipv4_resource(k.peer, k.service, ProtocolKind::Udp)
            .ok_or_else(|| AtrError::NotFound("UDP route disappeared".into()))?;
        let remote = state
            .remotes
            .lock()
            .unwrap()
            .get(&hit.node_group_id)
            .cloned();
        if let Some(remote) = remote.filter(|r| !r.close_flag.load(Ordering::Acquire)) {
            let ct = remote
                .conntracks
                .by_key
                .lock()
                .unwrap()
                .get(&k.track())
                .cloned();
            let token = ct.and_then(|ct| ct.connect_token.lock().unwrap().clone());
            if let Some(token) = token {
                let packet = build_udp_ipv4_packet(k.local, k.port, k.peer, k.service, &data)?;
                let payload = build_data_payload(&token, &[&packet]);
                remote
                    .command_tx
                    .send_async(L3RemoteCommand::Write(payload))
                    .await
                    .map_err(|_| AtrError::NetworkFailed("l3 remote stopped".into()))?;
                return Ok(data.len());
            }
        }
        let flow = self.clone();
        crate::io_runtime()?
            .spawn_blocking(move || flow.write(&data))
            .await
            .map_err(|e| AtrError::Internal(e.to_string()))?
    }

    pub fn close(&self) -> AtrResult<()> {
        if !self.closed.swap(true, Ordering::AcqRel) {
            let k = self.key;
            let state = &self.l3.state;
            let key = k.track();
            for remote in state.remotes.lock().unwrap().values() {
                remote.conntracks.remove(&key);
            }
            state.incoming_tx.unregister(k);
        }
        Ok(())
    }
}
impl Drop for UdpTunnel {
    fn drop(&mut self) {
        let _ = self.close();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn same_peer_flows_are_isolated_and_survive_sibling_close() {
        let (tx, rx) = mpsc::sync_channel(2);
        let sink = PacketSink::new(tx);
        let closed = AtomicBool::new(false);
        let peer = Ipv4Addr::new(192, 0, 2, 1);
        let (a, ar) = sink.register(peer, 53, &closed).unwrap();
        sink.table.lock().unwrap().next = 0;
        let (b, br) = sink.register(peer, 53, &closed).unwrap();
        assert_ne!(a.port, b.port);
        let send = |k: Flow, d: &[u8]| {
            sink.dispatch(build_udp_ipv4_packet(peer, 53, k.local, k.port, d).unwrap())
                .unwrap()
        };
        for _ in 0..130 {
            send(a, b"first");
        }
        send(b, b"second");
        assert_eq!(br.try_recv().unwrap(), b"second");
        assert_eq!(ar.len(), 128);
        assert!(rx.try_recv().is_err());
        sink.unregister(a);
        send(a, b"late");
        assert!(rx.try_recv().is_err());
        sink.table.lock().unwrap().next = 0;
        let (c, _) = sink.register(peer, 53, &closed).unwrap();
        assert_ne!(c, a);
        send(b, b"");
        assert_eq!(br.try_recv().unwrap(), b"");
        sink.dispatch(vec![1, 2, 3]).unwrap();
        assert_eq!(rx.try_recv().unwrap(), [1, 2, 3]);
        sink.clear();
        assert!(br.is_disconnected());
    }
}

#[cfg(test)]
mod integration {
    use super::*;
    use crate::{ClientConfig, IpResource, ResourceSnapshot, SessionMaterial};
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};
    use std::net::TcpListener;

    fn serve(socket: TcpStream, count: usize) -> usize {
        socket
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = rcgen::CertificateParams::new(vec!["localhost".to_owned()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        let config = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(cert.der().to_vec())],
                PrivateKeyDer::try_from(key.serialize_der()).unwrap(),
            )
            .unwrap();
        let mut tls = StreamOwned::new(
            rustls::ServerConnection::new(Arc::new(config)).unwrap(),
            socket,
        );
        let mut h = [0; 7];
        tls.read_exact(&mut h).unwrap();
        assert_eq!(&h[..5], &[5, 1, 0xd0, 0x53, 0]);
        let n = u16::from_be_bytes([h[5], h[6]]) as usize;
        tls.read_exact(&mut vec![0; n + 10]).unwrap();
        tls.write_all(&[5, 0xd0, 0x53, 0, 0, 0, 5, 0x96, 0, 1, 10, 1, 2, 3, 0, 0])
            .unwrap();
        let mut auth = 0;
        let mut packets = 0;
        while packets < count {
            let mut cmd = [0; 2];
            tls.read_exact(&mut cmd).unwrap();
            match cmd {
                [5, 0x15] => {
                    tls.read_exact(&mut [0; 2]).unwrap();
                }
                [5, 0x13] => {
                    let mut len = [0; 2];
                    tls.read_exact(&mut len).unwrap();
                    let mut msg = vec![0; u16::from_be_bytes(len) as usize];
                    tls.read_exact(&mut msg).unwrap();
                    let req: serde_json::Value = serde_json::from_slice(&msg).unwrap();
                    let resp=serde_json::to_vec(&json!({"code":0,"message":"OK","data":{"conntrackHash":req["conntrackHash"],"connectToken":"token"}})).unwrap();
                    tls.write_all(&[5, 0x93, 0]).unwrap();
                    tls.write_all(&(resp.len() as u16).to_be_bytes()).unwrap();
                    tls.write_all(&resp).unwrap();
                    auth += 1;
                }
                [5, 0x14] => {
                    let mut header = [0; 11];
                    tls.read_exact(&mut header).unwrap();
                    assert_eq!(&header[..9], b"\x05token\0\0\x01");
                    let mut packet = vec![0; u16::from_be_bytes([header[9], header[10]]) as usize];
                    tls.read_exact(&mut packet).unwrap();
                    let (src, dst, sp, dp, body) = parse_ipv4_udp_packet(&packet).unwrap();
                    let reply = build_udp_ipv4_packet(dst, dp, src, sp, &body).unwrap();
                    tls.write_all(&[5, 0x94]).unwrap();
                    tls.write_all(&(reply.len() as u16).to_be_bytes()).unwrap();
                    tls.write_all(&reply).unwrap();
                    packets += 1;
                }
                _ => panic!("unexpected L3 command {cmd:?}"),
            }
            tls.flush().unwrap();
        }
        auth
    }

    #[test]
    fn shared_tls_reauthenticates_surviving_udp_flow_after_disconnect() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let node = thread::spawn(move || {
            assert_eq!(serve(listener.accept().unwrap().0, 3), 2);
            assert_eq!(serve(listener.accept().unwrap().0, 1), 1);
        });
        let mut client = AtrClient::new(ClientConfig {
            server_host: "localhost".into(),
            server_port: 443,
            auto_detect_interface: false,
            allow_insecure_tls: true,
            io_timeout_ms: 3000,
            ..Default::default()
        })
        .unwrap();
        client.set_session(SessionMaterial {
            username: "test".into(),
            sid: "sid".into(),
            device_id: "device".into(),
            connection_id: "conn".into(),
            sign_key_hex: hex::encode([0; 32]),
            cookies: Vec::new(),
        });
        let peer = Ipv4Addr::new(192, 0, 2, 1);
        let mut resource = ResourceSnapshot {
            major_node_group: "node".into(),
            ..Default::default()
        };
        resource.best_nodes.insert("node".into(), addr.to_string());
        resource.ip_resources.push(IpResource {
            ip_min: peer,
            ip_max: peer,
            port_min: 53,
            port_max: 53,
            protocol: "udp".into(),
            app_id: "app".into(),
            node_group_id: "node".into(),
        });
        client.set_resource(resource);
        let a = Arc::new(client.open_udp_tunnel(&peer.to_string(), 53).unwrap());
        let b = Arc::new(
            client
                .clone()
                .open_udp_tunnel(&peer.to_string(), 53)
                .unwrap(),
        );
        assert!(Arc::ptr_eq(&a.l3, &b.l3));
        let mut changed = client.clone();
        changed.clear_session();
        assert!(!Arc::ptr_eq(&changed.udp_pool, &client.udp_pool));
        let runtime = crate::io_runtime().unwrap();
        let exchange = |flow: &Arc<UdpTunnel>, data: u8| {
            runtime.block_on(async {
                tokio::time::timeout(Duration::from_secs(5), async {
                    flow.send_datagram(vec![data]).await.unwrap();
                    assert_eq!(flow.recv_datagram().await.unwrap(), [data]);
                })
                .await
                .unwrap();
            });
        };
        exchange(&a, 1);
        exchange(&b, 2);
        a.close().unwrap();
        assert!(a.write(b"closed").is_err());
        exchange(&b, 3);
        let old = b.l3.state.remotes.lock().unwrap()["node"].clone();
        assert!(matches!(
            old.done.recv_timeout(Duration::from_secs(3)),
            Err(flume::RecvTimeoutError::Disconnected)
        ));
        exchange(&b, 4);
        assert!(!Arc::ptr_eq(
            &old,
            &b.l3.state.remotes.lock().unwrap()["node"]
        ));
        node.join().unwrap();
        b.l3.close().unwrap();
        assert!(b.read(&mut [0; 8]).is_err());
    }
}
