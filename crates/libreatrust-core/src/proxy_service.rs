use crate::client::AtrClient;
use crate::error::{AtrError, AtrResult};
use crate::transport::{L3Tunnel, TcpTunnel, connect_tcp_any};
use crate::types::RouteDecision;
use std::collections::HashMap;
use std::net::{SocketAddr, TcpListener, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream as Socket;

use std::time::{Duration, Instant};

const READ_BUF_SIZE: usize = 64 * 1024;
const MAX_HEADER_SIZE: usize = 64 * 1024;
const DNS_CACHE_TTL: Duration = Duration::from_secs(30);
const DNS_CACHE_MAX_ENTRIES: usize = 1024;

// Browsers open several connections to the same host, so reuse system DNS
// answers briefly instead of re-resolving on every proxied connect.
type DnsCacheEntry = (Vec<String>, Instant);
static DNS_CACHE: LazyLock<Mutex<HashMap<String, DnsCacheEntry>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxyServiceStatus {
    Running,
    Stopped,
}

#[derive(Debug, Clone)]
pub struct ProxyServiceConfig {
    pub listen_host: String,
    pub listen_port: u16,
    pub connect_timeout_ms: u64,
    pub idle_timeout_ms: u64,
    pub enable_http: bool,
    pub enable_socks5: bool,
    /// When set, the HTTP proxy serves a PAC file at
    /// `/proxy.pac?token=<pac_token>`. The token keeps web pages, which can
    /// reach loopback too, from loading the list of managed resources.
    pub pac_token: Option<String>,
}

impl Default for ProxyServiceConfig {
    fn default() -> Self {
        Self {
            listen_host: "127.0.0.1".into(),
            listen_port: 1080,
            connect_timeout_ms: 10_000,
            idle_timeout_ms: 0,
            enable_http: true,
            enable_socks5: true,
            pac_token: None,
        }
    }
}

/// Callback invoked on a library thread whenever the service records an event.
pub type ProxyServiceEventListener = Box<dyn Fn(&ProxyServiceEvent) + Send + Sync>;

/// Shared holder for the optional event listener.
///
/// The listener runs while the slot lock is held, so replacing or clearing it
/// waits for an in-flight call and no call can start afterwards. A listener
/// must therefore not call back into `set_event_listener`.
#[derive(Clone, Default)]
struct EventListenerSlot(Arc<Mutex<Option<ProxyServiceEventListener>>>);

impl EventListenerSlot {
    fn set(&self, listener: Option<ProxyServiceEventListener>) {
        *self.0.lock().unwrap() = listener;
    }

    fn notify(&self, event: &ProxyServiceEvent) {
        if let Some(listener) = self.0.lock().unwrap().as_ref() {
            listener(event);
        }
    }
}

impl std::fmt::Debug for EventListenerSlot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("EventListenerSlot")
    }
}

#[derive(Debug)]
pub struct ProxyService {
    endpoint: SocketAddr,
    stop: Arc<AtomicBool>,
    active_connections: Arc<AtomicU64>,
    total_connections: Arc<AtomicU64>,
    managed_upload_bytes: Arc<AtomicU64>,
    managed_download_bytes: Arc<AtomicU64>,
    last_error: Arc<Mutex<Option<String>>>,
    last_event: Arc<Mutex<Option<ProxyServiceEvent>>>,
    event_listener: EventListenerSlot,
    cancel: Arc<tokio::sync::Notify>,
    done: flume::Receiver<()>,
    keepalive_l3: Mutex<Option<L3Tunnel>>,
}

impl ProxyService {
    pub fn start(client: AtrClient, mut config: ProxyServiceConfig) -> AtrResult<Self> {
        if !config.enable_http && !config.enable_socks5 {
            return Err(AtrError::InvalidArgument(
                "at least one proxy protocol must be enabled".into(),
            ));
        }

        let bind_addr = format!("{}:{}", config.listen_host, config.listen_port);
        let listener = TcpListener::bind(&bind_addr)?;
        let endpoint = listener.local_addr()?;
        // Connections need the real endpoint (e.g. for the PAC file) even
        // when an ephemeral port was requested.
        config.listen_host = endpoint.ip().to_string();
        config.listen_port = endpoint.port();
        let stop = Arc::new(AtomicBool::new(false));
        let active_connections = Arc::new(AtomicU64::new(0));
        let total_connections = Arc::new(AtomicU64::new(0));
        let managed_upload_bytes = Arc::new(AtomicU64::new(0));
        let managed_download_bytes = Arc::new(AtomicU64::new(0));
        let last_error = Arc::new(Mutex::new(None));
        let last_event = Arc::new(Mutex::new(None));
        let event_listener = EventListenerSlot::default();
        let runtime = crate::io_runtime()?;
        listener.set_nonblocking(true)?;
        let listener = {
            let _enter = runtime.enter();
            tokio::net::TcpListener::from_std(listener)?
        };
        let cancel = Arc::new(tokio::sync::Notify::new());
        let (finished, done) = flume::bounded(1);
        let keepalive_l3 = match client.open_l3_tunnel() {
            Ok(tunnel) => {
                crate::log::diag_log!("[libreatrust][proxy] dedicated L3 keepalive tunnel started");
                Some(tunnel)
            }
            Err(error) => {
                crate::log::diag_log!(
                    "[libreatrust][proxy] dedicated L3 keepalive unavailable error={error}"
                );
                None
            }
        };

        runtime.spawn(run_listener(
            listener,
            client,
            config,
            cancel.clone(),
            active_connections.clone(),
            total_connections.clone(),
            managed_upload_bytes.clone(),
            managed_download_bytes.clone(),
            last_error.clone(),
            last_event.clone(),
            event_listener.clone(),
            finished,
        ));
        Ok(Self {
            endpoint,
            stop,
            active_connections,
            total_connections,
            managed_upload_bytes,
            managed_download_bytes,
            last_error,
            last_event,
            event_listener,
            cancel,
            done,
            keepalive_l3: Mutex::new(keepalive_l3),
        })
    }

    pub fn stop(&self) -> AtrResult<()> {
        self.stop.store(true, Ordering::SeqCst);
        self.cancel.notify_one();
        let _ = self.done.recv();
        if let Some(tunnel) = self.keepalive_l3.lock().unwrap().take() {
            let _ = tunnel.close();
            crate::log::diag_log!("[libreatrust][proxy] dedicated L3 keepalive tunnel stopped");
        }
        Ok(())
    }

    pub fn status(&self) -> ProxyServiceStatus {
        if self.stop.load(Ordering::SeqCst) {
            ProxyServiceStatus::Stopped
        } else {
            ProxyServiceStatus::Running
        }
    }

    pub fn endpoint(&self) -> SocketAddr {
        self.endpoint
    }

    pub fn stats(&self) -> ProxyServiceStats {
        ProxyServiceStats {
            active_connections: self.active_connections.load(Ordering::Relaxed),
            total_connections: self.total_connections.load(Ordering::Relaxed),
            managed_upload_bytes: self.managed_upload_bytes.load(Ordering::Relaxed),
            managed_download_bytes: self.managed_download_bytes.load(Ordering::Relaxed),
            last_error: self.last_error.lock().unwrap().clone(),
            last_event: self.last_event.lock().unwrap().clone(),
        }
    }

    pub fn take_event(&self) -> Option<ProxyServiceEvent> {
        self.last_event.lock().unwrap().take()
    }

    /// Registers (or with `None`, clears) a listener that is called as soon as
    /// an event is recorded, so callers do not need to poll `take_event`.
    /// Events are still stored for `stats` and `take_event`.
    pub fn set_event_listener(&self, listener: Option<ProxyServiceEventListener>) {
        self.event_listener.set(listener);
    }
}

impl Drop for ProxyService {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}

#[derive(Debug, Clone)]
pub struct ProxyServiceStats {
    pub active_connections: u64,
    pub total_connections: u64,
    pub managed_upload_bytes: u64,
    pub managed_download_bytes: u64,
    pub last_error: Option<String>,
    pub last_event: Option<ProxyServiceEvent>,
}

#[derive(Debug, Clone)]
pub enum ProxyServiceEvent {
    SessionInvalidated { message: String },
    Error { message: String },
}

#[allow(clippy::too_many_arguments)]
async fn run_listener(
    listener: tokio::net::TcpListener,
    client: AtrClient,
    config: ProxyServiceConfig,
    cancel: Arc<tokio::sync::Notify>,
    active: Arc<AtomicU64>,
    total: Arc<AtomicU64>,
    upload: Arc<AtomicU64>,
    download: Arc<AtomicU64>,
    last_error: Arc<Mutex<Option<String>>>,
    last_event: Arc<Mutex<Option<ProxyServiceEvent>>>,
    events: EventListenerSlot,
    finished: flume::Sender<()>,
) {
    let mut tasks = tokio::task::JoinSet::new();
    loop {
        tokio::select! {
            _ = cancel.notified() => break,
            Some(result) = tasks.join_next(), if !tasks.is_empty() => {
                active.fetch_sub(1, Ordering::Relaxed);
                if let Ok(Err(err)) = result {
                    record_proxy_error(&last_error, &last_event, &events, err);
                }
            },
            accepted = listener.accept() => match accepted {
                Ok((socket, _)) => {
                    total.fetch_add(1, Ordering::Relaxed);
                    active.fetch_add(1, Ordering::Relaxed);
                    tasks.spawn(handle_connection(
                        socket, client.clone(), config.clone(), upload.clone(), download.clone(),
                    ));
                }
                Err(err) => {
                    record_proxy_error(&last_error, &last_event, &events, err.into());
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            }
        }
    }
    drop(listener);
    tasks.shutdown().await;
    active.store(0, Ordering::Release);
    drop(finished);
}

fn record_proxy_error(
    last_error: &Arc<Mutex<Option<String>>>,
    last_event: &Arc<Mutex<Option<ProxyServiceEvent>>>,
    listener: &EventListenerSlot,
    err: AtrError,
) {
    crate::log::diag_log!("[libreatrust][proxy] connection failed: {err}");
    let message = err.to_string();
    *last_error.lock().unwrap() = Some(message.clone());
    let event = if is_session_invalidated_error(&message) {
        ProxyServiceEvent::SessionInvalidated { message }
    } else {
        ProxyServiceEvent::Error { message }
    };
    *last_event.lock().unwrap() = Some(event.clone());
    listener.notify(&event);
}

fn is_session_invalidated_error(message: &str) -> bool {
    message.contains("invalid SID")
        || message.contains("stored session is not logged in")
        || message.contains("not logged in")
        || message.contains("unauthorized")
}

async fn handle_connection(
    mut client_stream: Socket,
    client: AtrClient,
    config: ProxyServiceConfig,
    managed_upload_bytes: Arc<AtomicU64>,
    managed_download_bytes: Arc<AtomicU64>,
) -> AtrResult<()> {
    client_stream.set_nodelay(true)?;
    let first = read_some(&mut client_stream, config.idle_timeout_ms).await?;
    if first.is_empty() {
        return Ok(());
    }

    match first[0] {
        0x05 if config.enable_socks5 => {
            handle_socks5(
                client_stream,
                first,
                client,
                config,
                managed_upload_bytes,
                managed_download_bytes,
            )
            .await
        }
        _ if config.enable_http => {
            handle_http(
                client_stream,
                first,
                client,
                config,
                managed_upload_bytes,
                managed_download_bytes,
            )
            .await
        }
        _ => Err(AtrError::InvalidArgument(
            "unsupported proxy protocol".into(),
        )),
    }
}

async fn handle_socks5(
    mut client_stream: Socket,
    mut buffer: Vec<u8>,
    client: AtrClient,
    config: ProxyServiceConfig,
    managed_upload_bytes: Arc<AtomicU64>,
    managed_download_bytes: Arc<AtomicU64>,
) -> AtrResult<()> {
    while parse_socks5_greeting(&buffer)?.is_none() {
        append_read(&mut client_stream, &mut buffer, config.idle_timeout_ms).await?;
        if buffer.len() > MAX_HEADER_SIZE {
            return Err(AtrError::InvalidArgument(
                "socks5 greeting too large".into(),
            ));
        }
    }
    client_stream.write_all(&[0x05, 0x00]).await?;
    client_stream.flush().await?;

    buffer.clear();
    let request = loop {
        append_read(&mut client_stream, &mut buffer, config.idle_timeout_ms).await?;
        if let Some(request) = parse_socks5_connect(&buffer)? {
            break request;
        }
        if buffer.len() > MAX_HEADER_SIZE {
            return Err(AtrError::InvalidArgument("socks5 request too large".into()));
        }
    };

    crate::log::diag_log!(
        "[libreatrust][proxy] socks5 connect target={}:{} leftover={}B",
        request.host,
        request.port,
        request.leftover.len()
    );
    match open_proxy_target(&client, &request.host, request.port, &config).await {
        Ok(mut remote) => {
            client_stream.write_all(&socks5_reply(0x00)).await?;
            client_stream.flush().await?;
            if !request.leftover.is_empty() {
                remote.write_all(&request.leftover).await?;
                if matches!(remote, ProxyRemote::Managed(_)) {
                    managed_upload_bytes
                        .fetch_add(request.leftover.len() as u64, Ordering::Relaxed);
                }
            }
            relay(
                client_stream,
                remote,
                managed_upload_bytes,
                managed_download_bytes,
                config.idle_timeout_ms,
            )
            .await
        }
        Err(err) => {
            let _ = client_stream.write_all(&socks5_reply(0x01)).await;
            let _ = client_stream.flush().await;
            Err(err)
        }
    }
}

async fn handle_http(
    mut client_stream: Socket,
    mut buffer: Vec<u8>,
    client: AtrClient,
    config: ProxyServiceConfig,
    managed_upload_bytes: Arc<AtomicU64>,
    managed_download_bytes: Arc<AtomicU64>,
) -> AtrResult<()> {
    while find_header_end(&buffer).is_none() {
        append_read(&mut client_stream, &mut buffer, config.idle_timeout_ms).await?;
        if buffer.len() > MAX_HEADER_SIZE {
            return Err(AtrError::InvalidArgument(
                "http proxy header too large".into(),
            ));
        }
    }
    let request = parse_http_proxy_request(&buffer)?;

    if request.method.eq_ignore_ascii_case("CONNECT") {
        let (host, port) = parse_host_port(&request.target, 443)?;
        crate::log::diag_log!("[libreatrust][proxy] http CONNECT target={host}:{port}");
        match open_proxy_target(&client, &host, port, &config).await {
            Ok(mut remote) => {
                client_stream
                    .write_all(
                        b"HTTP/1.1 200 Connection Established\r\nProxy-Agent: NulConnect\r\n\r\n",
                    )
                    .await?;
                client_stream.flush().await?;
                if !request.body.is_empty() {
                    remote.write_all(&request.body).await?;
                    if matches!(remote, ProxyRemote::Managed(_)) {
                        managed_upload_bytes
                            .fetch_add(request.body.len() as u64, Ordering::Relaxed);
                    }
                }
                relay(
                    client_stream,
                    remote,
                    managed_upload_bytes,
                    managed_download_bytes,
                    config.idle_timeout_ms,
                )
                .await
            }
            Err(err) => {
                let _ = client_stream.write_all(
                    b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
                ).await;
                let _ = client_stream.flush().await;
                Err(err)
            }
        }
    } else if request.target.starts_with('/') {
        serve_local_http_request(client_stream, &request, &client, &config).await
    } else {
        let (host, port, rewritten) = rewrite_http_proxy_request(request)?;
        crate::log::diag_log!(
            "[libreatrust][proxy] http request target={host}:{port} rewritten={}B",
            rewritten.len()
        );
        let mut remote = match open_proxy_target(&client, &host, port, &config).await {
            Ok(remote) => remote,
            Err(err) => {
                let _ = client_stream.write_all(
                    b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
                ).await;
                let _ = client_stream.flush().await;
                return Err(err);
            }
        };
        remote.write_all(&rewritten).await?;
        if matches!(remote, ProxyRemote::Managed(_)) {
            managed_upload_bytes.fetch_add(rewritten.len() as u64, Ordering::Relaxed);
        }

        relay(
            client_stream,
            remote,
            managed_upload_bytes,
            managed_download_bytes,
            config.idle_timeout_ms,
        )
        .await
    }
}

/// Answers requests addressed to the proxy itself (origin-form targets).
/// Only the PAC file is served; anything else is rejected.
async fn serve_local_http_request(
    mut client_stream: Socket,
    request: &HttpProxyRequest,
    client: &AtrClient,
    config: &ProxyServiceConfig,
) -> AtrResult<()> {
    let is_get = request.method.eq_ignore_ascii_case("GET");
    let is_head = request.method.eq_ignore_ascii_case("HEAD");
    let (path, query) = request
        .target
        .split_once('?')
        .unwrap_or((request.target.as_str(), ""));
    let token_matches = config.pac_token.as_deref().is_some_and(|token| {
        !token.is_empty()
            && query
                .split('&')
                .any(|pair| pair.strip_prefix("token=") == Some(token))
    });

    let response = if (is_get || is_head) && path == "/proxy.pac" && token_matches {
        let endpoint = SocketAddr::new(
            config
                .listen_host
                .parse()
                .unwrap_or(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)),
            config.listen_port,
        );
        let body = client
            .resource()
            .map(|resource| crate::pac::generate_pac(resource, endpoint))
            .unwrap_or_else(|| {
                "function FindProxyForURL(url, host) { return \"DIRECT\"; }\n".into()
            });
        let mut response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/x-ns-proxy-autoconfig\r\nCache-Control: no-store\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        )
        .into_bytes();
        if is_get {
            response.extend_from_slice(body.as_bytes());
        }
        response
    } else {
        b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec()
    };
    client_stream.write_all(&response).await?;
    client_stream.flush().await?;
    let _ = client_stream.shutdown().await;
    Ok(())
}

async fn open_proxy_target(
    client: &AtrClient,
    host: &str,
    port: u16,
    config: &ProxyServiceConfig,
) -> AtrResult<ProxyRemote> {
    let client = client.clone();
    let host = host.to_owned();
    let config = config.clone();
    // Resolution and interface-bound connect are blocking platform APIs.
    // Dropping the request cancels any connect still queued in the pool.
    let mut pending = tokio::task::JoinSet::new();
    pending.spawn_blocking(move || connect_target(&client, &host, port, &config));
    pending
        .join_next()
        .await
        .ok_or_else(|| AtrError::Internal("missing connect task".into()))?
        .map_err(|err| AtrError::Internal(err.to_string()))?
}

fn connect_target(
    client: &AtrClient,
    host: &str,
    port: u16,
    config: &ProxyServiceConfig,
) -> AtrResult<ProxyRemote> {
    let route = resolved_tcp_route(client, host, port)?;
    match route.decision {
        ProxyRouteDecision::Managed => {
            crate::log::diag_log!(
                "[libreatrust][proxy] route managed requested={host}:{port} connect={}:{}",
                route.connect_host,
                port
            );
            Ok(ProxyRemote::Managed(
                client.open_tcp_tunnel(&route.connect_host, port)?,
            ))
        }
        ProxyRouteDecision::Direct => {
            let addrs: Vec<SocketAddr> = (host, port).to_socket_addrs()?.collect();
            crate::log::diag_log!(
                "[libreatrust][proxy] route direct requested={host}:{port} candidates={}",
                addrs.len()
            );
            let stream = connect_tcp_any(
                &addrs,
                Duration::from_millis(config.connect_timeout_ms.max(1)),
                client.client_config(),
            )?;
            stream.set_nodelay(true)?;
            stream.set_nonblocking(true)?;
            Ok(ProxyRemote::Direct(Socket::from_std(stream)?))
        }
    }
}

#[derive(Debug)]
struct ResolvedProxyRoute {
    decision: ProxyRouteDecision,
    connect_host: String,
}

#[derive(Debug, Clone, Copy)]
enum ProxyRouteDecision {
    Direct,
    Managed,
}

fn resolved_tcp_route(client: &AtrClient, host: &str, port: u16) -> AtrResult<ResolvedProxyRoute> {
    if matches!(client.route_tcp(host, port), RouteDecision::Managed(_)) {
        crate::log::diag_log!("[libreatrust][proxy] route hit host={host}:{port}");
        return Ok(ResolvedProxyRoute {
            decision: ProxyRouteDecision::Managed,
            connect_host: host.to_string(),
        });
    }
    // IP literals (including IPv6, which the tunnel cannot carry) are never re-resolved.
    if host
        .trim_matches(['[', ']'])
        .parse::<std::net::IpAddr>()
        .is_ok()
    {
        return Ok(ResolvedProxyRoute {
            decision: ProxyRouteDecision::Direct,
            connect_host: host.to_string(),
        });
    }

    for ip in resolve_ipv4_addresses(host) {
        if matches!(client.route_tcp(&ip, port), RouteDecision::Managed(_)) {
            crate::log::diag_log!(
                "[libreatrust][proxy] route hit resolved host={host}:{port} ip={ip}"
            );
            return Ok(ResolvedProxyRoute {
                decision: ProxyRouteDecision::Managed,
                connect_host: ip,
            });
        }
    }
    Ok(ResolvedProxyRoute {
        decision: ProxyRouteDecision::Direct,
        connect_host: host.to_string(),
    })
}

fn resolve_ipv4_addresses(host: &str) -> Vec<String> {
    if let Some((addrs, resolved)) = DNS_CACHE.lock().unwrap().get(host)
        && resolved.elapsed() < DNS_CACHE_TTL
    {
        return addrs.clone();
    }
    let addrs: Vec<String> = (host, 0)
        .to_socket_addrs()
        .map(|iter| {
            iter.filter_map(|addr| match addr {
                SocketAddr::V4(v4) => Some(v4.ip().to_string()),
                SocketAddr::V6(_) => None,
            })
            .collect()
        })
        .unwrap_or_default();
    let mut cache = DNS_CACHE.lock().unwrap();
    if cache.len() >= DNS_CACHE_MAX_ENTRIES {
        let now = Instant::now();
        cache.retain(|_, (_, resolved)| now.duration_since(*resolved) < DNS_CACHE_TTL);
        if cache.len() >= DNS_CACHE_MAX_ENTRIES {
            cache.clear();
        }
    }
    cache.insert(host.to_string(), (addrs.clone(), Instant::now()));
    addrs
}

enum ProxyRemote {
    Direct(Socket),
    Managed(TcpTunnel),
}
impl ProxyRemote {
    async fn write_all(&mut self, data: &[u8]) -> AtrResult<()> {
        match self {
            Self::Direct(stream) => stream.write_all(data).await?,
            Self::Managed(tunnel) => {
                tunnel.send_chunk(data.to_vec()).await?;
            }
        }
        Ok(())
    }
}

async fn timed<T>(
    ms: u64,
    f: impl std::future::Future<Output = std::io::Result<T>>,
) -> AtrResult<T> {
    if ms == 0 {
        return Ok(f.await?);
    }
    Ok(tokio::time::timeout(Duration::from_millis(ms), f)
        .await
        .map_err(|_| AtrError::NetworkFailed("proxy idle timeout".into()))??)
}

// Chunks smaller than this look like interactive traffic (keystrokes, small
// control sequences) rather than bulk transfer, so their timing is worth
// logging individually when hunting for stalls.
const INTERACTIVE_CHUNK_BYTES: usize = 512;
// A gap this long between two chunks of the same relay direction is not
// explained by normal idle time between keystrokes; log it so a stall shows
// up in the diagnostics log even without a debugger attached.
const RELAY_STALL_LOG_THRESHOLD: Duration = Duration::from_millis(80);

/// Logs when the gap since the previous chunk in this direction exceeds
/// [`RELAY_STALL_LOG_THRESHOLD`], since that is what shows up as a visible
/// stall to an interactive session (e.g. a tmux pane switch that appears to
/// not respond).  A gap while the peer is simply idle (no keys pressed) is
/// normal and not logged past the first chunk.
fn log_relay_gap(direction: &str, bytes: usize, last_chunk_at: &mut Option<Instant>) {
    let now = Instant::now();
    if let Some(previous) = last_chunk_at.replace(now) {
        let gap = now.duration_since(previous);
        if gap >= RELAY_STALL_LOG_THRESHOLD {
            crate::log::diag_log!(
                "[libreatrust][proxy][relay] {direction} gap_ms={} before bytes={bytes}",
                gap.as_millis()
            );
        }
    }
}

async fn relay(
    mut client: Socket,
    remote: ProxyRemote,
    upload: Arc<AtomicU64>,
    download: Arc<AtomicU64>,
    idle: u64,
) -> AtrResult<()> {
    let (mut reader, mut writer) = client.split();
    match remote {
        ProxyRemote::Direct(mut stream) => {
            let (mut upstream, mut downstream) = stream.split();
            let up = async {
                let mut buf = vec![0; READ_BUF_SIZE];
                loop {
                    let n = timed(idle, reader.read(&mut buf)).await?;
                    if n == 0 {
                        downstream.shutdown().await?;
                        return Ok::<_, AtrError>(());
                    }
                    timed(idle, downstream.write_all(&buf[..n])).await?;
                }
            };
            let down = async {
                let mut buf = vec![0; READ_BUF_SIZE];
                loop {
                    let n = timed(idle, upstream.read(&mut buf)).await?;
                    if n == 0 {
                        writer.shutdown().await?;
                        return Ok::<_, AtrError>(());
                    }
                    timed(idle, writer.write_all(&buf[..n])).await?;
                }
            };
            tokio::try_join!(up, down)?;
            Ok(())
        }
        ProxyRemote::Managed(tunnel) => {
            let up = async {
                let mut last = None;
                let mut buf = vec![0; READ_BUF_SIZE];
                loop {
                    let n = timed(idle, reader.read(&mut buf)).await?;
                    if n == 0 {
                        return Ok(());
                    }
                    if n <= INTERACTIVE_CHUNK_BYTES {
                        log_relay_gap("client->tunnel", n, &mut last);
                    }
                    let sent = tunnel.send_chunk(buf[..n].to_vec()).await?;
                    upload.fetch_add(sent as u64, Ordering::Relaxed);
                }
            };
            let down = async {
                let mut last = None;
                while let Some(data) = tunnel.recv_chunk().await? {
                    if data.len() <= INTERACTIVE_CHUNK_BYTES {
                        log_relay_gap("tunnel->client", data.len(), &mut last);
                    }
                    timed(idle, writer.write_all(&data)).await?;
                    download.fetch_add(data.len() as u64, Ordering::Relaxed);
                }
                writer.shutdown().await?;
                Ok(())
            };
            tokio::select! {r=up=>r,r=down=>r}
        }
    }
}

async fn read_some(stream: &mut Socket, idle: u64) -> AtrResult<Vec<u8>> {
    let mut buf = vec![0; 4096];
    let n = timed(idle, stream.read(&mut buf)).await?;
    buf.truncate(n);
    Ok(buf)
}
async fn append_read(stream: &mut Socket, buffer: &mut Vec<u8>, idle: u64) -> AtrResult<()> {
    let data = read_some(stream, idle).await?;
    if data.is_empty() {
        return Err(AtrError::NetworkFailed("connection closed".into()));
    }
    buffer.extend_from_slice(&data);
    Ok(())
}

fn parse_socks5_greeting(buffer: &[u8]) -> AtrResult<Option<usize>> {
    if buffer.len() < 2 {
        return Ok(None);
    }
    if buffer[0] != 0x05 {
        return Err(AtrError::InvalidArgument("invalid socks5 version".into()));
    }
    let len = 2 + buffer[1] as usize;
    if buffer.len() < len {
        return Ok(None);
    }
    if !buffer[2..len].contains(&0x00) {
        return Err(AtrError::Unsupported(
            "socks5 authentication is not supported".into(),
        ));
    }
    Ok(Some(len))
}

#[derive(Debug, PartialEq)]
struct Socks5ConnectRequest {
    host: String,
    port: u16,
    leftover: Vec<u8>,
}

fn parse_socks5_connect(buffer: &[u8]) -> AtrResult<Option<Socks5ConnectRequest>> {
    if buffer.len() < 4 {
        return Ok(None);
    }
    if buffer[0] != 0x05 {
        return Err(AtrError::InvalidArgument("invalid socks5 version".into()));
    }
    if buffer[1] != 0x01 {
        return Err(AtrError::Unsupported(
            "only socks5 CONNECT is supported".into(),
        ));
    }
    let (host, cursor) = match buffer[3] {
        0x01 => {
            if buffer.len() < 10 {
                return Ok(None);
            }
            (
                std::net::Ipv4Addr::new(buffer[4], buffer[5], buffer[6], buffer[7]).to_string(),
                8,
            )
        }
        0x03 => {
            if buffer.len() < 5 {
                return Ok(None);
            }
            let len = buffer[4] as usize;
            if buffer.len() < 5 + len + 2 {
                return Ok(None);
            }
            let host = std::str::from_utf8(&buffer[5..5 + len])
                .map_err(|err| AtrError::ParseFailed(err.to_string()))?
                .to_string();
            (host, 5 + len)
        }
        0x04 => {
            if buffer.len() < 22 {
                return Ok(None);
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&buffer[4..20]);
            (std::net::Ipv6Addr::from(octets).to_string(), 20)
        }
        _ => {
            return Err(AtrError::Unsupported(
                "unsupported socks5 address type".into(),
            ));
        }
    };
    if buffer.len() < cursor + 2 {
        return Ok(None);
    }
    let port = u16::from_be_bytes([buffer[cursor], buffer[cursor + 1]]);
    Ok(Some(Socks5ConnectRequest {
        host,
        port,
        leftover: buffer[cursor + 2..].to_vec(),
    }))
}

fn socks5_reply(code: u8) -> [u8; 10] {
    [0x05, code, 0x00, 0x01, 0, 0, 0, 0, 0, 0]
}

#[derive(Debug)]
struct HttpProxyRequest {
    method: String,
    target: String,
    version: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

fn parse_http_proxy_request(buffer: &[u8]) -> AtrResult<HttpProxyRequest> {
    let header_end = find_header_end(buffer)
        .ok_or_else(|| AtrError::ParseFailed("incomplete http proxy request".into()))?;
    let header = std::str::from_utf8(&buffer[..header_end])
        .map_err(|err| AtrError::ParseFailed(err.to_string()))?;
    let mut lines = header.split("\r\n");
    let request_line = lines
        .next()
        .ok_or_else(|| AtrError::ParseFailed("missing request line".into()))?;
    let mut parts = request_line.split_whitespace();
    let method = parts
        .next()
        .ok_or_else(|| AtrError::ParseFailed("missing method".into()))?
        .to_string();
    let target = parts
        .next()
        .ok_or_else(|| AtrError::ParseFailed("missing target".into()))?
        .to_string();
    let version = parts
        .next()
        .ok_or_else(|| AtrError::ParseFailed("missing version".into()))?
        .to_string();

    let headers = lines
        .filter_map(|line| {
            let (name, value) = line.split_once(':')?;
            Some((name.trim().to_string(), value.trim().to_string()))
        })
        .collect();

    Ok(HttpProxyRequest {
        method,
        target,
        version,
        headers,
        body: buffer[header_end + 4..].to_vec(),
    })
}

fn rewrite_http_proxy_request(request: HttpProxyRequest) -> AtrResult<(String, u16, Vec<u8>)> {
    let (scheme, rest) = request.target.split_once("://").ok_or_else(|| {
        AtrError::InvalidArgument("http proxy request target is not absolute".into())
    })?;
    let default_port = if scheme.eq_ignore_ascii_case("https") {
        443
    } else {
        80
    };
    let slash = rest.find('/').unwrap_or(rest.len());
    let authority = &rest[..slash];
    let path = if slash < rest.len() {
        &rest[slash..]
    } else {
        "/"
    };
    let (host, port) = parse_host_port(authority, default_port)?;
    // After the first request the connection is relayed byte for byte, so a
    // client that reuses its proxy connection for another origin would send
    // that request to this origin. Ask both sides to close after one
    // exchange, except for protocol upgrades (e.g. WebSocket) which become a
    // raw tunnel anyway.
    let connection_tokens: Vec<String> = request
        .headers
        .iter()
        .filter(|(name, _)| {
            name.eq_ignore_ascii_case("connection") || name.eq_ignore_ascii_case("proxy-connection")
        })
        .flat_map(|(_, value)| value.split(','))
        .map(|token| token.trim().to_ascii_lowercase())
        .filter(|token| !token.is_empty())
        .collect();
    let is_upgrade = connection_tokens.iter().any(|token| token == "upgrade")
        && request
            .headers
            .iter()
            .any(|(name, _)| name.eq_ignore_ascii_case("upgrade"));
    let mut output = Vec::new();
    output.extend_from_slice(
        format!("{} {} {}\r\n", request.method, path, request.version).as_bytes(),
    );
    for (name, value) in request.headers {
        let lower = name.to_ascii_lowercase();
        let hop_by_hop = matches!(
            lower.as_str(),
            "connection" | "proxy-connection" | "keep-alive" | "proxy-authorization"
        ) || (connection_tokens.contains(&lower)
            && !(is_upgrade && lower == "upgrade"));
        if hop_by_hop {
            continue;
        }
        output.extend_from_slice(format!("{name}: {value}\r\n").as_bytes());
    }
    output.extend_from_slice(if is_upgrade {
        b"Connection: Upgrade\r\n\r\n".as_slice()
    } else {
        b"Connection: close\r\n\r\n".as_slice()
    });
    output.extend_from_slice(&request.body);
    Ok((host, port, output))
}

fn find_header_end(buffer: &[u8]) -> Option<usize> {
    buffer.windows(4).position(|window| window == b"\r\n\r\n")
}

fn parse_host_port(value: &str, default_port: u16) -> AtrResult<(String, u16)> {
    if let Some(stripped) = value.strip_prefix('[') {
        let (host, rest) = stripped
            .split_once(']')
            .ok_or_else(|| AtrError::InvalidArgument("invalid bracketed host".into()))?;
        let port = rest
            .strip_prefix(':')
            .and_then(|port| port.parse::<u16>().ok())
            .unwrap_or(default_port);
        return Ok((host.to_string(), port));
    }

    if let Some((host, port)) = value.rsplit_once(':')
        && let Ok(port) = port.parse::<u16>()
    {
        return Ok((host.to_string(), port));
    }
    Ok((value.to_string(), default_port))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::resource::{DomainResource, ResourceSnapshot};
    use crate::types::ClientConfig;
    use std::io::{Read, Write};
    use std::net::{Ipv6Addr, Shutdown, TcpStream};
    use std::sync::mpsc;
    use std::thread;

    #[test]
    fn event_listener_receives_events_until_cleared() {
        let (tx, rx) = mpsc::channel();
        let slot = EventListenerSlot::default();
        let last_error = Arc::new(Mutex::new(None));
        let last_event = Arc::new(Mutex::new(None));

        // No listener: event is only stored.
        record_proxy_error(
            &last_error,
            &last_event,
            &slot,
            AtrError::Internal("boom".into()),
        );
        assert!(rx.try_recv().is_err());
        assert!(last_event.lock().unwrap().is_some());

        slot.set(Some(Box::new(move |event| {
            tx.send(event.clone()).unwrap();
        })));
        record_proxy_error(
            &last_error,
            &last_event,
            &slot,
            AtrError::Internal("invalid SID".into()),
        );
        assert!(matches!(
            rx.try_recv().unwrap(),
            ProxyServiceEvent::SessionInvalidated { .. }
        ));
        record_proxy_error(
            &last_error,
            &last_event,
            &slot,
            AtrError::Internal("boom".into()),
        );
        assert!(matches!(
            rx.try_recv().unwrap(),
            ProxyServiceEvent::Error { .. }
        ));

        slot.set(None);
        record_proxy_error(
            &last_error,
            &last_event,
            &slot,
            AtrError::Internal("boom".into()),
        );
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn stalled_clients_do_not_block_proxy_work_or_stop() {
        let service = start_test_proxy(ProxyServiceConfig {
            listen_port: 0,
            ..Default::default()
        });
        let clients: Vec<_> = (0..96)
            .map(|_| {
                let mut stream = TcpStream::connect(service.endpoint()).unwrap();
                stream.write_all(b"CONNECT ").unwrap();
                stream
            })
            .collect();
        let mut probe = TcpStream::connect(service.endpoint()).unwrap();
        probe
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        probe.write_all(b"GET / HTTP/1.1\r\n\r\n").unwrap();
        let mut response = String::new();
        probe.read_to_string(&mut response).unwrap();
        assert!(response.starts_with("HTTP/1.1 404"));
        assert!(service.stats().active_connections >= clients.len() as u64);
        let start = Instant::now();
        service.stop().unwrap();
        assert!(start.elapsed() < Duration::from_secs(3));
        assert_eq!(service.stats().active_connections, 0);
    }

    fn direct_pair() -> (ProxyService, TcpStream, TcpStream) {
        let service = start_test_proxy(ProxyServiceConfig {
            listen_port: 0,
            ..Default::default()
        });
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut browser = TcpStream::connect(service.endpoint()).unwrap();
        browser
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        write!(
            browser,
            "CONNECT {} HTTP/1.1\r\n\r\n",
            listener.local_addr().unwrap()
        )
        .unwrap();
        let mut reply = Vec::new();
        while !reply.ends_with(b"\r\n\r\n") {
            let mut b = [0];
            browser.read_exact(&mut b).unwrap();
            reply.push(b[0]);
        }
        assert!(reply.starts_with(b"HTTP/1.1 200"));
        let (peer, _) = listener.accept().unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        (service, browser, peer)
    }

    #[test]
    fn direct_relay_stops_when_service_is_stopped() {
        let (service, mut browser, mut peer) = direct_pair();
        service.stop().unwrap();
        assert_eq!(browser.read(&mut [0]).unwrap(), 0);
        assert_eq!(peer.read(&mut [0]).unwrap(), 0);
        assert_eq!(service.stats().active_connections, 0);
    }

    #[test]
    fn direct_relay_preserves_response_after_request_fin() {
        let (_service, mut browser, mut peer) = direct_pair();
        browser.write_all(b"request").unwrap();
        browser.shutdown(Shutdown::Write).unwrap();
        let mut req = Vec::new();
        peer.read_to_end(&mut req).unwrap();
        assert_eq!(req, b"request");
        peer.write_all(b"reply").unwrap();
        drop(peer);
        let mut resp = Vec::new();
        browser.read_to_end(&mut resp).unwrap();
        assert_eq!(resp, b"reply");
    }

    fn test_client() -> AtrClient {
        AtrClient::new(ClientConfig {
            server_host: "127.0.0.1".into(),
            server_port: 443,
            auto_detect_interface: false,
            ..Default::default()
        })
        .unwrap()
    }

    fn start_test_proxy(config: ProxyServiceConfig) -> ProxyService {
        ProxyService::start(test_client(), config).unwrap()
    }

    fn wait_until_idle(service: &ProxyService) {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if service.stats().active_connections == 0 {
                return;
            }
            assert!(
                Instant::now() < deadline,
                "proxy connection did not drain in time"
            );
            thread::sleep(Duration::from_millis(10));
        }
    }

    #[test]
    fn socks5_greeting_accepts_no_auth_method() {
        assert_eq!(parse_socks5_greeting(&[0x05, 0x01, 0x00]).unwrap(), Some(3));
    }

    #[test]
    fn socks5_greeting_waits_for_remaining_method_bytes() {
        assert_eq!(parse_socks5_greeting(&[0x05]).unwrap(), None);
        assert_eq!(parse_socks5_greeting(&[0x05, 0x02]).unwrap(), None);
        assert_eq!(parse_socks5_greeting(&[0x05, 0x02, 0x00]).unwrap(), None);
    }

    #[test]
    fn socks5_greeting_rejects_wrong_version() {
        assert!(parse_socks5_greeting(&[0x04, 0x01, 0x00]).is_err());
    }

    #[test]
    fn socks5_greeting_rejects_auth_only_methods() {
        assert!(parse_socks5_greeting(&[0x05, 0x01, 0x02]).is_err());
    }

    #[test]
    fn socks5_connect_parses_ipv4_and_keeps_leftover() {
        let mut buffer = vec![0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1];
        buffer.extend_from_slice(&443u16.to_be_bytes());
        buffer.extend_from_slice(b"XY");
        let request = parse_socks5_connect(&buffer).unwrap().unwrap();
        assert_eq!(request.host, "127.0.0.1");
        assert_eq!(request.port, 443);
        assert_eq!(request.leftover, b"XY");
    }

    #[test]
    fn socks5_connect_parses_domain_name() {
        let mut buffer = vec![0x05, 0x01, 0x00, 0x03, 5];
        buffer.extend_from_slice(b"abcde");
        buffer.extend_from_slice(&8080u16.to_be_bytes());
        let request = parse_socks5_connect(&buffer).unwrap().unwrap();
        assert_eq!(request.host, "abcde");
        assert_eq!(request.port, 8080);
        assert!(request.leftover.is_empty());
    }

    #[test]
    fn socks5_connect_parses_ipv6() {
        let mut buffer = vec![0x05, 0x01, 0x00, 0x04];
        buffer.extend_from_slice(&Ipv6Addr::LOCALHOST.octets());
        buffer.extend_from_slice(&1080u16.to_be_bytes());
        let request = parse_socks5_connect(&buffer).unwrap().unwrap();
        assert_eq!(request.host, "::1");
        assert_eq!(request.port, 1080);
    }

    #[test]
    fn socks5_connect_requests_more_bytes_when_incomplete() {
        assert_eq!(parse_socks5_connect(&[0x05, 0x01]).unwrap(), None);
        assert_eq!(
            parse_socks5_connect(&[0x05, 0x01, 0x00, 0x01, 1, 2, 3, 4]).unwrap(),
            None
        );
        assert_eq!(
            parse_socks5_connect(&[0x05, 0x01, 0x00, 0x03, 5, b'a', b'b']).unwrap(),
            None
        );
    }

    #[test]
    fn socks5_connect_rejects_non_connect_command() {
        assert!(parse_socks5_connect(&[0x05, 0x02, 0x00, 0x01, 1, 2, 3, 4, 0, 80]).is_err());
    }

    #[test]
    fn socks5_reply_has_fixed_shape() {
        assert_eq!(
            socks5_reply(0x00),
            [0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]
        );
        assert_eq!(socks5_reply(0x01)[1], 0x01);
    }

    #[test]
    fn http_connect_request_parses_target_headers_and_empty_body() {
        let buffer = b"CONNECT example.com:8443 HTTP/1.1\r\nHost: example.com:8443\r\nProxy-Connection: keep-alive\r\n\r\n";
        let request = parse_http_proxy_request(buffer).unwrap();
        assert_eq!(request.method, "CONNECT");
        assert_eq!(request.target, "example.com:8443");
        assert_eq!(request.version, "HTTP/1.1");
        assert_eq!(
            request.headers,
            vec![
                ("Host".to_string(), "example.com:8443".to_string()),
                ("Proxy-Connection".to_string(), "keep-alive".to_string()),
            ]
        );
        assert!(request.body.is_empty());
    }

    #[test]
    fn http_get_request_keeps_body_after_header_end() {
        let buffer =
            b"GET http://example.com/p?q=1 HTTP/1.1\r\nHost: example.com\r\nContent-Length: 4\r\n\r\nbody";
        let request = parse_http_proxy_request(buffer).unwrap();
        assert_eq!(request.method, "GET");
        assert_eq!(request.target, "http://example.com/p?q=1");
        assert_eq!(request.body, b"body");
    }

    #[test]
    fn http_rewrite_converts_absolute_form_to_origin_form() {
        let request = parse_http_proxy_request(
            b"GET http://example.com:8080/p?q=1 HTTP/1.1\r\nHost: example.com:8080\r\n\r\n",
        )
        .unwrap();
        let (host, port, rewritten) = rewrite_http_proxy_request(request).unwrap();
        assert_eq!(host, "example.com");
        assert_eq!(port, 8080);
        assert_eq!(
            rewritten,
            b"GET /p?q=1 HTTP/1.1\r\nHost: example.com:8080\r\nConnection: close\r\n\r\n"
        );
    }

    #[test]
    fn http_rewrite_drops_hop_by_hop_headers() {
        let request = parse_http_proxy_request(
            b"GET http://a.example/ HTTP/1.1\r\nHost: a.example\r\nProxy-Connection: keep-alive\r\nConnection: keep-alive, X-Hop\r\nX-Hop: 1\r\nKeep-Alive: timeout=5\r\nProxy-Authorization: Basic x\r\nAccept: */*\r\n\r\n",
        )
        .unwrap();
        let (_, _, rewritten) = rewrite_http_proxy_request(request).unwrap();
        assert_eq!(
            String::from_utf8(rewritten).unwrap(),
            "GET / HTTP/1.1\r\nHost: a.example\r\nAccept: */*\r\nConnection: close\r\n\r\n"
        );
    }

    #[test]
    fn http_rewrite_keeps_websocket_upgrade() {
        let request = parse_http_proxy_request(
            b"GET http://a.example/ws HTTP/1.1\r\nHost: a.example\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n",
        )
        .unwrap();
        let (_, _, rewritten) = rewrite_http_proxy_request(request).unwrap();
        assert_eq!(
            String::from_utf8(rewritten).unwrap(),
            "GET /ws HTTP/1.1\r\nHost: a.example\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n"
        );
    }

    #[test]
    fn proxy_serves_pac_only_with_the_token() {
        let service = start_test_proxy(ProxyServiceConfig {
            listen_host: "127.0.0.1".into(),
            listen_port: 0,
            pac_token: Some("secret".into()),
            ..Default::default()
        });
        let fetch = |target: &str| {
            let mut client = TcpStream::connect(service.endpoint()).unwrap();
            client
                .write_all(format!("GET {target} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n").as_bytes())
                .unwrap();
            let mut response = String::new();
            client.read_to_string(&mut response).unwrap();
            response
        };

        let ok = fetch("/proxy.pac?token=secret");
        assert!(ok.starts_with("HTTP/1.1 200 OK"), "{ok}");
        assert!(ok.contains("function FindProxyForURL"));
        assert!(fetch("/proxy.pac").starts_with("HTTP/1.1 404"));
        assert!(fetch("/proxy.pac?token=wrong").starts_with("HTTP/1.1 404"));
        assert!(fetch("/other?token=secret").starts_with("HTTP/1.1 404"));
        service.stop().unwrap();
    }

    #[test]
    fn http_rewrite_applies_default_ports_per_scheme() {
        let http = parse_http_proxy_request(b"GET http://example.com/ HTTP/1.1\r\n\r\n").unwrap();
        assert_eq!(rewrite_http_proxy_request(http).unwrap().1, 80);
        let https = parse_http_proxy_request(b"GET https://example.com/ HTTP/1.1\r\n\r\n").unwrap();
        assert_eq!(rewrite_http_proxy_request(https).unwrap().1, 443);
    }

    #[test]
    fn http_rewrite_rejects_origin_form_target() {
        let request =
            parse_http_proxy_request(b"GET /path HTTP/1.1\r\nHost: example.com\r\n\r\n").unwrap();
        assert!(rewrite_http_proxy_request(request).is_err());
    }

    #[test]
    fn parse_host_port_handles_brackets_and_defaults() {
        assert_eq!(
            parse_host_port("example.com", 443).unwrap(),
            ("example.com".to_string(), 443)
        );
        assert_eq!(
            parse_host_port("example.com:8080", 443).unwrap(),
            ("example.com".to_string(), 8080)
        );
        assert_eq!(
            parse_host_port("[::1]", 443).unwrap(),
            ("::1".to_string(), 443)
        );
        assert_eq!(
            parse_host_port("[::1]:8443", 443).unwrap(),
            ("::1".to_string(), 8443)
        );
    }

    #[test]
    fn find_header_end_locates_terminator() {
        assert_eq!(find_header_end(b"a: b\r\n\r\nc"), Some(4));
        assert_eq!(find_header_end(b"a: b\r\n"), None);
    }

    #[test]
    fn resolved_route_uses_managed_decision_for_configured_domain() {
        let mut snapshot = ResourceSnapshot::default();
        snapshot.domain_resources.insert(
            "example.com".into(),
            DomainResource {
                port_min: 443,
                port_max: 443,
                protocol: "tcp".into(),
                app_id: "app".into(),
                node_group_id: "group".into(),
            },
        );
        let mut client = test_client();
        client.set_resource(snapshot);
        let route = resolved_tcp_route(&client, "example.com", 443).unwrap();
        assert!(matches!(route.decision, ProxyRouteDecision::Managed));
        assert_eq!(route.connect_host, "example.com");
    }

    #[test]
    fn resolved_route_sends_ip_literals_direct() {
        let client = test_client();
        let route = resolved_tcp_route(&client, "10.1.2.3", 80).unwrap();
        assert!(matches!(route.decision, ProxyRouteDecision::Direct));
        assert_eq!(route.connect_host, "10.1.2.3");
    }

    #[test]
    fn resolved_route_resolves_unmanaged_host_ips() {
        let client = test_client();
        let route = resolved_tcp_route(&client, "localhost", 80).unwrap();
        assert!(matches!(route.decision, ProxyRouteDecision::Direct));
    }

    #[test]
    fn dns_cache_reuses_answers_and_evicts_expired_entries() {
        let fresh = resolve_ipv4_addresses("127.0.0.1");
        assert_eq!(fresh, vec!["127.0.0.1".to_string()]);
        assert_eq!(resolve_ipv4_addresses("127.0.0.1"), fresh);
        assert!(DNS_CACHE.lock().unwrap().contains_key("127.0.0.1"));

        let stale = Instant::now()
            .checked_sub(Duration::from_secs(DNS_CACHE_TTL.as_secs() + 1))
            .unwrap_or_else(Instant::now);
        {
            let mut cache = DNS_CACHE.lock().unwrap();
            for index in 0..DNS_CACHE_MAX_ENTRIES {
                cache.insert(format!("filler-{index}.invalid"), (Vec::new(), stale));
            }
            // Drop the fresh entry so the next resolve misses and takes the
            // eviction path instead of returning from cache.
            cache.remove("127.0.0.1");
        }
        resolve_ipv4_addresses("127.0.0.1");

        let mut cache = DNS_CACHE.lock().unwrap();
        assert!(cache.values().all(|(_, at)| at.elapsed() < DNS_CACHE_TTL));
        assert!(cache.contains_key("127.0.0.1"));
        cache.remove("127.0.0.1");
    }

    #[test]
    fn proxy_relays_socks5_connect_in_both_directions() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let target_port = listener.local_addr().unwrap().port();
        let target = thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            let mut greeting = [0u8; 4];
            socket.read_exact(&mut greeting).unwrap();
            assert_eq!(&greeting, b"ping");
            socket.write_all(b"PONG-OK").unwrap();
            let mut drain = [0u8; 64];
            while socket.read(&mut drain).unwrap() > 0 {}
        });

        let service = start_test_proxy(ProxyServiceConfig {
            listen_host: "127.0.0.1".into(),
            listen_port: 0,
            ..Default::default()
        });

        let mut client = TcpStream::connect(service.endpoint()).unwrap();
        client.write_all(&[0x05, 0x01, 0x00]).unwrap();
        let mut greeting = [0u8; 2];
        client.read_exact(&mut greeting).unwrap();
        assert_eq!(&greeting, &[0x05, 0x00]);

        let mut request = vec![0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1];
        request.extend_from_slice(&target_port.to_be_bytes());
        client.write_all(&request).unwrap();
        client.write_all(b"ping").unwrap();

        let mut reply = [0u8; 10];
        client.read_exact(&mut reply).unwrap();
        assert_eq!(reply[0], 0x05);
        assert_eq!(reply[1], 0x00);

        let mut echoed = [0u8; 7];
        client.read_exact(&mut echoed).unwrap();
        assert_eq!(&echoed, b"PONG-OK");

        client.write_all(b"tail").unwrap();
        client.shutdown(Shutdown::Write).unwrap();
        drop(client);
        target.join().unwrap();

        wait_until_idle(&service);
        let stats = service.stats();
        assert_eq!(stats.total_connections, 1);

        service.stop().unwrap();
        assert_eq!(service.status(), ProxyServiceStatus::Stopped);
    }

    #[test]
    fn proxy_relays_http_connect_in_both_directions() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let target_port = listener.local_addr().unwrap().port();
        let target = thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            let mut greeting = [0u8; 5];
            socket.read_exact(&mut greeting).unwrap();
            assert_eq!(&greeting, b"http-");
            socket.write_all(b"HTTP-DONE").unwrap();
            let mut drain = [0u8; 64];
            while socket.read(&mut drain).unwrap() > 0 {}
        });

        let service = start_test_proxy(ProxyServiceConfig {
            listen_host: "127.0.0.1".into(),
            listen_port: 0,
            enable_socks5: false,
            ..Default::default()
        });

        let mut client = TcpStream::connect(service.endpoint()).unwrap();
        let request = format!(
            "CONNECT 127.0.0.1:{target_port} HTTP/1.1\r\nHost: 127.0.0.1:{target_port}\r\n\r\n"
        );
        client.write_all(request.as_bytes()).unwrap();

        let mut response = Vec::new();
        loop {
            let mut byte = [0u8; 1];
            assert!(
                client.read(&mut byte).unwrap() > 0,
                "closed before response"
            );
            response.push(byte[0]);
            if response.windows(4).any(|window| window == b"\r\n\r\n") {
                break;
            }
        }
        assert!(response.starts_with(b"HTTP/1.1 200 Connection Established"));

        client.write_all(b"http-").unwrap();
        let mut echoed = [0u8; 9];
        client.read_exact(&mut echoed).unwrap();
        assert_eq!(&echoed, b"HTTP-DONE");

        client.write_all(b"bye").unwrap();
        client.shutdown(Shutdown::Write).unwrap();
        drop(client);
        target.join().unwrap();

        wait_until_idle(&service);
        service.stop().unwrap();
        assert_eq!(service.status(), ProxyServiceStatus::Stopped);
    }

    #[test]
    fn proxy_closes_connection_for_unsupported_protocol() {
        let service = start_test_proxy(ProxyServiceConfig {
            listen_host: "127.0.0.1".into(),
            listen_port: 0,
            enable_http: false,
            ..Default::default()
        });

        let mut client = TcpStream::connect(service.endpoint()).unwrap();
        client.write_all(&[0x04]).unwrap();
        let mut byte = [0u8; 1];
        assert_eq!(client.read(&mut byte).unwrap(), 0);

        let stats = service.stats();
        assert!(
            stats
                .last_error
                .as_deref()
                .unwrap_or_default()
                .contains("unsupported proxy protocol")
        );
        service.stop().unwrap();
    }

    #[test]
    fn proxy_idle_timeout_closes_quiescent_socks5_client() {
        let service = start_test_proxy(ProxyServiceConfig {
            listen_host: "127.0.0.1".into(),
            listen_port: 0,
            enable_http: false,
            idle_timeout_ms: 200,
            ..Default::default()
        });

        let mut client = TcpStream::connect(service.endpoint()).unwrap();
        client.write_all(&[0x05, 0x01, 0x00]).unwrap();
        let mut greeting = [0u8; 2];
        client.read_exact(&mut greeting).unwrap();
        assert_eq!(&greeting, &[0x05, 0x00]);

        // Going idle must trip the read timeout and close the connection.
        let mut byte = [0u8; 1];
        assert_eq!(client.read(&mut byte).unwrap(), 0);
        service.stop().unwrap();
    }
}
