use crate::error::{AtrError, AtrResult};
use crate::resource::{Ipv4Routes, ResourceSnapshot, domain_managed, ip_managed_for_tcp, route};
use crate::sign::calc_request_sig;
use crate::types::{ClientConfig, CookieRecord, ProtocolKind, RouteDecision, SessionMaterial};
use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::sync::Arc;

#[derive(Debug, Clone)]
pub struct AtrClient {
    config: ClientConfig,
    pub(crate) udp_pool: Arc<std::sync::Mutex<std::sync::Weak<crate::L3Tunnel>>>,
    routes: Arc<Ipv4Routes>,
    session: Option<Arc<SessionMaterial>>,
    resource: Option<Arc<ResourceSnapshot>>,
    resource_bytes: Option<Arc<[u8]>>,
}

impl AtrClient {
    pub fn new(config: ClientConfig) -> AtrResult<Self> {
        if config.server_host.is_empty() {
            return Err(AtrError::InvalidArgument("server_host is empty".into()));
        }
        if config.server_port == 0 {
            return Err(AtrError::InvalidArgument("server_port is zero".into()));
        }
        Ok(Self {
            config,
            udp_pool: Arc::default(),
            routes: Arc::default(),
            session: None,
            resource: None,
            resource_bytes: None,
        })
    }

    pub fn set_session(&mut self, session: SessionMaterial) {
        self.udp_pool = Arc::default();
        self.session = Some(Arc::new(session));
    }

    pub fn clear_session(&mut self) {
        self.udp_pool = Arc::default();
        self.session = None;
    }

    pub fn session(&self) -> Option<&SessionMaterial> {
        self.session.as_deref()
    }

    pub fn set_resource(&mut self, resource: ResourceSnapshot) {
        self.udp_pool = Arc::default();
        self.routes = Arc::new(Ipv4Routes::new(&resource));
        self.resource = Some(Arc::new(resource));
    }

    pub fn set_resource_bytes(&mut self, bytes: Vec<u8>) {
        self.udp_pool = Arc::default();
        self.resource_bytes = Some(bytes.into());
    }

    pub fn resource(&self) -> Option<&ResourceSnapshot> {
        self.resource.as_deref()
    }

    pub fn resource_bytes(&self) -> Option<&[u8]> {
        self.resource_bytes.as_deref()
    }

    pub fn route_tcp(&self, host: &str, port: u16) -> RouteDecision {
        self.route(host, port, ProtocolKind::Tcp)
    }

    pub fn route_udp(&self, host: &str, port: u16) -> RouteDecision {
        self.route(host, port, ProtocolKind::Udp)
    }

    pub fn route_icmp(&self, host: &str) -> RouteDecision {
        self.route(host, 0, ProtocolKind::Icmp)
    }

    /// True when `host` is a managed domain for `protocol`, ignoring ports.
    pub fn is_managed_domain(&self, host: &str, protocol: ProtocolKind) -> bool {
        self.resource
            .as_ref()
            .is_some_and(|resource| domain_managed(resource, host, protocol))
    }

    /// True when `ip` lies in a managed IP range that carries TCP.
    pub fn is_managed_ip_for_tcp(&self, ip: Ipv4Addr) -> bool {
        self.resource
            .as_ref()
            .is_some_and(|resource| ip_managed_for_tcp(resource, ip))
    }

    /// The server-provided static address for `host`, if any.
    pub fn static_dns_ip(&self, host: &str) -> Option<Ipv4Addr> {
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        self.resource
            .as_ref()?
            .dns_resource
            .iter()
            .find(|(name, _)| name.trim_end_matches('.').eq_ignore_ascii_case(&host))
            .map(|(_, ip)| *ip)
    }

    pub fn ipv4_resource(
        &self,
        ip: Ipv4Addr,
        port: u16,
        protocol: ProtocolKind,
    ) -> Option<&crate::resource::IpResource> {
        self.routes.lookup(self.resource()?, ip, port, protocol)
    }

    fn route(&self, host: &str, port: u16, protocol: ProtocolKind) -> RouteDecision {
        if let Ok(ip) = host.parse::<Ipv4Addr>() {
            return self
                .ipv4_resource(ip, port, protocol)
                .map_or(RouteDecision::Direct, |r| {
                    RouteDecision::Managed(crate::types::RouteHit {
                        app_id: r.app_id.clone(),
                        node_group_id: r.node_group_id.clone(),
                    })
                });
        }
        if let Some(resource) = self.resource.as_ref() {
            route(resource, host, port, protocol)
        } else {
            RouteDecision::Direct
        }
    }

    pub fn best_node_for(&self, node_group_id: &str) -> Option<String> {
        self.resource.as_ref().and_then(|res| {
            res.best_nodes
                .get(node_group_id)
                .cloned()
                .or_else(|| res.best_nodes.get(&res.major_node_group).cloned())
        })
    }

    pub fn best_node(&self) -> Option<String> {
        self.resource.as_ref().and_then(|res| {
            res.best_nodes
                .get(&res.major_node_group)
                .cloned()
                .or_else(|| res.best_nodes.values().next().cloned())
        })
    }

    pub fn build_request_sig(&self, data: &[u8]) -> AtrResult<String> {
        let session = self
            .session
            .as_ref()
            .ok_or_else(|| AtrError::InvalidState("session not set".into()))?;
        let key = hex::decode(&session.sign_key_hex)
            .map_err(|e| AtrError::InvalidArgument(format!("invalid sign key: {e}")))?;
        Ok(calc_request_sig(&key, data))
    }

    pub fn cookies(&self) -> Vec<CookieRecord> {
        self.session
            .as_ref()
            .map(|s| s.cookies.clone())
            .unwrap_or_default()
    }

    pub fn session_material_from_parts(
        &self,
        username: String,
        sid: String,
        device_id: String,
        connection_id: String,
        sign_key_hex: String,
    ) -> SessionMaterial {
        SessionMaterial {
            username,
            sid,
            device_id,
            connection_id,
            sign_key_hex,
            cookies: Vec::new(),
        }
    }

    pub fn client_config(&self) -> &ClientConfig {
        &self.config
    }

    pub fn choose_node_groups(&self) -> HashMap<String, String> {
        self.resource
            .as_ref()
            .map(|res| res.best_nodes.clone())
            .unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::resource::{DomainResource, ResourceSnapshot};

    #[test]
    fn prefers_managed_route() {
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
        let mut client = AtrClient::new(ClientConfig {
            server_host: "svc".into(),
            server_port: 443,
            ..Default::default()
        })
        .unwrap();
        client.set_resource(snapshot);
        let decision = client.route_tcp("example.com", 443);
        assert!(matches!(decision, RouteDecision::Managed(_)));
    }

    #[test]
    fn indexed_routes_preserve_priority_and_snapshot_isolation() {
        let mut client = AtrClient::new(ClientConfig {
            server_host: "svc".into(),
            server_port: 443,
            ..Default::default()
        })
        .unwrap();
        let mut snapshot = ResourceSnapshot::default();
        snapshot
            .node_groups
            .insert("group".into(), vec!["10.0.0.7:443".into()]);
        for (start, end) in [(5, 12), (0, 20), (3, 4), (11, 14)] {
            snapshot.ip_resources.push(crate::resource::IpResource {
                ip_min: Ipv4Addr::new(10, 0, 0, start),
                ip_max: Ipv4Addr::new(10, 0, 0, end),
                port_min: 80,
                port_max: 443,
                protocol: "tcp".into(),
                app_id: start.to_string(),
                node_group_id: "group".into(),
            });
        }
        client.set_resource(snapshot.clone());
        let old = client.clone();
        assert!(std::ptr::eq(
            old.resource().unwrap(),
            client.resource().unwrap()
        ));
        client.set_resource(ResourceSnapshot::default());
        for n in 0..=22 {
            let host = format!("10.0.0.{n}");
            for port in [22, 80, 443] {
                assert_eq!(
                    old.route_tcp(&host, port),
                    route(&snapshot, &host, port, ProtocolKind::Tcp)
                );
                assert_eq!(client.route_tcp(&host, port), RouteDecision::Direct);
            }
        }
    }
}
