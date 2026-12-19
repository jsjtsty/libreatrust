use crate::error::{AtrError, AtrResult};
use crate::types::{ProtocolKind, RouteDecision, RouteHit};
use ipnet::Ipv4Net;
use serde::Deserialize;
use std::cmp::Ordering;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IpResource {
    pub ip_min: Ipv4Addr,
    pub ip_max: Ipv4Addr,
    pub port_min: u16,
    pub port_max: u16,
    pub protocol: String,
    pub app_id: String,
    pub node_group_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DomainResource {
    pub port_min: u16,
    pub port_max: u16,
    pub protocol: String,
    pub app_id: String,
    pub node_group_id: String,
}

#[derive(Debug, Clone, Default)]
pub struct ResourceSnapshot {
    pub ip_resources: Vec<IpResource>,
    pub domain_resources: HashMap<String, DomainResource>,
    pub dns_resource: HashMap<String, Ipv4Addr>,
    pub dns_server: Option<String>,
    pub major_node_group: String,
    pub node_groups: HashMap<String, Vec<String>>,
    pub best_nodes: HashMap<String, String>,
    pub excluded_ips: Vec<Ipv4Addr>,
}

#[derive(Debug, Deserialize)]
struct ClientResourceResponse {
    data: ClientResourceData,
}

#[derive(Debug, Deserialize)]
struct ClientResourceData {
    #[serde(rename = "appList")]
    app_list: AppListResponse,
    #[serde(default, rename = "sdpPolicy")]
    sdp_policy: Option<SdpPolicyResponse>,
}

#[derive(Debug, Deserialize)]
struct AppListResponse {
    data: AppListData,
}

#[derive(Debug, Deserialize)]
struct SdpPolicyResponse {
    data: SdpPolicyData,
}

#[derive(Debug, Deserialize)]
struct AppListData {
    #[serde(rename = "appInfo")]
    app_info: Vec<AppInfo>,
    config: AppConfig,
}

#[derive(Debug, Deserialize)]
struct AppInfo {
    apps: Vec<AppEntry>,
}

#[derive(Debug, Deserialize)]
struct AppEntry {
    id: String,
    #[serde(rename = "nodeGroupId")]
    node_group_id: String,
    #[serde(rename = "addressList")]
    address_list: Vec<AddressEntry>,
}

#[derive(Debug, Deserialize)]
struct AddressEntry {
    protocol: String,
    port: String,
    host: String,
    #[serde(default)]
    ip: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct AppConfig {
    #[serde(rename = "nodeGroupConf")]
    node_group_conf: NodeGroupConf,
}

#[derive(Debug, Deserialize)]
struct NodeGroupConf {
    #[serde(rename = "majorNodeGroup")]
    major_node_group: MajorNodeGroup,
    #[serde(rename = "nodeGroupList")]
    node_group_list: Vec<NodeGroupEntry>,
}

#[derive(Debug, Deserialize)]
struct MajorNodeGroup {
    id: String,
}

#[derive(Debug, Deserialize)]
struct NodeGroupEntry {
    id: String,
    #[serde(rename = "addressInfo")]
    address_info: Vec<NodeAddress>,
}

#[derive(Debug, Deserialize)]
struct NodeAddress {
    address: String,
    #[serde(rename = "type")]
    kind: String,
}

#[derive(Debug, Deserialize)]
struct SdpPolicyData {
    #[serde(rename = "clientOption")]
    client_option: ClientOption,
}

#[derive(Debug, Deserialize)]
struct ClientOption {
    #[serde(rename = "dnsOption")]
    dns_option: DnsOption,
    #[serde(rename = "dnsOptionV2")]
    dns_option_v2: DnsOption,
}

#[derive(Debug, Deserialize, Default)]
struct DnsOption {
    #[serde(default, rename = "firstDNS")]
    first_dns: String,
}

pub fn parse_resource_bytes(resource: &[u8], service_host: &str) -> AtrResult<ResourceSnapshot> {
    let parsed: ClientResourceResponse = serde_json::from_slice(resource)?;
    let mut snapshot = ResourceSnapshot::default();
    let mut excluded = Vec::new();

    let app_list = parsed.data.app_list.data;
    let sdp_policy = match parsed.data.sdp_policy {
        Some(policy) => policy.data,
        None => SdpPolicyData {
            client_option: ClientOption {
                dns_option: DnsOption::default(),
                dns_option_v2: DnsOption::default(),
            },
        },
    };

    for app in app_list.app_info {
        for app_item in app.apps {
            for addr in app_item.address_list {
                let (port_min, port_max) = parse_port_range(&addr.port)?;
                if let Some(entry) = parse_host_entry(
                    &addr.host,
                    &addr.protocol,
                    port_min,
                    port_max,
                    &app_item.id,
                    &app_item.node_group_id,
                )? {
                    match entry {
                        HostEntry::Ip(resource) => snapshot.ip_resources.push(resource),
                        HostEntry::Domain(domain, resource) => {
                            snapshot.domain_resources.insert(domain, resource);
                        }
                    }
                }

                if !addr.ip.is_empty() && is_domain_like(&addr.host) {
                    for ip_str in addr.ip {
                        if let Ok(ip) = ip_str.parse::<Ipv4Addr>() {
                            snapshot.dns_resource.insert(addr.host.clone(), ip);
                            break;
                        }
                    }
                }
            }
        }
    }

    snapshot.dns_server = if !sdp_policy.client_option.dns_option.first_dns.is_empty() {
        Some(sdp_policy.client_option.dns_option.first_dns)
    } else if !sdp_policy.client_option.dns_option_v2.first_dns.is_empty() {
        Some(sdp_policy.client_option.dns_option_v2.first_dns)
    } else {
        None
    };

    snapshot.major_node_group = app_list.config.node_group_conf.major_node_group.id;
    for group in app_list.config.node_group_conf.node_group_list {
        let mut addresses = Vec::new();
        for addr in group.address_info {
            if addr.kind == "wan" {
                let mut normalized = addr.address;
                if normalized == "{{sdpcHost}}" {
                    normalized = service_host.to_string();
                }
                if !normalized.contains(':') {
                    normalized.push_str(":441");
                }
                if let Some(host) = normalized.split(':').next()
                    && let Ok(ip) = host.parse::<Ipv4Addr>()
                {
                    excluded.push(ip);
                }
                addresses.push(normalized);
            }
        }
        snapshot.node_groups.insert(group.id, addresses);
    }
    snapshot.excluded_ips = excluded;
    snapshot.best_nodes = snapshot
        .node_groups
        .iter()
        .filter_map(|(k, v)| v.first().map(|addr| (k.clone(), addr.clone())))
        .collect();
    Ok(snapshot)
}

/// Sorted start addresses and prefix maxima allow skipping disjoint ranges.
/// Keep the original index to preserve first-match priority for overlaps.
#[derive(Debug, Default)]
pub(crate) struct Ipv4Routes {
    ranges: Vec<(Ipv4Addr, Ipv4Addr, usize)>,
    nodes: std::collections::HashSet<(Ipv4Addr, u16)>,
}

impl Ipv4Routes {
    pub fn new(snapshot: &ResourceSnapshot) -> Self {
        let mut ranges: Vec<_> = snapshot
            .ip_resources
            .iter()
            .enumerate()
            .map(|(i, r)| (r.ip_min, r.ip_max, i))
            .collect();
        ranges.sort_unstable();
        let mut max = Ipv4Addr::UNSPECIFIED;
        for (_, end, _) in &mut ranges {
            max = max.max(*end);
            *end = max;
        }
        let nodes = snapshot
            .node_groups
            .values()
            .flatten()
            .filter_map(|endpoint| {
                let (host, port) = split_host_port(endpoint)?;
                Some((host.parse().ok()?, port))
            })
            .collect();
        Self { ranges, nodes }
    }

    pub fn lookup<'a>(
        &self,
        snapshot: &'a ResourceSnapshot,
        ip: Ipv4Addr,
        port: u16,
        protocol: ProtocolKind,
    ) -> Option<&'a IpResource> {
        if self.nodes.contains(&(ip, port)) {
            return None;
        }
        let end = self.ranges.partition_point(|r| r.0 <= ip);
        let start = self.ranges[..end].partition_point(|r| r.1 < ip);
        self.ranges[start..end]
            .iter()
            .map(|r| r.2)
            .filter(|&i| {
                let rule = &snapshot.ip_resources[i];
                ip <= rule.ip_max
                    && protocol_matches(&rule.protocol, protocol)
                    && ports_match(rule.port_min, rule.port_max, port, protocol)
            })
            .min()
            .map(|i| &snapshot.ip_resources[i])
    }
}

pub(crate) fn route(
    snapshot: &ResourceSnapshot,
    host: &str,
    port: u16,
    protocol: ProtocolKind,
) -> RouteDecision {
    if is_node_endpoint(snapshot, host, port) {
        return RouteDecision::Direct;
    }

    // The tunnel only carries IPv4; IPv6 destinations always go direct.
    if is_ipv6_literal(host) {
        return RouteDecision::Direct;
    }

    if let Ok(ip) = host.parse::<Ipv4Addr>() {
        if let Some(hit) = match_ip(snapshot, ip, port, protocol) {
            return RouteDecision::Managed(hit);
        }
        return RouteDecision::Direct;
    }

    if let Some(hit) = match_domain(snapshot, host, port, protocol) {
        return RouteDecision::Managed(hit);
    }
    RouteDecision::Direct
}

fn is_node_endpoint(snapshot: &ResourceSnapshot, host: &str, port: u16) -> bool {
    let host = host.trim().trim_matches(['[', ']']);
    snapshot.node_groups.values().flatten().any(|endpoint| {
        let Some((node_host, node_port)) = split_host_port(endpoint) else {
            return false;
        };
        node_port == port && node_host.eq_ignore_ascii_case(host)
    })
}

fn split_host_port(endpoint: &str) -> Option<(&str, u16)> {
    let endpoint = endpoint.trim();
    let (host, port) = endpoint.rsplit_once(':')?;
    let host = host.trim().trim_matches(['[', ']']);
    if host.is_empty() {
        return None;
    }
    let port = port.trim().parse::<u16>().ok()?;
    Some((host, port))
}

#[allow(dead_code)]
pub(crate) fn ip_in_resources(
    snapshot: &ResourceSnapshot,
    ip: Ipv4Addr,
    port: u16,
    protocol: ProtocolKind,
) -> Option<RouteHit> {
    match_ip(snapshot, ip, port, protocol)
}

fn match_domain(
    snapshot: &ResourceSnapshot,
    host: &str,
    port: u16,
    protocol: ProtocolKind,
) -> Option<RouteHit> {
    match_domain_ports(snapshot, host, Some(port), protocol)
}

/// Matches a domain against the managed-domain resources. With `port: None`
/// the port range is ignored, which is what a DNS server needs: it learns the
/// name long before it learns which port the application will connect to.
fn match_domain_ports(
    snapshot: &ResourceSnapshot,
    host: &str,
    port: Option<u16>,
    protocol: ProtocolKind,
) -> Option<RouteHit> {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    for (domain, resource) in &snapshot.domain_resources {
        if !protocol_matches(&resource.protocol, protocol)
            || !port.is_none_or(|port| {
                ports_match(resource.port_min, resource.port_max, port, protocol)
            })
        {
            continue;
        }

        let domain = domain
            .replace('*', "")
            .trim_end_matches('.')
            .to_ascii_lowercase();
        let bare_domain = domain.trim_start_matches('.');
        let matched = if domain.starts_with('.') {
            host.ends_with(&domain) || host == bare_domain
        } else {
            host == domain || host.ends_with(&format!(".{domain}"))
        };
        if matched {
            return Some(RouteHit {
                app_id: resource.app_id.clone(),
                node_group_id: resource.node_group_id.clone(),
            });
        }
    }
    None
}

/// True when `host` is covered by a managed-domain resource for `protocol`,
/// whatever the port.
pub(crate) fn domain_managed(
    snapshot: &ResourceSnapshot,
    host: &str,
    protocol: ProtocolKind,
) -> bool {
    match_domain_ports(snapshot, host, None, protocol).is_some()
}

/// True when `ip` falls inside any managed IP range that carries TCP.
pub(crate) fn ip_managed_for_tcp(snapshot: &ResourceSnapshot, ip: Ipv4Addr) -> bool {
    snapshot.ip_resources.iter().any(|resource| {
        ip_between(ip, resource.ip_min, resource.ip_max)
            && protocol_matches(&resource.protocol, ProtocolKind::Tcp)
    })
}

fn match_ip(
    snapshot: &ResourceSnapshot,
    ip: Ipv4Addr,
    port: u16,
    protocol: ProtocolKind,
) -> Option<RouteHit> {
    for resource in &snapshot.ip_resources {
        if ip_between(ip, resource.ip_min, resource.ip_max)
            && protocol_matches(&resource.protocol, protocol)
            && ports_match(resource.port_min, resource.port_max, port, protocol)
        {
            return Some(RouteHit {
                app_id: resource.app_id.clone(),
                node_group_id: resource.node_group_id.clone(),
            });
        }
    }
    None
}

/// ICMP has no transport-layer ports. Resource entries still carry a port
/// range because the server uses one common address-resource representation
/// for TCP, UDP, and ICMP, so the range must not constrain ICMP routing.
fn ports_match(port_min: u16, port_max: u16, port: u16, protocol: ProtocolKind) -> bool {
    match protocol {
        ProtocolKind::Icmp => true,
        ProtocolKind::Tcp | ProtocolKind::Udp => port_min <= port && port <= port_max,
    }
}

fn protocol_matches(rule: &str, protocol: ProtocolKind) -> bool {
    matches!(
        (rule, protocol),
        ("all", _)
            | ("tcp", ProtocolKind::Tcp)
            | ("udp", ProtocolKind::Udp)
            | ("icmp", ProtocolKind::Icmp)
    )
}

fn parse_port_range(port: &str) -> AtrResult<(u16, u16)> {
    if let Some((start, end)) = port.split_once('-') {
        let start = start
            .parse::<u16>()
            .map_err(|_| AtrError::ParseFailed(format!("invalid port range: {port}")))?;
        let end = end
            .parse::<u16>()
            .map_err(|_| AtrError::ParseFailed(format!("invalid port range: {port}")))?;
        Ok((start, end))
    } else {
        let value = port
            .parse::<u16>()
            .map_err(|_| AtrError::ParseFailed(format!("invalid port: {port}")))?;
        Ok((value, value))
    }
}

enum HostEntry {
    Ip(IpResource),
    Domain(String, DomainResource),
}

fn parse_host_entry(
    host: &str,
    protocol: &str,
    port_min: u16,
    port_max: u16,
    app_id: &str,
    node_group_id: &str,
) -> AtrResult<Option<HostEntry>> {
    // IPv6 resources cannot be tunnelled; ignore them instead of misreading
    // them as domain names.
    if is_ipv6_spec(host) {
        return Ok(None);
    }

    if let Ok(ip) = host.parse::<Ipv4Addr>() {
        return Ok(Some(HostEntry::Ip(IpResource {
            ip_min: ip,
            ip_max: ip,
            port_min,
            port_max,
            protocol: protocol.to_string(),
            app_id: app_id.to_string(),
            node_group_id: node_group_id.to_string(),
        })));
    }

    if let Ok(net) = host.parse::<Ipv4Net>() {
        let first = net.network();
        let last = net.broadcast();
        return Ok(Some(HostEntry::Ip(IpResource {
            ip_min: first,
            ip_max: last,
            port_min,
            port_max,
            protocol: protocol.to_string(),
            app_id: app_id.to_string(),
            node_group_id: node_group_id.to_string(),
        })));
    }

    if let Some((start, end)) = parse_ip_range(host)? {
        return Ok(Some(HostEntry::Ip(IpResource {
            ip_min: start,
            ip_max: end,
            port_min,
            port_max,
            protocol: protocol.to_string(),
            app_id: app_id.to_string(),
            node_group_id: node_group_id.to_string(),
        })));
    }

    if is_domain_like(host) {
        let domain = host.replace('*', "");
        return Ok(Some(HostEntry::Domain(
            domain,
            DomainResource {
                port_min,
                port_max,
                protocol: protocol.to_string(),
                app_id: app_id.to_string(),
                node_group_id: node_group_id.to_string(),
            },
        )));
    }

    Ok(None)
}

fn parse_ip_range(host: &str) -> AtrResult<Option<(Ipv4Addr, Ipv4Addr)>> {
    // Hyphenated domain names (and anything else that is not an IPv4 range)
    // fall through to the domain handling instead of failing the whole parse.
    if let Some((start, end)) = host.split_once('-')
        && let (Ok(start), Ok(end)) = (
            start.trim().parse::<Ipv4Addr>(),
            end.trim().parse::<Ipv4Addr>(),
        )
    {
        return Ok(Some((start, end)));
    }
    Ok(None)
}

/// True for an IPv6 literal, with or without brackets.
fn is_ipv6_literal(host: &str) -> bool {
    host.trim()
        .trim_matches(['[', ']'])
        .parse::<Ipv6Addr>()
        .is_ok()
}

/// True for an IPv6 address, CIDR block, or address range.
fn is_ipv6_spec(host: &str) -> bool {
    let host = host.trim();
    if is_ipv6_literal(host) {
        return true;
    }
    if let Some((addr, _)) = host.split_once('/') {
        return matches!(addr.trim().parse::<IpAddr>(), Ok(IpAddr::V6(_)));
    }
    if let Some((start, end)) = host.split_once('-') {
        return is_ipv6_literal(start) || is_ipv6_literal(end);
    }
    false
}

fn is_domain_like(host: &str) -> bool {
    host.chars()
        .any(|c| !matches!(c, '0'..='9' | '.' | ':' | '-'))
        || host.contains('*')
}

fn ip_between(value: Ipv4Addr, min: Ipv4Addr, max: Ipv4Addr) -> bool {
    ip_order(value).cmp(&ip_order(min)) != Ordering::Less
        && ip_order(value).cmp(&ip_order(max)) != Ordering::Greater
}

fn ip_order(ip: Ipv4Addr) -> u32 {
    u32::from_be_bytes(ip.octets())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn domain_managed_ignores_ports_but_respects_protocol() {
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
        assert!(domain_managed(
            &snapshot,
            "www.example.com",
            ProtocolKind::Tcp
        ));
        assert!(domain_managed(&snapshot, "example.com.", ProtocolKind::Tcp));
        assert!(!domain_managed(
            &snapshot,
            "www.example.com",
            ProtocolKind::Udp
        ));
        assert!(!domain_managed(&snapshot, "example.org", ProtocolKind::Tcp));
        // Routing a concrete connection still honours the port range.
        assert!(matches!(
            route(&snapshot, "www.example.com", 80, ProtocolKind::Tcp),
            RouteDecision::Direct
        ));
    }

    #[test]
    fn ip_managed_for_tcp_checks_range_and_protocol() {
        let mut snapshot = ResourceSnapshot::default();
        snapshot.ip_resources.push(IpResource {
            ip_min: "10.0.0.1".parse().unwrap(),
            ip_max: "10.0.0.10".parse().unwrap(),
            port_min: 0,
            port_max: 65535,
            protocol: "udp".into(),
            app_id: "app".into(),
            node_group_id: "group".into(),
        });
        assert!(!ip_managed_for_tcp(&snapshot, "10.0.0.5".parse().unwrap()));
        snapshot.ip_resources[0].protocol = "all".into();
        assert!(ip_managed_for_tcp(&snapshot, "10.0.0.5".parse().unwrap()));
        assert!(!ip_managed_for_tcp(&snapshot, "10.0.0.11".parse().unwrap()));
    }

    #[test]
    fn ipv6_entries_are_skipped_not_treated_as_domains() {
        for host in [
            "2001:db8::1",
            "fd00::/8",
            "2001:db8::1-2001:db8::ff",
            "[2001:db8::1]",
        ] {
            let entry = parse_host_entry(host, "tcp", 0, 65535, "app", "group").unwrap();
            assert!(entry.is_none(), "{host} should be skipped");
        }
    }

    #[test]
    fn hyphenated_domain_is_a_domain_not_an_error() {
        let entry =
            parse_host_entry("my-host.example.com", "tcp", 0, 65535, "app", "group").unwrap();
        assert!(matches!(entry, Some(HostEntry::Domain(..))));
    }

    #[test]
    fn ipv6_destinations_route_direct() {
        let mut snapshot = ResourceSnapshot::default();
        snapshot.domain_resources.insert(
            "example.com".into(),
            DomainResource {
                port_min: 0,
                port_max: 65535,
                protocol: "tcp".into(),
                app_id: "app".into(),
                node_group_id: "group".into(),
            },
        );
        for host in ["2001:db8::1", "[2001:db8::1]", "::1"] {
            let hit = route(&snapshot, host, 443, ProtocolKind::Tcp);
            assert!(matches!(hit, RouteDecision::Direct), "{host}");
        }
    }

    #[test]
    fn routes_ipv4_range() {
        let mut snapshot = ResourceSnapshot::default();
        snapshot.ip_resources.push(IpResource {
            ip_min: "10.0.0.1".parse().unwrap(),
            ip_max: "10.0.0.10".parse().unwrap(),
            port_min: 80,
            port_max: 80,
            protocol: "tcp".into(),
            app_id: "app".into(),
            node_group_id: "group".into(),
        });
        let hit = route(&snapshot, "10.0.0.2", 80, ProtocolKind::Tcp);
        assert!(matches!(hit, RouteDecision::Managed(_)));
    }

    #[test]
    fn routes_icmp_without_a_port() {
        let mut snapshot = ResourceSnapshot::default();
        snapshot.ip_resources.push(IpResource {
            ip_min: "192.168.57.47".parse().unwrap(),
            ip_max: "192.168.244.254".parse().unwrap(),
            port_min: 1,
            port_max: u16::MAX,
            protocol: "all".into(),
            app_id: "app".into(),
            node_group_id: "group".into(),
        });

        let hit = route(&snapshot, "192.168.57.47", 0, ProtocolKind::Icmp);
        assert!(matches!(hit, RouteDecision::Managed(_)));
    }

    #[test]
    fn ports_still_constrain_tcp_and_udp() {
        let mut snapshot = ResourceSnapshot::default();
        snapshot.ip_resources.push(IpResource {
            ip_min: "10.0.0.1".parse().unwrap(),
            ip_max: "10.0.0.10".parse().unwrap(),
            port_min: 443,
            port_max: 443,
            protocol: "all".into(),
            app_id: "app".into(),
            node_group_id: "group".into(),
        });

        let tcp = route(&snapshot, "10.0.0.2", 80, ProtocolKind::Tcp);
        let udp = route(&snapshot, "10.0.0.2", 80, ProtocolKind::Udp);
        assert!(matches!(tcp, RouteDecision::Direct));
        assert!(matches!(udp, RouteDecision::Direct));
    }

    #[test]
    fn routes_domain_suffix_resource() {
        let mut snapshot = ResourceSnapshot::default();
        snapshot.domain_resources.insert(
            ".cnki.net".into(),
            DomainResource {
                port_min: 1,
                port_max: 65535,
                protocol: "tcp".into(),
                app_id: "app".into(),
                node_group_id: "group".into(),
            },
        );

        let apex = route(&snapshot, "cnki.net", 443, ProtocolKind::Tcp);
        let subdomain = route(&snapshot, "www.cnki.net", 443, ProtocolKind::Tcp);
        let unrelated = route(&snapshot, "notcnki.net", 443, ProtocolKind::Tcp);

        assert!(matches!(apex, RouteDecision::Managed(_)));
        assert!(matches!(subdomain, RouteDecision::Managed(_)));
        assert!(matches!(unrelated, RouteDecision::Direct));
    }

    #[test]
    fn routes_node_endpoint_directly() {
        let mut snapshot = ResourceSnapshot::default();
        snapshot.node_groups.insert(
            "group".into(),
            vec!["202.118.253.228:441".into(), "node.example.com:441".into()],
        );
        snapshot.ip_resources.push(IpResource {
            ip_min: "202.118.253.1".parse().unwrap(),
            ip_max: "202.118.253.254".parse().unwrap(),
            port_min: 1,
            port_max: u16::MAX,
            protocol: "tcp".into(),
            app_id: "app".into(),
            node_group_id: "group".into(),
        });

        let node_ip = route(&snapshot, "202.118.253.228", 441, ProtocolKind::Tcp);
        let node_host = route(&snapshot, "node.example.com", 441, ProtocolKind::Tcp);
        let managed = route(&snapshot, "202.118.253.10", 441, ProtocolKind::Tcp);

        assert!(matches!(node_ip, RouteDecision::Direct));
        assert!(matches!(node_host, RouteDecision::Direct));
        assert!(matches!(managed, RouteDecision::Managed(_)));
    }
}
