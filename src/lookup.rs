use crate::config::{Config, Endpoint, ServerKind};
use crate::engine::{App, State};
use crate::iis::{self, CertInfo, Inventory};
use crate::{npm, ps, util};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, ToSocketAddrs};
use std::time::Duration;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Target {
    pub host: String,
    pub port: u16,
    pub port_given: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct LookupResult {
    pub query: String,
    pub host: String,
    pub port: u16,
    pub port_given: bool,
    pub addresses: Vec<String>,
    pub dns_error: String,
    pub reverse: Vec<ReverseName>,
    pub server_header: String,
    pub probes: Vec<Probe>,
    pub check_error: String,
    pub matches: Vec<Match>,
    pub other_ports: Vec<u16>,
    pub known_server: String,
    pub suggest_host: String,
    pub suggest_ip: String,
    pub monitor_port: u16,
    pub monitored: bool,
    pub not_searched: Vec<NotSearched>,
    pub stale: Vec<NotSearched>,
    pub checked: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct ReverseName {
    pub ip: String,
    pub name: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct Probe {
    pub port: u16,
    pub ip: String,
    pub ok: bool,
    pub error: String,
    pub cert: Option<CertInfo>,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct Match {
    pub server: String,
    pub site: String,
    pub binding: String,
    pub port: u16,
    pub kind: String,
    pub at_address: bool,
    pub thumbprint: String,
    pub ccs: bool,
    pub subject: String,
    pub not_after: i64,
    pub served: String,
    pub scanned: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct NotSearched {
    pub server: String,
    pub reason: String,
}

pub fn parse_target(input: &str) -> Result<Target, String> {
    let s = input.trim();
    if s.is_empty() {
        return Err("Enter a site address".into());
    }
    let rest = match s.find("://") {
        Some(i) if is_scheme(&s[..i]) => {
            let scheme = &s[..i];
            if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
                return Err(format!("Only http:// and https:// addresses are supported, not {scheme}://"));
            }
            &s[i + 3..]
        }
        _ => {
            reject_other_scheme(s)?;
            s
        }
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let authority = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    if authority.is_empty() {
        return Err("Enter a site address".into());
    }
    if authority.contains('*') {
        return Err("Enter a site address, not a wildcard".into());
    }

    let (host, port) = if let Some(r) = authority.strip_prefix('[') {
        let (h, after) = r.split_once(']').ok_or("The IPv6 address is missing its closing ]")?;
        let ip = parse_v6(h)?;
        let port = match after {
            "" => None,
            p => Some(parse_port(p.strip_prefix(':').ok_or_else(|| format!("Unexpected '{p}' after the IPv6 address"))?)?),
        };
        (ip.to_string(), port)
    } else if authority.matches(':').count() > 1 {
        (parse_v6(authority)?.to_string(), None)
    } else if let Some((h, p)) = authority.split_once(':') {
        (h.to_string(), Some(parse_port(p)?))
    } else {
        (authority.to_string(), None)
    };

    let host = if host.contains(':') { host } else { valid_host(&host)? };
    if host.parse::<IpAddr>().is_ok_and(|ip| ip.is_unspecified()) {
        return Err(format!("{host} is not a site address; enter the site's name or its own IP address"));
    }
    Ok(Target { host, port: port.unwrap_or(443), port_given: port.is_some() })
}

// `mailto:x@y` and the like; `host:port` and bare IPv6 addresses pass.
fn reject_other_scheme(s: &str) -> Result<(), String> {
    let authority = s.split(['/', '?', '#']).next().unwrap_or("");
    let Some((scheme, after)) = authority.split_once(':') else { return Ok(()) };
    let port_like = !after.is_empty() && after.bytes().all(|b| b.is_ascii_digit());
    if scheme.is_empty() || !scheme.bytes().all(|b| b.is_ascii_alphabetic()) || port_like || authority.split('%').next().unwrap_or("").parse::<Ipv6Addr>().is_ok() {
        return Ok(());
    }
    Err(format!("'{s}' is not a web address. Enter a host name such as shop.example.com, or an http:// or https:// address"))
}

fn parse_v6(s: &str) -> Result<Ipv6Addr, String> {
    if s.contains('%') {
        return Err(format!("'{s}' has an IPv6 zone ID; enter the address without the %… part"));
    }
    s.parse().map_err(|_| format!("'{s}' is not a valid IPv6 address"))
}

fn is_scheme(s: &str) -> bool {
    s.starts_with(|c: char| c.is_ascii_alphabetic()) && s.chars().all(|c| c.is_ascii_alphanumeric() || "+-.".contains(c))
}

fn parse_port(p: &str) -> Result<u16, String> {
    match p.parse::<u16>() {
        Ok(n) if n > 0 && p.bytes().all(|b| b.is_ascii_digit()) => Ok(n),
        _ => Err(format!("'{p}' is not a valid port; use a number from 1 to 65535")),
    }
}

fn valid_host(raw: &str) -> Result<String, String> {
    let lower = raw.to_ascii_lowercase();
    let host = lower.strip_suffix('.').unwrap_or(&lower);
    if host.is_empty() {
        return Err("Enter a site address".into());
    }
    if let Ok(ip) = host.parse::<Ipv4Addr>() {
        return Ok(ip.to_string());
    }
    if host.len() > 253 {
        return Err("That address is too long for a host name".into());
    }
    if !host.is_ascii() {
        return Err(format!("'{raw}' contains non-ASCII characters. Use the punycode form, e.g. xn--bcher-kva.example for bücher.example"));
    }
    if host.split('.').all(|l| l.bytes().all(|b| b.is_ascii_digit())) {
        return Err(format!("'{raw}' is not a valid IP address or host name"));
    }
    if !host.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '.' || c == '-') {
        return Err(format!("'{raw}' contains characters that aren't allowed in a site address"));
    }
    for label in host.split('.') {
        if label.is_empty() || label.len() > 63 || label.starts_with('-') || label.ends_with('-') {
            return Err(format!("'{raw}' is not a valid host name"));
        }
    }
    Ok(host.to_string())
}

fn norm(name: &str) -> String {
    let n = name.trim().to_ascii_lowercase();
    n.strip_suffix('.').map(str::to_string).unwrap_or(n)
}

fn parse_ip(s: &str) -> Option<IpAddr> {
    let s = s.trim().trim_start_matches('[').trim_end_matches(']');
    s.split('%').next().unwrap_or("").parse().ok()
}

// `IP:port:host`, split from the right because IPv6 addresses contain colons.
fn parse_binding(b: &str) -> Option<(String, u16, String)> {
    let (rest, host) = b.rsplit_once(':')?;
    let (ip, port) = rest.rsplit_once(':')?;
    let port = port.parse().ok()?;
    Some((ip.to_string(), port, host.to_string()))
}

#[derive(Clone, Debug, Default)]
struct Known {
    label: String,
    host: String,
    kind: ServerKind,
    enabled: bool,
    scanned: i64,
    error: String,
    inventory: Option<Inventory>,
    ips: Vec<IpAddr>,
}

fn known_servers(cfg: &Config, state: &State) -> Vec<Known> {
    cfg.servers
        .iter()
        .map(|s| {
            let st = state.servers.iter().find(|x| x.name.eq_ignore_ascii_case(s.label()));
            Known {
                label: s.label().to_string(),
                host: if s.kind == ServerKind::Npm { npm::proxy_address(&s.host) } else { s.host.clone() },
                kind: s.kind,
                enabled: s.enabled,
                scanned: st.map_or(0, |x| x.checked),
                error: st.map(|x| x.error.clone()).unwrap_or_default(),
                inventory: st.and_then(|x| x.inventory.clone()),
                ips: Vec::new(),
            }
        })
        .collect()
}

fn server_ips(k: &Known) -> Vec<IpAddr> {
    let computer = k.inventory.as_ref().filter(|_| k.kind != ServerKind::Npm).map(|i| i.computer.as_str()).unwrap_or("");
    let mut ips = Vec::new();
    for name in [k.host.trim(), computer.trim()] {
        if name.is_empty() {
            continue;
        }
        if let Ok(list) = (name, 0).to_socket_addrs() {
            ips.extend(list.map(|a| a.ip()));
        }
    }
    if ps::is_local_host(&k.host) {
        ips.extend([IpAddr::V4(Ipv4Addr::LOCALHOST), IpAddr::V6(Ipv6Addr::LOCALHOST)]);
    }
    let mut seen = BTreeSet::new();
    ips.retain(|ip| seen.insert(*ip));
    ips
}

fn any_ip(ip: &str) -> bool {
    matches!(ip.trim(), "*" | "") || parse_ip(ip).is_some_and(|i| i.is_unspecified())
}

fn pinned_to(ip: &str, addresses: &[IpAddr]) -> bool {
    parse_ip(ip).is_some_and(|i| !i.is_unspecified() && addresses.contains(&i))
}

fn find_matches(t: &Target, addresses: &[IpAddr], servers: &[Known]) -> Vec<Match> {
    let mut out = Vec::new();
    for k in servers.iter().filter(|k| k.enabled) {
        let Some(inv) = &k.inventory else { continue };
        let on_server = k.ips.iter().any(|ip| addresses.contains(ip));
        let mut named = Vec::new();
        let mut defaults = Vec::new();
        for b in inv.bindings.iter().filter(|b| !b.thumbprint.is_empty() || b.ccs) {
            if !b.names.is_empty() {
                let exact = b.names.iter().any(|n| norm(n) == t.host);
                if (exact || b.names.iter().any(|n| iis::name_covered(n, &t.host))) && !(t.port_given && t.port != 443) {
                    named.push((b, 443, if exact { "host" } else { "wildcard" }, on_server));
                }
                continue;
            }
            let Some((ip, port, bhost)) = parse_binding(&b.binding) else { continue };
            let bhost = norm(&bhost);
            let pinned = pinned_to(&ip, addresses);
            let kind = if bhost.is_empty() {
                if port == t.port && ((on_server && any_ip(&ip)) || pinned) {
                    defaults.push((b, port, "default", true));
                }
                continue;
            } else if bhost == t.host {
                "host"
            } else if bhost.starts_with("*.") && iis::name_covered(&bhost, &t.host) {
                "wildcard"
            } else {
                continue;
            };
            if t.port_given && port != t.port {
                continue;
            }
            named.push((b, port, kind, on_server || pinned));
        }
        if named.iter().any(|(_, port, _, _)| *port == t.port) {
            defaults.clear();
        }
        for (b, port, kind, at_address) in named.into_iter().chain(defaults) {
            let cert = inv.cert(&b.thumbprint);
            out.push(Match {
                server: k.label.clone(),
                site: b.site.clone(),
                binding: b.binding.clone(),
                port,
                kind: kind.into(),
                at_address,
                thumbprint: b.thumbprint.clone(),
                ccs: b.ccs,
                subject: cert.map(|c| c.subject.clone()).unwrap_or_default(),
                not_after: cert.map_or(0, |c| c.not_after),
                served: "unknown".into(),
                scanned: k.scanned,
            });
        }
    }
    let rank = |k: &str| match k {
        "host" => 0,
        "wildcard" => 1,
        _ => 2,
    };
    out.sort_by_cached_key(|m| (!m.at_address, rank(&m.kind), m.server.to_ascii_lowercase(), m.site.to_ascii_lowercase(), m.binding.to_ascii_lowercase()));
    out
}

fn other_ports(t: &Target, servers: &[Known]) -> Vec<u16> {
    if !t.port_given {
        return Vec::new();
    }
    let any_port = Target { port_given: false, ..t.clone() };
    let ports: BTreeSet<u16> = find_matches(&any_port, &[], servers).iter().map(|m| m.port).filter(|p| *p != t.port).collect();
    ports.into_iter().collect()
}

fn probe_ports(t: &Target, matches: &[Match]) -> Vec<u16> {
    if t.port_given {
        return vec![t.port];
    }
    let others: BTreeSet<u16> = matches.iter().filter(|m| m.kind != "default" && m.port != 443).map(|m| m.port).collect();
    let mut ports: Vec<u16> = others.into_iter().take(3).collect();
    ports.push(443);
    ports.sort_unstable();
    ports
}

// When some match is where the name points, the others can't be what users reach.
fn set_served(matches: &mut [Match], probes: &[Probe]) {
    let located = matches.iter().any(|m| m.at_address);
    for m in matches {
        let live = probes.iter().find(|p| p.port == m.port && p.ok).and_then(|p| p.cert.as_ref());
        m.served = match live {
            _ if m.thumbprint.is_empty() => "unknown",
            _ if located && !m.at_address => "elsewhere",
            Some(c) if c.thumbprint.eq_ignore_ascii_case(&m.thumbprint) => "same",
            Some(_) => "different",
            None => "unknown",
        }
        .into();
    }
}

fn known_server(addresses: &[IpAddr], servers: &[Known], matches: &[Match]) -> String {
    let by_ip = servers.iter().find(|k| k.ips.iter().any(|ip| addresses.contains(ip))).map(|k| k.label.clone());
    by_ip
        .or_else(|| {
            matches.iter().find(|m| parse_binding(&m.binding).is_some_and(|(ip, _, _)| pinned_to(&ip, addresses))).map(|m| m.server.clone())
        })
        .unwrap_or_default()
}

fn suggestion(reverse: &[ReverseName], matches: &[Match], known_server: &str, servers: &[Known], server_header: &str) -> (String, String) {
    let header = server_header.trim().to_ascii_lowercase();
    if !header.is_empty() && !header.contains("microsoft-iis") && !header.contains("microsoft-httpapi") {
        return Default::default();
    }
    if !known_server.is_empty() || matches.iter().any(|m| m.kind != "default" && m.at_address) {
        return Default::default();
    }
    let Some(r) = reverse.iter().find(|r| !r.name.trim().is_empty()) else { return Default::default() };
    let name = norm(&r.name);
    let ip = r.ip.trim().to_ascii_lowercase();
    if servers.iter().any(|k| norm(&k.host) == name || norm(&k.host) == ip) {
        return Default::default();
    }
    (name, r.ip.clone())
}

// Without a typed port, a site bound only on one other port is monitored on that port.
fn monitor_port(t: &Target, matches: &[Match]) -> u16 {
    if t.port_given {
        return t.port;
    }
    let located = matches.iter().any(|m| m.at_address);
    let ports: BTreeSet<u16> = matches.iter().filter(|m| !located || m.at_address).map(|m| m.port).collect();
    match ports.first() {
        Some(&p) if ports.len() == 1 && p != 443 => p,
        _ => t.port,
    }
}

fn is_monitored(host: &str, port: u16, endpoints: &[Endpoint]) -> bool {
    endpoints.iter().any(|e| e.port == port && norm(&e.host) == host)
}

fn not_searched(servers: &[Known]) -> Vec<NotSearched> {
    servers
        .iter()
        .filter(|k| k.enabled && k.inventory.is_none())
        .map(|k| NotSearched {
            server: k.label.clone(),
            reason: if k.error.is_empty() { "not scanned yet".into() } else { format!("unreachable: {}", k.error) },
        })
        .collect()
}

fn stale(servers: &[Known]) -> Vec<NotSearched> {
    servers
        .iter()
        .filter(|k| k.enabled && k.inventory.is_some() && !k.error.is_empty())
        .map(|k| NotSearched { server: k.label.clone(), reason: format!("last scan failed: {}; showing older data", k.error) })
        .collect()
}

fn order_addresses(list: Vec<String>) -> Vec<String> {
    let mut seen = BTreeSet::new();
    let mut out: Vec<String> = list.into_iter().map(|a| a.trim().to_string()).filter(|a| !a.is_empty() && seen.insert(a.clone())).collect();
    out.sort_by_key(|a| a.contains(':'));
    out
}

#[derive(Debug, Deserialize, Default)]
#[serde(default)]
struct Live {
    addresses: Vec<String>,
    dns_error: String,
    reverse: Vec<ReverseName>,
    probes: Vec<Probe>,
    server_header: String,
}

fn live_check(t: &Target, ports: &[u16], ip_literal: bool) -> Result<Live, String> {
    let args = json!({ "host": t.host, "ports": ports, "resolve": !ip_literal, "timeout_ms": 8000, "budget_ms": 35000 });
    let local = ps::Target::local();
    ps::run(&local, ps::LOOKUP, args, Duration::from_secs(45))
        .and_then(|v| serde_json::from_value::<Live>(v).map_err(|e| format!("unreadable result ({e})")))
        .map_err(|e| live_error(&local.label, &e))
}

fn live_error(label: &str, e: &str) -> String {
    let reason = e.strip_prefix(label).and_then(|r| r.strip_prefix(": ")).unwrap_or(e);
    format!("The live check failed: {reason}")
}

/// Finds which certificate a site serves, where it is hosted, and which IIS bindings on the known servers serve it.
pub fn lookup(app: &App, query: &str) -> Result<LookupResult, String> {
    let t = parse_target(query)?;
    let checked = util::now();
    let cfg = app.config();
    let state = app.state.lock().unwrap_or_else(|p| p.into_inner()).clone();
    let mut known = known_servers(&cfg, &state);
    let ports = probe_ports(&t, &find_matches(&t, &[], &known));
    let ip_literal = t.host.parse::<IpAddr>().is_ok();

    let (live, ips) = std::thread::scope(|s| {
        let resolver = s.spawn(|| util::par_map(&known, cfg.general.parallelism, server_ips));
        let live = live_check(&t, &ports, ip_literal);
        (live, resolver.join().unwrap_or_default())
    });
    for (k, ips) in known.iter_mut().zip(ips) {
        k.ips = ips;
    }
    let (live, check_error) = match live {
        Ok(l) => (l, String::new()),
        Err(e) => (Live::default(), e),
    };

    let addresses = if ip_literal { vec![t.host.clone()] } else { order_addresses(live.addresses) };
    let parsed: Vec<IpAddr> = addresses.iter().filter_map(|a| parse_ip(a)).collect();
    let mut matches = find_matches(&t, &parsed, &known);
    set_served(&mut matches, &live.probes);
    let known_server = known_server(&parsed, &known, &matches);
    let (suggest_host, suggest_ip) = suggestion(&live.reverse, &matches, &known_server, &known, &live.server_header);
    let monitor_port = monitor_port(&t, &matches);

    Ok(LookupResult {
        query: query.trim().to_string(),
        monitored: is_monitored(&t.host, monitor_port, &cfg.endpoints),
        monitor_port,
        not_searched: not_searched(&known),
        stale: stale(&known),
        other_ports: other_ports(&t, &known),
        host: t.host,
        port: t.port,
        port_given: t.port_given,
        addresses,
        dns_error: live.dns_error,
        reverse: live.reverse,
        server_header: live.server_header,
        probes: live.probes,
        check_error,
        matches,
        known_server,
        suggest_host,
        suggest_ip,
        checked,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::iis::Binding;

    fn target(s: &str) -> Target {
        parse_target(s).unwrap()
    }

    fn err(s: &str) -> String {
        parse_target(s).unwrap_err()
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn bind(site: &str, binding: &str, thumb: &str) -> Binding {
        Binding { site: site.into(), binding: binding.into(), thumbprint: thumb.into(), ..Default::default() }
    }

    fn server(label: &str, ips: &[&str], bindings: Vec<Binding>) -> Known {
        Known {
            label: label.into(),
            host: format!("{}.example.com", label.to_ascii_lowercase()),
            enabled: true,
            scanned: 100,
            inventory: Some(Inventory {
                computer: label.to_ascii_uppercase(),
                iis: true,
                bindings,
                certs: vec![CertInfo { thumbprint: "AAA".into(), subject: "CN=*.example.com".into(), not_after: 5000, ..Default::default() }],
            }),
            ips: ips.iter().map(|s| ip(s)).collect(),
            ..Default::default()
        }
    }

    fn probe(port: u16, ok: bool, thumb: &str) -> Probe {
        Probe {
            port,
            ip: "10.0.0.5".into(),
            ok,
            error: if ok { String::new() } else { "refused".into() },
            cert: ok.then(|| CertInfo { thumbprint: thumb.into(), ..Default::default() }),
        }
    }

    fn rev(ip: &str, name: &str) -> Vec<ReverseName> {
        vec![ReverseName { ip: ip.into(), name: name.into() }]
    }

    #[test]
    fn parses_plain_hosts_and_urls() {
        assert_eq!(target("shop.example.com"), Target { host: "shop.example.com".into(), port: 443, port_given: false });
        assert_eq!(target("  Shop.Example.COM.  "), Target { host: "shop.example.com".into(), port: 443, port_given: false });
        assert_eq!(target("https://Portal.Example.com:8443/path?q=1#x"), Target { host: "portal.example.com".into(), port: 8443, port_given: true });
        assert_eq!(target("HTTP://shop.example.com/a/b"), Target { host: "shop.example.com".into(), port: 443, port_given: false });
        assert_eq!(target("https://user:pw@shop.example.com:443"), Target { host: "shop.example.com".into(), port: 443, port_given: true });
        assert_eq!(target("shop.example.com?x=http://other"), Target { host: "shop.example.com".into(), port: 443, port_given: false });
        assert_eq!(target("intranet"), Target { host: "intranet".into(), port: 443, port_given: false });
    }

    #[test]
    fn parses_ip_literals() {
        assert_eq!(target("10.0.0.20"), Target { host: "10.0.0.20".into(), port: 443, port_given: false });
        assert_eq!(target("https://10.0.0.1:9017/"), Target { host: "10.0.0.1".into(), port: 9017, port_given: true });
        assert_eq!(target("[::1]:8443"), Target { host: "::1".into(), port: 8443, port_given: true });
        assert_eq!(target("https://[FE80::1]/x"), Target { host: "fe80::1".into(), port: 443, port_given: false });
        assert_eq!(target("::1"), Target { host: "::1".into(), port: 443, port_given: false });
        assert_eq!(target("2001:db8::10"), Target { host: "2001:db8::10".into(), port: 443, port_given: false });
    }

    #[test]
    fn finds_proxy_hosts_by_any_of_their_names() {
        let host = Binding {
            site: "shop.example.com".into(),
            binding: "proxy host #15".into(),
            host: "shop.example.com".into(),
            thumbprint: "AAA".into(),
            names: vec!["shop.example.com".into(), "store.example.com".into(), "*.apps.example.com".into()],
            ..Default::default()
        };
        let inv = Inventory { iis: true, bindings: vec![host], ..Default::default() };
        let servers = [Known { label: "proxy".into(), kind: ServerKind::Npm, enabled: true, inventory: Some(inv), ..Default::default() }];
        for (query, kind) in [("store.example.com", "host"), ("a.apps.example.com", "wildcard"), ("store.example.com:443", "host")] {
            let m = find_matches(&target(query), &[], &servers);
            assert_eq!((m.len(), m[0].kind.as_ref(), m[0].port), (1, kind, 443), "{query}");
        }
        assert!(find_matches(&target("other.example.com"), &[], &servers).is_empty());
        assert!(find_matches(&target("store.example.com:8443"), &[], &servers).is_empty());
    }

    #[test]
    fn rejects_bad_input() {
        assert_eq!(err(""), "Enter a site address");
        assert_eq!(err("   "), "Enter a site address");
        assert_eq!(err("https://"), "Enter a site address");
        assert_eq!(err("*.example.com"), "Enter a site address, not a wildcard");
        assert_eq!(err("https://*.example.com:443/"), "Enter a site address, not a wildcard");
        assert!(err("ftp://shop.example.com").contains("http://"));
        for bad in ["shop.example.com:0", "shop.example.com:65536", "shop.example.com:", "shop.example.com:+443", "shop.example.com:abc", "[::1]:x", "[::1]x"] {
            assert!(parse_target(bad).is_err(), "{bad}");
        }
        assert!(err("shop.example.com:99999").contains("port"));
        for bad in ["shop_1.example.com", "shop example.com", "shöp.example.com", "a..b.com", ".example.com", "-a.example.com", "a-.example.com", "shop.example.com..", "[::1", "[nope]", "1:2:3"] {
            assert!(parse_target(bad).is_err(), "{bad}");
        }
        assert!(err("shop_1.example.com").contains("characters"));
        assert!(parse_target(&format!("{}.com", "a".repeat(64))).is_err());
        assert!(parse_target(&format!("{}.com", "a".repeat(63))).is_ok());
        assert!(parse_target(&["abcdefghi"; 26].join(".")).is_err());
    }

    #[test]
    fn parses_binding_strings_from_the_right() {
        assert_eq!(parse_binding("*:443:shop.example.com"), Some(("*".into(), 443, "shop.example.com".into())));
        assert_eq!(parse_binding("10.0.0.5:8443:"), Some(("10.0.0.5".into(), 8443, String::new())));
        assert_eq!(parse_binding("[fe80::1]:443:shop.example.com"), Some(("[fe80::1]".into(), 443, "shop.example.com".into())));
        assert_eq!(parse_binding("[::]:9017:"), Some(("[::]".into(), 9017, String::new())));
        assert_eq!(parse_binding("*:abc:shop"), None);
        assert_eq!(parse_binding("shop"), None);
        assert_eq!(parse_binding(":443"), None);
        assert_eq!(parse_ip("[fe80::1]"), Some(ip("fe80::1")));
        assert_eq!(parse_ip("fe80::1%12"), Some(ip("fe80::1")));
        assert_eq!(parse_ip("*"), None);
    }

    #[test]
    fn host_match_on_any_port_unless_port_given() {
        let servers = vec![server(
            "Dev",
            &[],
            vec![bind("Appointment", "*:9017:appointments.example.com", "AAA"), bind("Other", "*:443:other.example.com", "AAA")],
        )];
        let m = find_matches(&target("appointments.example.com"), &[], &servers);
        assert_eq!(m.len(), 1);
        assert_eq!((m[0].kind.as_str(), m[0].port, m[0].site.as_str()), ("host", 9017, "Appointment"));
        assert_eq!((m[0].subject.as_str(), m[0].not_after, m[0].scanned), ("CN=*.example.com", 5000, 100));
        assert_eq!(m[0].served, "unknown");
        assert_eq!(find_matches(&target("Appointments.example.com:9017"), &[], &servers).len(), 1);
        assert!(find_matches(&target("appointments.example.com:443"), &[], &servers).is_empty());
    }

    #[test]
    fn wildcard_host_header_matches_one_label() {
        let servers = vec![server("Dev", &[], vec![bind("Wild", "*:443:*.example.com", "AAA"), bind("Gone", "*:443:old.example.com", "")])];
        let m = find_matches(&target("shop.example.com"), &[], &servers);
        assert_eq!(m.len(), 1);
        assert_eq!(m[0].kind, "wildcard");
        assert!(find_matches(&target("a.b.example.com"), &[], &servers).is_empty());
        assert!(find_matches(&target("example.com"), &[], &servers).is_empty());
        let m = find_matches(&target("old.example.com"), &[], &servers);
        assert_eq!(m.iter().map(|m| m.site.as_str()).collect::<Vec<_>>(), ["Wild"]);
    }

    #[test]
    fn default_binding_needs_server_ip_and_port() {
        let servers = vec![server(
            "Web",
            &["10.0.0.5"],
            vec![bind("Default", "*:443:", "AAA"), bind("Pinned", "10.0.0.9:443:", "AAA"), bind("Alt", "10.0.0.5:8443:", "AAA")],
        )];
        let t = target("site.example.com");
        let m = find_matches(&t, &[ip("10.0.0.5")], &servers);
        assert_eq!(m.len(), 1);
        assert_eq!((m[0].kind.as_str(), m[0].site.as_str()), ("default", "Default"));
        assert!(find_matches(&t, &[ip("10.0.0.6")], &servers).is_empty());
        assert!(find_matches(&t, &[], &servers).is_empty());
        let m = find_matches(&target("site.example.com:8443"), &[ip("10.0.0.5")], &servers);
        assert_eq!(m.len(), 1);
        assert_eq!(m[0].site, "Alt");
        let v6 = vec![server("V6", &["2001:db8::5"], vec![bind("V6", "[2001:db8::5]:443:", "AAA")])];
        assert_eq!(find_matches(&t, &[ip("2001:db8::5")], &v6).len(), 1);
    }

    #[test]
    fn default_binding_suppressed_by_host_match_on_same_port() {
        let servers = vec![server(
            "Web",
            &["10.0.0.5"],
            vec![bind("Default", "*:443:", "AAA"), bind("Shop", "*:443:shop.example.com", "AAA"), bind("Api", "*:9017:api.example.com", "AAA")],
        )];
        let m = find_matches(&target("shop.example.com"), &[ip("10.0.0.5")], &servers);
        assert_eq!(m.len(), 1);
        assert_eq!(m[0].kind, "host");
        let m = find_matches(&target("api.example.com"), &[ip("10.0.0.5")], &servers);
        assert_eq!(m.iter().map(|m| m.kind.as_str()).collect::<Vec<_>>(), ["host", "default"]);
    }

    #[test]
    fn ignores_disabled_servers_and_reports_unsearched_ones() {
        let mut off = server("Off", &["10.0.0.5"], vec![bind("Shop", "*:443:shop.example.com", "AAA")]);
        off.enabled = false;
        let never = Known { label: "New".into(), enabled: true, ..Default::default() };
        let down = Known { label: "Down".into(), enabled: true, error: "WinRM refused".into(), ..Default::default() };
        let mut off_no_inv = never.clone();
        off_no_inv.enabled = false;
        let servers = vec![off, never, down, off_no_inv];
        assert!(find_matches(&target("shop.example.com"), &[ip("10.0.0.5")], &servers).is_empty());
        let ns = not_searched(&servers);
        assert_eq!(ns.len(), 2);
        assert_eq!((ns[0].server.as_str(), ns[0].reason.as_str()), ("New", "not scanned yet"));
        assert_eq!((ns[1].server.as_str(), ns[1].reason.as_str()), ("Down", "unreachable: WinRM refused"));
    }

    #[test]
    fn sorts_at_address_first_then_kind_server_site_binding() {
        let servers = vec![
            server("Zeta", &["10.0.0.5"], vec![bind("Default", "*:443:", "AAA"), bind("Wild", "*:443:*.example.com", "AAA")]),
            server("Alpha", &[], vec![bind("B", "*:8443:shop.example.com", "AAA"), bind("A", "*:443:*.example.com", "AAA"), bind("A", "*:443:shop.example.com", "AAA")]),
            server("Mid", &[], vec![bind("Pin", "10.0.0.5:443:shop.example.com", "AAA")]),
        ];
        let m = find_matches(&target("shop.example.com"), &[ip("10.0.0.5")], &servers);
        let got: Vec<_> = m.iter().map(|m| (m.at_address, m.kind.as_str(), m.server.as_str(), m.site.as_str())).collect();
        assert_eq!(
            got,
            [
                (true, "host", "Mid", "Pin"),
                (true, "wildcard", "Zeta", "Wild"),
                (false, "host", "Alpha", "A"),
                (false, "host", "Alpha", "B"),
                (false, "wildcard", "Alpha", "A"),
            ]
        );
        let m = find_matches(&target("shop.example.com"), &[], &servers);
        let got: Vec<_> = m.iter().map(|m| (m.kind.as_str(), m.server.as_str(), m.site.as_str())).collect();
        assert_eq!(got, [("host", "Alpha", "A"), ("host", "Alpha", "B"), ("host", "Mid", "Pin"), ("wildcard", "Alpha", "A"), ("wildcard", "Zeta", "Wild")]);
    }

    #[test]
    fn probes_443_plus_matched_ports() {
        let servers = vec![server(
            "Dev",
            &[],
            vec![
                bind("A", "*:9017:x.example.com", "AAA"),
                bind("B", "*:8443:x.example.com", "AAA"),
                bind("C", "*:9017:*.example.com", "AAA"),
                bind("D", "*:7000:x.example.com", "AAA"),
                bind("E", "*:7001:x.example.com", "AAA"),
                bind("F", "*:443:x.example.com", "AAA"),
            ],
        )];
        let t = target("x.example.com");
        assert_eq!(probe_ports(&t, &find_matches(&t, &[], &servers)), [443, 7000, 7001, 8443]);
        assert_eq!(probe_ports(&target("x.example.com:9017"), &[]), [9017]);
        assert_eq!(probe_ports(&target("y.example.com"), &[]), [443]);
    }

    #[test]
    fn served_compares_the_live_certificate_on_the_same_port() {
        let servers = vec![server("Dev", &[], vec![bind("A", "*:443:x.example.com", "aaa"), bind("B", "*:9017:x.example.com", "AAA"), bind("C", "*:8443:x.example.com", "AAA")])];
        let mut m = find_matches(&target("x.example.com"), &[], &servers);
        set_served(&mut m, &[probe(443, true, "AAA"), probe(9017, true, "BBB"), probe(8443, false, "")]);
        let got: Vec<_> = m.iter().map(|m| (m.port, m.served.as_str())).collect();
        assert_eq!(got, [(443, "same"), (9017, "different"), (8443, "unknown")]);
    }

    #[test]
    fn suggests_the_reverse_name_only_for_unknown_machines() {
        let servers = vec![server("Dev", &["10.0.0.5"], vec![bind("A", "*:443:x.example.com", "AAA")])];
        let r = rev("10.0.0.20", "WebShop.Example.com.");
        assert_eq!(suggestion(&r, &[], "", &servers, ""), ("webshop.example.com".into(), "10.0.0.20".into()));
        assert_eq!(suggestion(&r, &[], "Dev", &servers, ""), Default::default());
        let elsewhere = find_matches(&target("x.example.com"), &[], &servers);
        assert_eq!(suggestion(&r, &elsewhere, "", &servers, ""), ("webshop.example.com".into(), "10.0.0.20".into()));
        let here = find_matches(&target("x.example.com"), &[ip("10.0.0.5")], &servers);
        assert!(here[0].at_address);
        assert_eq!(suggestion(&r, &here, "", &servers, ""), Default::default());
        assert_eq!(suggestion(&rev("10.0.0.7", ""), &[], "", &servers, ""), Default::default());
        assert_eq!(suggestion(&[], &[], "", &servers, ""), Default::default());
        assert_eq!(suggestion(&rev("10.0.0.7", "DEV.example.com"), &[], "", &servers, ""), Default::default());
        let mut by_ip = servers.clone();
        by_ip[0].host = "10.0.0.7".into();
        assert_eq!(suggestion(&rev("10.0.0.7", "web7.example.com"), &[], "", &by_ip, ""), Default::default());
        let two = vec![ReverseName { ip: "10.0.0.8".into(), name: String::new() }, ReverseName { ip: "10.0.0.9".into(), name: "web9.example.com".into() }];
        assert_eq!(suggestion(&two, &[], "", &servers, ""), ("web9.example.com".into(), "10.0.0.9".into()));
        assert_eq!(suggestion(&r, &[], "", &servers, "Microsoft-IIS/10.0"), ("webshop.example.com".into(), "10.0.0.20".into()));
        assert_eq!(suggestion(&r, &[], "", &servers, "Microsoft-HTTPAPI/2.0"), ("webshop.example.com".into(), "10.0.0.20".into()));
        assert_eq!(suggestion(&r, &[], "", &servers, "BigIP"), Default::default());
        assert_eq!(suggestion(&r, &[], "", &servers, "nginx/1.25"), Default::default());
    }

    #[test]
    fn known_server_by_address() {
        let mut off = server("Off", &["10.0.0.9"], vec![]);
        off.enabled = false;
        let servers = vec![server("Dev", &["10.0.0.5", "::1"], vec![]), off];
        assert_eq!(known_server(&[ip("10.0.0.5")], &servers, &[]), "Dev");
        assert_eq!(known_server(&[ip("::1")], &servers, &[]), "Dev");
        assert_eq!(known_server(&[ip("10.0.0.9")], &servers, &[]), "Off");
        assert_eq!(known_server(&[ip("10.0.0.6")], &servers, &[]), "");
        assert_eq!(known_server(&[], &servers, &[]), "");
    }

    #[test]
    fn monitored_matches_host_and_port() {
        let eps = vec![Endpoint { host: "Shop.Example.com.".into(), port: 443, sni: String::new() }];
        assert!(is_monitored("shop.example.com", 443, &eps));
        assert!(!is_monitored("shop.example.com", 8443, &eps));
        assert!(!is_monitored("www.example.com", 443, &eps));
    }

    #[test]
    fn orders_addresses_ipv4_first_without_duplicates() {
        let got = order_addresses(vec!["fe80::1".into(), "10.0.0.2".into(), "10.0.0.1".into(), "10.0.0.2".into(), " ".into()]);
        assert_eq!(got, ["10.0.0.2", "10.0.0.1", "fe80::1"]);
    }

    #[test]
    fn known_servers_join_config_and_state() {
        use crate::config::Server;
        use crate::engine::ServerState;
        let cfg = Config {
            servers: vec![
                Server { name: "Dev".into(), host: "dev.example.com".into(), ..Default::default() },
                Server { host: "new.example.com".into(), enabled: false, ..Default::default() },
            ],
            ..Default::default()
        };
        let state = State {
            servers: vec![ServerState { name: "dev".into(), checked: 42, ok: true, inventory: Some(Inventory::default()), ..Default::default() }],
            ..Default::default()
        };
        let k = known_servers(&cfg, &state);
        assert_eq!((k[0].label.as_str(), k[0].scanned, k[0].inventory.is_some(), k[0].enabled), ("Dev", 42, true, true));
        assert_eq!((k[1].label.as_str(), k[1].scanned, k[1].inventory.is_some(), k[1].enabled), ("new.example.com", 0, false, false));
    }

    #[test]
    fn result_round_trips_and_tolerates_missing_fields() {
        let r: LookupResult = serde_json::from_str(r#"{"host":"x.example.com","probes":[{"port":443,"ok":true,"cert":null}]}"#).unwrap();
        assert_eq!(r.host, "x.example.com");
        assert!(r.probes[0].cert.is_none());
        let live: Live = serde_json::from_str(r#"{"ok":true,"addresses":["10.0.0.1"],"reverse":[{"ip":"10.0.0.1","name":""}],"probes":[{"port":443,"ip":"10.0.0.1","ok":true,"error":"","cert":{"thumbprint":"AAA","dns_names":["*.example.com"]}}],"server_header":"Microsoft-IIS/10.0","dns_error":""}"#).unwrap();
        assert_eq!(live.probes[0].cert.as_ref().unwrap().dns_names, ["*.example.com"]);
        let back: LookupResult = serde_json::from_value(serde_json::to_value(LookupResult { port: 9017, ..Default::default() }).unwrap()).unwrap();
        assert_eq!(back.port, 9017);
    }

    #[test]
    fn rejects_ambiguous_and_non_web_input() {
        for bad in ["1.2.3", "999.1.1.1", "123", "10.0.0.256", "010.0.0.1", "0.0.0.0", "::", "[::]:443", "https://0.0.0.0/"] {
            assert!(parse_target(bad).is_err(), "{bad}");
        }
        assert!(err("1.2.3").contains("not a valid IP address or host name"));
        assert!(err("0.0.0.0").contains("not a site address"));
        for bad in ["mailto:x@y", "javascript:alert(1)", "urn:isbn:123", "intranet:abc", "localhost:"] {
            assert!(err(bad).contains("not a web address"), "{bad}");
        }
        assert!(err("bücher.example").contains("punycode"));
        assert!(err("https://bücher.example/").contains("punycode"));
        for bad in ["fe80::1%12", "[fe80::1%25eth0]:443", "fe::1%3"] {
            assert!(err(bad).contains("zone ID"), "{bad}");
        }
        assert!(err("localhost:99999").contains("port"));
        assert_eq!(target("localhost:8443"), Target { host: "localhost".into(), port: 8443, port_given: true });
        assert_eq!(target("1.2.3.4.example"), Target { host: "1.2.3.4.example".into(), port: 443, port_given: false });
        assert_eq!(target("123.example.com"), Target { host: "123.example.com".into(), port: 443, port_given: false });
        assert_eq!(target("abcd::1"), Target { host: "abcd::1".into(), port: 443, port_given: false });
        assert_eq!(target("https://shop.example.com/päth"), Target { host: "shop.example.com".into(), port: 443, port_given: false });
    }

    #[test]
    fn stale_inventories_are_flagged_but_still_searched() {
        let mut old = server("Web", &[], vec![bind("Shop", "*:443:shop.example.com", "AAA")]);
        old.error = "WinRM refused".into();
        let mut off = old.clone();
        off.label = "Off".into();
        off.enabled = false;
        let fresh = server("Fresh", &[], vec![]);
        let servers = vec![old, off, fresh];
        assert_eq!(find_matches(&target("shop.example.com"), &[], &servers).len(), 1);
        let s = stale(&servers);
        assert_eq!(s.len(), 1);
        assert_eq!((s[0].server.as_str(), s[0].reason.as_str()), ("Web", "last scan failed: WinRM refused; showing older data"));
        assert!(not_searched(&servers).is_empty());
    }

    #[test]
    fn live_check_failure_reads_plainly() {
        assert_eq!(live_error("localhost", "localhost: timed out after 45s"), "The live check failed: timed out after 45s");
        assert_eq!(live_error("localhost", "unreadable result (x)"), "The live check failed: unreadable result (x)");
    }

    #[test]
    fn matches_elsewhere_when_another_is_at_the_address() {
        let servers = vec![
            server("Web01", &["10.0.0.5"], vec![bind("Shop", "*:443:shop.example.com", "AAA")]),
            server("Web02", &["10.0.0.6"], vec![bind("Shop", "*:443:shop.example.com", "BBB"), bind("Ccs", "*:443:*.example.com", "")]),
        ];
        let t = target("shop.example.com");
        let mut m = find_matches(&t, &[ip("10.0.0.5")], &servers);
        set_served(&mut m, &[probe(443, true, "AAA")]);
        let got: Vec<_> = m.iter().map(|m| (m.server.as_str(), m.at_address, m.served.as_str())).collect();
        assert_eq!(got, [("Web01", true, "same"), ("Web02", false, "elsewhere")]);

        let mut m = find_matches(&t, &[ip("192.0.2.1")], &servers);
        set_served(&mut m, &[probe(443, true, "BBB")]);
        let got: Vec<_> = m.iter().map(|m| (m.server.as_str(), m.at_address, m.served.as_str())).collect();
        assert_eq!(got, [("Web01", false, "different"), ("Web02", false, "same")]);
    }

    #[test]
    fn ccs_bindings_are_kept_and_never_compared() {
        let mut ccs = bind("Ccs", "*:443:shop.example.com", "");
        ccs.ccs = true;
        let servers = vec![server("Web", &["10.0.0.5"], vec![ccs, bind("Plain", "*:443:other.example.com", "")])];
        let mut m = find_matches(&target("shop.example.com"), &[ip("10.0.0.5")], &servers);
        assert_eq!(m.len(), 1);
        assert!(m[0].ccs && m[0].thumbprint.is_empty());
        set_served(&mut m, &[probe(443, true, "AAA")]);
        assert_eq!(m[0].served, "unknown");
        assert!(find_matches(&target("other.example.com"), &[ip("10.0.0.5")], &servers).is_empty());
    }

    #[test]
    fn site_specific_ip_puts_the_binding_on_its_server() {
        let servers = vec![server(
            "Web",
            &["10.0.0.5"],
            vec![bind("Pinned", "10.0.0.9:443:", "AAA"), bind("Any4", "0.0.0.0:8443:", "AAA"), bind("Any6", "[::]:9443:", "AAA")],
        )];
        let t = target("site.example.com");
        let m = find_matches(&t, &[ip("10.0.0.9")], &servers);
        assert_eq!(m.iter().map(|m| (m.site.as_str(), m.kind.as_str(), m.at_address)).collect::<Vec<_>>(), [("Pinned", "default", true)]);
        assert_eq!(known_server(&[ip("10.0.0.9")], &servers, &m), "Web");
        assert_eq!(known_server(&[ip("10.0.0.9")], &servers, &[]), "");
        assert_eq!(find_matches(&target("site.example.com:8443"), &[ip("10.0.0.5")], &servers)[0].site, "Any4");
        assert_eq!(find_matches(&target("site.example.com:9443"), &[ip("10.0.0.5")], &servers)[0].site, "Any6");
        assert!(find_matches(&target("site.example.com:8443"), &[ip("0.0.0.0")], &servers).is_empty());
        let host = vec![server("Pin", &[], vec![bind("Shop", "10.0.0.9:443:shop.example.com", "AAA")])];
        let m = find_matches(&target("shop.example.com"), &[ip("10.0.0.9")], &host);
        assert!(m[0].at_address);
        assert_eq!(known_server(&[ip("10.0.0.9")], &host, &m), "Pin");
    }

    #[test]
    fn monitors_the_only_bound_port_when_none_was_typed() {
        let servers = vec![
            server("Dev", &["10.0.0.5"], vec![bind("Appt", "*:9017:appt.example.com", "AAA")]),
            server("Other", &[], vec![bind("Appt", "*:443:appt.example.com", "AAA"), bind("Two", "*:8443:two.example.com", "AAA"), bind("Two", "*:9443:two.example.com", "AAA")]),
        ];
        let t = target("appt.example.com");
        assert_eq!(monitor_port(&t, &find_matches(&t, &[ip("10.0.0.5")], &servers)), 9017);
        assert_eq!(monitor_port(&t, &find_matches(&t, &[], &servers)), 443);
        let two = target("two.example.com");
        assert_eq!(monitor_port(&two, &find_matches(&two, &[], &servers)), 443);
        let only = vec![server("Dev", &[], vec![bind("Appt", "*:9017:appt.example.com", "AAA")])];
        assert_eq!(monitor_port(&t, &find_matches(&t, &[], &only)), 9017);
        let typed = target("appt.example.com:443");
        assert_eq!(monitor_port(&typed, &find_matches(&typed, &[], &only)), 443);
        assert_eq!(monitor_port(&target("none.example.com"), &[]), 443);
    }

    #[test]
    fn reports_bindings_on_other_ports_when_a_port_was_typed() {
        let servers = vec![server("Dev", &[], vec![bind("A", "*:9017:x.example.com", "AAA"), bind("B", "*:443:*.example.com", "AAA"), bind("C", "*:8443:y.example.com", "AAA")])];
        assert_eq!(other_ports(&target("x.example.com:8443"), &servers), [443, 9017]);
        assert_eq!(other_ports(&target("x.example.com:443"), &servers), [9017]);
        assert!(other_ports(&target("x.example.com"), &servers).is_empty());
    }
}
