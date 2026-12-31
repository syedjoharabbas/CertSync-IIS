//! The network checks and mail delivery that PowerShell does on Windows.
use crate::config::Helper;
use crate::{pfx, util};
use native_tls::{Protocol, TlsConnector, TlsStream};
use serde_json::{Value, json};
use std::io::{Read, Write};
use std::net::{IpAddr, TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

pub fn connect(host: &str, port: u16, timeout: Duration) -> Result<TcpStream, String> {
    let addrs: Vec<_> = (host, port).to_socket_addrs().map_err(|e| format!("cannot resolve {host}: {e}"))?.collect();
    let mut last = format!("no addresses found for {host}");
    for a in addrs {
        match TcpStream::connect_timeout(&a, timeout) {
            Ok(s) => {
                s.set_read_timeout(Some(timeout)).and_then(|_| s.set_write_timeout(Some(timeout))).map_err(|e| e.to_string())?;
                return Ok(s);
            }
            Err(e) => last = e.to_string(),
        }
    }
    Err(last)
}

/// A TLS session with whatever certificate the server has; callers inspect or pin it themselves.
pub fn tls(host: &str, port: u16, sni: &str, timeout: Duration) -> Result<(TlsStream<TcpStream>, Vec<u8>), String> {
    let connector = TlsConnector::builder()
        .danger_accept_invalid_certs(true)
        .danger_accept_invalid_hostnames(true)
        .min_protocol_version(Some(Protocol::Tlsv10))
        .build()
        .map_err(|e| e.to_string())?;
    let name = if sni.is_empty() { host } else { sni };
    let stream = connector.connect(name, connect(host, port, timeout)?).map_err(|e| format!("TLS handshake failed: {e}"))?;
    let der = stream
        .peer_certificate()
        .map_err(|e| e.to_string())?
        .ok_or("the server sent no certificate")?
        .to_der()
        .map_err(|e| e.to_string())?;
    Ok((stream, der))
}

fn cert_json(host: &str, port: u16, sni: &str, timeout: Duration) -> Result<Value, String> {
    let (_, der) = tls(host, port, sni, timeout)?;
    let mut info = pfx::cert_info(&der)?;
    info.store = "remote".into();
    Ok(json!(info))
}

fn millis(v: &Value, default: u64) -> Duration {
    Duration::from_millis(v.as_u64().filter(|n| *n > 0).unwrap_or(default))
}

pub fn probe(args: &Value) -> Value {
    let timeout = millis(&args["timeout_ms"], 10_000);
    let targets = args["targets"].as_array().cloned().unwrap_or_default();
    let results = util::par_map(&targets, 8, |t| {
        let (host, sni) = (t["host"].as_str().unwrap_or_default(), t["sni"].as_str().unwrap_or_default());
        let port = t["port"].as_u64().unwrap_or(443) as u16;
        let r = cert_json(host, port, sni, timeout);
        json!({ "host": host, "port": port, "sni": sni, "ok": r.is_ok(), "error": r.as_ref().err().cloned().unwrap_or_default(), "cert": r.ok() })
    });
    json!({ "ok": true, "results": results })
}

fn server_header(ip: &str, port: u16, host: &str, timeout: Duration) -> Result<String, String> {
    let (mut s, _) = tls(ip, port, host, timeout)?;
    let name = if host.contains(':') { format!("[{host}]") } else { host.to_string() };
    write!(s, "HEAD / HTTP/1.1\r\nHost: {name}\r\nUser-Agent: CertSync-Manager\r\nConnection: close\r\n\r\n").map_err(|e| e.to_string())?;
    let mut buf = Vec::new();
    let start = Instant::now();
    let mut chunk = [0u8; 2048];
    while buf.len() < 32 * 1024 && start.elapsed() < timeout && !buf.windows(4).any(|w| w == b"\r\n\r\n") {
        match s.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
    }
    let text = String::from_utf8_lossy(&buf);
    Ok(text.lines().find_map(|l| l.split_once(':').filter(|(k, _)| k.eq_ignore_ascii_case("server")).map(|(_, v)| v.trim().to_string())).unwrap_or_default())
}

pub fn lookup(args: &Value) -> Value {
    let host = args["host"].as_str().unwrap_or_default();
    let timeout = millis(&args["timeout_ms"], 8_000);
    let deadline = Instant::now() + millis(&args["budget_ms"], 35_000);
    let left = || deadline.saturating_duration_since(Instant::now());
    let (mut addresses, mut dns_error) = (Vec::<IpAddr>::new(), String::new());
    match (host, 0u16).to_socket_addrs() {
        Ok(list) => {
            for a in list.map(|a| a.ip()) {
                if !addresses.contains(&a) {
                    addresses.push(a);
                }
            }
            addresses.sort_by_key(|a| a.is_ipv6());
        }
        Err(e) => dns_error = e.to_string(),
    }
    if addresses.is_empty() && dns_error.is_empty() {
        dns_error = "no addresses found".into();
    }
    let reverse: Vec<Value> = addresses
        .iter()
        .map(|ip| {
            let name = if left().is_zero() { None } else { dns_lookup::lookup_addr(ip).ok() };
            json!({ "ip": ip.to_string(), "name": name.filter(|n| *n != ip.to_string()).unwrap_or_default() })
        })
        .collect();
    let mut probes = Vec::new();
    let mut header = String::new();
    if let Some(ip) = addresses.first().map(IpAddr::to_string) {
        let mut answered = None;
        for port in args["ports"].as_array().into_iter().flatten().filter_map(Value::as_u64).map(|p| p as u16) {
            let r = if left().is_zero() { Err("skipped: time limit reached".to_string()) } else { cert_json(&ip, port, host, timeout.min(left())) };
            if r.is_ok() && answered.is_none() {
                answered = Some(port);
            }
            probes.push(json!({ "port": port, "ip": ip, "ok": r.is_ok(), "error": r.as_ref().err().cloned().unwrap_or_default(), "cert": r.ok() }));
        }
        if let Some(port) = answered
            && !left().is_zero()
        {
            header = server_header(&ip, port, host, Duration::from_secs(6).min(left())).unwrap_or_default();
        }
    }
    json!({
        "ok": true,
        "addresses": addresses.iter().map(IpAddr::to_string).collect::<Vec<_>>(),
        "dns_error": dns_error,
        "reverse": reverse,
        "probes": probes,
        "server_header": header,
    })
}

#[cfg(unix)]
pub fn notify(args: &Value, timeout: Duration) -> Result<Value, String> {
    use lettre::message::{Mailbox, header::ContentType};
    use lettre::transport::smtp::authentication::Credentials;
    use lettre::transport::smtp::client::{Tls, TlsParameters};
    use lettre::{Message, SmtpTransport, Transport};
    let m = &args["mail"];
    if m.is_null() {
        return Ok(json!({ "ok": true }));
    }
    let text = |k: &str| m[k].as_str().unwrap_or_default().trim().to_string();
    let mailbox = |s: &str| s.parse::<Mailbox>().map_err(|e| format!("'{s}' is not an email address: {e}"));
    let mut b = Message::builder().from(mailbox(&text("from"))?).subject(text("subject")).header(ContentType::TEXT_HTML);
    for to in m["to"].as_array().into_iter().flatten().filter_map(Value::as_str).filter(|t| !t.trim().is_empty()) {
        b = b.to(mailbox(to.trim())?);
    }
    let msg = b.body(text("body")).map_err(|e| e.to_string())?;
    let host = text("smtp_host");
    let tls = if m["use_ssl"].as_bool() == Some(true) {
        Tls::Required(TlsParameters::new(host.clone()).map_err(|e| e.to_string())?)
    } else {
        Tls::None
    };
    let mut t = SmtpTransport::builder_dangerous(&host).port(m["port"].as_u64().unwrap_or(25) as u16).tls(tls).timeout(Some(timeout.min(Duration::from_secs(60))));
    if !text("username").is_empty() {
        t = t.credentials(Credentials::new(text("username"), m["password"].as_str().unwrap_or_default().to_string()));
    }
    t.build().send(&msg).map_err(|e| e.to_string())?;
    Ok(json!({ "ok": true }))
}

pub fn fingerprint(der: &[u8]) -> String {
    ring::digest::digest(&ring::digest::SHA256, der).as_ref().iter().map(|b| format!("{b:02X}")).collect::<Vec<_>>().join(":")
}

fn bare(fingerprint: &str) -> String {
    fingerprint.chars().filter(char::is_ascii_hexdigit).collect::<String>().to_ascii_uppercase()
}

/// Sends one JSON request to a helper after checking its certificate against the pinned fingerprint.
/// Returns the fingerprint seen and the reply; with nothing pinned, no token is sent and there is no reply.
pub fn helper_request(h: &Helper, token: &str, method: &str, path: &str, body: &Value, timeout: Duration) -> Result<(String, Option<Value>), String> {
    let rest = h.url.trim().strip_prefix("https://").ok_or("the helper address must start with https://")?.trim_end_matches('/');
    let (host, port) = crate::ssh::parse_check(rest).ok_or("the helper address is not valid")?;
    let port = if rest.ends_with(&format!(":{port}")) { port } else { 7444 };
    let (mut s, der) = tls(&host, port, "", Duration::from_secs(15)).map_err(|e| format!("cannot reach helper '{}': {e}", h.name))?;
    let seen = fingerprint(&der);
    if h.fingerprint.trim().is_empty() {
        return Ok((seen, None));
    }
    if bare(&h.fingerprint) != bare(&seen) {
        return Err(format!("helper '{}' answered with a different certificate ({seen}); nothing was sent to it", h.name));
    }
    s.get_ref().set_read_timeout(Some(timeout)).map_err(|e| e.to_string())?;
    let body = if body.is_null() { String::new() } else { body.to_string() };
    write!(
        s,
        "{method} {path} HTTP/1.1\r\nHost: {rest}\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .and_then(|_| s.flush())
    .map_err(|e| format!("helper '{}': {e}", h.name))?;
    let mut buf = Vec::new();
    let _ = s.take(64 * 1024 * 1024).read_to_end(&mut buf);
    let end = buf.windows(4).position(|w| w == b"\r\n\r\n").ok_or(format!("helper '{}' did not answer", h.name))?;
    let v: Value = serde_json::from_slice(&buf[end + 4..]).map_err(|_| format!("helper '{}' sent an unreadable answer", h.name))?;
    match v["error"].as_str().filter(|e| !e.is_empty()) {
        Some(e) => Err(e.to_string()),
        None => Ok((seen, Some(v))),
    }
}
