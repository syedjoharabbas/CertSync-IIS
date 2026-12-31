//! A small HTTP/1.1 server for connections from other machines: one thread per connection, with limits and deadlines.
use crate::config::Paths;
use crate::{keys, net, pfx, secret, util};
use native_tls::{Identity, TlsAcceptor};
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

const MAX_CONNECTIONS: usize = 128;
const MAX_HEAD: usize = 32 * 1024;
const IDLE: Duration = Duration::from_secs(20);
const HEAD_TIME: Duration = Duration::from_secs(15);
const BODY_TIME: Duration = Duration::from_secs(120);

pub struct Req {
    pub method: String,
    pub path: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub peer: IpAddr,
}

impl Req {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
    }
}

pub struct Resp {
    pub code: u16,
    pub kind: &'static str,
    pub body: Vec<u8>,
    pub headers: Vec<(&'static str, String)>,
}

impl Resp {
    pub fn json(code: u16, v: &serde_json::Value) -> Resp {
        Resp { code, kind: "application/json; charset=utf-8", body: v.to_string().into_bytes(), headers: Vec::new() }
    }

    pub fn error(code: u16, msg: &str) -> Resp {
        Resp::json(code, &serde_json::json!({ "error": msg }))
    }
}

pub trait Handler: Send + Sync + 'static {
    /// The largest body to accept, decided from the request line and headers alone.
    fn body_limit(&self, head: &Req) -> usize;
    fn handle(&self, req: Req) -> Resp;
}

trait Stream: Read + Write {}
impl<T: Read + Write> Stream for T {}

struct Slot(Arc<AtomicUsize>);

impl Drop for Slot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

pub fn serve(addr: SocketAddr, identity: Option<Identity>, handler: Arc<dyn Handler>, stopping: impl Fn() -> bool) -> Result<(), String> {
    let acceptor = identity.map(TlsAcceptor::new).transpose().map_err(|e| format!("cannot use the HTTPS certificate: {e}"))?.map(Arc::new);
    let listener = TcpListener::bind(addr).map_err(|e| format!("cannot listen on {addr}: {e}"))?;
    listener.set_nonblocking(true).map_err(|e| e.to_string())?;
    let open = Arc::new(AtomicUsize::new(0));
    while !stopping() {
        let (tcp, peer) = match listener.accept() {
            Ok(c) => c,
            Err(_) => {
                std::thread::sleep(Duration::from_millis(40));
                continue;
            }
        };
        if open.fetch_add(1, Ordering::SeqCst) >= MAX_CONNECTIONS {
            open.fetch_sub(1, Ordering::SeqCst);
            continue;
        }
        let (slot, acceptor, handler) = (Slot(open.clone()), acceptor.clone(), handler.clone());
        let spawned = std::thread::Builder::new().spawn(move || {
            let _slot = slot;
            connection(tcp, peer.ip(), acceptor.as_deref(), &*handler);
        });
        if spawned.is_err() {
            std::thread::sleep(Duration::from_millis(200));
        }
    }
    Ok(())
}

fn connection(tcp: TcpStream, peer: IpAddr, acceptor: Option<&TlsAcceptor>, handler: &dyn Handler) {
    let _ = tcp.set_nonblocking(false);
    let _ = tcp.set_nodelay(true);
    if tcp.set_read_timeout(Some(Duration::from_secs(5))).is_err() || tcp.set_write_timeout(Some(Duration::from_secs(30))).is_err() {
        return;
    }
    let mut stream: Box<dyn Stream> = match acceptor {
        Some(a) => match a.accept(tcp) {
            Ok(s) => Box::new(s),
            Err(_) => return,
        },
        None => Box::new(tcp),
    };
    let mut buf = Vec::new();
    for _ in 0..1000 {
        match exchange(&mut *stream, &mut buf, peer, handler) {
            Ok(true) => {}
            Ok(false) | Err(()) => break,
        }
    }
}

/// Waits for more data until `deadline`; Err means the connection is finished.
fn fill(stream: &mut dyn Stream, buf: &mut Vec<u8>, deadline: Instant) -> Result<(), ()> {
    let mut chunk = [0u8; 16 * 1024];
    loop {
        match stream.read(&mut chunk) {
            Ok(0) => return Err(()),
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                return if Instant::now() < deadline { Ok(()) } else { Err(()) };
            }
            Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) && Instant::now() < deadline => {}
            Err(_) => return Err(()),
        }
    }
}

enum Head {
    Partial,
    Done(Req, usize, usize, bool),
    Bad(u16, &'static str),
}

fn parse_head(buf: &[u8], peer: IpAddr) -> Head {
    let mut headers = [httparse::EMPTY_HEADER; 64];
    let mut r = httparse::Request::new(&mut headers);
    let size = match r.parse(buf) {
        Ok(httparse::Status::Complete(n)) => n,
        Ok(httparse::Status::Partial) if buf.len() < MAX_HEAD => return Head::Partial,
        _ => return Head::Bad(400, "bad request"),
    };
    let headers: Vec<(String, String)> = r.headers.iter().map(|h| (h.name.to_string(), String::from_utf8_lossy(h.value).trim().to_string())).collect();
    let req = Req {
        method: r.method.unwrap_or_default().to_string(),
        path: r.path.unwrap_or("/").split('?').next().unwrap_or("/").to_string(),
        headers,
        body: Vec::new(),
        peer,
    };
    if req.header("Transfer-Encoding").is_some() {
        return Head::Bad(501, "chunked requests are not supported");
    }
    let lengths: Vec<&str> = req.headers.iter().filter(|(k, _)| k.eq_ignore_ascii_case("Content-Length")).map(|(_, v)| v.as_str()).collect();
    let length = match lengths[..] {
        [] => 0,
        [n] if n.bytes().all(|b| b.is_ascii_digit()) => match n.parse::<usize>() {
            Ok(n) => n,
            Err(_) => return Head::Bad(413, "request too large"),
        },
        _ => return Head::Bad(400, "bad Content-Length"),
    };
    let keep = r.version == Some(1) && !req.header("Connection").is_some_and(|c| c.eq_ignore_ascii_case("close"));
    Head::Done(req, size, length, keep)
}

fn exchange(stream: &mut dyn Stream, buf: &mut Vec<u8>, peer: IpAddr, handler: &dyn Handler) -> Result<bool, ()> {
    if buf.is_empty() {
        fill(stream, buf, Instant::now() + IDLE)?;
    }
    let deadline = Instant::now() + HEAD_TIME;
    let (mut req, size, length, keep) = loop {
        match parse_head(buf, peer) {
            Head::Partial => fill(stream, buf, deadline)?,
            Head::Done(r, s, l, k) => break (r, s, l, k),
            Head::Bad(code, msg) => {
                respond(stream, Resp::error(code, msg), false, false)?;
                return Ok(false);
            }
        }
    };
    if length > handler.body_limit(&req) {
        respond(stream, Resp::error(413, "request too large"), false, false)?;
        return Ok(false);
    }
    if length > 0 && req.header("Expect").is_some_and(|e| e.eq_ignore_ascii_case("100-continue")) {
        stream.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").map_err(|_| ())?;
    }
    let deadline = Instant::now() + BODY_TIME;
    while buf.len() < size + length {
        fill(stream, buf, deadline)?;
    }
    req.body = buf[size..size + length].to_vec();
    buf.drain(..size + length);
    let head_only = req.method == "HEAD";
    respond(stream, handler.handle(req), keep, head_only)?;
    Ok(keep)
}

fn respond(stream: &mut dyn Stream, r: Resp, keep: bool, head_only: bool) -> Result<(), ()> {
    let reason = match r.code {
        200 => "OK",
        202 => "Accepted",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        409 => "Conflict",
        413 => "Content Too Large",
        429 => "Too Many Requests",
        _ => "Status",
    };
    let mut head = format!(
        "HTTP/1.1 {} {reason}\r\nContent-Type: {}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer\r\nX-Frame-Options: DENY\r\nConnection: {}\r\n\
         Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'\r\n",
        r.code,
        r.kind,
        r.body.len(),
        if keep { "keep-alive" } else { "close" }
    );
    for (k, v) in &r.headers {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str("\r\n");
    let mut out = head.into_bytes();
    if !head_only {
        out.extend_from_slice(&r.body);
    }
    stream.write_all(&out).and_then(|_| stream.flush()).map_err(|_| ())
}

/// This machine's own certificate for the browser and helper listeners, created on first use.
pub struct OwnCert {
    pub identity: Identity,
    pub fingerprint: String,
}

pub fn own_cert(paths: &Paths) -> Result<OwnCert, String> {
    let dir = paths.dir.join("web");
    let (file, pw_file) = (dir.join("identity.pfx"), dir.join("identity.password"));
    if !file.exists() {
        let host = util::computer_name();
        let pkcs8 = keys::generate_key(keys::KeyType::Rsa(2048))?;
        let key = rcgen::KeyPair::from_pkcs8_der_and_sign_algo(&pkcs8.clone().into(), &rcgen::PKCS_RSA_SHA256).map_err(|e| e.to_string())?;
        let names: Vec<String> = [host.as_str(), "localhost"].iter().filter(|n| !n.is_empty()).map(|n| n.to_string()).collect();
        let mut p = rcgen::CertificateParams::new(names).map_err(|e| e.to_string())?;
        p.distinguished_name.push(rcgen::DnType::CommonName, format!("CertSync Manager on {host}"));
        p.not_before = rcgen::date_time_ymd(2025, 1, 1);
        p.not_after = rcgen::date_time_ymd(2045, 1, 1);
        let cert = p.self_signed(&key).map_err(|e| e.to_string())?;
        let password = util::random_token(24);
        let data = pfx::build(&pkcs8, &[cert.der().to_vec()], &password)?;
        util::write_private(&pw_file, secret::seal(&password)?.as_bytes()).map_err(|e| e.to_string())?;
        util::write_private(&file, &data).map_err(|e| e.to_string())?;
    }
    let data = std::fs::read(&file).map_err(|e| format!("{}: {e}", file.display()))?;
    let password = secret::reveal(&std::fs::read_to_string(&pw_file).map_err(|e| format!("{}: {e}", pw_file.display()))?)?;
    from_pfx(&data, &password)
}

fn from_pfx(data: &[u8], password: &str) -> Result<OwnCert, String> {
    let leaf = pfx::pem_to_der_chain(&pfx::pem_parts(data, password)?.leaf).into_iter().next().ok_or("no certificate")?;
    let identity = Identity::from_pkcs12(data, password).map_err(|e| format!("cannot use the HTTPS certificate: {e}"))?;
    Ok(OwnCert { identity, fingerprint: net::fingerprint(&leaf) })
}

/// Loads a PEM certificate (with chain) and its unencrypted key.
pub fn cert_from_files(cert: &str, key: &str) -> Result<OwnCert, String> {
    let read = |p: &str| std::fs::read_to_string(p.trim()).map_err(|e| format!("{p}: {e}"));
    let chain = pfx::pem_to_der_chain(&read(cert)?);
    let block = keys::pem_blocks(&read(key)?).into_iter().find(|b| b.label.contains("PRIVATE KEY")).ok_or(format!("{key}: no private key found"))?;
    let pkcs8 = keys::private_key_from_block(&block.label, &block.der, block.legacy_encrypted, &[])?;
    let password = util::random_token(16);
    from_pfx(&pfx::build(&pkcs8, &chain, &password)?, &password)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::sync::atomic::AtomicBool;

    struct Echo;
    impl Handler for Echo {
        fn body_limit(&self, head: &Req) -> usize {
            if head.path == "/big" { 100_000 } else { 10 }
        }
        fn handle(&self, r: Req) -> Resp {
            Resp { code: 200, kind: "text/plain", body: format!("{} {} {}", r.method, r.path, r.body.len()).into_bytes(), headers: vec![] }
        }
    }

    pub(crate) fn start(identity: Option<Identity>, h: Arc<dyn Handler>) -> (SocketAddr, Arc<AtomicBool>) {
        let addr = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let flag = stop.clone();
        std::thread::spawn(move || serve(addr, identity, h, move || flag.load(Ordering::SeqCst)).unwrap());
        std::thread::sleep(Duration::from_millis(150));
        (addr, stop)
    }

    fn talk(addr: SocketAddr, text: &str) -> String {
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        s.write_all(text.as_bytes()).unwrap();
        let mut out = String::new();
        let _ = s.read_to_string(&mut out);
        out
    }

    #[test]
    fn handles_requests_limits_and_bad_input() {
        let (addr, stop) = start(None, Arc::new(Echo));
        let r = talk(addr, "GET /a?x=1 HTTP/1.1\r\nHost: x\r\n\r\nPOST /b HTTP/1.1\r\nHost: x\r\nContent-Length: 3\r\nConnection: close\r\n\r\nabc");
        assert!(r.contains("GET /a 0") && r.contains("POST /b 3") && r.contains("Content-Security-Policy"), "{r}");
        assert!(talk(addr, "POST /b HTTP/1.1\r\nContent-Length: 11\r\n\r\n").starts_with("HTTP/1.1 413"));
        assert!(talk(addr, "POST /b HTTP/1.1\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\n").starts_with("HTTP/1.1 400"));
        assert!(talk(addr, "POST /b HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n").starts_with("HTTP/1.1 501"));
        assert!(talk(addr, "nonsense\r\n\r\n").starts_with("HTTP/1.1 400"));
        let _stalled: Vec<TcpStream> = (0..20).map(|_| TcpStream::connect(addr).unwrap()).collect();
        assert!(talk(addr, "GET /still HTTP/1.1\r\nConnection: close\r\n\r\n").contains("GET /still 0"));
        stop.store(true, Ordering::SeqCst);
    }

    #[test]
    fn own_certificate_is_kept_and_served() {
        let dir = std::env::temp_dir().join(format!("certsync-own-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let paths = Paths { config: dir.join("config.toml"), dir: dir.clone() };
        let first = own_cert(&paths).unwrap();
        let again = own_cert(&paths).unwrap();
        assert_eq!(first.fingerprint, again.fingerprint);
        let (addr, stop) = start(Some(again.identity), Arc::new(Echo));
        let _stalled = TcpStream::connect(addr).unwrap();
        let (mut s, der) = net::tls("127.0.0.1", addr.port(), "localhost", Duration::from_secs(5)).unwrap();
        assert_eq!(net::fingerprint(&der), first.fingerprint);
        s.write_all(b"POST /big HTTP/1.1\r\nContent-Length: 50000\r\nConnection: close\r\n\r\n").unwrap();
        s.write_all(&vec![b'x'; 50_000]).unwrap();
        let mut out = String::new();
        let _ = s.read_to_string(&mut out);
        assert!(out.contains("POST /big 50000"), "{out}");
        stop.store(true, Ordering::SeqCst);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
