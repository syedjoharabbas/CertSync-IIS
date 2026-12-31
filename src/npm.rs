use crate::config::Server;
use crate::history::ChangeSet;
use crate::iis::{Binding, CertInfo, DeployOptions, DeployResult, Inventory, PlannedChange, RollbackResult, SourceCert, UpdatedBinding, VerifyResult};
use crate::{keys, pfx, secret, targets, util};
use serde_json::{Value, json};
use std::time::Duration;

pub const STORE: &str = "npm";
const LETS_ENCRYPT: &str = "Nginx Proxy Manager (Let's Encrypt)";
const KINDS: [(&str, &str); 3] = [("proxy-hosts", "proxy host"), ("redirection-hosts", "redirection host"), ("dead-hosts", "404 host")];
/// Stands in for the thumbprint when NPM can't hand out a certificate's file.
const UNKNOWN: &str = "NPM-CERT-";

struct Client {
    label: String,
    base: String,
    token: String,
    agent: ureq::Agent,
}

struct StoredCert {
    id: u64,
    lets_encrypt: bool,
    info: CertInfo,
}

struct Host {
    kind: &'static str,
    noun: &'static str,
    id: u64,
    cert_id: u64,
    names: Vec<String>,
    online: bool,
    nginx_error: String,
}

impl Host {
    fn binding(&self) -> String {
        format!("{} #{}", self.noun, self.id)
    }
}

impl Client {
    fn login(server: &Server, timeout: Duration) -> Result<Client, String> {
        let label = server.label().to_string();
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .timeout_global(Some(timeout.min(Duration::from_secs(60))))
            .http_status_as_error(false)
            .tls_config(
                ureq::tls::TlsConfig::builder()
                    .provider(ureq::tls::TlsProvider::NativeTls)
                    .root_certs(ureq::tls::RootCerts::PlatformVerifier)
                    .build(),
            )
            .build()
            .into();
        let mut c = Client { label, base: server.host.trim().trim_end_matches('/').to_string(), token: String::new(), agent };
        let password = secret::reveal(&server.password).map_err(|e| format!("{}: cannot read the saved password: {e}", c.label))?;
        let v = c.send("POST", "/api/tokens", Some(json!({ "identity": server.username.trim(), "secret": password })))?;
        match v["token"].as_str() {
            Some(t) if !t.is_empty() => c.token = t.to_string(),
            _ if v["requires_2fa"].as_bool() == Some(true) => {
                return Err(format!("{}: this Nginx Proxy Manager login uses two-factor sign-in; use an account without it for CertSync", c.label));
            }
            _ => return Err(format!("{}: Nginx Proxy Manager did not return a login token", c.label)),
        }
        Ok(c)
    }

    fn finish(&self, what: &str, resp: Result<ureq::http::Response<ureq::Body>, ureq::Error>) -> Result<Vec<u8>, String> {
        let mut resp = resp.map_err(|e| format!("{}: {what}: {e}", self.label))?;
        let status = resp.status().as_u16();
        let body = resp.body_mut().with_config().limit(32 * 1024 * 1024).read_to_vec().map_err(|e| format!("{}: {what}: {e}", self.label))?;
        if (200..300).contains(&status) {
            return Ok(body);
        }
        let msg = serde_json::from_slice::<Value>(&body)
            .ok()
            .and_then(|v| v["error"]["message"].as_str().map(String::from))
            .unwrap_or_else(|| format!("HTTP {status}"));
        Err(format!("{}: {what}: {msg}", self.label))
    }

    fn send(&self, method: &str, path: &str, body: Option<Value>) -> Result<Value, String> {
        let url = format!("{}{path}", self.base);
        let auth = format!("Bearer {}", self.token);
        let with_auth = !self.token.is_empty();
        let resp = match method {
            "POST" | "PUT" => {
                let mut r = if method == "POST" { self.agent.post(&url) } else { self.agent.put(&url) };
                if with_auth {
                    r = r.header("Authorization", &auth);
                }
                r.send_json(body.unwrap_or(json!({})))
            }
            _ => {
                let mut r = if method == "DELETE" { self.agent.delete(&url) } else { self.agent.get(&url) };
                if with_auth {
                    r = r.header("Authorization", &auth);
                }
                r.call()
            }
        };
        let bytes = self.finish(&format!("{method} {path}"), resp)?;
        serde_json::from_slice(&bytes).map_err(|_| format!("{}: {path} did not answer like Nginx Proxy Manager; check the admin URL", self.label))
    }

    fn list(&self, path: &str) -> Result<Vec<Value>, String> {
        match self.send("GET", path, None)? {
            Value::Array(a) => Ok(a),
            _ => Err(format!("{}: {path} returned an unexpected reply", self.label)),
        }
    }

    fn version(&self) -> String {
        self.send("GET", "/api/", None)
            .ok()
            .and_then(|v| {
                let v = &v["version"];
                Some(format!(" {}.{}.{}", v["major"].as_u64()?, v["minor"].as_u64()?, v["revision"].as_u64()?))
            })
            .unwrap_or_default()
    }

    fn download_leaf(&self, id: u64) -> Result<CertInfo, String> {
        let path = format!("/api/nginx/certificates/{id}/download");
        let resp = self.agent.get(format!("{}{path}", self.base)).header("Authorization", format!("Bearer {}", self.token)).call();
        leaf_from_zip(&self.finish(&path, resp)?)
    }

    fn certs(&self) -> Result<Vec<StoredCert>, String> {
        let mut out = Vec::new();
        for c in self.list("/api/nginx/certificates")? {
            let Some(id) = c["id"].as_u64() else { continue };
            let lets_encrypt = c["provider"].as_str() == Some("letsencrypt");
            // NPM only offers downloads for Let's Encrypt; the list carries custom certificates as text.
            let read = match c["meta"]["certificate"].as_str() {
                Some(text) => leaf_of(pfx::pem_to_der_chain(text)),
                None if lets_encrypt => self.download_leaf(id),
                None => Err("no certificate was uploaded".into()),
            };
            let mut info = read.unwrap_or_else(|e| {
                util::log_info(&format!("certificate #{id} can't be read, using what the list shows: {e}"));
                CertInfo {
                    thumbprint: format!("{UNKNOWN}{id}"),
                    subject: c["nice_name"].as_str().unwrap_or_default().to_string(),
                    dns_names: strings(&c["domain_names"]),
                    not_after: c["expires_on"].as_str().and_then(parse_utc).unwrap_or(0),
                    ..Default::default()
                }
            });
            info.friendly_name = c["nice_name"].as_str().unwrap_or_default().to_string();
            info.has_private_key = true;
            info.store = STORE.into();
            out.push(StoredCert { id, lets_encrypt, info });
        }
        Ok(out)
    }

    /// Hosts that serve HTTPS, i.e. have a certificate assigned.
    fn hosts(&self) -> Result<Vec<Host>, String> {
        let mut out = Vec::new();
        for (kind, noun) in KINDS {
            for h in self.list(&format!("/api/nginx/{kind}"))? {
                let (Some(id), Some(cert_id)) = (h["id"].as_u64(), h["certificate_id"].as_u64().filter(|c| *c > 0)) else { continue };
                out.push(Host {
                    kind,
                    noun,
                    id,
                    cert_id,
                    names: strings(&h["domain_names"]),
                    online: h["meta"]["nginx_online"].as_bool() != Some(false),
                    nginx_error: h["meta"]["nginx_err"].as_str().unwrap_or_default().to_string(),
                });
            }
        }
        Ok(out)
    }

    fn assign(&self, host: &Host, cert_id: u64) -> Result<(), String> {
        self.send("PUT", &format!("/api/nginx/{}/{}", host.kind, host.id), Some(json!({ "certificate_id": cert_id }))).map(|_| ())
    }

    /// Moves every host or none: a failure puts the already moved ones back on the certificate they had.
    fn assign_all(&self, moves: &[(&Host, u64)]) -> Result<(), String> {
        for (i, (host, cert_id)) in moves.iter().enumerate() {
            if let Err(e) = self.assign(host, *cert_id) {
                let undo = self.restore(moves[..=i].iter().map(|(h, _)| *h));
                return Err(match undo {
                    Ok(()) => format!("{e} (no hosts were changed)"),
                    Err(u) => format!("{e}; putting the other hosts back also failed: {u}"),
                });
            }
        }
        Ok(())
    }

    fn restore<'a>(&self, hosts: impl Iterator<Item = &'a Host>) -> Result<(), String> {
        let errors: Vec<String> = hosts.filter_map(|h| self.assign(h, h.cert_id).err()).collect();
        if errors.is_empty() { Ok(()) } else { Err(errors.join("; ")) }
    }

    fn upload(&self, cert: &SourceCert) -> Result<u64, String> {
        if cert.pfx.is_empty() {
            return Err(format!("{}: {} has no certificate file to upload", self.label, cert.info.thumbprint));
        }
        let parts = pfx::pem_parts(&cert.pfx, &cert.password)?;
        let name = cert.info.dns_names.first().unwrap_or(&cert.info.subject);
        let nice_name = format!("{name} (CertSync {})", util::date(cert.info.not_after));
        let created = self.send("POST", "/api/nginx/certificates", Some(json!({ "provider": "other", "nice_name": nice_name })))?;
        let id = created["id"].as_u64().ok_or(format!("{}: Nginx Proxy Manager did not return the new certificate's id", self.label))?;
        let boundary = format!("certsync-{}", util::random_token(16));
        let mut files = vec![("certificate", parts.leaf.as_str()), ("certificate_key", parts.key.as_str())];
        if !parts.chain.is_empty() {
            files.push(("intermediate_certificate", parts.chain.as_str()));
        }
        let path = format!("/api/nginx/certificates/{id}/upload");
        let resp = self
            .agent
            .post(format!("{}{path}", self.base))
            .header("Authorization", format!("Bearer {}", self.token))
            .header("Content-Type", format!("multipart/form-data; boundary={boundary}"))
            .send(multipart(&boundary, &files));
        if let Err(e) = self.finish("certificate upload", resp) {
            let _ = self.send("DELETE", &format!("/api/nginx/certificates/{id}"), None);
            return Err(e);
        }
        Ok(id)
    }
}

fn strings(v: &Value) -> Vec<String> {
    v.as_array().map(|a| a.iter().filter_map(|s| s.as_str().map(String::from)).collect()).unwrap_or_default()
}

fn multipart(boundary: &str, files: &[(&str, &str)]) -> Vec<u8> {
    let mut out = String::new();
    for (name, content) in files {
        out.push_str(&format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=\"{name}\"; filename=\"{name}.pem\"\r\nContent-Type: application/x-pem-file\r\n\r\n{content}\r\n"
        ));
    }
    out.push_str(&format!("--{boundary}--\r\n"));
    out.into_bytes()
}

fn leaf_from_zip(zip: &[u8]) -> Result<CertInfo, String> {
    let certs: Vec<Vec<u8>> = keys::unzip(zip)?
        .into_iter()
        .filter(|(name, _)| !name.to_ascii_lowercase().contains("privkey"))
        .flat_map(|(_, data)| pfx::pem_to_der_chain(&String::from_utf8_lossy(&data)))
        .collect();
    leaf_of(certs)
}

fn leaf_of(certs: Vec<Vec<u8>>) -> Result<CertInfo, String> {
    let is_ca = |der: &[u8]| {
        x509_parser::parse_x509_certificate(der)
            .ok()
            .and_then(|(_, c)| c.basic_constraints().ok().flatten().map(|b| b.value.ca))
            .unwrap_or(false)
    };
    let leaf = certs.iter().find(|d| !is_ca(d)).or(certs.first()).ok_or("no certificate found")?;
    pfx::cert_info(leaf)
}

/// "2027-07-17 23:59:59" or ISO 8601, always UTC.
fn parse_utc(s: &str) -> Option<i64> {
    let n: Vec<i64> = s.get(..19)?.split(['-', ' ', 'T', ':']).map(|p| p.parse().ok()).collect::<Option<_>>()?;
    let [y, m, d, hh, mm, ss] = n[..] else { return None };
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) {
        return None;
    }
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let days = era * 146_097 + yoe * 365 + yoe / 4 - yoe / 100 + doy - 719_468;
    Some(days * 86_400 + hh * 3600 + mm * 60 + ss)
}

/// Where NPM answers HTTPS: the admin URL's host, on 443.
pub fn proxy_address(url: &str) -> String {
    let rest = url.trim().split_once("://").map(|(_, r)| r).unwrap_or(url.trim());
    let host = rest.split(['/', '?']).next().unwrap_or_default();
    if let Some(v6) = host.strip_prefix('[') {
        return v6.split(']').next().unwrap_or_default().to_string();
    }
    host.split(':').next().unwrap_or_default().to_string()
}

pub fn inventory(server: &Server, timeout: Duration) -> Result<Inventory, String> {
    let c = Client::login(server, timeout)?;
    let certs = c.certs()?;
    let bindings = c
        .hosts()?
        .iter()
        .map(|h| {
            let cert = certs.iter().find(|x| x.id == h.cert_id);
            let first = h.names.first().cloned().unwrap_or_else(|| h.binding());
            Binding {
                site: first.clone(),
                binding: h.binding(),
                host: first,
                thumbprint: cert.map(|x| x.info.thumbprint.clone()).unwrap_or_default(),
                store: STORE.into(),
                sni: true,
                names: h.names.clone(),
                managed_by: if cert.is_some_and(|x| x.lets_encrypt) { LETS_ENCRYPT.into() } else { String::new() },
                ..Default::default()
            }
        })
        .collect();
    Ok(Inventory {
        computer: format!("Nginx Proxy Manager{}", c.version()),
        iis: true,
        bindings,
        certs: certs.into_iter().filter(|x| !x.lets_encrypt || x.info.not_after > 0).map(|x| x.info).collect(),
    })
}

fn host_for<'a>(hosts: &'a [Host], binding: &str, label: &str) -> Result<&'a Host, String> {
    hosts.iter().find(|h| h.binding().eq_ignore_ascii_case(binding)).ok_or(format!("{label}: {binding} no longer exists or has no certificate"))
}

fn sni_for(name: &str) -> String {
    name.strip_prefix("*.").map(|rest| format!("www.{rest}")).unwrap_or_else(|| name.to_string())
}

fn probe_hosts(address: &str, hosts: &[&Host], timeout: Duration) -> Vec<Result<CertInfo, String>> {
    let list: Vec<_> = hosts.iter().map(|h| (address.to_string(), 443, sni_for(h.names.first().map(String::as_str).unwrap_or_default()))).collect();
    targets::probe(&list, timeout)
}

fn verify(address: &str, hosts: &[(&Host, String)], timeout: Duration) -> (Vec<VerifyResult>, Vec<String>) {
    let mut results: Vec<VerifyResult> = Vec::new();
    for attempt in 0..4 {
        std::thread::sleep(Duration::from_secs(if attempt == 0 { 1 } else { 3 }));
        let only: Vec<&Host> = hosts.iter().map(|(h, _)| *h).collect();
        results = probe_hosts(address, &only, timeout)
            .into_iter()
            .zip(hosts)
            .map(|(r, (h, want))| {
                let (served, error) = match r {
                    Ok(c) => (c.thumbprint, String::new()),
                    Err(e) => (String::new(), e),
                };
                VerifyResult { site: h.names.first().cloned().unwrap_or_default(), binding: h.binding(), ok: served.eq_ignore_ascii_case(want), served, error }
            })
            .collect();
        if results.iter().all(|r| r.ok) {
            break;
        }
    }
    let failed = results
        .iter()
        .filter(|r| !r.ok)
        .map(|r| if r.error.is_empty() { format!("{} serves {}", r.site, r.served) } else { format!("{}: {}", r.site, r.error) })
        .collect();
    (results, failed)
}

pub fn deploy(server: &Server, cert: &SourceCert, changes: &[PlannedChange], opt: &DeployOptions) -> Result<DeployResult, String> {
    let c = Client::login(server, opt.timeout)?;
    let certs = c.certs()?;
    let all = c.hosts()?;
    let hosts: Vec<&Host> = changes.iter().map(|ch| host_for(&all, &ch.binding, &c.label)).collect::<Result<_, _>>()?;
    let mut r = DeployResult::default();

    // A host is only judged on its live certificate if this machine could see the old one there first.
    let address = proxy_address(&server.host);
    let mut checked: Vec<(&Host, String)> = Vec::new();
    if opt.verify {
        for ((h, before), ch) in hosts.iter().zip(probe_hosts(&address, &hosts, opt.timeout)).zip(changes) {
            match before {
                Ok(b) if b.thumbprint.eq_ignore_ascii_case(&ch.old_thumbprint) || ch.old_thumbprint.starts_with(UNKNOWN) => {
                    checked.push((h, cert.info.thumbprint.clone()));
                }
                _ => r.warnings.push(format!("{} was not checked live: it can't be seen on {address}:443", ch.site)),
            }
        }
    }

    let existing = certs.iter().find(|x| x.info.thumbprint.eq_ignore_ascii_case(&cert.info.thumbprint));
    let cert_id = match existing {
        Some(x) => x.id,
        None => {
            r.imported = true;
            c.upload(cert)?
        }
    };
    let moves: Vec<(&Host, u64)> = hosts.iter().map(|h| (*h, cert_id)).collect();
    if let Err(e) = c.assign_all(&moves) {
        if r.imported {
            let _ = c.send("DELETE", &format!("/api/nginx/certificates/{cert_id}"), None);
        }
        return Err(e);
    }
    r.updated = changes.iter().map(|ch| UpdatedBinding { site: ch.site.clone(), binding: ch.binding.clone(), old: ch.old_thumbprint.clone() }).collect();

    let mut failed = Vec::new();
    match c.hosts() {
        Ok(after) => {
            for h in hosts.iter().filter(|h| h.online) {
                if let Some(a) = after.iter().find(|a| a.kind == h.kind && a.id == h.id && !a.online) {
                    failed.push(format!("nginx rejected {}: {}", h.binding(), a.nginx_error.trim()));
                }
            }
        }
        Err(e) => r.warnings.push(format!("could not re-read the hosts: {e}")),
    }
    if !checked.is_empty() {
        let (results, bad) = verify(&address, &checked, opt.timeout);
        r.verify = results;
        failed.extend(bad);
    }
    if !failed.is_empty() {
        r.verify_error = failed.join("; ");
        if opt.auto_rollback {
            match c.restore(hosts.iter().copied()) {
                Ok(()) => r.rolled_back = true,
                Err(e) => r.warnings.push(format!("automatic rollback failed: {e}")),
            }
        }
    }
    Ok(r)
}

pub fn rollback(server: &Server, set: &ChangeSet, opt: &DeployOptions) -> Result<RollbackResult, String> {
    let c = Client::login(server, opt.timeout)?;
    let certs = c.certs()?;
    let all = c.hosts()?;
    let mut moves: Vec<(&Host, u64)> = Vec::new();
    let mut wanted: Vec<(&Host, String)> = Vec::new();
    for b in set.bindings.iter().filter(|b| !b.old_thumbprint.is_empty()) {
        let host = host_for(&all, &b.binding, &c.label)?;
        let old = certs
            .iter()
            .find(|x| x.info.thumbprint.eq_ignore_ascii_case(&b.old_thumbprint))
            .ok_or(format!("{}: the previous certificate {} is no longer in Nginx Proxy Manager", c.label, b.old_thumbprint))?;
        moves.push((host, old.id));
        wanted.push((host, b.old_thumbprint.clone()));
    }
    let address = proxy_address(&server.host);
    if opt.verify {
        let hosts: Vec<&Host> = wanted.iter().map(|(h, _)| *h).collect();
        let mut visible = probe_hosts(&address, &hosts, opt.timeout).into_iter().map(|p| p.is_ok());
        wanted.retain(|(_, t)| visible.next().unwrap_or(false) && !t.starts_with(UNKNOWN));
    }
    c.assign_all(&moves)?;
    let mut r = RollbackResult::default();
    if opt.verify && !wanted.is_empty() {
        let (results, failed) = verify(&address, &wanted, opt.timeout);
        r.verify = results;
        r.verify_error = failed.join("; ");
    }
    Ok(r)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::history::BindingChange;
    use std::sync::{Arc, Mutex};

    #[derive(Default)]
    struct Mock {
        /// (id, provider, nice name, certificate text)
        certs: Vec<(u64, String, String, String)>,
        /// host id -> (certificate id, names)
        hosts: Vec<(u64, u64, Vec<String>)>,
        uploaded: String,
        fail_put: Option<u64>,
        fail_upload: bool,
        deleted: Vec<u64>,
    }

    fn start(mock: Mock) -> (Server, Arc<Mutex<Mock>>) {
        let http = tiny_http::Server::http("127.0.0.1:0").unwrap();
        let url = format!("http://{}", http.server_addr().to_ip().unwrap());
        let state = Arc::new(Mutex::new(mock));
        let st = state.clone();
        std::thread::spawn(move || {
            for mut req in http.incoming_requests() {
                let mut body = String::new();
                let _ = std::io::Read::read_to_string(req.as_reader(), &mut body);
                let (method, url) = (req.method().to_string(), req.url().to_string());
                let authed = req.headers().iter().any(|h| h.field.equiv("Authorization") && h.value.as_str() == "Bearer tok");
                let (code, reply) = answer(&mut st.lock().unwrap(), &method, &url, &body, authed);
                let _ = req.respond(tiny_http::Response::from_string(reply.to_string()).with_status_code(code));
            }
        });
        let server = Server { name: "proxy".into(), host: url, username: "admin@example.test".into(), password: "pw".into(), ..Default::default() };
        (server, state)
    }

    fn answer(m: &mut Mock, method: &str, url: &str, body: &str, authed: bool) -> (u16, Value) {
        let error = |code: u16, msg: &str| (code, json!({ "error": { "code": code, "message": msg } }));
        if url == "/api/tokens" {
            let v: Value = serde_json::from_str(body).unwrap();
            return if v["secret"] == "pw" { (200, json!({ "token": "tok" })) } else { error(401, "Invalid email or password") };
        }
        if !authed {
            return error(403, "Permission Denied");
        }
        let id = || url.split('/').filter_map(|p| p.parse::<u64>().ok()).next().unwrap_or(0);
        match (method, url) {
            ("GET", "/api/") => (200, json!({ "status": "OK", "version": { "major": 2, "minor": 16, "revision": 0 } })),
            ("GET", "/api/nginx/certificates") => (
                200,
                m.certs
                    .iter()
                    .map(|(id, provider, name, pem)| json!({ "id": id, "provider": provider, "nice_name": name, "domain_names": ["*.example.test"], "expires_on": "2027-01-01 23:59:59", "meta": if pem.is_empty() { json!({}) } else { json!({ "certificate": pem }) } }))
                    .collect(),
            ),
            ("GET", "/api/nginx/proxy-hosts") => (
                200,
                m.hosts.iter().map(|(id, cert, names)| json!({ "id": id, "certificate_id": cert, "domain_names": names, "meta": { "nginx_online": true } })).collect(),
            ),
            ("GET", "/api/nginx/redirection-hosts" | "/api/nginx/dead-hosts") => (200, json!([])),
            ("POST", "/api/nginx/certificates") => {
                let v: Value = serde_json::from_str(body).unwrap();
                m.certs.push((9, "other".into(), v["nice_name"].as_str().unwrap().into(), String::new()));
                (201, json!({ "id": 9 }))
            }
            ("POST", u) if u.ends_with("/upload") => {
                if m.fail_upload {
                    return error(400, "Certificate is not valid");
                }
                let id = id();
                m.uploaded = body.to_string();
                m.certs.iter_mut().find(|c| c.0 == id).unwrap().3 = body.split("\r\n\r\n").nth(1).unwrap().split("\r\n--").next().unwrap().to_string();
                (200, json!({}))
            }
            ("DELETE", _) => {
                let id = id();
                m.certs.retain(|c| c.0 != id);
                m.deleted.push(id);
                (200, json!(true))
            }
            ("PUT", _) => {
                let id = id();
                let cert = serde_json::from_str::<Value>(body).unwrap()["certificate_id"].as_u64().unwrap();
                if m.fail_put == Some(id) && cert == 9 {
                    return error(500, "Internal Error");
                }
                m.hosts.iter_mut().find(|h| h.0 == id).unwrap().1 = cert;
                (200, json!({ "id": id }))
            }
            _ => error(404, "Not Found"),
        }
    }

    fn mock() -> Mock {
        Mock {
            certs: vec![(1, "other".into(), "Old".into(), String::new()), (2, "letsencrypt".into(), "LE".into(), String::new())],
            hosts: vec![
                (15, 1, vec!["shop.example.test".into(), "www.example.test".into()]),
                (16, 1, vec!["api.example.test".into()]),
                (17, 2, vec!["blog.example.test".into()]),
                (18, 0, vec!["plain.example.test".into()]),
            ],
            ..Default::default()
        }
    }

    pub(crate) fn mock_server() -> Server {
        Server { kind: crate::config::ServerKind::Npm, ..start(mock()).0 }
    }

    fn source() -> SourceCert {
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = rcgen::CertificateParams::new(vec!["*.example.test".to_string()]).unwrap().self_signed(&key).unwrap();
        let pfx = pfx::build(&key.serialize_der(), &[cert.der().to_vec()], "x").unwrap();
        SourceCert { origin: "inbox".into(), info: pfx::inspect(&pfx, "x").unwrap(), pfx, password: "x".into() }
    }

    fn opts() -> DeployOptions<'static> {
        DeployOptions {
            store: "",
            exportable: false,
            remove_old: false,
            verify: false,
            auto_rollback: true,
            backups: 1,
            hook: "",
            timeout: Duration::from_secs(20),
        }
    }

    fn plan_for(server: &Server, src: &SourceCert) -> Vec<PlannedChange> {
        let inv = inventory(server, Duration::from_secs(20)).unwrap();
        crate::iis::plan(&inv, std::slice::from_ref(src), 1_798_600_000).into_iter().flat_map(|(_, c)| c).collect()
    }

    #[test]
    fn inventory_maps_hosts_and_marks_lets_encrypt() {
        let (server, _) = start(mock());
        let inv = inventory(&server, Duration::from_secs(20)).unwrap();
        assert_eq!(inv.computer, "Nginx Proxy Manager 2.16.0");
        assert_eq!(inv.bindings.len(), 3);
        assert_eq!(inv.bindings[0].binding, "proxy host #15");
        assert_eq!(inv.bindings[0].names, vec!["shop.example.test", "www.example.test"]);
        assert_eq!(inv.bindings[0].thumbprint, "NPM-CERT-1");
        assert!(inv.bindings[0].managed_by.is_empty());
        assert_eq!(inv.bindings[2].managed_by, LETS_ENCRYPT);
        assert_eq!(inv.cert("NPM-CERT-1").unwrap().not_after, 1_798_847_999);
    }

    #[test]
    fn deploys_covered_hosts_then_rolls_back() {
        let (server, state) = start(mock());
        let src = source();
        let changes = plan_for(&server, &src);
        assert_eq!(changes.iter().map(|c| c.binding.as_str()).collect::<Vec<_>>(), vec!["proxy host #15", "proxy host #16"]);
        let r = deploy(&server, &src, &changes, &opts()).unwrap();
        assert!(r.imported && !r.rolled_back && r.verify_error.is_empty());
        {
            let m = state.lock().unwrap();
            assert_eq!(m.hosts.iter().map(|h| h.1).collect::<Vec<_>>(), vec![9, 9, 2, 0]);
            let body = &m.uploaded;
            assert!(body.contains("name=\"certificate\"") && body.contains("name=\"certificate_key\"") && body.contains("BEGIN PRIVATE KEY"));
        }
        let inv = inventory(&server, Duration::from_secs(20)).unwrap();
        assert_eq!(inv.bindings[0].thumbprint, src.info.thumbprint);
        assert!(plan_for(&server, &src).is_empty());
        let set = ChangeSet {
            bindings: r.updated.iter().map(|u| BindingChange { site: u.site.clone(), binding: u.binding.clone(), old_thumbprint: u.old.clone() }).collect(),
            ..Default::default()
        };
        rollback(&server, &set, &opts()).unwrap();
        assert_eq!(state.lock().unwrap().hosts.iter().map(|h| h.1).collect::<Vec<_>>(), vec![1, 1, 2, 0]);
        let again = deploy(&server, &src, &plan_for(&server, &src), &opts()).unwrap();
        assert!(!again.imported, "the uploaded certificate should be reused");
    }

    #[test]
    fn a_failed_host_update_leaves_nothing_changed() {
        let (server, state) = start(Mock { fail_put: Some(16), ..mock() });
        let src = source();
        let changes = plan_for(&server, &src);
        let e = deploy(&server, &src, &changes, &opts()).unwrap_err();
        assert!(e.contains("Internal Error") && e.contains("no hosts were changed"), "{e}");
        let m = state.lock().unwrap();
        assert_eq!(m.hosts.iter().map(|h| h.1).collect::<Vec<_>>(), vec![1, 1, 2, 0]);
        assert_eq!(m.deleted, vec![9]);
    }

    #[test]
    fn a_rejected_upload_is_cleaned_up() {
        let (server, state) = start(Mock { fail_upload: true, ..mock() });
        let src = source();
        let changes = plan_for(&server, &src);
        let e = deploy(&server, &src, &changes, &opts()).unwrap_err();
        assert!(e.contains("Certificate is not valid"), "{e}");
        let m = state.lock().unwrap();
        assert_eq!(m.deleted, vec![9]);
        assert_eq!(m.hosts[0].1, 1);
    }

    #[test]
    fn wrong_password_is_reported() {
        let (mut server, _) = start(mock());
        server.password = "nope".into();
        let e = inventory(&server, Duration::from_secs(20)).unwrap_err();
        assert!(e.contains("Invalid email or password"), "{e}");
    }

    #[test]
    fn small_parsers() {
        assert_eq!(parse_utc("2026-12-29 00:00:00"), Some(1_798_502_400));
        assert_eq!(parse_utc("2026-12-29T00:00:00.000Z"), Some(1_798_502_400));
        assert_eq!(parse_utc("soon"), None);
        assert_eq!(proxy_address("http://10.0.0.5:81/"), "10.0.0.5");
        assert_eq!(proxy_address("https://npm.example.test"), "npm.example.test");
        assert_eq!(proxy_address("http://[fd00::5]:81"), "fd00::5");
        assert_eq!(sni_for("*.example.test"), "www.example.test");
    }
}
