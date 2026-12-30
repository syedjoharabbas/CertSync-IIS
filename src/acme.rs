use crate::config::{AcmeCert, AcmeSource};
use crate::util::{self, DAY};
use crate::{pfx, secret};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ring::rand::SystemRandom;
use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;
use ureq::tls::{RootCerts, TlsConfig, TlsProvider};

const RETRY_AFTER_FAILURE: i64 = 2 * 3600;

#[derive(Serialize, Deserialize, Default)]
#[serde(default)]
struct AccountFile {
    directory: String,
    key: String,
    kid: String,
}

#[derive(Serialize, Deserialize, Default)]
#[serde(default)]
struct CertMeta {
    domains: Vec<String>,
    password: String,
    not_after: i64,
    last_failure: i64,
    last_error: String,
}

pub struct Issued {
    pub name: String,
    pub pfx_path: PathBuf,
    pub password: String,
}

pub struct Outcome {
    pub ready: Vec<Issued>,
    pub renewed: Vec<String>,
    pub errors: Vec<String>,
}

pub fn safe_name(c: &AcmeCert) -> String {
    let base = if c.name.trim().is_empty() { c.domains.first().cloned().unwrap_or_default() } else { c.name.clone() };
    base.chars().map(|ch| if ch.is_ascii_alphanumeric() || "-_.".contains(ch) { ch } else { '_' }).collect()
}

fn normalized(domains: &[String]) -> Vec<String> {
    let mut d: Vec<String> = domains.iter().map(|s| s.trim().to_ascii_lowercase()).filter(|s| !s.is_empty()).collect();
    d.sort();
    d.dedup();
    d
}

/// Issues or renews every configured ACME certificate that needs it and returns the PFX files ready to deploy.
pub fn ensure(cfg: &AcmeSource, dir: &Path) -> Outcome {
    let mut out = Outcome { ready: Vec::new(), renewed: Vec::new(), errors: Vec::new() };
    let certs_dir = dir.join("certs");
    if let Err(e) = fs::create_dir_all(&certs_dir) {
        out.errors.push(format!("ACME: cannot create {}: {e}", certs_dir.display()));
        return out;
    }
    let now = util::now();
    let mut client: Option<Client> = None;

    for c in &cfg.certs {
        let name = safe_name(c);
        let pfx_path = certs_dir.join(format!("{name}.pfx"));
        let meta_path = certs_dir.join(format!("{name}.json"));
        let mut meta: CertMeta = fs::read(&meta_path).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
        let wanted = normalized(&c.domains);

        let due = !pfx_path.exists() || meta.domains != wanted || meta.not_after - now < cfg.renew_days * DAY;
        if due && now - meta.last_failure < RETRY_AFTER_FAILURE {
            out.errors.push(format!(
                "ACME '{name}': waiting before retry after failure at {}: {}",
                util::iso(meta.last_failure),
                meta.last_error
            ));
        } else if due {
            if !cfg.accept_tos {
                out.errors.push("ACME: accept the CA's terms of service in Settings before certificates can be issued".into());
                break;
            }
            if client.is_none() {
                match Client::open(cfg, dir) {
                    Ok(cl) => client = Some(cl),
                    Err(e) => {
                        out.errors.push(format!("ACME account: {e}"));
                        break;
                    }
                }
            }
            let cl = client.as_mut().unwrap();
            util::log_info(&format!("ACME: requesting certificate '{name}' for {}", wanted.join(", ")));
            match cl.issue(&wanted, &c.webroots) {
                Ok((key, chain)) => {
                    let password = util::random_token(24);
                    let built = pfx::build(&key, &chain, &password).and_then(|bytes| {
                        let info = pfx::cert_info(&chain[0])?;
                        util::write_atomic(&pfx_path, &bytes).map_err(|e| e.to_string())?;
                        Ok(info)
                    });
                    match built.and_then(|info| {
                        meta = CertMeta {
                            domains: wanted.clone(),
                            password: secret::seal(&password)?,
                            not_after: info.not_after,
                            last_failure: 0,
                            last_error: String::new(),
                        };
                        Ok(())
                    }) {
                        Ok(()) => out.renewed.push(name.clone()),
                        Err(e) => out.errors.push(format!("ACME '{name}': {e}")),
                    }
                }
                Err(e) => {
                    meta.last_failure = now;
                    meta.last_error = e.clone();
                    out.errors.push(format!("ACME '{name}': {e}"));
                }
            }
            let _ = util::write_atomic(&meta_path, &serde_json::to_vec_pretty(&meta).unwrap_or_default());
        }

        if pfx_path.exists() && !meta.password.is_empty() {
            match secret::reveal(&meta.password) {
                Ok(password) => out.ready.push(Issued { name, pfx_path, password }),
                Err(e) => out.errors.push(format!("ACME '{name}': {e}")),
            }
        }
    }
    out
}

#[derive(Deserialize)]
struct Directory {
    #[serde(rename = "newNonce")]
    new_nonce: String,
    #[serde(rename = "newAccount")]
    new_account: String,
    #[serde(rename = "newOrder")]
    new_order: String,
}

struct Resp {
    status: u16,
    location: Option<String>,
    body: String,
}

impl Resp {
    fn json(&self) -> Result<Value, String> {
        serde_json::from_str(&self.body).map_err(|e| format!("bad ACME response ({}): {e}", self.status))
    }
    fn ensure_ok(self, what: &str) -> Result<Resp, String> {
        if (200..300).contains(&self.status) {
            Ok(self)
        } else {
            let detail = serde_json::from_str::<Value>(&self.body)
                .ok()
                .and_then(|v| v.get("detail").and_then(Value::as_str).map(String::from))
                .unwrap_or_else(|| self.body.chars().take(300).collect());
            Err(format!("{what} failed (HTTP {}): {detail}", self.status))
        }
    }
}

struct Client {
    agent: ureq::Agent,
    rng: SystemRandom,
    key: EcdsaKeyPair,
    jwk: Value,
    thumbprint: String,
    kid: String,
    nonce: Option<String>,
    dir: Directory,
}

fn b64(data: impl AsRef<[u8]>) -> String {
    URL_SAFE_NO_PAD.encode(data)
}

impl Client {
    fn open(cfg: &AcmeSource, dir: &Path) -> Result<Client, String> {
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .timeout_global(Some(Duration::from_secs(60)))
            .tls_config(TlsConfig::builder().provider(TlsProvider::NativeTls).root_certs(RootCerts::PlatformVerifier).build())
            .build()
            .into();
        let directory: Directory = agent
            .get(&cfg.directory)
            .call()
            .map_err(|e| format!("cannot reach ACME directory {}: {e}", cfg.directory))?
            .body_mut()
            .read_json()
            .map_err(|e| format!("bad ACME directory: {e}"))?;

        let rng = SystemRandom::new();
        let account_path = dir.join("account.json");
        let mut account: AccountFile =
            fs::read(&account_path).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
        if account.directory != cfg.directory || account.key.is_empty() {
            let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).map_err(|_| "key generation failed")?;
            account = AccountFile { directory: cfg.directory.clone(), key: secret::seal(&b64(pkcs8.as_ref()))?, kid: String::new() };
        }
        let pkcs8 = URL_SAFE_NO_PAD.decode(secret::reveal(&account.key)?).map_err(|e| e.to_string())?;
        let key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &pkcs8, &rng).map_err(|_| "invalid account key")?;
        let pubkey = key.public_key().as_ref();
        let (x, y) = (b64(&pubkey[1..33]), b64(&pubkey[33..65]));
        let jwk = json!({ "crv": "P-256", "kty": "EC", "x": x, "y": y });
        let canonical = format!(r#"{{"crv":"P-256","kty":"EC","x":"{x}","y":"{y}"}}"#);
        let thumbprint = b64(ring::digest::digest(&ring::digest::SHA256, canonical.as_bytes()));

        let mut client = Client { agent, rng, key, jwk, thumbprint, kid: account.kid.clone(), nonce: None, dir: directory };
        if client.kid.is_empty() {
            let mut payload = json!({ "termsOfServiceAgreed": true });
            if !cfg.email.trim().is_empty() {
                payload["contact"] = json!([format!("mailto:{}", cfg.email.trim())]);
            }
            let url = client.dir.new_account.clone();
            let r = client.post(&url, Some(&payload))?.ensure_ok("account registration")?;
            client.kid = r.location.ok_or("ACME server returned no account URL")?;
            account.kid = client.kid.clone();
            util::log_info(&format!("ACME: registered account {}", client.kid));
        }
        util::write_atomic(&account_path, &serde_json::to_vec_pretty(&account).unwrap_or_default()).map_err(|e| e.to_string())?;
        Ok(client)
    }

    fn fresh_nonce(&mut self) -> Result<String, String> {
        if let Some(n) = self.nonce.take() {
            return Ok(n);
        }
        let r = self.agent.head(&self.dir.new_nonce).call().map_err(|e| format!("newNonce: {e}"))?;
        r.headers()
            .get("replay-nonce")
            .and_then(|v| v.to_str().ok())
            .map(String::from)
            .ok_or_else(|| "ACME server returned no nonce".to_string())
    }

    fn post(&mut self, url: &str, payload: Option<&Value>) -> Result<Resp, String> {
        for _ in 0..3 {
            let nonce = self.fresh_nonce()?;
            let mut protected = json!({ "alg": "ES256", "nonce": nonce, "url": url });
            if self.kid.is_empty() {
                protected["jwk"] = self.jwk.clone();
            } else {
                protected["kid"] = json!(self.kid);
            }
            let p64 = b64(protected.to_string());
            let body64 = payload.map(|p| b64(p.to_string())).unwrap_or_default();
            let sig = self.key.sign(&self.rng, format!("{p64}.{body64}").as_bytes()).map_err(|_| "signing failed")?;
            let jws = json!({ "protected": p64, "payload": body64, "signature": b64(sig.as_ref()) });

            let mut resp = self
                .agent
                .post(url)
                .header("Content-Type", "application/jose+json")
                .send(jws.to_string())
                .map_err(|e| format!("POST {url}: {e}"))?;
            let header = |name: &str| resp.headers().get(name).and_then(|v| v.to_str().ok()).map(String::from);
            self.nonce = header("replay-nonce");
            let location = header("location");
            let status = resp.status().as_u16();
            let body = resp.body_mut().read_to_string().unwrap_or_default();
            if status == 400 && body.contains("badNonce") {
                continue;
            }
            return Ok(Resp { status, location, body });
        }
        Err("ACME server kept rejecting nonces".into())
    }

    fn poll(&mut self, url: &str, what: &str, done: &[&str]) -> Result<Value, String> {
        for _ in 0..40 {
            let v = self.post(url, None)?.ensure_ok(what)?.json()?;
            let status = v.get("status").and_then(Value::as_str).unwrap_or("");
            if done.contains(&status) {
                return Ok(v);
            }
            if status == "invalid" {
                let detail = v
                    .pointer("/challenges")
                    .and_then(Value::as_array)
                    .and_then(|cs| cs.iter().find_map(|c| c.pointer("/error/detail").and_then(Value::as_str)))
                    .or_else(|| v.pointer("/error/detail").and_then(Value::as_str))
                    .unwrap_or("no detail");
                return Err(format!("{what} is invalid: {detail}"));
            }
            std::thread::sleep(Duration::from_secs(3));
        }
        Err(format!("{what} did not complete in time"))
    }

    /// Returns (PKCS#8 key, DER chain leaf-first).
    fn issue(&mut self, domains: &[String], webroots: &[String]) -> Result<(Vec<u8>, Vec<Vec<u8>>), String> {
        if webroots.is_empty() {
            return Err("no webroot configured for the HTTP-01 challenge".into());
        }
        let ids: Vec<Value> = domains.iter().map(|d| json!({ "type": "dns", "value": d })).collect();
        let url = self.dir.new_order.clone();
        let r = self.post(&url, Some(&json!({ "identifiers": ids })))?.ensure_ok("new order")?;
        let order_url = r.location.clone().ok_or("ACME server returned no order URL")?;
        let order = r.json()?;

        let mut written: Vec<PathBuf> = Vec::new();
        let result = (|| -> Result<(), String> {
            for authz_url in order["authorizations"].as_array().cloned().unwrap_or_default() {
                let authz_url = authz_url.as_str().unwrap_or_default().to_string();
                let authz = self.post(&authz_url, None)?.ensure_ok("authorization")?.json()?;
                if authz["status"] == "valid" {
                    continue;
                }
                let domain = authz.pointer("/identifier/value").and_then(Value::as_str).unwrap_or("?").to_string();
                let ch = authz["challenges"]
                    .as_array()
                    .and_then(|cs| cs.iter().find(|c| c["type"] == "http-01"))
                    .ok_or_else(|| format!("{domain}: CA offered no http-01 challenge"))?
                    .clone();
                let token = ch["token"].as_str().ok_or("challenge without token")?;
                if !token.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') {
                    return Err("unexpected challenge token format".into());
                }
                let key_auth = format!("{token}.{}", self.thumbprint);
                for root in webroots {
                    written.push(write_challenge(Path::new(root), token, &key_auth)?);
                }
                let ch_url = ch["url"].as_str().unwrap_or_default().to_string();
                self.post(&ch_url, Some(&json!({})))?.ensure_ok("challenge response")?;
                self.poll(&authz_url, &format!("authorization for {domain}"), &["valid"])?;
            }
            Ok(())
        })();
        for f in &written {
            let _ = fs::remove_file(f);
        }
        result?;

        let key = rcgen::KeyPair::generate().map_err(|e| e.to_string())?;
        let mut params = rcgen::CertificateParams::new(domains.to_vec()).map_err(|e| e.to_string())?;
        params.distinguished_name = rcgen::DistinguishedName::new();
        params.distinguished_name.push(rcgen::DnType::CommonName, domains[0].clone());
        let csr = params.serialize_request(&key).map_err(|e| e.to_string())?;
        let finalize = order["finalize"].as_str().ok_or("order has no finalize URL")?.to_string();
        self.post(&finalize, Some(&json!({ "csr": b64(csr.der()) })))?.ensure_ok("finalize")?;
        let done = self.poll(&order_url, "order", &["valid"])?;
        let cert_url = done["certificate"].as_str().ok_or("order has no certificate URL")?.to_string();
        let pem = self.post(&cert_url, None)?.ensure_ok("certificate download")?.body;
        let chain = pfx::pem_to_der_chain(&pem);
        if chain.is_empty() {
            return Err("certificate download returned no certificates".into());
        }
        Ok((key.serialize_der(), chain))
    }
}

const CHALLENGE_WEB_CONFIG: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<configuration>
  <system.webServer>
    <staticContent>
      <remove fileExtension="." />
      <mimeMap fileExtension="." mimeType="text/plain" />
    </staticContent>
    <handlers>
      <clear />
      <add name="StaticFile" path="*" verb="*" modules="StaticFileModule" resourceType="Either" requireAccess="Read" />
    </handlers>
  </system.webServer>
</configuration>
"#;

fn write_challenge(webroot: &Path, token: &str, key_auth: &str) -> Result<PathBuf, String> {
    let dir = webroot.join(".well-known").join("acme-challenge");
    fs::create_dir_all(&dir).map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
    let cfg = dir.join("web.config");
    if !cfg.exists() {
        let _ = fs::write(&cfg, CHALLENGE_WEB_CONFIG);
    }
    let file = dir.join(token);
    fs::write(&file, key_auth).map_err(|e| format!("cannot write {}: {e}", file.display()))?;
    Ok(file)
}
