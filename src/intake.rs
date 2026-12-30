use crate::iis::{CertInfo, SourceCert};
use crate::keys::{self, CertMeta};
use crate::{pfx, requests, secret, util};
use serde::Serialize;
use std::collections::HashSet;
use std::path::{Path, PathBuf};

const MAX_FILE: u64 = 10 * 1024 * 1024;

#[derive(Clone, Debug, Serialize)]
pub struct Item {
    pub file: String,
    pub status: &'static str,
    pub names: Vec<String>,
    pub not_after: i64,
    pub thumbprint: String,
    pub message: String,
}

#[derive(Default)]
pub struct Intake {
    pub certs: Vec<SourceCert>,
    pub items: Vec<Item>,
}

struct RawFile {
    label: String,
    ext: String,
    bytes: Vec<u8>,
    passwords: Vec<String>,
}

struct Cert {
    der: Vec<u8>,
    meta: CertMeta,
    info: CertInfo,
    origin: String,
}

struct Key {
    pkcs8: Vec<u8>,
    public_key: Vec<u8>,
    origin: String,
    request_id: Option<String>,
    used: bool,
}

fn item(file: &str, status: &'static str, info: Option<&CertInfo>, message: impl Into<String>) -> Item {
    Item {
        file: file.to_string(),
        status,
        names: info.map(|i| i.dns_names.clone()).unwrap_or_default(),
        not_after: info.map(|i| i.not_after).unwrap_or(0),
        thumbprint: info.map(|i| i.thumbprint.clone()).unwrap_or_default(),
        message: message.into(),
    }
}

fn skipped(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    n.ends_with(".password") || n == "password.txt" || n.ends_with(".csr") || n.ends_with(".json") || n.ends_with(".md") || n.starts_with('.')
}

fn read_secret_file(path: &Path) -> Option<String> {
    let text = std::fs::read_to_string(path).ok()?;
    let line = text.lines().map(str::trim).find(|l| !l.is_empty())?;
    secret::reveal(line).ok()
}

fn passwords_for(path: &Path, folder_password: &str) -> Vec<String> {
    let mut pws = Vec::new();
    let sidecar = PathBuf::from(format!("{}.password", path.display()));
    pws.extend(read_secret_file(&sidecar));
    if let Some(dir) = path.parent() {
        pws.extend(read_secret_file(&dir.join("password.txt")));
    }
    pws.push(folder_password.to_string());
    pws.push(String::new());
    let mut seen = HashSet::new();
    pws.retain(|p| seen.insert(p.clone()));
    pws
}

fn gather(dir: &Path, label_prefix: &str, folder_password: &str, depth: u8, out: &mut Vec<RawFile>, items: &mut Vec<Item>) {
    let entries = match std::fs::read_dir(dir) {
        Ok(e) => e,
        Err(e) => {
            items.push(item(&dir.display().to_string(), "error", None, format!("cannot read folder: {e}")));
            return;
        }
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        let label = format!("{label_prefix}{name}");
        if path.is_dir() {
            if depth < 3 && !name.starts_with('.') {
                gather(&path, &format!("{label}\\"), folder_password, depth + 1, out, items);
            }
            continue;
        }
        if skipped(&name) {
            continue;
        }
        if entry.metadata().map(|m| m.len() > MAX_FILE).unwrap_or(true) {
            items.push(item(&label, "error", None, "file is too large to be a certificate"));
            continue;
        }
        let Ok(bytes) = std::fs::read(&path) else {
            items.push(item(&label, "error", None, "cannot read file"));
            continue;
        };
        let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("").to_ascii_lowercase();
        let passwords = passwords_for(&path, folder_password);
        if ext == "zip" {
            match keys::unzip(&bytes) {
                Ok(files) => {
                    for (inner, data) in files {
                        let inner_name = inner.rsplit('/').next().unwrap_or(&inner).to_string();
                        if skipped(&inner_name) {
                            continue;
                        }
                        let inner_ext = inner_name.rsplit_once('.').map(|(_, e)| e.to_ascii_lowercase()).unwrap_or_default();
                        out.push(RawFile { label: format!("{label}\\{inner}"), ext: inner_ext, bytes: data, passwords: passwords.clone() });
                    }
                }
                Err(e) => items.push(item(&label, "error", None, e)),
            }
            continue;
        }
        out.push(RawFile { label, ext, bytes, passwords });
    }
}

enum Piece {
    Pfx(Box<SourceCert>),
    Cert(Vec<u8>),
    Key(Vec<u8>),
}

fn parse(f: &RawFile) -> Result<Vec<Piece>, String> {
    if f.ext == "pfx" || f.ext == "p12" {
        let mut last = String::new();
        for pw in &f.passwords {
            match pfx::inspect(&f.bytes, pw) {
                Ok(info) => {
                    return Ok(vec![Piece::Pfx(Box::new(SourceCert { origin: f.label.clone(), info, pfx: f.bytes.clone(), password: pw.clone() }))]);
                }
                Err(e) => last = e,
            }
        }
        if last.contains("password") || last.contains("MAC") {
            return Err("cannot open PFX: wrong password. Put it in a '<file>.password' or 'password.txt' file next to it, or set the folder password in Settings".into());
        }
        return Err(last);
    }
    let mut pieces = Vec::new();
    if f.bytes.windows(10).any(|w| w == b"-----BEGIN") {
        let text = String::from_utf8_lossy(&f.bytes);
        let mut errors = Vec::new();
        for b in keys::pem_blocks(&text) {
            match b.label.as_str() {
                "CERTIFICATE" | "X509 CERTIFICATE" | "TRUSTED CERTIFICATE" => pieces.push(Piece::Cert(b.der)),
                "PKCS7" | "CMS" => pieces.extend(keys::pkcs7_certs(&b.der).unwrap_or_default().into_iter().map(Piece::Cert)),
                "CERTIFICATE REQUEST" | "NEW CERTIFICATE REQUEST" => {}
                l if l.ends_with("PRIVATE KEY") => match keys::private_key_from_block(l, &b.der, b.legacy_encrypted, &f.passwords) {
                    Ok(k) => pieces.push(Piece::Key(k)),
                    Err(e) => errors.push(e),
                },
                _ => {}
            }
        }
        if pieces.is_empty() && !errors.is_empty() {
            return Err(errors.join("; "));
        }
        return Ok(pieces);
    }
    match f.ext.as_str() {
        "key" => Ok(vec![Piece::Key(keys::private_key_from_der(&f.bytes, &f.passwords)?)]),
        "p7b" | "p7c" | "p7" => Ok(keys::pkcs7_certs(&f.bytes).ok_or("not a PKCS#7 certificate bundle")?.into_iter().map(Piece::Cert).collect()),
        _ => {
            if keys::cert_meta(&f.bytes).is_ok() {
                Ok(vec![Piece::Cert(f.bytes.clone())])
            } else if let Some(list) = keys::pkcs7_certs(&f.bytes) {
                Ok(list.into_iter().map(Piece::Cert).collect())
            } else {
                Ok(Vec::new())
            }
        }
    }
}

fn build_chain(leaf: &Cert, pool: &[Cert]) -> Vec<Vec<u8>> {
    let mut chain = vec![leaf.der.clone()];
    let (mut subject, mut issuer) = (leaf.meta.subject_raw.clone(), leaf.meta.issuer_raw.clone());
    for _ in 0..5 {
        if subject == issuer {
            break;
        }
        let Some(next) = pool.iter().find(|c| c.meta.subject_raw == issuer && !chain.contains(&c.der)) else { break };
        if next.meta.subject_raw == next.meta.issuer_raw {
            break;
        }
        chain.push(next.der.clone());
        subject = next.meta.subject_raw.clone();
        issuer = next.meta.issuer_raw.clone();
    }
    chain
}

/// Reads every supported file in `dirs`, pairs certificates with private keys (from the files or from CSRs
/// created in CertSync) and returns them as deployable PFX sources.
pub fn scan(dirs: &[PathBuf], folder_password: &str, data_dir: &Path) -> Intake {
    let mut items = Vec::new();
    let mut raw = Vec::new();
    for d in dirs {
        if d.exists() {
            let prefix = if d.ends_with("inbox") { "inbox\\".to_string() } else { format!("{}\\", d.display()) };
            gather(d, &prefix, folder_password, 0, &mut raw, &mut items);
        }
    }

    let now = util::now();
    let mut out = Intake::default();
    let mut certs: Vec<Cert> = Vec::new();
    let mut keys_pool: Vec<Key> = Vec::new();
    for f in &raw {
        match parse(f) {
            Err(e) => items.push(item(&f.label, "error", None, e)),
            Ok(pieces) if pieces.is_empty() => items.push(item(&f.label, "ignored", None, "not a certificate, key or PFX")),
            Ok(pieces) => {
                for p in pieces {
                    match p {
                        Piece::Pfx(sc) => {
                            if out.certs.iter().any(|c| c.info.thumbprint == sc.info.thumbprint) {
                                items.push(item(&f.label, "duplicate", Some(&sc.info), "same certificate as another file"));
                                continue;
                            }
                            let (status, msg) = if sc.info.not_after <= now { ("expired", "certificate has expired") } else { ("ready", "PFX with private key") };
                            items.push(item(&f.label, status, Some(&sc.info), msg));
                            out.certs.push(*sc);
                        }
                        Piece::Cert(der) => match (keys::cert_meta(&der), pfx::cert_info(&der)) {
                            (Ok(meta), Ok(info)) => {
                                if !certs.iter().any(|c| c.info.thumbprint == info.thumbprint) {
                                    certs.push(Cert { der, meta, info, origin: f.label.clone() });
                                }
                            }
                            (Err(e), _) | (_, Err(e)) => items.push(item(&f.label, "error", None, e)),
                        },
                        Piece::Key(pkcs8) => match keys::public_key_of(&pkcs8) {
                            Ok(pk) => keys_pool.push(Key { pkcs8, public_key: pk, origin: f.label.clone(), request_id: None, used: false }),
                            Err(e) => items.push(item(&f.label, "error", None, e)),
                        },
                    }
                }
            }
        }
    }
    for (id, pkcs8) in requests::keys(data_dir) {
        if let Ok(pk) = keys::public_key_of(&pkcs8) {
            keys_pool.push(Key { pkcs8, public_key: pk, origin: format!("CSR {id}"), request_id: Some(id), used: false });
        }
    }

    for c in &certs {
        if out.certs.iter().any(|s| s.info.thumbprint == c.info.thumbprint) {
            items.push(item(&c.origin, "duplicate", Some(&c.info), "same certificate is also present as a PFX"));
            continue;
        }
        if let Some(k) = keys_pool.iter_mut().find(|k| k.public_key == c.meta.public_key) {
            k.used = true;
            let chain = build_chain(c, &certs);
            let password = util::random_token(18);
            match pfx::build(&k.pkcs8, &chain, &password) {
                Ok(bytes) => {
                    let mut info = c.info.clone();
                    info.has_private_key = true;
                    if let Some(id) = &k.request_id {
                        requests::mark_completed(data_dir, id, &info.thumbprint);
                    }
                    let status = if info.not_after <= now { "expired" } else { "ready" };
                    let intermediates = chain.len() - 1;
                    items.push(item(
                        &c.origin,
                        status,
                        Some(&info),
                        format!("paired with key from {}; {intermediates} intermediate certificate(s)", k.origin),
                    ));
                    out.certs.push(SourceCert { origin: c.origin.clone(), info, pfx: bytes, password });
                }
                Err(e) => items.push(item(&c.origin, "error", Some(&c.info), e)),
            }
        } else if c.meta.is_ca || certs.iter().any(|o| o.meta.issuer_raw == c.meta.subject_raw && o.info.thumbprint != c.info.thumbprint) {
            items.push(item(&c.origin, "chain", Some(&c.info), "intermediate/root certificate, used to complete the chain"));
        } else {
            items.push(item(
                &c.origin,
                "needs-key",
                Some(&c.info),
                "no private key found for this certificate. Ask for the .pfx (with its password) or the .key file that was created with the CSR",
            ));
        }
    }
    for k in keys_pool.iter().filter(|k| !k.used && k.request_id.is_none()) {
        items.push(item(&k.origin, "key-only", None, "private key without a matching certificate"));
    }
    items.sort_by(|a, b| a.file.cmp(&b.file));
    out.items = items;
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::KeyType;

    fn ca_and_leaf(names: &[&str]) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
        let ca_key = rcgen::KeyPair::generate().unwrap();
        let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        ca_params.distinguished_name.push(rcgen::DnType::CommonName, "Test Intermediate CA");
        let ca = ca_params.self_signed(&ca_key).unwrap();
        let issuer = rcgen::Issuer::new(ca_params, ca_key);
        let leaf_pkcs8 = keys::generate_key(KeyType::Rsa(2048)).unwrap();
        let leaf_key = rcgen::KeyPair::from_pkcs8_der_and_sign_algo(&leaf_pkcs8.clone().into(), &rcgen::PKCS_RSA_SHA256).unwrap();
        let leaf = rcgen::CertificateParams::new(names.iter().map(|s| s.to_string()).collect::<Vec<_>>())
            .unwrap()
            .signed_by(&leaf_key, &issuer)
            .unwrap();
        (leaf.der().to_vec(), ca.der().to_vec(), leaf_pkcs8)
    }

    fn pem(label: &str, der: &[u8]) -> String {
        use base64::Engine;
        let b64 = base64::engine::general_purpose::STANDARD.encode(der);
        let lines: Vec<&str> = b64.as_bytes().chunks(64).map(|c| std::str::from_utf8(c).unwrap()).collect();
        format!("-----BEGIN {label}-----\n{}\n-----END {label}-----\n", lines.join("\n"))
    }

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("certsync-intake-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn pairs_crt_key_and_chain_from_separate_files() {
        let dir = tmp("pair");
        let (leaf, ca, key) = ca_and_leaf(&["shop.example.com"]);
        std::fs::write(dir.join("shop_example_com.crt"), pem("CERTIFICATE", &leaf)).unwrap();
        std::fs::write(dir.join("DigiCertCA.crt"), &ca).unwrap();
        std::fs::write(dir.join("shop.key"), pem("PRIVATE KEY", &key)).unwrap();
        std::fs::write(dir.join("other.crt"), pem("CERTIFICATE", &ca_and_leaf(&["nokey.example.com"]).0)).unwrap();

        let r = scan(std::slice::from_ref(&dir), "", &dir);
        assert_eq!(r.certs.len(), 1);
        let src = &r.certs[0];
        assert_eq!(src.info.dns_names, vec!["shop.example.com"]);
        let back = pfx::inspect(&src.pfx, &src.password).unwrap();
        assert_eq!(back.thumbprint, src.info.thumbprint);
        let status = |f: &str| r.items.iter().find(|i| i.file.ends_with(f)).map(|i| i.status).unwrap();
        assert_eq!(status("shop_example_com.crt"), "ready");
        assert_eq!(status("DigiCertCA.crt"), "chain");
        assert_eq!(status("other.crt"), "needs-key");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn pairs_certificate_with_csr_key() {
        let dir = tmp("csr");
        let req = requests::create(
            &dir,
            requests::NewRequest { common_name: "portal.example.com".into(), key_type: "ecdsa-p256".into(), ..Default::default() },
        )
        .unwrap();
        let pkcs8 = requests::keys(&dir).remove(0).1;
        let kp = rcgen::KeyPair::try_from(pkcs8.as_slice()).unwrap();
        let cert = rcgen::CertificateParams::new(vec!["portal.example.com".to_string()]).unwrap().self_signed(&kp).unwrap();
        let inbox = dir.join("inbox");
        std::fs::create_dir_all(&inbox).unwrap();
        std::fs::write(inbox.join("portal.cer"), cert.der()).unwrap();

        let r = scan(&[inbox], "", &dir);
        assert_eq!(r.certs.len(), 1, "{:?}", r.items);
        assert!(r.items[0].message.contains(&req.id));
        assert!(!requests::list(&dir)[0].thumbprint.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
