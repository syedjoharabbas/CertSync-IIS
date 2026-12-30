use crate::keys::{self, KeyType, Subject};
use crate::{secret, util};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct CsrRequest {
    pub id: String,
    pub created: i64,
    pub common_name: String,
    pub sans: Vec<String>,
    pub organization: String,
    pub org_unit: String,
    pub locality: String,
    pub state: String,
    pub country: String,
    pub key_type: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub key: String,
    pub csr_pem: String,
    pub completed_ts: i64,
    pub thumbprint: String,
}

#[derive(Debug, Deserialize, Default)]
#[serde(default)]
pub struct NewRequest {
    pub common_name: String,
    pub sans: Vec<String>,
    pub organization: String,
    pub org_unit: String,
    pub locality: String,
    pub state: String,
    pub country: String,
    pub key_type: String,
}

fn dir(data_dir: &Path) -> PathBuf {
    data_dir.join("requests")
}

fn path_of(data_dir: &Path, id: &str) -> Result<PathBuf, String> {
    if id.is_empty() || !id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
        return Err("invalid request id".into());
    }
    Ok(dir(data_dir).join(format!("{id}.json")))
}

fn save(data_dir: &Path, r: &CsrRequest) -> Result<(), String> {
    let data = serde_json::to_vec_pretty(r).map_err(|e| e.to_string())?;
    util::write_atomic(&path_of(data_dir, &r.id)?, &data).map_err(|e| e.to_string())
}

/// All requests, newest first, including their sealed keys.
pub fn load_all(data_dir: &Path) -> Vec<CsrRequest> {
    let mut out: Vec<CsrRequest> = std::fs::read_dir(dir(data_dir))
        .map(|rd| {
            rd.flatten()
                .filter(|e| e.path().extension().is_some_and(|x| x == "json"))
                .filter_map(|e| std::fs::read(e.path()).ok())
                .filter_map(|b| serde_json::from_slice(&b).ok())
                .collect()
        })
        .unwrap_or_default();
    out.sort_by_key(|r| std::cmp::Reverse(r.created));
    out
}

/// Requests as shown in the UI: without the private key.
pub fn list(data_dir: &Path) -> Vec<CsrRequest> {
    load_all(data_dir).into_iter().map(|mut r| {
        r.key.clear();
        r
    }).collect()
}

pub fn create(data_dir: &Path, n: NewRequest) -> Result<CsrRequest, String> {
    let cn = n.common_name.trim().to_ascii_lowercase();
    if cn.is_empty() || cn.contains(' ') {
        return Err("common name must be a host name, e.g. shop.example.com".into());
    }
    let mut sans: Vec<String> = Vec::new();
    for s in std::iter::once(cn.clone()).chain(n.sans.iter().map(|s| s.trim().to_ascii_lowercase())) {
        if !s.is_empty() && !sans.contains(&s) {
            sans.push(s);
        }
    }
    let country = n.country.trim().to_ascii_uppercase();
    if !country.is_empty() && country.len() != 2 {
        return Err("country must be a two-letter code, e.g. OM".into());
    }
    let key_type = if n.key_type.is_empty() { "rsa2048".to_string() } else { n.key_type.clone() };
    let kind = KeyType::parse(&key_type)?;
    let pkcs8 = keys::generate_key(kind)?;
    let csr_pem = keys::build_csr(
        &pkcs8,
        kind,
        &Subject {
            common_name: &cn,
            sans: &sans,
            organization: &n.organization,
            org_unit: &n.org_unit,
            locality: &n.locality,
            state: &n.state,
            country: &country,
        },
    )?;
    let now = util::now();
    let req = CsrRequest {
        id: format!("{}-{}", util::date(now).replace('-', ""), util::random_token(6).replace('_', "x").replace('-', "y")),
        created: now,
        common_name: cn,
        sans,
        organization: n.organization.trim().into(),
        org_unit: n.org_unit.trim().into(),
        locality: n.locality.trim().into(),
        state: n.state.trim().into(),
        country,
        key_type,
        key: secret::seal(&STANDARD.encode(&pkcs8))?,
        csr_pem,
        completed_ts: 0,
        thumbprint: String::new(),
    };
    save(data_dir, &req)?;
    util::log_info(&format!("created CSR {} for {}", req.id, req.sans.join(", ")));
    Ok(req)
}

pub fn delete(data_dir: &Path, id: &str) -> Result<(), String> {
    std::fs::remove_file(path_of(data_dir, id)?).map_err(|e| format!("delete request: {e}"))
}

/// (request id, PKCS#8 key) for every request whose key can be unsealed.
pub fn keys(data_dir: &Path) -> Vec<(String, Vec<u8>)> {
    load_all(data_dir)
        .into_iter()
        .filter_map(|r| {
            let b64 = secret::reveal(&r.key).ok()?;
            Some((r.id, STANDARD.decode(b64).ok()?))
        })
        .collect()
}

pub fn mark_completed(data_dir: &Path, id: &str, thumbprint: &str) {
    let Ok(path) = path_of(data_dir, id) else { return };
    let Some(mut r) = std::fs::read(&path).ok().and_then(|b| serde_json::from_slice::<CsrRequest>(&b).ok()) else { return };
    if r.thumbprint != thumbprint {
        r.thumbprint = thumbprint.to_string();
        r.completed_ts = util::now();
        let _ = save(data_dir, &r);
        util::log_info(&format!("CSR {id} completed with certificate {thumbprint}"));
    }
}
