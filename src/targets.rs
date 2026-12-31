use crate::config::{Config, Paths, Server, ServerKind};
use crate::history::ChangeSet;
use crate::iis::{self, CertInfo, DeployOptions, DeployResult, Inventory, PlannedChange, RollbackResult, SourceCert};
use crate::ps::{self, Target};
use crate::{npm, ssh};
use serde::Deserialize;
use serde_json::json;
use std::time::Duration;

pub fn inventory(server: &Server, cfg: &Config, paths: &Paths) -> Result<Inventory, String> {
    let timeout = Duration::from_secs(cfg.general.timeout_seconds);
    match server.kind {
        ServerKind::Iis => iis::inventory(&Target::from_server(server, cfg), &cfg.general.store, timeout),
        ServerKind::Npm => npm::inventory(server, timeout),
        ServerKind::Ssh => ssh::inventory(server, paths, timeout),
    }
}

/// The inventory store whose keyed certificates can be reused on this server without copying a file.
pub fn installed_store<'a>(server: &Server, cfg: &'a Config) -> Option<&'a str> {
    match server.kind {
        ServerKind::Iis => Some(&cfg.general.store),
        ServerKind::Npm => Some(npm::STORE),
        ServerKind::Ssh => None,
    }
}

pub fn deploy(server: &Server, cfg: &Config, paths: &Paths, cert: &SourceCert, changes: &[PlannedChange], opt: &DeployOptions) -> Result<DeployResult, String> {
    match server.kind {
        ServerKind::Iis => iis::deploy(&Target::from_server(server, cfg), cert, changes, opt),
        ServerKind::Npm => npm::deploy(server, cert, changes, opt),
        ServerKind::Ssh => ssh::deploy(server, paths, cert, changes, opt),
    }
}

pub fn rollback(server: &Server, cfg: &Config, paths: &Paths, set: &ChangeSet, opt: &DeployOptions) -> Result<RollbackResult, String> {
    match server.kind {
        ServerKind::Iis => {
            let changes: Vec<(String, String, String)> = set
                .bindings
                .iter()
                .filter(|b| !b.old_thumbprint.is_empty())
                .map(|b| (b.site.clone(), b.binding.clone(), b.old_thumbprint.clone()))
                .collect();
            iis::rollback(&Target::from_server(server, cfg), &changes, opt)
        }
        ServerKind::Npm => npm::rollback(server, set, opt),
        ServerKind::Ssh => ssh::rollback(server, paths, set, opt),
    }
}

#[derive(Deserialize)]
struct ProbeResult {
    ok: bool,
    #[serde(default)]
    error: String,
    cert: Option<CertInfo>,
}

/// Fetches the certificate served at each (host, port, sni) from this machine.
pub fn probe(targets: &[(String, u16, String)], timeout: Duration) -> Vec<Result<CertInfo, String>> {
    if targets.is_empty() {
        return Vec::new();
    }
    let list: Vec<_> = targets.iter().map(|(h, p, s)| json!({ "host": h, "port": p, "sni": s })).collect();
    let res = ps::run(&Target::local(), ps::PROBE, json!({ "targets": list, "timeout_ms": 10_000 }), timeout)
        .and_then(|v| serde_json::from_value::<Vec<ProbeResult>>(v["results"].clone()).map_err(|e| e.to_string()));
    match res {
        Ok(list) if list.len() == targets.len() => list
            .into_iter()
            .map(|r| match (r.ok, r.cert) {
                (true, Some(c)) => Ok(c),
                _ => Err(if r.error.is_empty() { "no certificate returned".into() } else { r.error }),
            })
            .collect(),
        Ok(_) => targets.iter().map(|_| Err("probe returned an incomplete result".to_string())).collect(),
        Err(e) => targets.iter().map(|_| Err(e.clone())).collect(),
    }
}
