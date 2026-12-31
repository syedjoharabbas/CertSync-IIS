use crate::config::{Config, Paths, SourceKind};
use crate::iis::SourceCert;
use crate::ps::{self, Target};
use crate::{acme, intake, pfx, secret, util};
use base64::Engine;
use serde::Deserialize;
use serde_json::json;
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::time::Duration;

#[derive(Default)]
pub struct Collected {
    pub certs: Vec<SourceCert>,
    pub errors: Vec<String>,
    pub notes: Vec<String>,
}

/// Folders read by the intake: the configured drop folder (folder source only) and the UI upload inbox.
pub fn intake_dirs(cfg: &Config, paths: &Paths) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if cfg.source.kind == SourceKind::Folder && !cfg.source.folder.path.trim().is_empty() {
        dirs.push(PathBuf::from(cfg.source.folder.path.trim()));
    }
    dirs.push(paths.inbox());
    dirs
}

pub fn run_intake(cfg: &Config, paths: &Paths) -> intake::Intake {
    let password = secret::reveal_or_empty(&cfg.source.folder.password);
    intake::scan(&intake_dirs(cfg, paths), &password, &paths.dir)
}

pub fn collect(cfg: &Config, paths: &Paths) -> Collected {
    let mut out = Collected::default();
    if cfg.source.kind == SourceKind::None {
        return out;
    }
    let found = run_intake(cfg, paths);
    for i in &found.items {
        if matches!(i.status, "error" | "needs-key") {
            out.errors.push(format!("{}: {}", i.file, i.message));
        }
    }
    out.certs.extend(found.certs);
    match cfg.source.kind {
        SourceKind::None | SourceKind::Folder => {}
        SourceKind::Master => from_master(cfg, &mut out),
        SourceKind::Acme => {
            let r = acme::ensure(&cfg.source.acme, &paths.acme());
            out.errors.extend(r.errors);
            out.notes.extend(r.renewed.into_iter().map(|n| format!("ACME issued/renewed '{n}'")));
            for issued in r.ready {
                load_pfx(&issued.pfx_path, &issued.password, &format!("acme:{}", issued.name), &mut out);
            }
        }
    }
    let mut seen = HashSet::new();
    out.certs.retain(|c| seen.insert(c.info.thumbprint.clone()));
    out
}

fn load_pfx(path: &Path, password: &str, origin: &str, out: &mut Collected) {
    let bytes = match std::fs::read(path) {
        Ok(b) => b,
        Err(e) => {
            out.errors.push(format!("{origin}: {e}"));
            return;
        }
    };
    match pfx::inspect(&bytes, password) {
        Ok(info) => out.certs.push(SourceCert { origin: origin.to_string(), info, pfx: bytes, password: password.to_string() }),
        Err(e) => out.errors.push(format!("{origin}: {e}")),
    }
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct ExportItem {
    thumbprint: String,
    subject: String,
    pfx_b64: String,
    error: String,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct ExportResult {
    computer: String,
    items: Vec<ExportItem>,
}

fn from_master(cfg: &Config, out: &mut Collected) {
    let m = &cfg.source.master;
    if m.server.trim().is_empty() {
        out.errors.push("Master server source: no master server configured".into());
        return;
    }
    let target = cfg
        .servers
        .iter()
        .find(|s| s.label().eq_ignore_ascii_case(m.server.trim()) || s.host.eq_ignore_ascii_case(m.server.trim()))
        .map(|s| Target::from_server(s, cfg))
        .unwrap_or_else(|| {
            let mut t = Target::local();
            t.label = m.server.clone();
            t.host = m.server.clone();
            t.local = ps::is_local_host(&m.server);
            t
        });
    let password = util::random_token(24);
    let args = json!({ "store": cfg.general.store, "only_bound": m.only_bound, "password": password });
    let res = ps::run(&target, ps::EXPORT, args, Duration::from_secs(cfg.general.timeout_seconds))
        .and_then(|v| serde_json::from_value::<ExportResult>(v).map_err(|e| e.to_string()));
    let res = match res {
        Ok(r) => r,
        Err(e) => {
            out.errors.push(format!("Master server export: {e}"));
            return;
        }
    };
    for item in res.items {
        let origin = format!("master:{}", if res.computer.is_empty() { &target.label } else { &res.computer });
        if !item.error.is_empty() {
            if cfg.general.use_installed_certs {
                out.notes.push(format!(
                    "{origin} {} ({}): private key is not exportable, so it is used on {} only",
                    item.subject, item.thumbprint, target.label
                ));
            } else {
                out.errors.push(format!("{origin} {} ({}): {}", item.subject, item.thumbprint, item.error));
            }
            continue;
        }
        let bytes = match base64::engine::general_purpose::STANDARD.decode(&item.pfx_b64) {
            Ok(b) => b,
            Err(e) => {
                out.errors.push(format!("{origin} {}: {e}", item.thumbprint));
                continue;
            }
        };
        match pfx::inspect(&bytes, &password) {
            Ok(info) => out.certs.push(SourceCert { origin, info, pfx: bytes, password: password.clone() }),
            Err(e) => out.errors.push(format!("{origin} {}: {e}", item.thumbprint)),
        }
    }
}
