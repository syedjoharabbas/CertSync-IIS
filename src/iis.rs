use crate::ps::{self, Target};
use crate::util::{DAY, days_left};
use base64::Engine;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::HashMap;
use std::time::Duration;

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct CertInfo {
    pub thumbprint: String,
    pub subject: String,
    pub issuer: String,
    pub friendly_name: String,
    pub dns_names: Vec<String>,
    pub not_before: i64,
    pub not_after: i64,
    pub has_private_key: bool,
    pub store: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct Binding {
    pub site: String,
    pub binding: String,
    pub host: String,
    pub thumbprint: String,
    pub store: String,
    pub sni: bool,
    pub ccs: bool,
    /// Every name the binding serves, when there are several (NPM hosts).
    pub names: Vec<String>,
    /// Set when something else renews this binding's certificate; sync leaves it alone.
    pub managed_by: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct Inventory {
    pub computer: String,
    pub iis: bool,
    pub bindings: Vec<Binding>,
    pub certs: Vec<CertInfo>,
}

impl Inventory {
    pub fn cert(&self, thumbprint: &str) -> Option<&CertInfo> {
        self.certs.iter().find(|c| c.thumbprint.eq_ignore_ascii_case(thumbprint))
    }
}

#[derive(Clone, Debug)]
pub struct SourceCert {
    pub origin: String,
    pub info: CertInfo,
    pub pfx: Vec<u8>,
    pub password: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct PlannedChange {
    pub site: String,
    pub binding: String,
    pub old_thumbprint: String,
    pub old_not_after: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct UpdatedBinding {
    pub site: String,
    pub binding: String,
    pub old: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct VerifyResult {
    pub site: String,
    pub binding: String,
    pub ok: bool,
    pub served: String,
    pub error: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct DeployResult {
    pub imported: bool,
    pub updated: Vec<UpdatedBinding>,
    pub removed: Vec<String>,
    pub warnings: Vec<String>,
    pub verify: Vec<VerifyResult>,
    pub rolled_back: bool,
    pub verify_error: String,
    pub iis_backup: String,
    pub hook: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct RollbackResult {
    pub iis_backup: String,
    pub verify: Vec<VerifyResult>,
    pub verify_error: String,
}

pub fn inventory(target: &Target, store: &str, timeout: Duration) -> Result<Inventory, String> {
    let v = ps::run(target, ps::INVENTORY, json!({ "store": store }), timeout)?;
    serde_json::from_value(v).map_err(|e| format!("{}: bad inventory data: {e}", target.label))
}

pub struct DeployOptions<'a> {
    pub store: &'a str,
    pub exportable: bool,
    pub remove_old: bool,
    pub verify: bool,
    pub auto_rollback: bool,
    pub backups: u32,
    pub hook: &'a str,
    pub timeout: Duration,
}

/// Puts each binding back on the certificate it had before (site, binding, old thumbprint).
pub fn rollback(target: &Target, changes: &[(String, String, String)], opt: &DeployOptions) -> Result<RollbackResult, String> {
    let args = json!({
        "store": opt.store,
        "verify": opt.verify,
        "backups": opt.backups,
        "changes": changes.iter().map(|(s, b, t)| json!({ "site": s, "binding": b, "thumbprint": t })).collect::<Vec<_>>(),
    });
    let v = ps::run(target, ps::ROLLBACK, args, opt.timeout)?;
    serde_json::from_value(v).map_err(|e| format!("{}: bad rollback result: {e}", target.label))
}

pub fn deploy(target: &Target, cert: &SourceCert, changes: &[PlannedChange], opt: &DeployOptions) -> Result<DeployResult, String> {
    let args = json!({
        "store": opt.store,
        "thumbprint": cert.info.thumbprint,
        "pfx_b64": base64::engine::general_purpose::STANDARD.encode(&cert.pfx),
        "password": cert.password,
        "exportable": opt.exportable,
        "friendly_name": friendly_name(&cert.info),
        "remove_old": opt.remove_old,
        "verify": opt.verify,
        "auto_rollback": opt.auto_rollback,
        "backups": opt.backups,
        "hook": opt.hook,
        "changes": changes.iter().map(|c| json!({ "site": c.site, "binding": c.binding })).collect::<Vec<_>>(),
    });
    let v = ps::run(target, ps::DEPLOY, args, opt.timeout)?;
    serde_json::from_value(v).map_err(|e| format!("{}: bad deploy result: {e}", target.label))
}

fn friendly_name(c: &CertInfo) -> String {
    let name = c.dns_names.first().cloned().unwrap_or_else(|| c.subject.clone());
    format!("{name} (CertSync {})", crate::util::date(c.not_after))
}

pub fn name_covered(pattern: &str, name: &str) -> bool {
    let p = pattern.trim().trim_end_matches('.').to_ascii_lowercase();
    let n = name.trim().trim_end_matches('.').to_ascii_lowercase();
    if p.is_empty() || n.is_empty() {
        return false;
    }
    if p == n {
        return true;
    }
    match (p.strip_prefix("*."), n.split_once('.')) {
        (Some(suffix), Some((label, rest))) => !label.is_empty() && label != "*" && rest == suffix,
        _ => false,
    }
}

pub fn covers_all(cert: &CertInfo, names: &[String]) -> bool {
    !names.is_empty() && names.iter().all(|n| cert.dns_names.iter().any(|p| name_covered(p, n)))
}

/// Names a binding must keep serving: its host header, or for IP bindings the names of the cert it has now.
pub fn binding_names(b: &Binding, inv: &Inventory) -> Vec<String> {
    if !b.names.is_empty() {
        return b.names.clone();
    }
    if !b.host.is_empty() {
        return vec![b.host.clone()];
    }
    inv.cert(&b.thumbprint).map(|c| c.dns_names.clone()).unwrap_or_default()
}

/// Certificates already in this server's store with a private key; deploy rebinds them without importing.
pub fn installed_sources(inv: &Inventory, store: &str, server: &str) -> Vec<SourceCert> {
    inv.certs
        .iter()
        .filter(|c| c.has_private_key && c.store.eq_ignore_ascii_case(store))
        .map(|c| SourceCert { origin: format!("installed on {server}"), info: c.clone(), pfx: Vec::new(), password: String::new() })
        .collect()
}

/// For each source cert (by index), the bindings on this server it should replace.
pub fn plan(inv: &Inventory, sources: &[SourceCert], now: i64) -> Vec<(usize, Vec<PlannedChange>)> {
    let mut by_source: HashMap<usize, Vec<PlannedChange>> = HashMap::new();
    for b in &inv.bindings {
        if b.ccs || !b.managed_by.is_empty() {
            continue;
        }
        let names = binding_names(b, inv);
        if names.is_empty() {
            continue;
        }
        let current = inv.cert(&b.thumbprint);
        let best = sources
            .iter()
            .enumerate()
            .filter(|(_, s)| s.info.not_after > now + DAY && s.info.not_before <= now + DAY)
            .filter(|(_, s)| covers_all(&s.info, &names))
            .max_by_key(|(_, s)| s.info.not_after);
        let Some((idx, src)) = best else { continue };
        if src.info.thumbprint.eq_ignore_ascii_case(&b.thumbprint) {
            continue;
        }
        if let Some(cur) = current
            && src.info.not_after <= cur.not_after {
                continue;
            }
        by_source.entry(idx).or_default().push(PlannedChange {
            site: b.site.clone(),
            binding: b.binding.clone(),
            old_thumbprint: b.thumbprint.clone(),
            old_not_after: current.map(|c| c.not_after).unwrap_or(0),
        });
    }
    let mut out: Vec<_> = by_source.into_iter().collect();
    out.sort_by_key(|(i, _)| *i);
    out
}

#[derive(Clone, Copy, Debug, Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "lowercase")]
pub enum Health {
    Ok,
    Warning,
    Critical,
    Expired,
}

pub fn health(not_after: i64, now: i64, warn_days: i64, critical_days: i64) -> Health {
    let d = days_left(not_after, now);
    if not_after <= now {
        Health::Expired
    } else if d <= critical_days {
        Health::Critical
    } else if d <= warn_days {
        Health::Warning
    } else {
        Health::Ok
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cert(thumb: &str, names: &[&str], not_after: i64) -> CertInfo {
        CertInfo {
            thumbprint: thumb.into(),
            dns_names: names.iter().map(|s| s.to_string()).collect(),
            not_before: 0,
            not_after,
            ..Default::default()
        }
    }

    fn src(thumb: &str, names: &[&str], not_after: i64) -> SourceCert {
        SourceCert { origin: "test".into(), info: cert(thumb, names, not_after), pfx: vec![], password: String::new() }
    }

    fn binding(site: &str, host: &str, thumb: &str) -> Binding {
        Binding {
            site: site.into(),
            binding: format!("*:443:{host}"),
            host: host.into(),
            thumbprint: thumb.into(),
            sni: !host.is_empty(),
            ..Default::default()
        }
    }

    const NOW: i64 = 1_000 * DAY;

    #[test]
    fn wildcard_matching() {
        assert!(name_covered("*.example.com", "www.example.com"));
        assert!(name_covered("WWW.Example.com", "www.example.COM"));
        assert!(!name_covered("*.example.com", "example.com"));
        assert!(!name_covered("*.example.com", "a.b.example.com"));
        assert!(!name_covered("www.example.com", "*.example.com"));
        assert!(name_covered("*.example.com", "*.example.com"));
    }

    #[test]
    fn rebinds_expired_binding_to_installed_cert() {
        let keyed = |thumb, not_after| CertInfo { has_private_key: true, store: "My".into(), ..cert(thumb, &["*.example.com"], not_after) };
        let inv = Inventory {
            bindings: vec![binding("Appointment", "appointment.example.com", "EXPIRED"), binding("Shop", "shop.example.com", "CURRENT")],
            certs: vec![
                keyed("EXPIRED", NOW - 30 * DAY),
                keyed("CURRENT", NOW + 3 * DAY),
                CertInfo { has_private_key: false, ..cert("NOKEY", &["*.example.com"], NOW + 300 * DAY) },
            ],
            ..Default::default()
        };
        let installed = installed_sources(&inv, "my", "web01");
        assert_eq!(installed.len(), 2);
        let p = plan(&inv, &installed, NOW);
        assert_eq!(p.len(), 1);
        assert_eq!(installed[p[0].0].info.thumbprint, "CURRENT");
        assert_eq!(p[0].1.len(), 1);
        assert_eq!(p[0].1[0].site, "Appointment");
    }

    #[test]
    fn replaces_older_cert_for_host_binding() {
        let inv = Inventory {
            bindings: vec![binding("Shop", "shop.example.com", "OLD")],
            certs: vec![cert("OLD", &["shop.example.com"], NOW + 5 * DAY)],
            ..Default::default()
        };
        let p = plan(&inv, &[src("NEW", &["*.example.com"], NOW + 90 * DAY)], NOW);
        assert_eq!(p.len(), 1);
        assert_eq!(p[0].1[0].old_thumbprint, "OLD");
    }

    #[test]
    fn never_downgrades_or_rebinds_same_cert() {
        let inv = Inventory {
            bindings: vec![binding("A", "a.example.com", "CUR")],
            certs: vec![cert("CUR", &["a.example.com"], NOW + 200 * DAY)],
            ..Default::default()
        };
        assert!(plan(&inv, &[src("OLDER", &["a.example.com"], NOW + 100 * DAY)], NOW).is_empty());
        assert!(plan(&inv, &[src("CUR", &["a.example.com"], NOW + 200 * DAY)], NOW).is_empty());
    }

    #[test]
    fn ip_binding_requires_all_current_names() {
        let inv = Inventory {
            bindings: vec![binding("Default", "", "OLD")],
            certs: vec![cert("OLD", &["a.example.com", "b.other.com"], NOW + 3 * DAY)],
            ..Default::default()
        };
        assert!(plan(&inv, &[src("N1", &["a.example.com"], NOW + 90 * DAY)], NOW).is_empty());
        let p = plan(&inv, &[src("N2", &["a.example.com", "b.other.com"], NOW + 90 * DAY)], NOW);
        assert_eq!(p.len(), 1);
    }

    #[test]
    fn picks_latest_expiry_and_skips_ccs_and_expired_sources() {
        let mut ccs = binding("C", "c.example.com", "OLD");
        ccs.ccs = true;
        let inv = Inventory {
            bindings: vec![binding("A", "a.example.com", "OLD"), ccs],
            certs: vec![cert("OLD", &["a.example.com", "c.example.com"], NOW + DAY * 2)],
            ..Default::default()
        };
        let sources = [
            src("EXPIRED", &["a.example.com"], NOW - DAY),
            src("MID", &["a.example.com"], NOW + 60 * DAY),
            src("LATEST", &["*.example.com"], NOW + 90 * DAY),
        ];
        let p = plan(&inv, &sources, NOW);
        assert_eq!(p.len(), 1);
        assert_eq!(p[0].0, 2);
        assert_eq!(p[0].1.len(), 1);
    }

    #[test]
    fn multi_name_binding_needs_every_name_and_skips_managed() {
        let mut multi = binding("Shop", "shop.example.com", "OLD");
        multi.names = vec!["shop.example.com".into(), "example.com".into()];
        let mut le = binding("Blog", "blog.example.com", "OLD");
        le.managed_by = "Let's Encrypt".into();
        let inv = Inventory { bindings: vec![multi, le], certs: vec![cert("OLD", &["*.example.com", "example.com"], NOW + 2 * DAY)], ..Default::default() };
        assert!(plan(&inv, &[src("WILD", &["*.example.com"], NOW + 90 * DAY)], NOW).is_empty());
        let p = plan(&inv, &[src("BOTH", &["*.example.com", "example.com"], NOW + 90 * DAY)], NOW);
        assert_eq!(p.len(), 1);
        assert_eq!(p[0].1.len(), 1);
        assert_eq!(p[0].1[0].site, "Shop");
    }

    #[test]
    fn health_levels() {
        assert_eq!(health(NOW + 40 * DAY, NOW, 30, 7), Health::Ok);
        assert_eq!(health(NOW + 20 * DAY, NOW, 30, 7), Health::Warning);
        assert_eq!(health(NOW + 3 * DAY, NOW, 30, 7), Health::Critical);
        assert_eq!(health(NOW - 1, NOW, 30, 7), Health::Expired);
    }
}
