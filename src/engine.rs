use crate::alerts::{Alert, AlertStore, NewAlert};
use crate::config::{Config, Level, Paths, Server, SourceKind};
use crate::history::{BindingChange, ChangeSet, History};
use crate::iis::{self, CertInfo, DeployOptions, Health, Inventory};
use crate::ps::{self, Target};
use crate::{sources, targets, util};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::{BTreeMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Condvar, Mutex, RwLock};
use std::time::Duration;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Selection {
    pub server: String,
    pub site: String,
    pub binding: String,
}

impl Selection {
    fn matches(&self, server: &str, site: &str, binding: &str) -> bool {
        self.server.eq_ignore_ascii_case(server) && self.site.eq_ignore_ascii_case(site) && self.binding.eq_ignore_ascii_case(binding)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Job {
    Cycle,
    /// `only` limits a sync to bindings picked in the review window.
    Sync { dry_run: bool, only: Option<Vec<Selection>> },
    /// Dry-run sync without the follow-up scan, for the review window.
    Plan,
    Scan,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct ServerState {
    pub name: String,
    pub host: String,
    pub ok: bool,
    pub error: String,
    pub checked: i64,
    pub inventory: Option<Inventory>,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct EndpointState {
    pub host: String,
    pub port: u16,
    pub sni: String,
    pub ok: bool,
    pub error: String,
    pub checked: i64,
    pub cert: Option<CertInfo>,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct ChangeRecord {
    pub server: String,
    pub site: String,
    pub binding: String,
    pub old_thumbprint: String,
    pub old_not_after: i64,
    pub new_thumbprint: String,
    pub new_not_after: i64,
    pub origin: String,
    pub status: String,
    pub detail: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct RunSummary {
    pub kind: String,
    pub started: i64,
    pub finished: i64,
    pub ok: bool,
    pub dry_run: bool,
    pub message: String,
    pub changes: Vec<ChangeRecord>,
    pub errors: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct SourceSummary {
    pub origin: String,
    pub thumbprint: String,
    pub subject: String,
    pub dns_names: Vec<String>,
    pub not_after: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct State {
    pub servers: Vec<ServerState>,
    pub endpoints: Vec<EndpointState>,
    pub sources: Vec<SourceSummary>,
    pub last_scan: Option<RunSummary>,
    pub last_sync: Option<RunSummary>,
    pub next_run: i64,
}

#[derive(Clone, Debug, Serialize)]
pub struct CertRow {
    pub kind: &'static str,
    pub server: String,
    pub sites: Vec<String>,
    pub bindings: Vec<String>,
    pub thumbprint: String,
    pub subject: String,
    pub issuer: String,
    pub dns_names: Vec<String>,
    pub not_after: i64,
    pub days_left: i64,
    pub health: Health,
    pub unmonitored: bool,
}

pub struct App {
    pub paths: Paths,
    pub cfg: RwLock<Config>,
    pub state: Mutex<State>,
    pub running: Mutex<Option<String>>,
    alerts_lock: Mutex<()>,
    history_lock: Mutex<()>,
    job_lock: Mutex<()>,
    trigger: Mutex<Option<Job>>,
    cv: Condvar,
    stop: AtomicBool,
}

impl App {
    pub fn new(paths: Paths, cfg: Config) -> App {
        let state: State = std::fs::read(paths.state()).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
        App {
            paths,
            cfg: RwLock::new(cfg),
            state: Mutex::new(state),
            running: Mutex::new(None),
            alerts_lock: Mutex::new(()),
            history_lock: Mutex::new(()),
            job_lock: Mutex::new(()),
            trigger: Mutex::new(None),
            cv: Condvar::new(),
            stop: AtomicBool::new(false),
        }
    }

    pub fn config(&self) -> Config {
        self.cfg.read().unwrap().clone()
    }

    pub fn with_alerts<R>(&self, f: impl FnOnce(&mut AlertStore) -> R) -> R {
        let _g = self.alerts_lock.lock().unwrap_or_else(|p| p.into_inner());
        let mut store = AlertStore::load(&self.paths.alerts());
        let r = f(&mut store);
        store.save(&self.paths.alerts());
        r
    }

    pub fn read_alerts<R>(&self, f: impl FnOnce(&AlertStore) -> R) -> R {
        let _g = self.alerts_lock.lock().unwrap_or_else(|p| p.into_inner());
        f(&AlertStore::load(&self.paths.alerts()))
    }

    fn deploy_options<'a>(&self, cfg: &'a Config) -> DeployOptions<'a> {
        let g = &cfg.general;
        DeployOptions {
            store: &g.store,
            exportable: g.exportable_keys,
            remove_old: g.remove_old_certs,
            verify: g.verify_after_deploy,
            auto_rollback: g.auto_rollback,
            backups: g.iis_backups,
            hook: &g.post_deploy_script,
            timeout: Duration::from_secs(g.timeout_seconds),
        }
    }

    pub fn history(&self) -> Vec<ChangeSet> {
        let _g = self.history_lock.lock().unwrap_or_else(|p| p.into_inner());
        let mut sets = History::load(&self.paths.history()).sets;
        sets.reverse();
        sets
    }

    /// Restores the previous certificates for one recorded change and holds the new one back from future syncs.
    pub fn rollback(&self, id: u64) -> Result<ChangeSet, String> {
        let _job = self.job_lock.try_lock().map_err(|_| "a sync or scan is running; try again when it finishes".to_string())?;
        let cfg = self.config();
        let set = {
            let _g = self.history_lock.lock().unwrap_or_else(|p| p.into_inner());
            History::load(&self.paths.history()).sets.into_iter().find(|s| s.id == id).ok_or(format!("change {id} not found"))?
        };
        if !set.can_roll_back() {
            return Err(format!("change {id} is '{}' and cannot be rolled back", set.status));
        }
        let server = cfg
            .servers
            .iter()
            .find(|s| s.label().eq_ignore_ascii_case(&set.server))
            .ok_or(format!("server '{}' is no longer configured", set.server))?;
        let count = set.bindings.iter().filter(|b| !b.old_thumbprint.is_empty()).count();
        *self.running.lock().unwrap() = Some(format!("rollback of change {id}"));
        util::log_info(&format!("rolling back change {id} on {} ({count} binding(s))", set.server));
        let result = targets::rollback(server, &cfg, &self.paths, &set, &self.deploy_options(&cfg));
        *self.running.lock().unwrap() = None;
        let r = result.inspect_err(|e| util::log_error(&format!("rollback of change {id} failed: {e}")))?;

        let updated = {
            let _g = self.history_lock.lock().unwrap_or_else(|p| p.into_inner());
            let mut h = History::load(&self.paths.history());
            let s = h.get_mut(id).ok_or("change disappeared from history")?;
            s.status = "rolled-back".into();
            s.hold = true;
            s.detail = if r.verify_error.is_empty() {
                format!("rolled back {}", util::iso(util::now()))
            } else {
                format!("rolled back, but verification reported: {}", r.verify_error)
            };
            let out = s.clone();
            h.save(&self.paths.history());
            out
        };
        self.with_alerts(|store| {
            store.raise(
                NewAlert {
                    key: format!("rollback-manual:{id}"),
                    category: "rollback",
                    level: Level::Warning,
                    server: &updated.server,
                    title: "Change rolled back".into(),
                    message: format!(
                        "{count} binding(s) restored to their previous certificate; {} is held back from future syncs",
                        updated.new_thumbprint
                    ),
                },
                0,
            )
        });
        util::log_info(&format!("change {id} rolled back"));
        drop(_job);
        self.trigger(Job::Scan);
        Ok(updated)
    }

    pub fn release(&self, id: u64) -> Result<(), String> {
        let _g = self.history_lock.lock().unwrap_or_else(|p| p.into_inner());
        let mut h = History::load(&self.paths.history());
        let s = h.get_mut(id).ok_or(format!("change {id} not found"))?;
        let (server, thumb) = (s.server.clone(), s.new_thumbprint.clone());
        for set in h.sets.iter_mut().filter(|x| x.server.eq_ignore_ascii_case(&server) && x.new_thumbprint == thumb) {
            set.hold = false;
        }
        h.save(&self.paths.history());
        util::log_info(&format!("released hold on {thumb} for {server}; next sync may deploy it again"));
        Ok(())
    }

    fn save_state(&self) {
        let st = self.state.lock().unwrap().clone();
        if let Ok(data) = serde_json::to_vec(&st) {
            let _ = util::write_atomic(&self.paths.state(), &data);
        }
    }

    pub fn trigger(&self, job: Job) {
        *self.trigger.lock().unwrap() = Some(job);
        self.cv.notify_all();
    }

    pub fn shutdown(&self) {
        self.stop.store(true, Ordering::SeqCst);
        self.cv.notify_all();
    }

    pub fn stopping(&self) -> bool {
        self.stop.load(Ordering::SeqCst)
    }

    pub fn run_job(&self, job: Job) -> Result<Vec<RunSummary>, String> {
        let _g = self.job_lock.try_lock().map_err(|_| "another job is already running".to_string())?;
        let cfg = self.config();
        let mut out = Vec::new();
        if job == Job::Plan {
            *self.running.lock().unwrap() = Some("sync plan".into());
            out.push(self.sync(&cfg, true, None));
            *self.running.lock().unwrap() = None;
            return Ok(out);
        }
        let do_sync = match &job {
            Job::Scan | Job::Plan => None,
            Job::Sync { dry_run, only } => Some((*dry_run, only.as_deref())),
            Job::Cycle => (cfg.general.auto_sync && cfg.source.kind != SourceKind::None).then_some((false, None)),
        };
        if let Some((dry_run, only)) = do_sync {
            *self.running.lock().unwrap() = Some(if dry_run { "dry-run sync".into() } else { "sync".into() });
            out.push(self.sync(&cfg, dry_run, only));
        }
        *self.running.lock().unwrap() = Some("scan".into());
        out.push(self.scan(&cfg));
        *self.running.lock().unwrap() = None;
        Ok(out)
    }

    pub fn scheduler(&self) {
        let mut next = util::now() + 10;
        loop {
            let job = {
                let mut t = self.trigger.lock().unwrap();
                loop {
                    if self.stopping() {
                        return;
                    }
                    if let Some(j) = t.take() {
                        break j;
                    }
                    let wait = next - util::now();
                    if wait <= 0 {
                        break Job::Cycle;
                    }
                    self.state.lock().unwrap().next_run = next;
                    t = self.cv.wait_timeout(t, Duration::from_secs(wait.min(60) as u64)).unwrap().0;
                }
            };
            let is_cycle = job == Job::Cycle;
            let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.run_job(job)));
            match res {
                Ok(Err(e)) => util::log_warn(&e),
                Err(_) => {
                    *self.running.lock().unwrap() = None;
                    util::log_error("job crashed; scheduler continues");
                }
                Ok(Ok(_)) => {}
            }
            if is_cycle {
                next = util::now() + self.config().general.interval_minutes as i64 * 60;
            }
            self.state.lock().unwrap().next_run = next;
        }
    }

    fn scan(&self, cfg: &Config) -> RunSummary {
        let started = util::now();
        util::log_info("scan started");
        let timeout = Duration::from_secs(cfg.general.timeout_seconds);
        let servers: Vec<Server> = cfg.servers.iter().filter(|s| s.enabled).cloned().collect();
        let results = util::par_map(&servers, cfg.general.parallelism, |s| {
            targets::inventory(s, cfg, &self.paths)
        });

        let now = util::now();
        let mut errors = Vec::new();
        let previous: BTreeMap<String, ServerState> =
            self.state.lock().unwrap().servers.iter().map(|s| (s.name.clone(), s.clone())).collect();
        let mut server_states = Vec::new();
        for (s, r) in servers.iter().zip(results) {
            let name = s.label().to_string();
            let mut st = ServerState { name: name.clone(), host: s.host.clone(), checked: now, ..Default::default() };
            match r {
                Ok(inv) => {
                    st.ok = true;
                    st.inventory = Some(inv);
                }
                Err(e) => {
                    util::log_warn(&format!("inventory failed: {e}"));
                    errors.push(e.clone());
                    st.error = e;
                    st.inventory = previous.get(&name).and_then(|p| p.inventory.clone());
                }
            }
            server_states.push(st);
        }

        let endpoint_states = probe_endpoints(cfg, timeout);
        {
            let mut state = self.state.lock().unwrap();
            state.servers = server_states.clone();
            state.endpoints = endpoint_states.clone();
        }

        let g = &cfg.general;
        let mut seen = HashSet::new();
        let mut fresh: Vec<Alert> = Vec::new();
        let renotify = cfg.alerts.renotify_hours * 3600;
        let reachable: HashSet<String> = server_states.iter().filter(|s| s.ok).map(|s| s.name.clone()).collect();
        let scanned: HashSet<String> = server_states.iter().map(|s| s.name.clone()).collect();
        let (mut warn, mut crit) = (0, 0);

        self.with_alerts(|store| {
            let mut raise = |a: NewAlert| {
                seen.insert(a.key.clone());
                if let Some(x) = store.raise(a, renotify) {
                    fresh.push(x);
                }
            };
            for (srv, st) in servers.iter().zip(&server_states) {
                if !st.ok {
                    raise(NewAlert {
                        key: format!("unreachable:{}", st.name),
                        category: "unreachable",
                        level: Level::Warning,
                        server: &st.name,
                        title: "Server unreachable".into(),
                        message: st.error.clone(),
                    });
                    continue;
                }
                let Some(inv) = &st.inventory else { continue };
                if !inv.iis {
                    continue;
                }
                let bound: HashSet<String> = inv.bindings.iter().map(|b| b.thumbprint.to_ascii_uppercase()).collect();
                let mut by_thumb: BTreeMap<String, Vec<&iis::Binding>> = BTreeMap::new();
                for b in &inv.bindings {
                    if b.ccs || !srv.monitors_site(&b.site) {
                        continue;
                    }
                    if b.thumbprint.is_empty() {
                        raise(NewAlert {
                            key: format!("missing:{}:{}:{}", st.name, b.site, b.binding),
                            category: "missing",
                            level: Level::Critical,
                            server: &st.name,
                            title: "HTTPS binding has no certificate".into(),
                            message: format!("Site '{}' binding {}", b.site, b.binding),
                        });
                        continue;
                    }
                    by_thumb.entry(b.thumbprint.to_ascii_uppercase()).or_default().push(b);
                }
                for (thumb, binds) in &by_thumb {
                    let where_ = binds.iter().map(|b| format!("{} ({})", b.site, b.binding)).collect::<Vec<_>>().join(", ");
                    let Some(c) = inv.cert(thumb) else {
                        raise(NewAlert {
                            key: format!("missing:{}:{thumb}", st.name),
                            category: "missing",
                            level: Level::Critical,
                            server: &st.name,
                            title: "Bound certificate not found in store".into(),
                            message: format!("{thumb} is bound to {where_} but is not in the certificate store"),
                        });
                        continue;
                    };
                    let h = iis::health(c.not_after, now, g.warn_days, g.critical_days);
                    if let Some(a) = expiry_alert(&st.name, "expiry", c, h, now, &where_) {
                        if h >= Health::Critical { crit += 1 } else { warn += 1 }
                        raise(a);
                    }
                }
                if g.alert_unbound_certs {
                    for c in inv.certs.iter().filter(|c| c.has_private_key && !bound.contains(&c.thumbprint.to_ascii_uppercase())) {
                        let h = iis::health(c.not_after, now, g.warn_days, g.critical_days);
                        if h != Health::Ok && h != Health::Expired
                            && let Some(mut a) = expiry_alert(&st.name, "unbound", c, h, now, "no IIS binding") {
                                a.level = Level::Info;
                                raise(a);
                            }
                    }
                }
            }
            for ep in &endpoint_states {
                let label = format!("{}:{}", ep.host, ep.port);
                if !ep.ok {
                    raise(NewAlert {
                        key: format!("endpoint-down:{label}"),
                        category: "endpoint",
                        level: Level::Warning,
                        server: &label,
                        title: "Endpoint TLS check failed".into(),
                        message: ep.error.clone(),
                    });
                } else if let Some(c) = &ep.cert {
                    let h = iis::health(c.not_after, now, g.warn_days, g.critical_days);
                    if let Some(a) = expiry_alert(&label, "endpoint", c, h, now, &format!("endpoint {label}")) {
                        if h >= Health::Critical { crit += 1 } else { warn += 1 }
                        raise(a);
                    }
                }
            }
            store.resolve_missing(&["expiry", "missing", "unbound"], &seen, Some(&reachable));
            store.resolve_missing(&["unreachable"], &seen, Some(&scanned));
            store.resolve_missing(&["endpoint"], &seen, None);
        });

        if !fresh.is_empty() {
            errors.extend(crate::alerts::notify(&cfg.alerts, &fresh));
        }
        if cfg.alerts.report.enabled
            && let Err(e) = self.write_report(cfg) {
                errors.push(format!("report: {e}"));
            }

        let ok_servers = reachable.len();
        let summary = RunSummary {
            kind: "scan".into(),
            started,
            finished: util::now(),
            ok: errors.is_empty(),
            dry_run: false,
            message: format!(
                "{ok_servers}/{} servers reachable, {} endpoint(s); {crit} critical, {warn} warning",
                server_states.len(),
                endpoint_states.len()
            ),
            changes: Vec::new(),
            errors,
        };
        util::log_info(&format!("scan finished: {}", summary.message));
        self.state.lock().unwrap().last_scan = Some(summary.clone());
        self.save_state();
        summary
    }

    fn sync(&self, cfg: &Config, dry_run_requested: bool, only: Option<&[Selection]>) -> RunSummary {
        let started = util::now();
        let dry_run = dry_run_requested || cfg.general.dry_run;
        let mut summary = RunSummary { kind: "sync".into(), started, dry_run, ..Default::default() };
        if cfg.source.kind == SourceKind::None {
            summary.ok = true;
            summary.message = "no certificate source configured".into();
            summary.finished = util::now();
            self.state.lock().unwrap().last_sync = Some(summary.clone());
            return summary;
        }
        util::log_info(&format!("sync started (source: {:?}{})", cfg.source.kind, if dry_run { ", dry run" } else { "" }));
        let collected = sources::collect(cfg, &self.paths);
        for n in &collected.notes {
            util::log_info(n);
        }
        for e in &collected.errors {
            util::log_warn(e);
        }
        summary.errors.extend(collected.errors.iter().cloned());
        self.state.lock().unwrap().sources = collected
            .certs
            .iter()
            .map(|c| SourceSummary {
                origin: c.origin.clone(),
                thumbprint: c.info.thumbprint.clone(),
                subject: c.info.subject.clone(),
                dns_names: c.info.dns_names.clone(),
                not_after: c.info.not_after,
            })
            .collect();

        let certs = &collected.certs;
        let opts = self.deploy_options(cfg);
        let servers: Vec<Server> = cfg.servers.iter().filter(|s| s.enabled).cloned().collect();
        let now = util::now();
        let history = History::load(&self.paths.history());
        let results = if certs.is_empty() && !cfg.general.use_installed_certs {
            Vec::new()
        } else {
            util::par_map(&servers, cfg.general.parallelism, |s| {
                let inv = targets::inventory(s, cfg, &self.paths)?;
                let mut candidates = certs.clone();
                if cfg.general.use_installed_certs
                    && let Some(store) = targets::installed_store(s, cfg)
                {
                    candidates.extend(
                        iis::installed_sources(&inv, store, s.label())
                            .into_iter()
                            .filter(|i| !certs.iter().any(|c| c.info.thumbprint.eq_ignore_ascii_case(&i.info.thumbprint))),
                    );
                }
                let certs = &candidates;
                let mut records = Vec::new();
                let mut sets = Vec::new();
                for (idx, changes) in iis::plan(&inv, certs, now) {
                    let changes: Vec<_> = changes
                        .into_iter()
                        .filter(|c| s.syncs_site(&c.site))
                        .filter(|c| only.is_none_or(|o| o.iter().any(|k| k.matches(s.label(), &c.site, &c.binding))))
                        .collect();
                    if changes.is_empty() {
                        continue;
                    }
                    let src = &certs[idx];
                    let record = |c: &iis::PlannedChange, status: &str, detail: String| ChangeRecord {
                        server: s.label().to_string(),
                        site: c.site.clone(),
                        binding: c.binding.clone(),
                        old_thumbprint: c.old_thumbprint.clone(),
                        old_not_after: c.old_not_after,
                        new_thumbprint: src.info.thumbprint.clone(),
                        new_not_after: src.info.not_after,
                        origin: src.origin.clone(),
                        status: status.into(),
                        detail,
                    };
                    if history.is_held(s.label(), &src.info.thumbprint) {
                        let why = "held after a rollback; release it in Activity to deploy again".to_string();
                        records.extend(changes.iter().map(|c| record(c, "held", why.clone())));
                        continue;
                    }
                    if dry_run {
                        records.extend(changes.iter().map(|c| record(c, "planned", String::new())));
                        continue;
                    }
                    match targets::deploy(s, cfg, &self.paths, src, &changes, &opts) {
                        Ok(r) => {
                            let mut detail = r.warnings.join("; ");
                            if !r.verify_error.is_empty() {
                                detail = format!("verification failed: {} {detail}", r.verify_error);
                            }
                            if !r.removed.is_empty() {
                                detail.push_str(&format!(" removed old: {}", r.removed.join(", ")));
                            }
                            if !r.hook.is_empty() {
                                detail.push_str(&format!(" hook: {}", r.hook));
                            }
                            let detail = detail.trim().to_string();
                            let (record_status, set_status) = if r.rolled_back {
                                ("rolled-back", "auto-rolled-back")
                            } else if !r.verify_error.is_empty() {
                                ("failed", "applied")
                            } else if opts.verify && !r.verify.is_empty() {
                                ("applied", "verified")
                            } else {
                                ("applied", "applied")
                            };
                            records.extend(changes.iter().map(|c| record(c, record_status, detail.clone())));
                            if !r.updated.is_empty() {
                                sets.push(ChangeSet {
                                    ts: util::now(),
                                    server: s.label().to_string(),
                                    origin: src.origin.clone(),
                                    new_thumbprint: src.info.thumbprint.clone(),
                                    new_not_after: src.info.not_after,
                                    names: src.info.dns_names.clone(),
                                    bindings: r
                                        .updated
                                        .iter()
                                        .map(|u| BindingChange { site: u.site.clone(), binding: u.binding.clone(), old_thumbprint: u.old.clone() })
                                        .collect(),
                                    status: set_status.into(),
                                    detail: detail.clone(),
                                    hold: r.rolled_back,
                                    iis_backup: r.iis_backup.clone(),
                                    ..Default::default()
                                });
                            }
                        }
                        Err(e) => records.extend(changes.iter().map(|c| record(c, "failed", e.clone()))),
                    }
                }
                Ok::<_, String>((records, sets))
            })
        };

        let renotify = cfg.alerts.renotify_hours * 3600;
        let mut fresh = Vec::new();
        let mut seen = HashSet::new();
        let mut processed = HashSet::new();
        let mut new_sets = Vec::new();
        for (s, r) in servers.iter().zip(results) {
            match r {
                Ok((records, sets)) => {
                    processed.insert(s.label().to_string());
                    summary.changes.extend(records);
                    new_sets.extend(sets);
                }
                Err(e) => summary.errors.push(e),
            }
        }
        if !new_sets.is_empty() {
            let _g = self.history_lock.lock().unwrap_or_else(|p| p.into_inner());
            let mut h = History::load(&self.paths.history());
            for set in new_sets {
                h.push(set);
            }
            h.save(&self.paths.history());
        }
        self.with_alerts(|store| {
            for e in &collected.errors {
                let key = format!("source:{}", e.split(':').next().unwrap_or(e));
                seen.insert(key.clone());
                fresh.extend(store.raise(
                    NewAlert { key, category: "source", level: Level::Warning, server: "", title: "Certificate source problem".into(), message: e.clone() },
                    renotify,
                ));
            }
            for c in &summary.changes {
                match c.status.as_str() {
                    "rolled-back" => {
                        let key = format!("rollback:{}:{}", c.server, c.new_thumbprint);
                        seen.insert(key.clone());
                        fresh.extend(store.raise(
                            NewAlert {
                                key,
                                category: "rollback",
                                level: Level::Critical,
                                server: &c.server,
                                title: "New certificate failed verification and was rolled back".into(),
                                message: format!("{} {}: {}", c.site, c.binding, c.detail),
                            },
                            renotify,
                        ));
                    }
                    "failed" => {
                        let key = format!("sync:{}:{}", c.server, c.new_thumbprint);
                        seen.insert(key.clone());
                        fresh.extend(store.raise(
                            NewAlert {
                                key,
                                category: "sync",
                                level: Level::Critical,
                                server: &c.server,
                                title: "Certificate deployment failed".into(),
                                message: format!("{} {}: {}", c.site, c.binding, c.detail),
                            },
                            renotify,
                        ));
                    }
                    "applied" => {
                        fresh.extend(store.raise(
                            NewAlert {
                                key: format!("deploy:{}:{}:{}:{}", c.server, c.site, c.binding, c.new_thumbprint),
                                category: "deploy",
                                level: Level::Info,
                                server: &c.server,
                                title: "Certificate updated".into(),
                                message: format!(
                                    "{} {} now uses {} (expires {}, from {})",
                                    c.site,
                                    c.binding,
                                    c.new_thumbprint,
                                    util::date(c.new_not_after),
                                    c.origin
                                ),
                            },
                            0,
                        ));
                    }
                    _ => {}
                }
            }
            store.resolve_missing(&["sync"], &seen, Some(&processed));
            store.resolve_missing(&["source"], &seen, None);
            for a in store.alerts.iter_mut().filter(|a| a.category == "deploy" && !a.resolved) {
                a.resolved = true;
            }
        });
        if !fresh.is_empty() {
            summary.errors.extend(crate::alerts::notify(&cfg.alerts, &fresh));
        }

        let applied = summary.changes.iter().filter(|c| c.status == "applied").count();
        let planned = summary.changes.iter().filter(|c| c.status == "planned").count();
        let failed = summary.changes.iter().filter(|c| c.status == "failed" || c.status == "rolled-back").count();
        let held = summary.changes.iter().filter(|c| c.status == "held").count();
        summary.ok = failed == 0 && summary.errors.is_empty();
        summary.message = format!(
            "{} source cert(s); {applied} binding(s) updated, {planned} planned, {failed} failed{}",
            certs.len(),
            if held > 0 { format!(", {held} held") } else { String::new() }
        );
        summary.finished = util::now();
        for c in &summary.changes {
            util::log_info(&format!(
                "[{}] {} {} {} -> {} {}",
                c.status, c.server, c.site, c.old_thumbprint, c.new_thumbprint, c.detail
            ));
        }
        util::log_info(&format!("sync finished: {}", summary.message));
        self.state.lock().unwrap().last_sync = Some(summary.clone());
        self.save_state();
        summary
    }

    pub fn cert_rows(&self, cfg: &Config) -> Vec<CertRow> {
        let state = self.state.lock().unwrap();
        cert_rows(&state, cfg)
    }

    fn write_report(&self, cfg: &Config) -> Result<(), String> {
        let dir = if cfg.alerts.report.directory.trim().is_empty() {
            self.paths.dir.join("reports")
        } else {
            cfg.alerts.report.directory.clone().into()
        };
        let rows = self.cert_rows(cfg);
        let generated = util::now();
        let json = serde_json::to_vec_pretty(&json!({ "generated": generated, "certificates": rows })).map_err(|e| e.to_string())?;
        util::write_atomic(&dir.join("certsync-report.json"), &json).map_err(|e| e.to_string())?;
        util::write_atomic(&dir.join("certsync-report.html"), html_report(&rows, generated).as_bytes()).map_err(|e| e.to_string())
    }
}

fn expiry_alert<'a>(server: &'a str, category: &'a str, c: &CertInfo, h: Health, now: i64, where_: &str) -> Option<NewAlert<'a>> {
    let days = util::days_left(c.not_after, now);
    let (level, title) = match h {
        Health::Ok => return None,
        Health::Warning => (Level::Warning, format!("Certificate expires in {days} days")),
        Health::Critical => (Level::Critical, format!("Certificate expires in {days} days")),
        Health::Expired => (Level::Critical, "Certificate has expired".to_string()),
    };
    let names = if c.dns_names.is_empty() { c.subject.clone() } else { c.dns_names.join(", ") };
    Some(NewAlert {
        key: format!("{category}:{server}:{}", c.thumbprint.to_ascii_uppercase()),
        category,
        level,
        server,
        title,
        message: format!("{names} [{}] expires {} â€” {where_}", c.thumbprint, util::iso(c.not_after)),
    })
}

fn probe_endpoints(cfg: &Config, timeout: Duration) -> Vec<EndpointState> {
    if cfg.endpoints.is_empty() {
        return Vec::new();
    }
    let targets: Vec<_> = cfg.endpoints.iter().map(|e| json!({ "host": e.host, "port": e.port, "sni": e.sni })).collect();
    let now = util::now();
    let res = ps::run(&Target::local(), ps::PROBE, json!({ "targets": targets, "timeout_ms": 10_000 }), timeout)
        .and_then(|v| serde_json::from_value::<Vec<EndpointState>>(v["results"].clone()).map_err(|e| e.to_string()));
    match res {
        Ok(mut list) => {
            for e in &mut list {
                e.checked = now;
            }
            list
        }
        Err(err) => cfg
            .endpoints
            .iter()
            .map(|e| EndpointState { host: e.host.clone(), port: e.port, sni: e.sni.clone(), ok: false, error: err.clone(), checked: now, cert: None })
            .collect(),
    }
}

pub fn cert_rows(state: &State, cfg: &Config) -> Vec<CertRow> {
    let now = util::now();
    let g = &cfg.general;
    let mut rows = Vec::new();
    for s in &state.servers {
        let Some(inv) = &s.inventory else { continue };
        let srv = cfg.servers.iter().find(|x| x.label().eq_ignore_ascii_case(&s.name));
        let mut by_thumb: BTreeMap<(String, bool), (Vec<String>, Vec<String>)> = BTreeMap::new();
        for b in inv.bindings.iter().filter(|b| !b.thumbprint.is_empty()) {
            let unmonitored = srv.is_some_and(|x| !x.monitors_site(&b.site));
            let e = by_thumb.entry((b.thumbprint.to_ascii_uppercase(), unmonitored)).or_default();
            if !e.0.contains(&b.site) {
                e.0.push(b.site.clone());
            }
            e.1.push(b.binding.clone());
        }
        for ((thumb, unmonitored), (sites, bindings)) in by_thumb {
            let c = inv.cert(&thumb);
            let not_after = c.map(|c| c.not_after).unwrap_or(0);
            rows.push(CertRow {
                kind: "binding",
                server: s.name.clone(),
                sites,
                bindings,
                thumbprint: thumb,
                subject: c.map(|c| c.subject.clone()).unwrap_or_else(|| "(missing from store)".into()),
                issuer: c.map(|c| c.issuer.clone()).unwrap_or_default(),
                dns_names: c.map(|c| c.dns_names.clone()).unwrap_or_default(),
                not_after,
                days_left: util::days_left(not_after, now),
                health: if c.is_none() { Health::Expired } else { iis::health(not_after, now, g.warn_days, g.critical_days) },
                unmonitored,
            });
        }
    }
    for e in &state.endpoints {
        let Some(c) = &e.cert else { continue };
        rows.push(CertRow {
            kind: "endpoint",
            server: format!("{}:{}", e.host, e.port),
            sites: Vec::new(),
            bindings: Vec::new(),
            thumbprint: c.thumbprint.clone(),
            subject: c.subject.clone(),
            issuer: c.issuer.clone(),
            dns_names: c.dns_names.clone(),
            not_after: c.not_after,
            days_left: util::days_left(c.not_after, now),
            health: iis::health(c.not_after, now, g.warn_days, g.critical_days),
            unmonitored: false,
        });
    }
    rows.sort_by_key(|r| r.not_after);
    rows
}

fn html_report(rows: &[CertRow], generated: i64) -> String {
    let esc = |s: &str| s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;");
    let body: String = rows
        .iter()
        .map(|r| {
            let color = match r.health {
                _ if r.unmonitored => "#59636e",
                Health::Ok => "#1a7f37",
                Health::Warning => "#9a6700",
                Health::Critical | Health::Expired => "#cf222e",
            };
            format!(
                "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td style=\"color:{color};font-weight:600\">{} ({}d)</td><td><code>{}</code></td></tr>",
                esc(&r.server),
                esc(&if r.unmonitored { format!("{} (not monitored)", r.sites.join(", ")) } else { r.sites.join(", ") }),
                esc(&r.dns_names.join(", ")),
                esc(&r.issuer),
                util::date(r.not_after),
                r.days_left,
                esc(&r.thumbprint)
            )
        })
        .collect();
    format!(
        "<!DOCTYPE html><html><head><meta charset=\"utf-8\"><title>CertSync Manager report</title><style>body{{font-family:Segoe UI,Arial,sans-serif;margin:24px;color:#1f2328}}table{{border-collapse:collapse;width:100%;font-size:13px}}td,th{{border-bottom:1px solid #d0d7de;padding:6px 8px;text-align:left}}th{{background:#f6f8fa}}</style></head><body><h2>CertSync Manager certificate report</h2><p>Generated {}</p><table><tr><th>Server / endpoint</th><th>Sites</th><th>Names</th><th>Issuer</th><th>Expires</th><th>Thumbprint</th></tr>{body}</table></body></html>",
        util::iso(generated)
    )
}

pub fn test_server(server: &Server, cfg: &Config, paths: &Paths) -> Result<Inventory, String> {
    targets::inventory(server, cfg, paths)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unmonitored_sites_raise_no_alerts() {
        let dir = std::env::temp_dir().join(format!("certsync-monitor-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut cfg = Config::default();
        cfg.alerts.event_log.enabled = false;
        cfg.general.alert_unbound_certs = true;
        cfg.general.critical_days = 40_000;
        cfg.general.warn_days = 40_000;
        cfg.servers = vec![crate::npm::tests::mock_server()];
        let app = App::new(Paths { config: dir.join("config.toml"), dir: dir.clone() }, cfg);
        let open = |skip: &[&str]| {
            app.cfg.write().unwrap().servers[0].unmonitored_sites = skip.iter().map(|s| s.to_string()).collect();
            let run = app.scan(&app.config());
            assert!(run.errors.is_empty(), "{:?}", run.errors);
            app.read_alerts(|s| s.alerts.iter().filter(|a| !a.resolved).map(|a| a.message.clone()).collect::<Vec<_>>())
        };
        let all = open(&[]);
        assert_eq!(all.len(), 2, "{all:?}");
        let shared = open(&["blog.example.test", "API.example.test"]);
        assert_eq!(shared.len(), 1, "{shared:?}");
        assert!(shared[0].contains("shop.example.test"), "{shared:?}");
        let rows = app.cert_rows(&app.config());
        assert_eq!(rows.iter().filter(|r| !r.unmonitored).map(|r| r.sites.clone()).collect::<Vec<_>>(), [["shop.example.test"]]);
        assert_eq!(rows.iter().filter(|r| r.unmonitored).count(), 2);
        assert!(open(&["blog.example.test", "api.example.test", "shop.example.test"]).is_empty());
        assert_eq!(open(&[]).len(), 2);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn selection_matches_exact_binding_case_insensitively() {
        let s = Selection { server: "Web Farm".into(), site: "Portal".into(), binding: "*:443:portal.example.com".into() };
        assert!(s.matches("web farm", "PORTAL", "*:443:Portal.EXAMPLE.com"));
        assert!(!s.matches("Web Farm", "Portal", "*:443:shop.example.com"));
        assert!(!s.matches("Other", "Portal", "*:443:portal.example.com"));
    }
}
