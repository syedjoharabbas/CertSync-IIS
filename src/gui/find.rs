use crate::app::{CertSyncApp, Msg, Page, ServerEdit};
use crate::theme::{self, crit, ink, ink2, meta, warn};
use certsync::config::{Config, Server};
use certsync::iis::Health;
use certsync::lookup::{LookupResult, Match, NotSearched, Probe};
use eframe::egui::{self, CornerRadius, Frame, Margin, RichText, Ui};
use serde_json::json;
use std::sync::atomic::{AtomicU64, Ordering};

static SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Default)]
pub struct Finder {
    query: String,
    seq: u64,
    running: bool,
    result: Option<LookupResult>,
    error: Option<String>,
    focus: bool,
    saving: bool,
    scan_started: i64,
}

enum Action {
    Find,
    Close,
    Certificates,
    AddServer,
    Scan,
    Monitor,
}

struct View {
    now: i64,
    warn_days: i64,
    critical_days: i64,
    last_scan: i64,
    scanning: bool,
    saving: bool,
    scan_started: bool,
    scan_done: bool,
    can_save: bool,
    server_added: bool,
    known_disabled: bool,
    settings_dirty: bool,
}

#[derive(PartialEq)]
enum Known {
    Disabled,
    Unsearched,
    Searched,
}

fn known(r: &LookupResult, v: &View) -> Option<Known> {
    if r.known_server.is_empty() || !r.matches.is_empty() {
        return None;
    }
    Some(if v.known_disabled {
        Known::Disabled
    } else if r.not_searched.iter().any(|n| n.server == r.known_server) {
        Known::Unsearched
    } else {
        Known::Searched
    })
}

const STEP_BUTTON: f32 = 172.0;

fn cn(dn: &str) -> &str {
    dn.split(',').map(str::trim).find_map(|p| p.strip_prefix("CN=")).unwrap_or(dn).trim()
}

fn clip(s: &str, n: usize) -> String {
    if s.chars().count() > n { format!("{}…", s.chars().take(n).collect::<String>().trim_end()) } else { s.to_string() }
}

fn days(n: i64) -> String {
    if n == 1 { "1 day".into() } else { format!("{n} days") }
}

fn check_failed(r: &LookupResult) -> bool {
    !r.check_error.is_empty()
}

fn monitor_port(r: &LookupResult) -> u16 {
    if r.monitor_port > 0 { r.monitor_port } else { r.port }
}

fn ports_text(ports: &[u16]) -> String {
    let list: Vec<String> = ports.iter().map(u16::to_string).collect();
    format!("{} {}", if ports.len() == 1 { "port" } else { "ports" }, list.join(", "))
}

fn binding_target(r: &LookupResult) -> String {
    if r.port_given { format!("{} on port {}", r.host, r.port) } else { r.host.clone() }
}

fn kind_label(kind: &str) -> &'static str {
    match kind {
        "host" => "Host name",
        "wildcard" => "Wildcard host name",
        "default" => "Catch-all binding",
        _ => "Binding",
    }
}

fn served_badge(served: &str) -> (&'static str, &'static str) {
    match served {
        "same" => ("Serving", "ok"),
        "different" => ("Different from live", "warning"),
        "elsewhere" => ("Elsewhere", "neutral"),
        _ => ("Not checked", "pending"),
    }
}

fn served_tip(served: &str) -> Option<&'static str> {
    match served {
        "elsewhere" => Some("This server isn't the one this address points to"),
        _ => None,
    }
}

fn health_badge(not_after: i64, v: &View) -> (&'static str, &'static str) {
    match certsync::iis::health(not_after, v.now, v.warn_days, v.critical_days) {
        Health::Ok => ("healthy", "ok"),
        Health::Warning => ("warning", "warning"),
        Health::Critical => ("critical", "critical"),
        Health::Expired => ("expired", "expired"),
    }
}

fn expires(not_after: i64, now: i64) -> String {
    let d = certsync::util::days_left(not_after, now);
    let when = theme::local_time(not_after, false);
    if not_after <= now { format!("expired {when} ({} ago)", days(-d)) } else { format!("expires {when} (in {})", days(d)) }
}

fn monitored(cfg: &Config, r: &LookupResult) -> bool {
    cfg.endpoints.iter().any(|e| e.port == monitor_port(r) && e.host.trim().trim_end_matches('.').eq_ignore_ascii_case(&r.host))
}

fn thumb(ui: &mut Ui, value: &str, n: usize) -> bool {
    if value.is_empty() {
        ui.label(meta("none"));
        return false;
    }
    let r = ui.link(RichText::new(clip(value, n)).monospace().size(13.0)).on_hover_text(format!("{value}\nClick to copy"));
    theme::copy_menu(&r, value);
    r.clicked()
}

fn copyable(ui: &mut Ui, text: RichText, value: &str) {
    let r = ui.add(egui::Label::new(text).wrap());
    theme::copy_menu(&r, value);
}

fn heading(ui: &mut Ui, text: &str) {
    ui.add_space(14.0);
    ui.label(theme::strong(text).color(ink()));
    ui.add_space(2.0);
}

fn step(ui: &mut Ui, enabled: bool, label: &str, text: &str) -> bool {
    let mut clicked = false;
    ui.horizontal(|ui| {
        ui.allocate_ui_with_layout(egui::vec2(STEP_BUTTON, ui.spacing().interact_size.y), egui::Layout::left_to_right(egui::Align::Center), |ui| {
            ui.set_width(STEP_BUTTON);
            clicked = ui.add_enabled(enabled, egui::Button::new(label)).clicked();
        });
        ui.add(egui::Label::new(meta(text)).wrap());
    });
    clicked
}

fn note(ui: &mut Ui, text: RichText) {
    ui.add(egui::Label::new(text).wrap());
}

impl CertSyncApp {
    pub fn open_finder(&mut self, query: &str, run: bool) {
        self.finder = Some(Finder { query: query.trim().to_string(), focus: true, ..Default::default() });
        if run {
            self.run_find();
        }
    }

    fn run_find(&mut self) {
        let connected = self.client.is_some();
        let Some(f) = &mut self.finder else { return };
        let query = f.query.trim().to_string();
        f.result = None;
        f.error = None;
        f.running = false;
        f.scan_started = 0;
        if let Err(e) = certsync::lookup::parse_target(&query) {
            f.error = Some(e);
            return;
        }
        if !connected {
            f.error = Some("CertSync is not connected.".into());
            return;
        }
        let seq = SEQ.fetch_add(1, Ordering::Relaxed) + 1;
        f.seq = seq;
        f.running = true;
        self.request(move |c| Msg::Lookup(seq, c.post("/api/lookup", &json!({ "query": query }))));
    }

    pub fn finder_result(&mut self, seq: u64, r: Result<LookupResult, String>) {
        let Some(f) = self.finder.as_mut().filter(|f| f.seq == seq && f.running) else { return };
        f.running = false;
        match r {
            Ok(res) => f.result = Some(res),
            Err(e) => f.error = Some(e),
        }
    }

    pub fn finder_saved(&mut self, cfg: Option<&Config>, scan: bool) {
        if let Some(f) = &mut self.finder {
            f.saving = false;
            if let (Some(cfg), Some(r)) = (cfg, &mut f.result) {
                r.monitored = monitored(cfg, r);
            }
        }
        if scan {
            self.finder_scan();
        }
    }

    fn finder_scan(&self) {
        let sent = certsync::util::now();
        self.request(move |c| Msg::FindScan(sent, c.post::<serde_json::Value>("/api/run", &json!({ "job": "scan" })).map(|_| "Scan started".to_string())));
    }

    pub fn finder_scan_queued(&mut self, sent: i64, ok: bool) {
        if let Some(f) = self.finder.as_mut().filter(|_| ok) {
            f.scan_started = sent;
        }
    }

    pub fn finder_shortcut(&mut self) {
        match &mut self.finder {
            Some(f) => f.focus = true,
            None => self.open_finder("", false),
        }
    }

    fn certificates_query(&self, r: &LookupResult) -> String {
        let finds = |q: &str| {
            self.state.as_ref().is_some_and(|s| {
                s.certs.iter().any(|c| {
                    [c.server.as_str(), &c.subject, &c.issuer, &c.thumbprint]
                        .into_iter()
                        .chain(c.dns_names.iter().map(String::as_str))
                        .chain(c.sites.iter().map(String::as_str))
                        .chain(c.bindings.iter().map(String::as_str))
                        .any(|f| f.to_lowercase().contains(q))
                })
            })
        };
        match r.matches.first() {
            Some(m) if !finds(&r.host) && !m.thumbprint.is_empty() => m.thumbprint.clone(),
            _ => r.host.clone(),
        }
    }

    pub fn find_dialog(&mut self, ctx: &egui::Context) {
        let settings_dirty = self.settings_dirty();
        let Some(f) = &mut self.finder else { return };
        let state = self.state.as_ref();
        let general = self.cfg.as_ref().map(|c| (c.general.warn_days, c.general.critical_days));
        let (warn_days, critical_days) = state.map(|s| (s.warn_days, s.critical_days)).or(general).unwrap_or((30, 7));
        let skipped: Vec<&str> = f.result.iter().flat_map(|r| r.not_searched.iter().map(|n| n.server.as_str())).collect();
        let last_scan = state
            .map(|s| s.servers.iter().filter(|x| x.enabled && x.checked > 0 && !skipped.contains(&x.name.as_str())).map(|x| x.checked).min().unwrap_or(0))
            .unwrap_or(0);
        let scanning = state.is_some_and(|s| s.running.as_deref() == Some("scan"));
        let scan_done = f.scan_started > 0 && !scanning && state.and_then(|s| s.last_scan.as_ref()).is_some_and(|l| l.finished >= f.scan_started);
        let suggested = f.result.as_ref().map(|r| r.suggest_host.as_str()).unwrap_or_default();
        let server_added = !suggested.is_empty() && self.cfg.as_ref().is_some_and(|c| c.servers.iter().any(|x| x.host.trim().eq_ignore_ascii_case(suggested)));
        let known_server = f.result.as_ref().map(|r| r.known_server.as_str()).unwrap_or_default();
        let known_disabled = !known_server.is_empty() && self.cfg.as_ref().is_some_and(|c| c.servers.iter().any(|x| x.label() == known_server && !x.enabled));
        let v = View {
            now: state.map(|s| s.now).unwrap_or_else(certsync::util::now),
            warn_days,
            critical_days,
            last_scan,
            scanning,
            saving: f.saving,
            scan_started: f.scan_started > 0,
            scan_done,
            can_save: self.cfg.is_some(),
            server_added,
            known_disabled,
            settings_dirty,
        };
        let mut action = None;
        let mut copied = None;
        let closed = theme::dialog(ctx, "find", 960.0, "Find a site", |ui, footer| {
            if footer {
                if let Some(r) = &f.result {
                    ui.label(meta(format!("Checked {}", theme::local_time(r.checked, true))));
                }
                theme::push_right(ui, |ui| {
                    if ui.button("Close").clicked() {
                        action = Some(Action::Close);
                    }
                });
                return;
            }
            theme::hint(ui, "Shows the certificate a site serves now, where it's hosted, and which IIS binding serves it. Nothing is changed.");
            ui.add_space(6.0);
            let label = ui.label(RichText::new("Site address").color(ink2()));
            ui.horizontal(|ui| {
                let w = (ui.available_width() - 96.0).max(160.0);
                let r = theme::text_field(ui, &mut f.query, "e.g. shop.example.com or https://shop.example.com:8443", w).labelled_by(label.id);
                if f.focus {
                    r.request_focus();
                    f.focus = false;
                }
                let enter = r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                let go = ui.add_enabled_ui(!f.running, |ui| theme::primary(ui, "Find")).inner.clicked();
                if (go || enter) && !f.running {
                    action = Some(Action::Find);
                    f.focus = enter;
                }
            });
            if f.running {
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label(RichText::new("Looking up…").color(ink2()));
                });
            }
            if let Some(e) = &f.error {
                ui.add_space(8.0);
                copyable(ui, RichText::new(e).color(crit()), e);
            }
            if let Some(r) = &f.result {
                ui.add_space(12.0);
                result_body(ui, r, &v, &mut action, &mut copied);
            }
        });
        if closed && action.is_none() {
            action = Some(Action::Close);
        }
        if let Some(t) = copied {
            ctx.copy_text(t);
            self.toast("Thumbprint copied", false);
        }
        let Some(action) = action else { return };
        let result = self.finder.as_ref().and_then(|f| f.result.clone());
        match (action, result) {
            (Action::Find, _) => self.run_find(),
            (Action::Close, _) => self.finder = None,
            (Action::Certificates, Some(r)) => {
                self.cert_query = self.certificates_query(&r);
                self.cert_filter = 0;
                self.finder = None;
                self.go(Page::Certificates);
            }
            (Action::AddServer, Some(r)) => {
                let original = r.reverse.iter().find(|x| x.ip == r.suggest_ip && !x.name.trim().is_empty()).map_or(r.suggest_host.as_str(), |x| x.name.trim());
                let name = original.split('.').next().unwrap_or_default().to_string();
                self.server_edit = Some(ServerEdit::new(None, Server { name, host: r.suggest_host.clone(), ..Server::default() }, Vec::new(), true));
            }
            (Action::Scan, _) => self.finder_scan(),
            (Action::Monitor, Some(r)) => {
                let Some(mut cfg) = self.cfg.clone() else { return };
                if monitored(&cfg, &r) {
                    self.finder_saved(Some(&cfg), false);
                    return;
                }
                cfg.endpoints.push(certsync::config::Endpoint { host: r.host.clone(), port: monitor_port(&r), sni: String::new() });
                if let Some(f) = &mut self.finder {
                    f.saving = true;
                }
                self.save_config(cfg, "Endpoint added");
            }
            _ => {}
        }
    }
}

fn result_body(ui: &mut Ui, r: &LookupResult, v: &View, action: &mut Option<Action>, copied: &mut Option<String>) {
    summary(ui, r, v);

    heading(ui, "Certificate users get");
    if r.probes.is_empty() {
        theme::hint(ui, if r.addresses.is_empty() && !check_failed(r) { "Not checked, because the address did not resolve." } else { "Not checked." });
    }
    for (i, p) in r.probes.iter().enumerate() {
        if i > 0 {
            ui.add_space(10.0);
        }
        ui.scope(|ui| probe(ui, p, v, copied));
    }

    heading(ui, "Address");
    address(ui, r);

    heading(ui, "In IIS");
    if r.matches.is_empty() {
        let mut text = if r.port_given {
            format!("No HTTPS binding on your servers serves {} on port {}.", r.host, r.port)
        } else {
            "No HTTPS binding on your servers serves this address.".to_string()
        };
        if r.port_given && !r.other_ports.is_empty() {
            text.push_str(&format!(" Your servers have bindings for it on {}; search without a port to see them.", ports_text(&r.other_ports)));
        }
        theme::hint(ui, &text);
    } else {
        theme::wide(ui, |ui| matches_table(ui, &r.matches, copied));
    }
    let scanned = if r.matches.is_empty() { v.last_scan } else { r.matches.iter().map(|m| m.scanned).filter(|t| *t > 0).min().unwrap_or(0) };
    if scanned > 0 {
        theme::hint(ui, &format!("Based on the last scan, {}.", theme::relative(scanned, v.now)));
    }
    server_notes(ui, "Not searched", &r.not_searched);
    server_notes(ui, "Older data", &r.stale);

    heading(ui, "Next steps");
    next_steps(ui, r, v, action);
}

fn server_notes(ui: &mut Ui, label: &str, notes: &[NotSearched]) {
    if notes.is_empty() {
        return;
    }
    let full: Vec<String> = notes.iter().map(|n| format!("{} ({})", n.server, n.reason)).collect();
    let brief: Vec<String> = notes.iter().map(|n| format!("{} ({})", n.server, clip(&n.reason, 90))).collect();
    let full = format!("{label}: {}", full.join(", "));
    let r = ui.add(egui::Label::new(RichText::new(format!("{label}: {}", brief.join(", "))).size(13.0).color(warn())).wrap()).on_hover_text(&full);
    theme::copy_menu(&r, &full);
}

fn summary(ui: &mut Ui, r: &LookupResult, v: &View) {
    let first = r.matches.first();
    let hosted = first.map(|m| {
        let more = r.matches.len() - 1;
        let more = match more {
            0 => String::new(),
            1 => " and 1 more binding".into(),
            n => format!(" and {n} more bindings"),
        };
        format!("Hosted on {}: site {} ({}){more}", m.server, m.site, m.binding)
    });
    let (badge, status, line, detail) = match first {
        Some(m) if m.served == "different" => ("Different from live", "warning", "Users get a different certificate from the one bound in IIS".to_string(), hosted),
        Some(m) => {
            let (b, s) = served_badge(&m.served);
            (b, s, hosted.unwrap_or_default(), None)
        }
        None if check_failed(r) => ("Check failed", "error", format!("CertSync couldn't run the live check for {}", r.host), None),
        None if r.addresses.is_empty() && !r.dns_error.is_empty() => ("Not resolved", "error", format!("{} could not be resolved", r.host), None),
        None => {
            let line = match known(r, v) {
                Some(Known::Disabled) => format!("{} points at {}, which is disabled in CertSync", r.host, r.known_server),
                Some(Known::Unsearched) => format!("{} points at {}, which CertSync couldn't search", r.host, r.known_server),
                Some(Known::Searched) if r.port_given => format!("{} points at {}, but its last scan has no binding for it on port {}", r.host, r.known_server, r.port),
                Some(Known::Searched) => format!("{} points at {}, but its last scan has no binding for it", r.host, r.known_server),
                None => "Not found on your servers".to_string(),
            };
            ("Not found", "warning", line, None)
        }
    };
    let stale = first.filter(|m| r.stale.iter().any(|s| s.server == m.server)).map(|m| format!("{}'s last scan failed, so this comes from older data.", m.server));
    Frame::new().fill(theme::surface2()).corner_radius(CornerRadius::same(8)).inner_margin(Margin::symmetric(14, 10)).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.spacing_mut().item_spacing.y = 4.0;
        theme::badge(ui, badge, status);
        copyable(ui, theme::strong(&line).size(15.0).color(ink()), &line);
        if let Some(d) = detail {
            copyable(ui, RichText::new(&d).color(ink2()), &d);
        }
        if let Some(s) = stale {
            copyable(ui, RichText::new(&s).color(warn()), &s);
        }
    });
}

fn probe(ui: &mut Ui, p: &Probe, v: &View, copied: &mut Option<String>) {
    ui.spacing_mut().interact_size.y = 22.0;
    ui.spacing_mut().item_spacing.y = 4.0;
    ui.horizontal_wrapped(|ui| {
        ui.label(theme::strong(format!("Port {}", p.port)).color(ink()));
        if !p.ip.is_empty() {
            ui.label(meta(format!("from {}", p.ip)));
        }
        match (&p.cert, p.ok) {
            (Some(c), true) if c.not_after > 0 => {
                let (text, status) = health_badge(c.not_after, v);
                theme::badge(ui, text, status);
            }
            (_, false) => theme::badge(ui, "no answer", "error"),
            _ => {}
        }
    });
    if !p.ok {
        let e = if p.error.is_empty() { "The TLS connection failed." } else { p.error.as_str() };
        copyable(ui, RichText::new(e).size(13.0).color(crit()), e);
        return;
    }
    let Some(c) = &p.cert else {
        theme::hint(ui, "Connected, but the certificate could not be read.");
        return;
    };
    ui.scope(|ui| {
        ui.spacing_mut().item_spacing.y = 2.0;
        let names = if c.dns_names.is_empty() { cn(&c.subject).to_string() } else { c.dns_names.join(", ") };
        let r = ui.add(egui::Label::new(RichText::new(&names).color(ink())).wrap()).on_hover_text(&c.subject);
        theme::copy_menu(&r, &names);
        let issued = format!("Issued by {}", cn(&c.issuer));
        let line = if c.not_after > 0 { format!("{issued} · {}", expires(c.not_after, v.now)) } else { issued };
        copyable(ui, meta(&line), &line);
        ui.horizontal(|ui| {
            ui.label(meta("Thumbprint"));
            if thumb(ui, &c.thumbprint, 40) {
                *copied = Some(c.thumbprint.clone());
            }
        });
    });
}

fn address(ui: &mut Ui, r: &LookupResult) {
    if !r.addresses.is_empty() || !r.server_header.is_empty() {
        egui::Grid::new("find-address").num_columns(2).spacing([24.0, 6.0]).show(ui, |ui| {
            for a in &r.addresses {
                let r2 = ui.label(RichText::new(a).monospace().color(ink()));
                theme::copy_menu(&r2, a);
                match r.reverse.iter().find(|x| x.ip == *a).map(|x| x.name.trim()).filter(|n| !n.is_empty()) {
                    Some(name) => {
                        let r2 = ui.label(RichText::new(name).color(ink2())).on_hover_text("Reverse DNS name");
                        theme::copy_menu(&r2, name);
                    }
                    None => {
                        ui.label(meta("no reverse name"));
                    }
                }
                ui.end_row();
            }
            if !r.server_header.is_empty() {
                ui.label(meta("Server header"));
                let r2 = ui.label(RichText::new(&r.server_header).color(ink2()));
                theme::copy_menu(&r2, &r.server_header);
                ui.end_row();
            }
        });
    }
    if check_failed(r) {
        copyable(ui, RichText::new(&r.check_error).size(13.0).color(crit()), &r.check_error);
    }
    if !r.dns_error.is_empty() {
        copyable(ui, RichText::new(&r.dns_error).size(13.0).color(crit()), &r.dns_error);
    } else if r.addresses.is_empty() && !check_failed(r) {
        theme::hint(ui, "No addresses found.");
    }
}

fn matches_table(ui: &mut Ui, matches: &[Match], copied: &mut Option<String>) {
    let cols = [0.18, 0.18, 0.33, 0.31, 130.0];
    theme::table(ui, "find-matches", &cols).header(30.0, |mut r| theme::head(&mut r, &["Server", "Site", "Binding", "Certificate", "Status"])).body(|mut body| {
        for m in matches {
            body.row(52.0, |mut row| {
                row.col(|ui| {
                    let r = ui.label(&m.server);
                    theme::copy_menu(&r, &m.server);
                });
                row.col(|ui| {
                    let r = ui.label(theme::strong(&m.site).color(ink()));
                    theme::copy_menu(&r, &m.site);
                });
                row.col(|ui| {
                    ui.vertical(|ui| {
                        ui.spacing_mut().item_spacing.y = 1.0;
                        let r = ui.label(RichText::new(&m.binding).monospace()).on_hover_text(&m.binding);
                        theme::copy_menu(&r, &m.binding);
                        let kind = ui.label(meta(kind_label(&m.kind)));
                        if m.kind == "default" {
                            kind.on_hover_text("No host name: this binding answers any name that reaches this address and port");
                        }
                    });
                });
                row.col(|ui| {
                    ui.vertical(|ui| {
                        ui.spacing_mut().item_spacing.y = 1.0;
                        if m.thumbprint.is_empty() && m.ccs {
                            ui.label("Centralized Certificate Store").on_hover_text("IIS picks the certificate from the Centralized Certificate Store by host name");
                            return;
                        }
                        if m.subject.is_empty() {
                            ui.label(meta("not in the store"));
                        } else {
                            let r = ui.label(cn(&m.subject)).on_hover_text(&m.subject);
                            theme::copy_menu(&r, &m.subject);
                        }
                        ui.horizontal(|ui| {
                            ui.spacing_mut().item_spacing.x = 6.0;
                            if thumb(ui, &m.thumbprint, 10) {
                                *copied = Some(m.thumbprint.clone());
                            }
                            if m.not_after > 0 {
                                ui.label(meta(theme::local_time(m.not_after, false)));
                            }
                        });
                    });
                });
                row.col(|ui| {
                    let (text, status) = served_badge(&m.served);
                    let badge = ui.scope(|ui| theme::badge(ui, text, status)).response;
                    if let Some(tip) = served_tip(&m.served) {
                        badge.on_hover_text(tip);
                    }
                });
            });
        }
    });
}

fn next_steps(ui: &mut Ui, r: &LookupResult, v: &View, action: &mut Option<Action>) {
    ui.spacing_mut().item_spacing.y = 10.0;
    if r.matches.iter().any(|m| m.served == "different") {
        note(
            ui,
            RichText::new("Users get a different certificate from the one bound in IIS. Something in front of the server (like a load balancer) or another binding may be answering.")
                .color(warn()),
        );
    }
    if !r.matches.is_empty() && step(ui, true, "Show in Certificates", "Opens the Certificates page filtered to this site.") {
        *action = Some(Action::Certificates);
    }
    if !r.suggest_host.is_empty() {
        let mut job = egui::text::LayoutJob::default();
        let font = egui::TextStyle::Body.resolve(ui.style());
        let bold = egui::FontId::new(font.size, egui::FontFamily::Name("semibold".into()));
        job.append("This site is on ", 0.0, egui::TextFormat::simple(font.clone(), ink2()));
        job.append(&r.suggest_host, 0.0, egui::TextFormat::simple(bold, ink()));
        let ip = if r.suggest_ip.is_empty() { String::new() } else { format!(" ({})", r.suggest_ip) };
        job.append(&format!("{ip}, which isn't in your server list."), 0.0, egui::TextFormat::simple(font, ink2()));
        ui.add(egui::Label::new(job).wrap());
        if v.server_added {
            note(ui, RichText::new(format!("{} is now in your server list.", r.suggest_host)).color(ink2()));
        } else if step(ui, !v.settings_dirty, "Add server…", "Opens the server form filled in. After you save, CertSync scans it; then click Find again.") {
            *action = Some(Action::AddServer);
        }
    } else if r.matches.is_empty() && r.known_server.is_empty() && !r.addresses.is_empty() && !check_failed(r) {
        note(ui, RichText::new("Couldn't identify the IIS server behind this address. It may be behind a load balancer, or not run IIS.").color(ink2()));
    }
    let kind = known(r, v);
    let text = match kind {
        Some(Known::Disabled) => format!("This address points at {}, which is disabled. Enable it in Servers to search its bindings.", r.known_server),
        Some(Known::Unsearched) => format!("This address points at {}, but it has no completed scan to search.", r.known_server),
        Some(Known::Searched) => {
            let mut t = format!("This address points at {}, but its last scan has no binding for {}.", r.known_server, binding_target(r));
            if r.port_given && !r.other_ports.is_empty() {
                t.push_str(&format!(" Your servers have bindings for {} on {}.", r.host, ports_text(&r.other_ports)));
            }
            t
        }
        None => String::new(),
    };
    if !text.is_empty() {
        note(ui, RichText::new(text).color(ink2()));
    }
    if matches!(kind, Some(Known::Unsearched | Known::Searched)) && step(ui, !v.scanning, "Scan now", "Checks every server again; then click Find again.") {
        *action = Some(Action::Scan);
    }
    if v.scan_started {
        ui.horizontal(|ui| {
            let text = if v.scanning {
                ui.add(egui::Spinner::new().size(14.0).color(theme::accent()));
                "Scanning… Click Find again when it finishes."
            } else if v.scan_done {
                "The scan has finished. Click Find to look again."
            } else {
                "Scan started. Click Find again when it finishes."
            };
            ui.add(egui::Label::new(RichText::new(text).color(ink2())).wrap());
        });
    }
    if r.addresses.is_empty() && !r.dns_error.is_empty() && !check_failed(r) {
        note(ui, RichText::new("Check the address, and that this machine can resolve it, then click Find again.").color(ink2()));
        return;
    }
    let port = monitor_port(r);
    let address = if r.host.contains(':') { format!("[{}]:{port}", r.host) } else { format!("{}:{port}", r.host) };
    let why = if port != r.port { " (the only port it's bound on)" } else { "" };
    let (label, text) = if r.monitored {
        ("Already monitored", format!("{address} is already a TLS endpoint, checked for expiry on every scan."))
    } else {
        ("Monitor this address", format!("Adds {address}{why} as a TLS endpoint, checked for expiry on every scan."))
    };
    if step(ui, !r.monitored && !v.saving && v.can_save && !v.settings_dirty, label, &text) {
        *action = Some(Action::Monitor);
    }
    if v.settings_dirty && (!r.monitored || (!r.suggest_host.is_empty() && !v.server_added)) {
        note(ui, RichText::new("Settings has unsaved changes. Save or revert them first to add a server or endpoint from here.").color(warn()));
    }
}
