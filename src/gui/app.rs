use crate::backend::{self, Backend, Mode};
use crate::client::{Client, ConfigSaved, InboxData, UiState};
use crate::find::Finder;
use crate::settings::SettingsBuf;
use crate::theme::{self, accent, crit, icons, ink, ink2, muted};
use certsync::config::{Config, Endpoint, Server};
use certsync::engine::RunSummary;
use certsync::lookup::LookupResult;
use certsync::requests::CsrRequest;
use eframe::egui::{self, Color32, CornerRadius, Frame, Margin, RichText, Ui};
use serde_json::{Value, json};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::time::{Duration, Instant};

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Page {
    Dashboard,
    Certificates,
    Inbox,
    Servers,
    Alerts,
    Activity,
    Settings,
}

pub enum Msg {
    Connected(Result<(Backend, Client), String>),
    State(Result<UiState, String>),
    Config(Result<Config, String>),
    Saved(Result<ConfigSaved, String>, String),
    Inbox(Result<InboxData, String>),
    Requests(Result<Vec<CsrRequest>, String>),
    CsrCreated(Result<CsrRequest, String>),
    ServerTest(Result<(String, Vec<String>), String>),
    Done(Result<String, String>),
    Plan(Result<RunSummary, String>),
    Lookup(u64, Result<LookupResult, String>),
    FindScan(i64, Result<String, String>),
    Access(Result<Value, String>),
}

/// The "Sync now" review window: planned binding changes the user can tick before applying.
pub struct Review {
    pub plan: Option<RunSummary>,
    pub error: Option<String>,
    pub picked: Vec<bool>,
}

pub enum Conn {
    Connecting(String),
    Ready,
    Failed(String),
}

struct Toast {
    text: String,
    error: bool,
    until: Option<Instant>,
}

pub enum Confirm {
    RemoveServer(usize),
    RemoveEndpoint(usize),
    Rollback(u64),
    DeleteRequest(String),
    RemoveUpload(String),
    SwitchMode(Mode),
}

pub struct ServerEdit {
    pub index: Option<usize>,
    pub server: Server,
    /// Site names CertSync has seen on this server, offered as checkboxes.
    pub known_sites: Vec<String>,
    pub new_site: String,
    pub testing: bool,
    pub test: Option<Result<String, String>>,
    pub scan_after: bool,
    pub sites_requested: bool,
    pub key_file: String,
    pub key_error: Option<String>,
}

impl ServerEdit {
    pub fn new(index: Option<usize>, server: Server, known_sites: Vec<String>, scan_after: bool) -> ServerEdit {
        ServerEdit {
            index,
            server,
            known_sites,
            new_site: String::new(),
            testing: false,
            test: None,
            scan_after,
            sites_requested: false,
            key_file: String::new(),
            key_error: None,
        }
    }
}

#[derive(Default)]
pub struct CsrForm {
    pub common_name: String,
    pub sans: String,
    pub organization: String,
    pub org_unit: String,
    pub locality: String,
    pub state: String,
    pub country: String,
    pub key_type: String,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ThemePref {
    System,
    Light,
    Dark,
}

/// Per-user window preferences in %APPDATA%\CertSync Manager\ui.json.
mod prefs {
    use serde_json::Value;

    fn path() -> Option<std::path::PathBuf> {
        let base = std::path::PathBuf::from(std::env::var_os("APPDATA")?);
        let path = base.join("CertSync Manager").join("ui.json");
        let old = base.join("CertSync IIS").join("ui.json");
        if !path.exists() && old.exists() && std::fs::create_dir_all(path.parent()?).is_ok() {
            let _ = std::fs::copy(old, &path);
        }
        Some(path)
    }

    pub fn read() -> Value {
        path()
            .and_then(|p| std::fs::read_to_string(p).ok())
            .and_then(|t| serde_json::from_str::<Value>(&t).ok())
            .filter(Value::is_object)
            .unwrap_or_else(|| serde_json::json!({}))
    }

    pub fn write(key: &str, value: Value) {
        let Some(p) = path() else { return };
        let mut all = read();
        all[key] = value;
        if let Some(dir) = p.parent() {
            let _ = std::fs::create_dir_all(dir);
        }
        let _ = std::fs::write(p, all.to_string());
    }
}

pub const ZOOM_MIN: f32 = 0.7;
pub const ZOOM_MAX: f32 = 2.0;

pub fn load_zoom() -> f32 {
    prefs::read()["zoom"].as_f64().map(|z| (z as f32).clamp(ZOOM_MIN, ZOOM_MAX)).unwrap_or(1.0)
}

pub fn save_zoom(z: f32) {
    prefs::write("zoom", json!((z * 100.0).round() / 100.0));
}

impl ThemePref {
    pub fn load() -> ThemePref {
        match prefs::read()["theme"].as_str() {
            Some("light") => ThemePref::Light,
            Some("dark") => ThemePref::Dark,
            _ => ThemePref::System,
        }
    }

    pub fn save(self) {
        let name = match self {
            ThemePref::System => "system",
            ThemePref::Light => "light",
            ThemePref::Dark => "dark",
        };
        prefs::write("theme", json!(name));
    }

    pub fn egui(self) -> egui::ThemePreference {
        match self {
            ThemePref::System => egui::ThemePreference::System,
            ThemePref::Light => egui::ThemePreference::Light,
            ThemePref::Dark => egui::ThemePreference::Dark,
        }
    }
}
pub struct CertSyncApp {
    pub ctx: egui::Context,
    tx: Sender<Msg>,
    rx: Receiver<Msg>,
    pub backend: Option<Backend>,
    pub client: Option<Client>,
    pub conn: Conn,
    pub page: Page,
    pub state: Option<UiState>,
    polling: bool,
    last_poll: Option<Instant>,
    toasts: Vec<Toast>,
    pub confirm: Option<Confirm>,
    pub cfg: Option<Config>,
    pub settings: Option<SettingsBuf>,
    pub settings_base: String,
    /// Server chosen on the Dashboard; None = all.
    pub dash_server: Option<String>,
    pub cert_query: String,
    pub cert_filter: u8,
    pub alert_filter: &'static str,
    pub inbox: Option<InboxData>,
    pub requests: Vec<CsrRequest>,
    pub upload_pw: String,
    pub csr: CsrForm,
    pub csr_view: Option<CsrRequest>,
    pub busy: Option<String>,
    pub server_edit: Option<ServerEdit>,
    pub new_endpoint: Endpoint,
    pub open_server: Option<usize>,
    pub svc_account: String,
    pub svc_password: String,
    pub review: Option<Review>,
    /// Addresses, codes and fingerprints of browser access and the helper service.
    pub access: Value,
    pub finder: Option<Finder>,
    launch_find: Option<String>,
    pub theme_pref: ThemePref,
    title_dark: Option<bool>,
    pub zoom: f32,
    zoom_changed: Option<Instant>,
}

impl CertSyncApp {
    pub fn new(cc: &eframe::CreationContext<'_>) -> Self {
        theme::apply(&cc.egui_ctx);
        let (tx, rx) = channel();
        let app = CertSyncApp {
            ctx: cc.egui_ctx.clone(),
            tx,
            rx,
            backend: None,
            client: None,
            conn: Conn::Connecting("Starting CertSync…".into()),
            page: Page::Dashboard,
            state: None,
            polling: false,
            last_poll: None,
            toasts: Vec::new(),
            confirm: None,
            cfg: None,
            settings: None,
            settings_base: String::new(),
            dash_server: None,
            cert_query: String::new(),
            cert_filter: 0,
            alert_filter: "open",
            inbox: None,
            requests: Vec::new(),
            upload_pw: String::new(),
            csr: CsrForm { key_type: "rsa2048".into(), ..Default::default() },
            csr_view: None,
            busy: None,
            server_edit: None,
            new_endpoint: Endpoint::default(),
            open_server: None,
            svc_account: String::new(),
            svc_password: String::new(),
            review: None,
            access: Value::Null,
            finder: None,
            launch_find: None,
            theme_pref: ThemePref::load(),
            title_dark: None,
            zoom: load_zoom(),
            zoom_changed: None,
        };
        let mut app = app;
        cc.egui_ctx.set_theme(app.theme_pref.egui());
        cc.egui_ctx.set_zoom_factor(app.zoom);
        cc.egui_ctx.options_mut(|o| o.zoom_with_keyboard = true);
        app.apply_launch_args();
        app.background(|| Msg::Connected(backend::connect()));
        app
    }

    fn background(&self, f: impl FnOnce() -> Msg + Send + 'static) {
        let (tx, ctx) = (self.tx.clone(), self.ctx.clone());
        std::thread::spawn(move || {
            let _ = tx.send(f());
            ctx.request_repaint();
        });
    }

    /// Runs an API call off the UI thread; the result comes back through `handle_messages`.
    pub fn request(&self, f: impl FnOnce(&Client) -> Msg + Send + 'static) {
        if let Some(c) = self.client.clone() {
            self.background(move || f(&c));
        }
    }

    pub fn toast(&mut self, text: impl Into<String>, error: bool) {
        let until = (!error).then(|| Instant::now() + Duration::from_secs(4));
        self.toasts.push(Toast { text: text.into(), error, until });
    }

    pub fn refresh_now(&mut self) {
        self.last_poll = None;
    }

    pub fn load_config(&self) {
        self.request(|c| Msg::Config(c.get("/api/config")));
    }

    pub fn load_inbox(&self) {
        self.request(|c| Msg::Inbox(c.get("/api/inbox")));
        self.request(|c| Msg::Requests(c.get("/api/requests")));
    }

    pub fn load_access(&self) {
        self.request(|c| Msg::Access(c.get("/api/access")));
    }

    pub fn save_config(&self, cfg: Config, toast: &str) {
        let toast = toast.to_string();
        let body = serde_json::to_value(cfg).unwrap_or(Value::Null);
        self.request(move |c| Msg::Saved(c.put("/api/config", &body), toast));
    }

    pub fn post_done(&self, path: &'static str, body: Value, ok_text: &'static str) {
        self.request(move |c| Msg::Done(c.post::<Value>(path, &body).map(|_| ok_text.to_string())));
    }

    pub fn upload(&mut self, files: Vec<std::path::PathBuf>) {
        if files.is_empty() {
            return;
        }
        let password = std::mem::take(&mut self.upload_pw);
        self.busy = Some(format!("Adding {} file(s)…", files.len()));
        self.page = Page::Inbox;
        self.request(move |c| {
            use base64::Engine;
            let mut list = Vec::new();
            for f in &files {
                match std::fs::read(f) {
                    Ok(b) => list.push(json!({
                        "name": f.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default(),
                        "data": base64::engine::general_purpose::STANDARD.encode(b),
                    })),
                    Err(e) => return Msg::Inbox(Err(format!("{}: {e}", f.display()))),
                }
            }
            Msg::Inbox(c.post("/api/inbox/upload", &json!({ "files": list, "password": password })))
        });
    }

    pub fn switch_mode(&mut self, to: Mode) {
        let Some(old) = self.backend.take() else { return };
        self.client = None;
        self.state = None;
        self.conn = Conn::Connecting(match to {
            Mode::Service => "Installing and starting the CertSync service…".into(),
            Mode::Standalone => "Removing the service and starting CertSync in this app…".into(),
        });
        let (account, password) = (self.svc_account.clone(), std::mem::take(&mut self.svc_password));
        self.background(move || {
            Msg::Connected(match to {
                Mode::Service => backend::switch_to_service(old, account, password),
                Mode::Standalone => backend::switch_to_standalone(old),
            })
        });
    }

    fn handle_messages(&mut self) {
        while let Ok(msg) = self.rx.try_recv() {
            match msg {
                Msg::Connected(Ok((b, c))) => {
                    self.backend = Some(b);
                    self.client = Some(c);
                    self.conn = Conn::Ready;
                    self.cfg = None;
                    self.settings = None;
                    self.refresh_now();
                    self.load_config();
                    if self.page == Page::Inbox {
                        self.load_inbox();
                    }
                    self.load_access();
                    if let Some(q) = self.launch_find.take() {
                        self.open_finder(&q, true);
                    }
                }
                Msg::Connected(Err(e)) => self.conn = Conn::Failed(e),
                Msg::State(r) => {
                    self.polling = false;
                    match r {
                        Ok(s) => self.state = Some(s),
                        Err(e) => {
                            if self.state.is_some() {
                                self.toast(e, true);
                            }
                        }
                    }
                }
                Msg::Config(Ok(c)) => {
                    if self.settings.is_none() || !self.settings_dirty() {
                        let buf = SettingsBuf::from(&c);
                        self.settings_base = buf.snapshot();
                        self.settings = Some(buf);
                    }
                    self.cfg = Some(c);
                }
                Msg::Config(Err(e)) => self.toast(e, true),
                Msg::Saved(Ok(saved), text) => {
                    let scan = self.server_edit.as_ref().is_some_and(|e| e.scan_after);
                    let buf = SettingsBuf::from(&saved.config);
                    self.settings_base = buf.snapshot();
                    self.settings = Some(buf);
                    self.cfg = Some(saved.config);
                    self.server_edit = None;
                    self.toast(text, false);
                    self.load_access();
                    if saved.restart_required {
                        self.toast("Restart CertSync for the API address or token change to apply.", false);
                    }
                    self.refresh_now();
                    let cfg = self.cfg.clone();
                    self.finder_saved(cfg.as_ref(), scan);
                }
                Msg::Saved(Err(e), _) => {
                    self.finder_saved(None, false);
                    self.toast(e, true);
                }
                Msg::Inbox(r) => {
                    self.busy = None;
                    match r {
                        Ok(d) => {
                            if d.saved > 0 {
                                self.toast(format!("{} file(s) added", d.saved), false);
                            }
                            self.inbox = Some(d);
                        }
                        Err(e) => self.toast(e, true),
                    }
                }
                Msg::Requests(Ok(r)) => self.requests = r,
                Msg::Requests(Err(e)) => self.toast(e, true),
                Msg::CsrCreated(r) => {
                    self.busy = None;
                    match r {
                        Ok(req) => {
                            self.csr = CsrForm { key_type: self.csr.key_type.clone(), ..Default::default() };
                            self.csr_view = Some(req);
                            self.load_inbox();
                        }
                        Err(e) => self.toast(e, true),
                    }
                }
                Msg::Plan(r) => {
                    if let Some(rv) = &mut self.review {
                        match r {
                            Ok(plan) => {
                                rv.picked = plan.changes.iter().map(|c| c.status == "planned").collect();
                                rv.plan = Some(plan);
                            }
                            Err(e) => rv.error = Some(e),
                        }
                    }
                    self.refresh_now();
                }
                Msg::Access(r) => self.access = r.unwrap_or_default(),
                Msg::Lookup(seq, r) => self.finder_result(seq, r),
                Msg::FindScan(sent, r) => {
                    match &r {
                        Ok(t) => self.toast(t.clone(), false),
                        Err(e) => self.toast(e.clone(), true),
                    }
                    self.finder_scan_queued(sent, r.is_ok());
                    self.refresh_now();
                }
                Msg::ServerTest(r) => {
                    if let Some(ed) = &mut self.server_edit {
                        ed.testing = false;
                        ed.test = Some(r.map(|(text, sites)| {
                            for site in sites {
                                if !ed.known_sites.iter().any(|k| k.eq_ignore_ascii_case(&site)) {
                                    ed.known_sites.push(site);
                                }
                            }
                            ed.known_sites.sort_by_key(|s| s.to_lowercase());
                            text
                        }));
                    }
                }
                Msg::Done(r) => {
                    self.busy = None;
                    match r {
                        Ok(t) => self.toast(t, false),
                        Err(e) => self.toast(e, true),
                    }
                    self.refresh_now();
                    if self.page == Page::Inbox {
                        self.load_inbox();
                    }
                }
            }
        }
    }

    fn poll(&mut self) {
        if !matches!(self.conn, Conn::Ready) || self.polling {
            return;
        }
        if self.last_poll.is_none_or(|t| t.elapsed() > Duration::from_secs(3)) {
            self.polling = true;
            self.last_poll = Some(Instant::now());
            self.request(|c| Msg::State(c.get("/api/state")));
        }
    }

    fn top_bar(&mut self, ui: &mut Ui) {
        let busy = self.state.as_ref().is_some_and(|s| s.running.is_some()) || matches!(self.conn, Conn::Connecting(_));
        let (status, color) = match (&self.conn, &self.state) {
            (Conn::Ready, Some(s)) => match &s.running {
                Some(job) => (format!("Running {job}…"), accent()),
                None => (
                    format!("Idle · next run {}{}", theme::relative(s.next_run, s.now), if s.dry_run { " · dry run is on" } else { "" }),
                    theme::ok(),
                ),
            },
            (Conn::Ready, None) => ("Loading…".into(), muted()),
            (Conn::Connecting(t), _) => (t.clone(), accent()),
            (Conn::Failed(_), _) => ("Not connected".into(), crit()),
        };
        let ready = matches!(self.conn, Conn::Ready);
        let compact = theme::has_icons() && ui.ctx().content_rect().width() < 1000.0;
        egui::Sides::new().height(34.0).shrink_left().truncate().show(
            ui,
            |ui| {
                if busy {
                    ui.add(egui::Spinner::new().size(14.0).color(color));
                } else {
                    let (rect, _) = ui.allocate_exact_size(egui::vec2(8.0, 8.0), egui::Sense::hover());
                    ui.painter().circle_filled(rect.center(), 4.0, color);
                }
                ui.label(RichText::new(status).color(ink2()));
            },
            |ui| {
                ui.add_enabled_ui(ready, |ui| {
                    if theme::primary_icon(ui, icons::SYNC, "Sync now…").on_hover_text("See which bindings would change and choose which to update").clicked() {
                        self.open_review();
                    }
                    if theme::icon_button(ui, icons::SCAN, "Scan").on_hover_text("Check every server and endpoint now").clicked() {
                        self.post_done("/api/run", json!({ "job": "scan" }), "Scan started");
                    }
                    let tip = "Find which server and certificate serve a site (Ctrl+K)";
                    let find = if compact {
                        let r = ui.add(egui::Button::new(theme::icon(icons::GLOBE, 14.0).color(ink2())));
                        let enabled = ui.is_enabled();
                        r.widget_info(|| egui::WidgetInfo::labeled(egui::Role::Button, enabled, "Find a site…"));
                        r
                    } else {
                        theme::icon_button(ui, icons::GLOBE, "Find a site…")
                    };
                    if find.on_hover_text(tip).clicked() {
                        self.open_finder("", false);
                    }
                });
            },
        );
    }

    fn nav_item(&mut self, ui: &mut Ui, page: Page, glyph: char, label: &str, count: usize, compact: bool) {
        let selected = self.page == page;
        let name = if count > 0 { format!("{label}, {count} open") } else { label.to_string() };
        let (rect, resp) = ui.allocate_exact_size(egui::vec2(ui.available_width(), 38.0), egui::Sense::click());
        resp.widget_info(|| egui::WidgetInfo::selected(egui::Role::Button, true, selected, &name));
        let rect = rect.shrink2(egui::vec2(if compact { 10.0 } else { 12.0 }, 1.0));
        let painter = ui.painter();
        if selected {
            painter.rect_filled(rect, CornerRadius::same(6), theme::selection());
        } else if resp.hovered() {
            painter.rect_filled(rect, CornerRadius::same(6), theme::surface2());
        }
        if resp.has_focus() {
            painter.rect_stroke(rect, CornerRadius::same(6), egui::Stroke::new(2.0, accent()), egui::StrokeKind::Outside);
        }
        let cy = rect.center().y;
        let icon_font = egui::FontId::new(16.0, egui::FontFamily::Name("icons".into()));
        let icon_color = if selected { accent() } else { ink2() };
        if compact {
            painter.text(rect.center(), egui::Align2::CENTER_CENTER, glyph.to_string(), icon_font, icon_color);
            if count > 0 {
                painter.circle_filled(rect.center() + egui::vec2(9.0, -8.0), 4.5, theme::COUNT_FILL);
            }
        } else {
            let mut x = rect.left() + 14.0;
            if theme::has_icons() {
                painter.text(egui::pos2(x, cy), egui::Align2::LEFT_CENTER, glyph.to_string(), icon_font, icon_color);
                x += 28.0;
            }
            let label_font = egui::FontId::new(14.0, if selected { egui::FontFamily::Name("semibold".into()) } else { egui::FontFamily::Proportional });
            painter.text(egui::pos2(x, cy), egui::Align2::LEFT_CENTER, label, label_font, if selected { ink() } else { ink2() });
            if count > 0 {
                let galley = painter.layout_no_wrap(count.to_string(), egui::FontId::new(13.0, egui::FontFamily::Name("semibold".into())), Color32::WHITE);
                let w = (galley.size().x + 12.0).max(20.0);
                let pill = egui::Rect::from_center_size(egui::pos2(rect.right() - 10.0 - w / 2.0, cy), egui::vec2(w, 20.0));
                painter.rect_filled(pill, CornerRadius::same(255), theme::COUNT_FILL);
                painter.galley(pill.center() - galley.size() / 2.0, galley, Color32::WHITE);
            }
        }
        if resp.hovered() {
            ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
        }
        let resp = if compact { resp.on_hover_text(&name) } else { resp };
        if resp.clicked() {
            self.go(page);
        }
    }

    fn nav_footer(&mut self, ui: &mut Ui, compact: bool) {
        let options = [(ThemePref::System, "Auto"), (ThemePref::Light, "Light"), (ThemePref::Dark, "Dark")];
        let mut pref = self.theme_pref;
        if compact {
            ui.vertical_centered(|ui| {
                let glyph = if theme::is_dark() { icons::MOON } else { icons::SUN };
                ui.menu_button(theme::icon(glyph, 16.0).color(ink2()), |ui| {
                    for (p, label) in options {
                        if ui.add(egui::Button::selectable(pref == p, label)).clicked() {
                            pref = p;
                            ui.close();
                        }
                    }
                })
                .response
                .on_hover_text("Theme");
            });
            ui.add_space(20.0);
        } else {
            ui.horizontal(|ui| {
                ui.add_space(20.0);
                theme::segmented(ui, &mut pref, &options);
            });
            ui.add_space(14.0);
            let roomy = ui.ctx().content_rect().height() > 640.0;
            let (mode, note) = match self.backend.as_ref().map(|b| b.mode) {
                Some(Mode::Service) => ("Service mode", "Keeps running when closed"),
                Some(Mode::Standalone) => ("Standalone mode", "Stops when this window closes"),
                None => ("Not connected", ""),
            };
            let version = self.state.as_ref().map(|s| theme::meta(format!("v{} · {}", s.version, s.computer)));
            Frame::new().inner_margin(Margin { left: 24, right: 12, top: 0, bottom: 20 }).show(ui, |ui| {
                ui.spacing_mut().item_spacing.y = 2.0;
                ui.label(theme::strong(mode).size(13.0).color(ink()));
                if roomy && !note.is_empty() {
                    ui.label(theme::meta(note));
                }
                if let Some(v) = version.filter(|_| roomy) {
                    ui.label(v);
                }
            });
        }
        if pref != self.theme_pref {
            self.set_theme_pref(pref);
        }
    }

    fn nav(&mut self, ui: &mut Ui, compact: bool) {
        egui::Panel::bottom("nav_footer").frame(Frame::new()).show_separator_line(false).show(ui, |ui| self.nav_footer(ui, compact));
        egui::ScrollArea::vertical().id_salt("nav").show(ui, |ui| {
            ui.add_space(20.0);
            if compact {
                ui.vertical_centered(|ui| ui.label(theme::icon(icons::SHIELD, 20.0).color(accent())).on_hover_text("CertSync Manager"));
            } else {
                ui.horizontal(|ui| {
                    ui.add_space(24.0);
                    ui.label(theme::icon(icons::SHIELD, 20.0).color(accent()));
                    ui.label(theme::strong("CertSync Manager").size(16.0).color(ink()));
                });
            }
            ui.add_space(20.0);
            let open = self.state.as_ref().map(|s| s.open_alerts).unwrap_or(0);
            for (page, glyph, label, count) in [
                (Page::Dashboard, icons::HOME, "Dashboard", 0),
                (Page::Certificates, icons::CERT, "Certificates", 0),
                (Page::Inbox, icons::INBOX, "Inbox", 0),
                (Page::Servers, icons::SERVER, "Servers", 0),
                (Page::Alerts, icons::ALERT, "Alerts", open),
                (Page::Activity, icons::HISTORY, "Activity", 0),
                (Page::Settings, icons::SETTINGS, "Settings", 0),
            ] {
                self.nav_item(ui, page, glyph, label, count, compact);
            }
            ui.add_space(12.0);
        });
    }

    /// `--page <name>` and `--theme light|dark` open the window on a given page/theme without saving it; `--find <site>` looks a site up once connected.
    fn apply_launch_args(&mut self) {
        let args: Vec<String> = std::env::args().collect();
        self.launch_find = args.iter().position(|a| a == "--find").and_then(|i| args.get(i + 1)).cloned();
        let value = |flag: &str| args.iter().position(|a| a == flag).and_then(|i| args.get(i + 1)).map(|s| s.to_ascii_lowercase());
        if let Some(p) = value("--page") {
            self.page = match p.as_str() {
                "certificates" | "certs" => Page::Certificates,
                "inbox" => Page::Inbox,
                "servers" => Page::Servers,
                "alerts" => Page::Alerts,
                "activity" => Page::Activity,
                "settings" => Page::Settings,
                _ => Page::Dashboard,
            };
        }
        match value("--theme").as_deref() {
            Some("light") => self.ctx.set_theme(egui::ThemePreference::Light),
            Some("dark") => self.ctx.set_theme(egui::ThemePreference::Dark),
            _ => {}
        }
    }

    pub fn set_zoom(&mut self, z: f32) {
        let z = z.clamp(ZOOM_MIN, ZOOM_MAX);
        self.ctx.set_zoom_factor(z);
        self.zoom = z;
        self.zoom_changed = Some(Instant::now());
    }

    /// Ctrl+wheel arrives spread over several frames, so the zoom is kept unrounded and saved once it settles.
    fn track_zoom(&mut self, ctx: &egui::Context) {
        let wheel = ctx.input(|i| if i.modifiers.command { i.zoom_delta() } else { 1.0 });
        if (wheel - 1.0).abs() > f32::EPSILON {
            self.set_zoom(self.zoom * wheel);
        } else if (ctx.zoom_factor() - self.zoom).abs() > 0.001 && self.zoom_changed.is_none() {
            self.set_zoom(ctx.zoom_factor());
        }
        if let Some(t) = self.zoom_changed {
            if t.elapsed() >= Duration::from_millis(500) {
                save_zoom(self.zoom);
                self.zoom_changed = None;
            } else {
                ctx.request_repaint_after(Duration::from_millis(100));
            }
        }
    }

    pub fn set_theme_pref(&mut self, pref: ThemePref) {
        self.theme_pref = pref;
        self.ctx.set_theme(pref.egui());
        pref.save();
    }
    pub fn go(&mut self, page: Page) {
        self.page = page;
        if page == Page::Settings {
            self.load_access();
        }
        match page {
            Page::Inbox => self.load_inbox(),
            Page::Settings | Page::Servers
                if !self.settings_dirty() => {
                    self.load_config();
                }
            _ => {}
        }
    }

    pub fn settings_dirty(&self) -> bool {
        self.settings.as_ref().is_some_and(|s| s.snapshot() != self.settings_base)
    }

    fn toasts(&mut self, ctx: &egui::Context) {
        let now = Instant::now();
        self.toasts.retain(|t| t.until.is_none_or(|u| u > now));
        if self.toasts.is_empty() {
            return;
        }
        let (mut hovered, mut copy, mut dismiss) = (Vec::new(), None, None);
        egui::Area::new(egui::Id::unique("toasts"))
            .anchor(egui::Align2::RIGHT_TOP, egui::vec2(-18.0, 64.0))
            .order(egui::Order::Foreground)
            .show(ctx, |ui| {
                let shadow = ui.visuals().popup_shadow;
                for (i, t) in self.toasts.iter().enumerate() {
                    let c = if t.error { crit() } else { theme::ok() };
                    let r = Frame::new()
                        .fill(theme::surface())
                        .stroke(egui::Stroke::new(1.0, theme::line()))
                        .corner_radius(CornerRadius::same(8))
                        .inner_margin(Margin::symmetric(16, 12))
                        .shadow(shadow)
                        .show(ui, |ui| {
                            ui.horizontal_top(|ui| {
                                ui.label(theme::icon(if t.error { icons::WARNING } else { icons::CHECK }, 16.0).color(c));
                                ui.allocate_ui_with_layout(egui::vec2(380.0, 0.0), egui::Layout::top_down(egui::Align::Min), |ui| {
                                    ui.set_max_width(380.0);
                                    ui.add(egui::Label::new(RichText::new(&t.text).color(ink())).wrap());
                                });
                                if t.error && theme::small_button(ui, "Copy").clicked() {
                                    copy = Some(i);
                                }
                                let close = if theme::has_icons() { theme::icon(icons::CLOSE, 12.0).color(ink2()) } else { RichText::new("×").color(ink2()) };
                                if ui.add(egui::Button::new(close).frame(false)).on_hover_text("Dismiss").clicked() {
                                    dismiss = Some(i);
                                }
                            });
                        })
                        .response;
                    if r.contains_pointer() {
                        hovered.push(i);
                    }
                    ui.add_space(6.0);
                }
            });
        for i in hovered {
            if let Some(u) = &mut self.toasts[i].until {
                *u = (*u).max(now + Duration::from_millis(1500));
            }
        }
        if let Some(i) = copy {
            ctx.copy_text(self.toasts[i].text.clone());
        }
        if let Some(i) = dismiss {
            self.toasts.remove(i);
        }
        ctx.request_repaint_after(Duration::from_millis(500));
    }

    fn confirm_dialog(&mut self, ctx: &egui::Context) {
        let Some(c) = &self.confirm else { return };
        let (title, text, action) = match c {
            Confirm::RemoveServer(i) => {
                let name = self.cfg.as_ref().and_then(|c| c.servers.get(*i)).map(|s| s.label().to_string()).unwrap_or_default();
                ("Remove server", format!("Remove {name} from CertSync? Nothing is changed on the server itself."), "Remove")
            }
            Confirm::RemoveEndpoint(_) => ("Remove endpoint", "Stop checking this endpoint?".to_string(), "Remove"),
            Confirm::Rollback(id) => (
                "Roll back change",
                format!("Roll back change #{id}? The bindings go back to their previous certificate and the new one is held back from future syncs."),
                "Roll back",
            ),
            Confirm::DeleteRequest(_) => (
                "Delete request",
                "Delete this CSR and its private key? A certificate issued for it could then no longer be installed.".to_string(),
                "Delete",
            ),
            Confirm::RemoveUpload(f) => ("Remove file", format!("Remove {f} from the inbox?"), "Remove"),
            Confirm::SwitchMode(Mode::Service) => (
                "Run as a Windows service",
                "CertSync will be installed as the Windows service \"CertSync Manager\" (automatic start) and keep monitoring when this window is closed. This window then connects to the service.".to_string(),
                "Install service",
            ),
            Confirm::SwitchMode(Mode::Standalone) => (
                "Stop running as a service",
                "The CertSync service will be stopped and removed. Monitoring then runs only while this window is open. Settings and history are kept.".to_string(),
                "Remove service",
            ),
        };
        let destructive = !matches!(c, Confirm::SwitchMode(Mode::Service));
        let mut decided = None;
        let closed = theme::dialog(ctx, "confirm", 460.0, title, |ui, footer| {
            if !footer {
                ui.label(RichText::new(&text).color(ink2()));
                return;
            }
            theme::push_right(ui, |ui| {
                if ui.button("Cancel").clicked() {
                    decided = Some(false);
                }
                let go = if destructive { theme::danger_primary(ui, action) } else { theme::primary(ui, action) };
                if go.clicked() {
                    decided = Some(true);
                }
            });
        });
        if closed && decided.is_none() {
            decided = Some(false);
        }
        let Some(yes) = decided else { return };
        let c = self.confirm.take().unwrap();
        if !yes {
            return;
        }
        match c {
            Confirm::RemoveServer(i) => {
                if let Some(mut cfg) = self.cfg.clone()
                    && i < cfg.servers.len() {
                        cfg.servers.remove(i);
                        self.save_config(cfg, "Server removed");
                    }
            }
            Confirm::RemoveEndpoint(i) => {
                if let Some(mut cfg) = self.cfg.clone()
                    && i < cfg.endpoints.len() {
                        cfg.endpoints.remove(i);
                        self.save_config(cfg, "Endpoint removed");
                    }
            }
            Confirm::Rollback(id) => {
                self.busy = Some(format!("Rolling back change #{id}…"));
                self.request(move |c| {
                    Msg::Done(c.post::<Value>("/api/history/rollback", &json!({ "id": id })).map(|_| format!("Change #{id} rolled back")))
                });
            }
            Confirm::DeleteRequest(id) => self.post_done("/api/requests/delete", json!({ "id": id }), "Request deleted"),
            Confirm::RemoveUpload(f) => self.post_done("/api/inbox/delete", json!({ "file": f }), "File removed"),
            Confirm::SwitchMode(m) => self.switch_mode(m),
        }
    }

    fn connection_screen(&mut self, ui: &mut Ui) {
        ui.add_space(ui.available_height() / 3.0);
        ui.vertical_centered(|ui| match &self.conn {
            Conn::Connecting(t) => {
                ui.spinner();
                ui.add_space(8.0);
                ui.label(RichText::new(t).size(16.0));
            }
            Conn::Failed(e) => {
                ui.label(theme::strong("CertSync could not start").size(16.0).color(crit()));
                ui.add_space(6.0);
                ui.set_max_width(640.0);
                ui.label(e);
                ui.add_space(12.0);
                if theme::primary(ui, "Try again").clicked() {
                    self.conn = Conn::Connecting("Starting CertSync…".into());
                    self.background(|| Msg::Connected(backend::connect()));
                }
            }
            Conn::Ready => {}
        });
    }
}

impl eframe::App for CertSyncApp {
    fn ui(&mut self, ui: &mut Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        self.track_zoom(&ctx);
        theme::sync(&ctx);
        let dark = theme::is_dark();
        // Windows can drop the title bar theme sent before the window is shown, so repeat it briefly at startup.
        if self.title_dark != Some(dark) || ctx.input(|i| i.time) < 3.0 {
            self.title_dark = Some(dark);
            ctx.send_viewport_cmd(egui::ViewportCommand::SetTheme(if dark { egui::SystemTheme::Dark } else { egui::SystemTheme::Light }));
        }
        self.handle_messages();
        self.poll();
        let modal = self.review.is_some() || self.server_edit.is_some() || self.csr_view.is_some() || self.confirm.is_some();
        let find_key = ctx.input_mut(|i| i.consume_key(egui::Modifiers::COMMAND, egui::Key::K));
        if find_key && matches!(self.conn, Conn::Ready) && !modal {
            self.finder_shortcut();
        }
        ctx.request_repaint_after(Duration::from_secs(1));

        let dropped: Vec<_> = ctx.input(|i| i.raw.dropped_files.iter().map(|f| f.path().to_path_buf()).filter(|p| p.is_file()).collect());
        if !dropped.is_empty() && matches!(self.conn, Conn::Ready) {
            self.upload(dropped);
        }

        let edge = egui::Stroke::new(1.0, theme::line());
        let compact = theme::has_icons() && ctx.content_rect().width() < 1000.0;
        egui::Panel::left("nav")
            .resizable(false)
            .exact_size(if compact { 64.0 } else { 224.0 })
            .frame(Frame::new().fill(theme::surface()).stroke(edge))
            .show(ui, |ui| self.nav(ui, compact));
        egui::Panel::top("top").frame(Frame::new().fill(theme::surface()).inner_margin(Margin::symmetric(28, 10)).stroke(edge)).show(ui, |ui| self.top_bar(ui));
        if self.page == Page::Settings && self.settings.is_some() && matches!(self.conn, Conn::Ready) {
            egui::Panel::bottom("save").frame(Frame::new().fill(theme::surface()).inner_margin(Margin::symmetric(28, 10)).stroke(edge)).show(ui, |ui| self.settings_save_bar(ui));
        }
        egui::CentralPanel::default().frame(Frame::new().fill(theme::bg()).inner_margin(Margin { left: 32, right: 16, top: 28, bottom: 0 })).show(ui, |ui| {
            if !matches!(self.conn, Conn::Ready) {
                self.connection_screen(ui);
                return;
            }
            if let Some(b) = &self.busy {
                ui.horizontal(|ui| {
                    ui.add(egui::Spinner::new().color(accent()));
                    ui.label(RichText::new(b).color(ink2()));
                });
            }
            egui::ScrollArea::vertical().auto_shrink([false, false]).content_margin(Margin { left: 0, right: 16, top: 0, bottom: 28 }).show(ui, |ui| match self.page {
                Page::Dashboard => self.page_dashboard(ui),
                Page::Certificates => self.page_certificates(ui),
                Page::Inbox => self.page_inbox(ui),
                Page::Servers => self.page_servers(ui),
                Page::Alerts => self.page_alerts(ui),
                Page::Activity => self.page_activity(ui),
                Page::Settings => self.page_settings(ui),
            });
        });

        self.review_dialog(&ctx);
        self.find_dialog(&ctx);
        self.server_dialog(&ctx);
        self.csr_dialog(&ctx);
        self.confirm_dialog(&ctx);
        self.toasts(&ctx);
    }
}
