use crate::app::{CertSyncApp, Page};
use crate::client::{UiCert, UiServer, UiState};
use crate::theme::{self, crit, icons, ink, ink2, muted, ok, warn};
use certsync::iis::Binding;
use eframe::egui::{self, Color32, CornerRadius, RichText, Ui};

const PILL: f32 = 80.0;
const PILL_MIN: f32 = 170.0;
const TILE: f32 = 54.0;
/// With more problems than this, they are shown as tiles.
const MAX_ROWS: usize = 6;

/// Worst first; everything from `Unmonitored` on is no longer counted.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Rank {
    Missing,
    Expired,
    Critical,
    Warning,
    Ok,
    Other,
    Unmonitored,
}

impl Rank {
    fn of(health: &str) -> Rank {
        match health {
            "expired" => Rank::Expired,
            "critical" => Rank::Critical,
            "warning" => Rank::Warning,
            "ok" => Rank::Ok,
            _ => Rank::Other,
        }
    }

    fn tone(self) -> Color32 {
        match self {
            Rank::Missing | Rank::Expired | Rank::Critical => crit(),
            Rank::Warning => warn(),
            Rank::Ok => ok(),
            Rank::Other | Rank::Unmonitored => muted(),
        }
    }

    fn is_problem(self) -> bool {
        self <= Rank::Critical
    }
}

struct Site {
    name: String,
    addresses: Vec<String>,
    rank: Rank,
    left: String,
    note: String,
    thumbprint: String,
    cert: Option<UiCert>,
}

struct Group {
    title: String,
    detail: String,
    down: bool,
    error: String,
    sites: Vec<Site>,
}

fn time_left(c: &UiCert) -> String {
    if c.days_left < 0 { "expired".into() } else { format!("{}d", c.days_left) }
}

fn address(srv: &UiServer, b: &Binding) -> String {
    if !b.names.is_empty() {
        return b.names.join(", ");
    }
    if srv.kind == "ssh" {
        return b.binding.clone();
    }
    let ip_port = b.binding.trim_end_matches(&b.host).trim_end_matches(':');
    match ip_port.rsplit_once(':') {
        Some((_, "443")) if !b.host.is_empty() => b.host.clone(),
        Some((_, port)) if !b.host.is_empty() => format!("{}:{port}", b.host),
        Some(("*", port)) => format!("Any name on port {port}"),
        _ => ip_port.to_string(),
    }
}

fn server_group(srv: &UiServer, certs: &[UiCert]) -> Group {
    let mut sites: Vec<Site> = Vec::new();
    for b in &srv.bindings {
        let address = address(srv, b);
        if let Some(s) = sites.iter_mut().find(|s| s.name.eq_ignore_ascii_case(&b.site) && s.thumbprint.eq_ignore_ascii_case(&b.thumbprint)) {
            s.addresses.push(address);
            continue;
        }
        let cert = certs.iter().find(|c| c.kind == "binding" && c.server == srv.name && c.thumbprint.eq_ignore_ascii_case(&b.thumbprint));
        let (mut rank, left, mut note) = match cert {
            _ if b.ccs => (Rank::Other, "CCS".into(), "Uses the Centralized Certificate Store"),
            _ if b.thumbprint.is_empty() => (Rank::Missing, "none".into(), "No certificate is assigned"),
            Some(c) if c.not_after == 0 => (Rank::Missing, "missing".into(), "Its certificate is not in the store"),
            Some(c) => (Rank::of(&c.health), time_left(c), ""),
            None => (Rank::Other, "—".into(), ""),
        };
        if srv.unmonitored_sites.iter().any(|x| x.eq_ignore_ascii_case(&b.site)) {
            rank = Rank::Unmonitored;
            note = "Not monitored";
        }
        sites.push(Site { name: b.site.clone(), addresses: vec![address], rank, left, note: note.into(), thumbprint: b.thumbprint.clone(), cert: cert.cloned() });
    }
    sort(&mut sites);
    let suffix = if srv.kind == "npm" { shared_suffix(&sites) } else { None };
    if let Some(s) = &suffix {
        for site in &mut sites {
            site.name.truncate(site.name.len() - s.len() - 1);
        }
    }
    let kind = match srv.kind.as_str() {
        "npm" => "Nginx Proxy Manager",
        "ssh" => "SSH",
        _ => "IIS",
    };
    let down = srv.status == "error";
    Group { title: srv.name.clone(), detail: kind.into(), down, error: srv.error.clone(), sites }
}

fn endpoint_group(s: &UiState) -> Group {
    let mut sites: Vec<Site> = s
        .endpoints
        .iter()
        .map(|e| {
            let label = format!("{}:{}", e.host, e.port);
            let cert = s.certs.iter().find(|c| c.kind == "endpoint" && c.server == label).filter(|_| e.ok);
            let (rank, left) = match cert {
                Some(c) => (Rank::of(&c.health), time_left(c)),
                None => (Rank::Warning, "failed".into()),
            };
            Site {
                name: if e.port == 443 { e.host.clone() } else { label.clone() },
                addresses: vec![label],
                rank,
                left,
                note: e.error.clone(),
                thumbprint: cert.map(|c| c.thumbprint.clone()).unwrap_or_default(),
                cert: cert.cloned(),
            }
        })
        .collect();
    sort(&mut sites);
    Group { title: "TLS endpoints".into(), detail: "Network checks".into(), down: false, error: String::new(), sites }
}

fn sort(sites: &mut [Site]) {
    sites.sort_by_key(|s| (s.rank, s.cert.as_ref().map_or(0, |c| c.not_after), s.name.to_lowercase()));
}

/// The domain every name ends in, so the list can show just the part that differs.
fn shared_suffix(sites: &[Site]) -> Option<String> {
    let suffix = sites.first()?.name.split_once('.')?.1.to_string();
    let same = sites.iter().all(|s| s.name.split_once('.').is_some_and(|(label, rest)| !label.is_empty() && rest == suffix));
    (sites.len() > 1 && suffix.contains('.') && same).then_some(suffix)
}

fn details(ui: &mut Ui, site: &Site) -> bool {
    ui.label(theme::title(&site.name));
    if !site.note.is_empty() {
        ui.add(egui::Label::new(RichText::new(&site.note).color(site.rank.tone())).wrap());
    }
    ui.add_space(4.0);
    let mut row = |label: &str, value: &str| {
        if !value.is_empty() {
            ui.label(theme::meta(label));
            let r = ui.add(egui::Label::new(RichText::new(value).color(ink())).wrap());
            theme::copy_menu(&r, value);
        }
    };
    row("Address", &site.addresses.join("\n"));
    let Some(c) = &site.cert else { return false };
    if c.not_after > 0 {
        let days = if c.days_left < 0 { format!("{} days ago", -c.days_left) } else { format!("{} days left", c.days_left) };
        row("Expires", &format!("{} · {days}", theme::local_time(c.not_after, false)));
    }
    row("Certificate", &if c.dns_names.is_empty() { c.subject.clone() } else { c.dns_names.join(", ") });
    row("Thumbprint", &c.thumbprint);
    ui.add_space(6.0);
    ui.button("Show in Certificates").clicked()
}

fn put(ui: &Ui, pos: egui::Pos2, text: RichText, width: f32) -> egui::Vec2 {
    let g = egui::WidgetText::from(text).into_galley(ui, Some(egui::TextWrapMode::Truncate), width.max(8.0), egui::TextStyle::Body);
    let size = g.size();
    ui.painter().galley(pos, g, ink());
    size
}

fn put_right(ui: &Ui, right: f32, y: f32, text: RichText) -> f32 {
    let g = egui::WidgetText::from(text).into_galley(ui, Some(egui::TextWrapMode::Extend), f32::INFINITY, egui::TextStyle::Body);
    let x = right - g.size().x;
    ui.painter().galley(egui::pos2(x, y), g, ink());
    x
}

fn surface(ui: &Ui, rect: egui::Rect, resp: &egui::Response, on: bool, edge: Color32) {
    let fill = if resp.hovered() { theme::surface2() } else { theme::surface() };
    let stroke = if on || resp.has_focus() { egui::Stroke::new(2.0, theme::accent()) } else { egui::Stroke::new(1.0, edge) };
    ui.painter().rect(rect, CornerRadius::same(8), fill, stroke, egui::StrokeKind::Inside);
}

fn pill(ui: &mut Ui, width: f32, title: &str, detail: &str, total: usize, state: (&str, Color32), on: bool) -> bool {
    let (rect, resp) = ui.allocate_exact_size(egui::vec2(width, PILL), egui::Sense::click());
    resp.widget_info(|| egui::WidgetInfo::selected(egui::Role::Button, true, on, format!("{title}, {}", state.0)));
    surface(ui, rect, &resp, on, theme::line());
    let (l, r, t) = (rect.left() + 13.0, rect.right() - 13.0, rect.top());
    ui.painter().circle_filled(egui::pos2(l + 4.0, t + 21.0), 4.0, state.1);
    let x = put_right(ui, r, t + 9.0, theme::strong(total.to_string()).size(17.0).color(ink()));
    put(ui, egui::pos2(l + 16.0, t + 11.0), theme::strong(title).color(ink()), x - l - 24.0);
    put(ui, egui::pos2(l, t + 34.0), theme::meta(detail), r - l);
    put(ui, egui::pos2(l, t + 53.0), RichText::new(state.0).size(13.0).color(state.1), r - l);
    resp.on_hover_text(title).clicked()
}

fn pill_state(sites: &[&Site], down: usize) -> (String, Color32) {
    let bad = sites.iter().filter(|s| s.rank.is_problem()).count();
    let all = sites.iter().filter(|s| s.rank <= Rank::Warning).count();
    match (all, down) {
        (0, 0) if sites.iter().all(|s| s.rank >= Rank::Other) => ("Not monitored".into(), muted()),
        (0, 0) => ("All healthy".into(), ok()),
        (0, 1) => ("Unreachable".into(), warn()),
        (0, n) => (format!("{n} unreachable"), warn()),
        (n, _) => (format!("{n} need{} attention", if n == 1 { "s" } else { "" }), if bad > 0 { crit() } else { warn() }),
    }
}

/// The server cards; returns the newly chosen one (`Some(None)` = all servers).
fn strip(ui: &mut Ui, groups: &[Group], selected: Option<&str>) -> Option<Option<String>> {
    const GAP: f32 = 10.0;
    const ARROW: f32 = 30.0;
    let n = groups.len() as f32 + 1.0;
    let full = ui.available_width();
    let overflow = n * PILL_MIN + (n - 1.0) * GAP > full;
    let width = if overflow { PILL_MIN + 10.0 } else { ((full - (n - 1.0) * GAP) / n).min(250.0) };
    let mut chosen = None;
    let mut step = 0.0;
    let arrow = |ui: &mut Ui, glyph: char, name: &str| {
        let r = ui.add_sized([ARROW, PILL], egui::Button::new(theme::icon(glyph, 13.0).color(ink2())).frame(false));
        let enabled = ui.is_enabled();
        r.widget_info(|| egui::WidgetInfo::labeled(egui::Role::Button, enabled, name));
        r.clicked()
    };
    ui.allocate_ui_with_layout(egui::vec2(full, PILL), egui::Layout::left_to_right(egui::Align::Min), |ui| {
        ui.spacing_mut().item_spacing.x = 4.0;
        if overflow && arrow(ui, icons::LEFT, "Previous servers") {
            step -= 1.0;
        }
        let view = full - if overflow { 2.0 * (ARROW + 4.0) } else { 0.0 };
        let jump = ui.scope_id().with("jump");
        let target: Option<f32> = ui.data_mut(|d| d.remove_temp(jump));
        let mut area = egui::ScrollArea::horizontal();
        if let Some(x) = target {
            area = area.horizontal_scroll_offset(x);
        }
        let out = area
            .id_salt("servers")
            .max_width(view)
            .auto_shrink([false, true])
            .scroll_bar_visibility(egui::scroll_area::ScrollBarVisibility::AlwaysHidden)
            .show(ui, |ui| {
                ui.spacing_mut().item_spacing.x = GAP;
                ui.horizontal_top(|ui| {
                    let every: Vec<&Site> = groups.iter().flat_map(|g| &g.sites).collect();
                    let state = pill_state(&every, groups.iter().filter(|g| g.down).count());
                    if pill(ui, width, "All servers", &format!("{} in total", groups.len()), every.len(), (&state.0, state.1), selected.is_none()) {
                        chosen = Some(None);
                    }
                    for g in groups {
                        let state = pill_state(&g.sites.iter().collect::<Vec<_>>(), g.down as usize);
                        if pill(ui, width, &g.title, &g.detail, g.sites.len(), (&state.0, state.1), selected == Some(g.title.as_str())) {
                            chosen = Some(Some(g.title.clone()));
                        }
                    }
                });
            });
        if overflow && arrow(ui, icons::RIGHT, "More servers") {
            step += 1.0;
        }
        if step != 0.0 {
            let max = (out.content_size.x - out.inner_rect.width()).max(0.0);
            let x = (out.state.clamped_offset().x + step * (view * 0.8)).clamp(0.0, max);
            ui.data_mut(|d| d.insert_temp(jump, x));
            out.state.store(ui.ctx(), out.id);
            ui.ctx().request_repaint();
        }
    });
    chosen
}

fn site_popup(resp: &egui::Response, site: &Site) -> bool {
    egui::Popup::from_toggle_button_response(resp)
        .close_behavior(egui::PopupCloseBehavior::CloseOnClickOutside)
        .width(340.0)
        .show(|ui| egui::Frame::new().inner_margin(8).show(ui, |ui| details(ui, site)).inner)
        .is_some_and(|r| r.inner)
}

fn line_two(site: &Site, server: Option<&str>) -> String {
    let mut text = site.addresses.first().cloned().unwrap_or_default();
    if site.addresses.len() > 1 {
        text.push_str(&format!(" +{}", site.addresses.len() - 1));
    }
    match server {
        Some(s) => format!("{s} · {text}"),
        None => text,
    }
}

fn tiles(ui: &mut Ui, items: &[(&Group, &Site)], with_server: bool) -> Option<String> {
    const GAP: f32 = 8.0;
    let full = ui.available_width();
    let n = ((full + GAP) / (235.0 + GAP)).floor().clamp(1.0, 6.0) as usize;
    let width = (full - GAP * (n as f32 - 1.0)) / n as f32;
    let mut open = None;
    ui.spacing_mut().item_spacing = egui::vec2(GAP, GAP);
    for row in items.chunks(n) {
        ui.horizontal(|ui| {
            for (g, s) in row {
                let (rect, _) = ui.allocate_exact_size(egui::vec2(width, TILE), egui::Sense::hover());
                let id = ui.scope_id().with(("tile", &g.title, &s.name, &s.thumbprint, &s.addresses));
                let resp = ui.interact(rect, id, egui::Sense::click());
                resp.widget_info(|| egui::WidgetInfo::labeled(egui::Role::Button, true, format!("{} on {}, {}", s.name, g.title, s.left)));
                surface(ui, rect, &resp, false, theme::line());
                let tone = s.rank.tone();
                ui.painter().circle_filled(egui::pos2(rect.left() + 16.0, rect.center().y), 4.0, tone);
                let (l, r) = (rect.left() + 32.0, rect.right() - 12.0);
                let left = RichText::new(&s.left).size(13.0).color(if s.rank <= Rank::Warning { tone } else { muted() });
                let x = put_right(ui, r, rect.top() + 9.0, left);
                let name = theme::strong(&s.name).color(if s.rank >= Rank::Other { muted() } else { ink() });
                put(ui, egui::pos2(l, rect.top() + 7.0), name, x - l - 8.0);
                put(ui, egui::pos2(l, rect.top() + 28.0), theme::meta(line_two(s, with_server.then_some(g.title.as_str()))), r - l);
                if site_popup(&resp, s) {
                    open = Some(s.thumbprint.clone());
                }
            }
        });
    }
    open
}

fn alert_row(ui: &mut Ui, tone: Color32, top: &str, bottom: &str, right: Option<(String, String)>, button: &str) -> egui::Response {
    let mut frame = theme::card_frame().inner_margin(egui::Margin::symmetric(16, 10));
    frame.stroke.color = tone;
    let r = frame.show(ui, |ui| {
        ui.set_width(ui.available_width());
        egui::Sides::new().height(40.0).shrink_left().truncate().show(
            ui,
            |ui| {
                let (dot, _) = ui.allocate_exact_size(egui::vec2(16.0, 8.0), egui::Sense::hover());
                ui.painter().circle_filled(dot.left_center() + egui::vec2(4.0, 0.0), 4.0, tone);
                ui.vertical(|ui| {
                    ui.spacing_mut().item_spacing.y = 1.0;
                    ui.label(theme::strong(top).color(ink()));
                    let r = ui.add(egui::Label::new(theme::meta(bottom)).truncate()).on_hover_text(bottom);
                    theme::copy_menu(&r, bottom);
                });
            },
            |ui| {
                let r = theme::small_button(ui, button);
                if let Some((a, b)) = right {
                    ui.add_space(8.0);
                    ui.allocate_ui_with_layout(egui::vec2(170.0, 38.0), egui::Layout::top_down(egui::Align::Max), |ui| {
                        ui.spacing_mut().item_spacing.y = 1.0;
                        ui.label(theme::strong(a).color(tone));
                        ui.label(theme::meta(b));
                    });
                }
                r
            },
        )
    });
    r.inner.1
}

fn heading(ui: &mut Ui, text: &str, n: usize, extra: &str) {
    ui.add_space(14.0);
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 7.0;
        ui.label(theme::title(text));
        ui.label(theme::title(n.to_string()).color(muted()));
        ui.label(theme::meta(extra));
    });
    ui.add_space(4.0);
}

fn runs_text(s: &UiState) -> String {
    let part = |name: &str, run: &Option<certsync::engine::RunSummary>| match run {
        Some(r) => format!("Last {name} {}{}", theme::relative(r.finished, s.now), if r.dry_run { " (dry run)" } else { "" }),
        None => format!("No {name} yet"),
    };
    format!("{} · {}", part("scan", &s.last_scan), part("sync", &s.last_sync))
}

fn run_errors(ui: &mut Ui, s: &UiState) {
    let on_cards: Vec<&str> = s.servers.iter().map(|x| x.error.as_str()).collect();
    for (name, run) in [("Scan", &s.last_scan), ("Sync", &s.last_sync)] {
        let errors: Vec<&String> = run.iter().flat_map(|r| &r.errors).filter(|e| !on_cards.contains(&e.as_str())).collect();
        for e in errors.iter().take(3) {
            let r = ui.add(egui::Label::new(RichText::new(format!("{name}: {e}")).size(13.0).color(crit())).wrap());
            theme::copy_menu(&r, e);
        }
        if errors.len() > 3 {
            ui.label(theme::meta(format!("and {} more in Activity", errors.len() - 3)));
        }
        if let Some(r) = run.as_ref().filter(|r| !r.ok && r.errors.is_empty()) {
            ui.label(RichText::new(format!("{name}: {}. See Activity.", r.message)).size(13.0).color(crit()));
        }
    }
}

impl CertSyncApp {
    pub fn page_dashboard(&mut self, ui: &mut Ui) {
        let Some(s) = self.state.clone() else { return };
        theme::page_header(ui, "Dashboard", "", |ui| {
            let messages: Vec<&str> = [&s.last_scan, &s.last_sync].into_iter().flatten().map(|r| r.message.as_str()).collect();
            ui.label(RichText::new(runs_text(&s)).color(muted())).on_hover_text(messages.join("\n"));
        });
        if s.servers.is_empty() && s.endpoints.is_empty() {
            theme::empty(ui, "No servers yet. Add one on the Servers page, then press Scan.");
            return;
        }

        let mut groups: Vec<Group> = s.servers.iter().map(|x| server_group(x, &s.certs)).collect();
        if !s.endpoints.is_empty() {
            groups.push(endpoint_group(&s));
        }
        let (mut groups, bare): (Vec<Group>, Vec<Group>) = groups.into_iter().partition(|g| !g.sites.is_empty() || g.down);
        groups.sort_by_key(|g| {
            let count = |f: fn(&Site) -> bool| std::cmp::Reverse(g.sites.iter().filter(|s| f(s)).count());
            (count(|s| s.rank.is_problem()), !g.down, count(|s| s.rank == Rank::Warning), count(|_| true))
        });
        if self.dash_server.as_ref().is_some_and(|t| !groups.iter().any(|g| g.title == *t)) {
            self.dash_server = None;
        }
        if !groups.is_empty()
            && let Some(choice) = strip(ui, &groups, self.dash_server.as_deref())
        {
            self.dash_server = choice;
        }
        run_errors(ui, &s);

        let all = self.dash_server.is_none();
        let shown: Vec<&Group> = groups.iter().filter(|g| all || self.dash_server.as_deref() == Some(g.title.as_str())).collect();
        let pick = |f: fn(Rank) -> bool| -> Vec<(&Group, &Site)> { shown.iter().flat_map(|g| g.sites.iter().filter(move |x| f(x.rank)).map(|x| (*g, x))).collect() };
        let mut attention = pick(|r| r <= Rank::Warning);
        attention.sort_by_key(|(_, x)| (x.rank, x.cert.as_ref().map_or(0, |c| c.not_after)));
        let healthy = pick(|r| r == Rank::Ok);
        let quiet = pick(|r| r >= Rank::Other);
        let down: Vec<&&Group> = shown.iter().filter(|g| g.down).collect();

        let mut open = None;
        let mut servers_page = false;
        if !attention.is_empty() || !down.is_empty() {
            heading(ui, "Needs attention", attention.len() + down.len(), "");
            for g in &down {
                let note = if g.sites.is_empty() { "" } else { " Showing what the last successful scan found." };
                servers_page |= alert_row(ui, warn(), &format!("{} is unreachable", g.title), &format!("{}{note}", g.error), None, "Open Servers").clicked();
                ui.add_space(2.0);
            }
            if attention.len() > MAX_ROWS {
                open = tiles(ui, &attention, all).or(open);
            } else {
                for (g, x) in &attention {
                    let names = x.cert.as_ref().map(|c| if c.dns_names.is_empty() { c.subject.clone() } else { c.dns_names.join(", ") });
                    let bottom = [Some(line_two(x, None)), names, Some(x.note.clone())].into_iter().flatten().filter(|t| !t.is_empty()).collect::<Vec<_>>().join(" · ");
                    let right = match &x.cert {
                        Some(c) if c.not_after > 0 => {
                            let days = if c.days_left < 0 { format!("Expired {} days ago", -c.days_left) } else { format!("{} days left", c.days_left) };
                            (days, theme::local_time(c.not_after, false))
                        }
                        _ => (theme::sentence(&x.left), String::new()),
                    };
                    ui.push_id(("attention", &g.title, &x.name, &x.thumbprint), |ui| {
                        let r = alert_row(ui, x.rank.tone(), &format!("{} on {}", x.name, g.title), &bottom, Some(right), "View");
                        if site_popup(&r, x) {
                            open = Some(x.thumbprint.clone());
                        }
                    });
                    ui.add_space(2.0);
                }
            }
        }
        if !healthy.is_empty() {
            let first = healthy.iter().filter_map(|(_, x)| x.cert.as_ref()).min_by_key(|c| c.not_after);
            let extra = first.map(|c| format!("first to expire: {} ({} days)", theme::local_time(c.not_after, false), c.days_left)).unwrap_or_default();
            heading(ui, "Healthy", healthy.len(), &extra);
            open = tiles(ui, &healthy, all).or(open);
        }
        if !quiet.is_empty() {
            heading(ui, "Not monitored", quiet.len(), "");
            open = tiles(ui, &quiet, all).or(open);
        }
        if groups.is_empty() {
            theme::empty(ui, "No HTTPS sites found on your servers yet.");
        }
        let skipped: Vec<String> = s
            .servers
            .iter()
            .filter(|x| bare.iter().any(|g| g.title == x.name))
            .filter_map(|x| match (x.enabled, x.status.as_str()) {
                (false, _) => Some(format!("{} (disabled)", x.name)),
                (true, "ok") => None,
                _ => Some(format!("{} (not scanned yet)", x.name)),
            })
            .collect();
        if all && !skipped.is_empty() {
            ui.add_space(12.0);
            theme::hint(ui, &format!("Not shown: {}.", skipped.join(", ")));
        }
        if let Some(t) = open {
            self.cert_query = t;
            self.cert_filter = 0;
            self.go(Page::Certificates);
        } else if servers_page {
            self.go(Page::Servers);
        }
    }
}
