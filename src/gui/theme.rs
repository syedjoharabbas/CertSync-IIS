use eframe::egui::{self, Align, Color32, CornerRadius, FontFamily, FontId, Frame, Layout, Margin, Response, RichText, Shadow, Stroke, StrokeKind, Theme, Ui};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

static DARK: AtomicBool = AtomicBool::new(false);
static HAS_ICONS: AtomicBool = AtomicBool::new(false);

struct Palette {
    bg: Color32,
    surface: Color32,
    surface2: Color32,
    hover: Color32,
    line: Color32,
    control: Color32,
    ink: Color32,
    ink2: Color32,
    muted: Color32,
    accent: Color32,
    accent_fill: Color32,
    selection: Color32,
    ok: Color32,
    warn: Color32,
    crit: Color32,
}

const fn hex(v: u32) -> Color32 {
    Color32::from_rgb((v >> 16) as u8, (v >> 8) as u8, v as u8)
}

const LIGHT: Palette = Palette {
    bg: hex(0xF5F6F8),
    surface: hex(0xFFFFFF),
    surface2: hex(0xEEF0F3),
    hover: hex(0xE6E9ED),
    line: hex(0xE1E4E8),
    control: hex(0x7E8792),
    ink: hex(0x171B21),
    ink2: hex(0x3A424C),
    muted: hex(0x59626D),
    accent: hex(0x1F5BD6),
    accent_fill: hex(0x2563EB),
    selection: hex(0xDCE6FB),
    ok: hex(0x16703F),
    warn: hex(0x975400),
    crit: hex(0xC3282E),
};

const DARK_PALETTE: Palette = Palette {
    bg: hex(0x101317),
    surface: hex(0x171A1F),
    surface2: hex(0x1F2329),
    hover: hex(0x272C33),
    line: hex(0x2A2F36),
    control: hex(0x6C7581),
    ink: hex(0xE7EAEE),
    ink2: hex(0xC9CED5),
    muted: hex(0x969FAA),
    accent: hex(0x7EAEFF),
    accent_fill: hex(0x2563EB),
    selection: hex(0x1E3050),
    ok: hex(0x52C48E),
    warn: hex(0xE3A64A),
    crit: hex(0xF47C7C),
};

/// Fill behind white text on the alert count, dark enough for both themes.
pub const COUNT_FILL: Color32 = hex(0xC3282E);
const ACCENT_HOVER: Color32 = hex(0x1D4ED8);
const DANGER_HOVER: Color32 = hex(0xA51F25);

fn p() -> &'static Palette {
    if DARK.load(Ordering::Relaxed) { &DARK_PALETTE } else { &LIGHT }
}

pub fn is_dark() -> bool {
    DARK.load(Ordering::Relaxed)
}
pub fn bg() -> Color32 {
    p().bg
}
pub fn surface() -> Color32 {
    p().surface
}
pub fn surface2() -> Color32 {
    p().surface2
}
pub fn hover() -> Color32 {
    p().hover
}
pub fn selection() -> Color32 {
    p().selection
}
pub fn line() -> Color32 {
    p().line
}
pub fn ink() -> Color32 {
    p().ink
}
pub fn ink2() -> Color32 {
    p().ink2
}
pub fn muted() -> Color32 {
    p().muted
}
pub fn accent() -> Color32 {
    p().accent
}
pub fn ok() -> Color32 {
    p().ok
}
pub fn warn() -> Color32 {
    p().warn
}
pub fn crit() -> Color32 {
    p().crit
}

/// Segoe MDL2 / Fluent icon code points (present on Windows 10, 11 and Server 2016+).
pub mod icons {
    pub const HOME: char = '\u{E80F}';
    pub const CERT: char = '\u{EB95}';
    pub const INBOX: char = '\u{E715}';
    pub const SERVER: char = '\u{E7F4}';
    pub const ALERT: char = '\u{EA8F}';
    pub const HISTORY: char = '\u{E81C}';
    pub const SETTINGS: char = '\u{E713}';
    pub const SYNC: char = '\u{E895}';
    pub const SCAN: char = '\u{E721}';
    pub const ADD: char = '\u{E710}';
    pub const CHECK: char = '\u{E73E}';
    pub const WARNING: char = '\u{E7BA}';
    pub const SHIELD: char = '\u{EA18}';
    pub const UPLOAD: char = '\u{E898}';
    pub const REFRESH: char = '\u{E72C}';
    pub const CHEVRON_DOWN: char = '\u{E70D}';
    pub const SUN: char = '\u{E706}';
    pub const MOON: char = '\u{E708}';
    pub const CLOSE: char = '\u{E711}';
    pub const GLOBE: char = '\u{E774}';
}

fn load_font(name: &str) -> Option<Vec<u8>> {
    let dir = std::env::var_os("WINDIR").map(std::path::PathBuf::from).unwrap_or_else(|| "C:\\Windows".into());
    std::fs::read(dir.join("Fonts").join(name)).ok()
}

fn install_fonts(ctx: &egui::Context) {
    let mut fonts = egui::FontDefinitions::default();
    let mut add = |key: &str, file: &str| -> bool {
        match load_font(file) {
            Some(bytes) => {
                fonts.font_data.insert(key.into(), Arc::new(egui::FontData::from_owned(bytes)));
                true
            }
            None => false,
        }
    };
    let ui_font = add("segoe", "segoeui.ttf");
    let semibold = add("segoe-sb", "seguisb.ttf");
    let mono = add("cascadia", "CascadiaMono.ttf") || add("cascadia", "consola.ttf");
    let icons = add("icons", "SegoeIcons.ttf") || add("icons", "segmdl2.ttf");

    if ui_font {
        fonts.families.entry(FontFamily::Proportional).or_default().insert(0, "segoe".into());
    }
    if mono {
        fonts.families.entry(FontFamily::Monospace).or_default().insert(0, "cascadia".into());
    }
    let mut strong = Vec::new();
    if semibold {
        strong.push("segoe-sb".to_string());
    }
    strong.extend(fonts.families.get(&FontFamily::Proportional).cloned().unwrap_or_default());
    fonts.families.insert(FontFamily::Name("semibold".into()), strong);
    if icons {
        fonts.families.insert(FontFamily::Name("icons".into()), vec!["icons".into()]);
    }
    HAS_ICONS.store(icons, Ordering::Relaxed);
    ctx.set_fonts(fonts);
}

fn style_for(ctx: &egui::Context, theme: Theme) {
    let dark = theme == Theme::Dark;
    let pal = if dark { &DARK_PALETTE } else { &LIGHT };
    ctx.style_mut_of(theme, |s| {
        let v = &mut s.visuals;
        *v = if dark { egui::Visuals::dark() } else { egui::Visuals::light() };
        v.text_options.subpixel_binning = false;
        v.panel_fill = pal.bg;
        v.window_fill = pal.surface;
        v.window_stroke = Stroke::new(1.0, pal.line);
        v.window_corner_radius = CornerRadius::same(12);
        v.window_shadow = Shadow { offset: [0, 8], blur: 32, spread: 0, color: Color32::from_black_alpha(if dark { 140 } else { 36 }) };
        v.popup_shadow = Shadow { offset: [0, 4], blur: 16, spread: 0, color: Color32::from_black_alpha(if dark { 120 } else { 28 }) };
        v.menu_corner_radius = CornerRadius::same(8);
        v.extreme_bg_color = if dark { pal.bg } else { pal.surface };
        v.faint_bg_color = pal.surface2;
        v.hyperlink_color = pal.accent;
        v.weak_text_color = Some(pal.muted);
        v.selection.bg_fill = pal.selection;
        v.selection.stroke = Stroke::new(1.5, pal.accent);
        v.warn_fg_color = pal.warn;
        v.error_fg_color = pal.crit;
        v.table.striped = false;
        v.table.header_stroke = Stroke::new(1.0, pal.line);
        v.table.row_stroke = Stroke::new(1.0, pal.line);
        v.table.cell_margin = Margin::symmetric(8, 6);

        let r = CornerRadius::same(6);
        let w = &mut v.widgets;
        w.noninteractive.bg_fill = pal.surface;
        w.noninteractive.weak_bg_fill = pal.surface;
        w.noninteractive.bg_stroke = Stroke::new(1.0, pal.line);
        w.noninteractive.fg_stroke = Stroke::new(1.0, pal.ink);
        w.noninteractive.corner_radius = r;
        w.inactive.bg_fill = pal.surface;
        w.inactive.weak_bg_fill = pal.surface;
        w.inactive.bg_stroke = Stroke::new(1.0, pal.control);
        w.inactive.fg_stroke = Stroke::new(1.0, pal.ink);
        w.inactive.corner_radius = r;
        w.hovered.bg_fill = pal.hover;
        w.hovered.weak_bg_fill = pal.hover;
        w.hovered.bg_stroke = Stroke::new(1.0, pal.control);
        w.hovered.fg_stroke = Stroke::new(1.0, pal.ink);
        w.hovered.corner_radius = r;
        w.hovered.expansion = 0.0;
        w.active.bg_fill = pal.hover;
        w.active.weak_bg_fill = pal.hover;
        w.active.bg_stroke = Stroke::new(1.5, pal.accent);
        w.active.fg_stroke = Stroke::new(1.0, pal.ink);
        w.active.corner_radius = r;
        w.active.expansion = 0.0;
        w.open = w.active;

        s.interaction.selectable_labels = true;
        s.spacing.item_spacing = egui::vec2(8.0, 8.0);
        s.spacing.button_padding = egui::vec2(12.0, 5.0);
        s.spacing.interact_size.y = 32.0;
        s.spacing.window_margin = Margin::same(24);
        s.spacing.menu_margin = Margin::same(6);
        s.spacing.combo_width = 220.0;
        s.spacing.icon_width = 16.0;
        s.spacing.icon_width_inner = 9.0;
        for (style, size) in [
            (egui::TextStyle::Body, 14.0),
            (egui::TextStyle::Button, 14.0),
            (egui::TextStyle::Small, 13.0),
            (egui::TextStyle::Heading, 22.0),
            (egui::TextStyle::Monospace, 13.0),
        ] {
            if let Some(f) = s.text_styles.get_mut(&style) {
                f.size = size;
            }
        }
        if let Some(h) = s.text_styles.get_mut(&egui::TextStyle::Heading) {
            h.family = FontFamily::Name("semibold".into());
        }
    });
}

pub fn apply(ctx: &egui::Context) {
    install_fonts(ctx);
    style_for(ctx, Theme::Light);
    style_for(ctx, Theme::Dark);
}

/// Call once per frame so the colour helpers follow the active theme.
pub fn sync(ctx: &egui::Context) -> bool {
    let dark = ctx.theme() == Theme::Dark;
    DARK.swap(dark, Ordering::Relaxed) != dark
}

pub fn has_icons() -> bool {
    HAS_ICONS.load(Ordering::Relaxed)
}

pub fn strong(text: impl Into<String>) -> RichText {
    RichText::new(text).family(FontFamily::Name("semibold".into()))
}

pub fn meta(text: impl Into<String>) -> RichText {
    RichText::new(text).size(13.0).color(muted())
}

pub fn title(text: impl Into<String>) -> RichText {
    strong(text).size(16.0).color(ink())
}

pub fn icon(glyph: char, size: f32) -> RichText {
    if HAS_ICONS.load(Ordering::Relaxed) {
        RichText::new(glyph.to_string()).font(FontId::new(size, FontFamily::Name("icons".into())))
    } else {
        RichText::new("")
    }
}

/// Colour for any status word the engine produces; `None` means neutral.
pub fn status_tone(status: &str) -> Option<Color32> {
    match status {
        "ok" | "ready" | "verified" | "applied" | "healthy" | "running" | "resolved" => Some(ok()),
        "warning" | "needs-key" | "rolled-back" | "auto-rolled-back" | "held" => Some(warn()),
        "critical" | "expired" | "error" | "failed" | "missing" => Some(crit()),
        "info" | "chain" => Some(accent()),
        _ => None,
    }
}

pub fn sentence(text: &str) -> String {
    let mut c = text.chars();
    c.next().map(|f| f.to_uppercase().chain(c).collect()).unwrap_or_default()
}

/// Status as a coloured dot and label; the word carries the meaning, the colour only speeds up scanning.
pub fn badge(ui: &mut Ui, text: &str, status: &str) {
    let tone = status_tone(status);
    let text = if text == "ok" { "OK".to_string() } else { sentence(text) };
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 6.0;
        let (rect, _) = ui.allocate_exact_size(egui::vec2(8.0, 8.0), egui::Sense::hover());
        ui.painter().circle_filled(rect.center(), 4.0, tone.unwrap_or(muted()));
        ui.label(strong(text).size(13.0).color(tone.unwrap_or(ink2())));
    });
}

/// Columns fit the space: values above 1.5 are fixed widths, the rest share what is left but never drop below 96pt.
pub fn table<'a>(ui: &'a mut Ui, id: &str, widths: &[f32]) -> egui_extras::TableBuilder<'a> {
    let n = widths.len().max(1) as f32;
    let margin = ui.visuals().table.cell_margin.sum().x;
    let avail = (ui.available_width() - margin * n - 2.0).max(200.0);
    let fixed: f32 = widths.iter().filter(|w| **w > 1.5).sum();
    let scale = (avail * 0.6 / fixed.max(1.0)).clamp(0.8, 1.0);
    let shares: f32 = widths.iter().filter(|w| **w <= 1.5).sum::<f32>().max(0.01);
    let rest = (avail - fixed * scale).max(0.0);
    let mut t = egui_extras::TableBuilder::new(ui)
        .id_salt(id)
        .vscroll(false)
        .resizable(false)
        .cell_layout(Layout::left_to_right(Align::Center));
    for w in widths {
        let px = if *w > 1.5 { *w * scale } else { (rest * w / shares).max(96.0) };
        t = t.column(egui_extras::Column::exact(px).clip(true));
    }
    t
}

pub fn head(row: &mut egui_extras::TableRow<'_, '_>, names: &[&str]) {
    for n in names {
        row.col(|ui| {
            ui.label(strong(*n).size(13.0).color(muted()));
        });
    }
}

pub fn card_frame() -> Frame {
    Frame::new().fill(surface()).stroke(Stroke::new(1.0, line())).corner_radius(CornerRadius::same(10)).inner_margin(Margin::same(20))
}

fn fill_card(frame: Frame, ui: &mut Ui, add: impl FnOnce(&mut Ui)) {
    frame.show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.with_layout(Layout::top_down(Align::Min), add);
    });
}

pub fn card(ui: &mut Ui, add: impl FnOnce(&mut Ui)) {
    fill_card(card_frame(), ui, add);
}

/// A card for a table: tight margins, and a horizontal scroll bar when the columns need more room.
pub fn table_card(ui: &mut Ui, add: impl FnOnce(&mut Ui)) {
    fill_card(card_frame().inner_margin(Margin::symmetric(12, 8)), ui, |ui| wide(ui, add));
}

pub fn wide(ui: &mut Ui, add: impl FnOnce(&mut Ui)) {
    egui::ScrollArea::horizontal().auto_shrink([false, true]).show(ui, add);
}

pub fn stat(ui: &mut Ui, label: &str, value: &str, detail: &str, tone: Option<Color32>) {
    card(ui, |ui| {
        ui.spacing_mut().item_spacing.y = 2.0;
        ui.label(RichText::new(label).color(ink2()));
        ui.label(strong(value).size(24.0).color(tone.unwrap_or(ink())));
        ui.label(meta(if detail.is_empty() { " " } else { detail }));
    });
}

pub fn page_header(ui: &mut Ui, title: &str, subtitle: &str, actions: impl FnOnce(&mut Ui)) {
    egui::Sides::new().height(34.0).shrink_left().truncate().show(
        ui,
        |ui| {
            ui.label(strong(title).size(24.0).color(ink()));
        },
        actions,
    );
    if !subtitle.is_empty() {
        ui.label(RichText::new(subtitle).color(muted()));
    }
    ui.add_space(16.0);
}

pub fn section_title(text: &str) -> RichText {
    title(text)
}

pub fn section(ui: &mut Ui, text: &str) {
    ui.add_space(20.0);
    ui.label(title(text));
    ui.add_space(2.0);
}

pub fn hint(ui: &mut Ui, text: &str) {
    ui.label(meta(text));
}

/// Label on the left, control on the right; the label column narrows on small windows.
pub fn form_row(ui: &mut Ui, label: &str, add: impl FnOnce(&mut Ui)) {
    let w = 230.0_f32.min(ui.available_width() * 0.38);
    ui.horizontal(|ui| {
        ui.allocate_ui_with_layout(egui::vec2(w, ui.spacing().interact_size.y), Layout::left_to_right(Align::Center), |ui| {
            ui.set_width(w);
            ui.add(egui::Label::new(RichText::new(label).color(ink2())).wrap());
        });
        add(ui);
    });
}

pub fn field(ui: &mut Ui, label: &str, add: impl FnOnce(&mut Ui)) {
    ui.spacing_mut().item_spacing.y = 4.0;
    ui.label(RichText::new(label).color(ink2()));
    add(ui);
    ui.add_space(6.0);
}

pub fn text_width(ui: &Ui, max: f32) -> f32 {
    ui.available_width().min(max)
}

/// Right-click menu for a text field: Copy (the selection, or everything) and Paste.
pub fn edit_menu(r: &Response, value: &str, secret: bool) {
    r.context_menu(|ui| {
        if !secret && ui.button("Copy").clicked() {
            let range = egui::TextEdit::load_state(ui.ctx(), r.id).and_then(|s| s.cursor.char_range());
            let text = match range {
                Some(c) if c.primary.index.0 != c.secondary.index.0 => {
                    let (a, b) = (c.primary.index.0.min(c.secondary.index.0), c.primary.index.0.max(c.secondary.index.0));
                    value.chars().skip(a).take(b - a).collect()
                }
                _ => value.to_string(),
            };
            ui.ctx().copy_text(text);
            ui.close();
        }
        if ui.button("Paste").clicked() {
            r.request_focus();
            ui.ctx().send_viewport_cmd(egui::ViewportCommand::RequestPaste);
            ui.close();
        }
    });
}

pub fn text_field(ui: &mut Ui, value: &mut String, hint: &str, width: f32) -> Response {
    let r = ui.add(egui::TextEdit::singleline(value).hint_text(hint).desired_width(width));
    edit_menu(&r, value, false);
    r
}

pub fn secret_field(ui: &mut Ui, value: &mut String, width: f32) -> Response {
    let r = ui.add(egui::TextEdit::singleline(value).password(true).desired_width(width));
    edit_menu(&r, value, true);
    r
}

/// Right-click Copy on any value shown as text.
pub fn copy_menu(r: &Response, value: &str) {
    r.context_menu(|ui| {
        if ui.button("Copy").clicked() {
            ui.ctx().copy_text(value.to_string());
            ui.close();
        }
    });
}

pub fn focus_ring(ui: &Ui, r: &Response, radius: u8) {
    if r.has_focus() {
        ui.painter().rect_stroke(r.rect, CornerRadius::same(radius), Stroke::new(2.0, accent()), StrokeKind::Outside);
    }
}

fn was_hovered(ui: &Ui) -> bool {
    ui.ctx().read_response(ui.next_auto_id()).is_some_and(|r| r.hovered())
}

fn filled(ui: &mut Ui, text: &str, glyph: Option<char>, fill: Color32, hover_fill: Color32) -> Response {
    let enabled = ui.is_enabled();
    let fg = if enabled { Color32::WHITE } else { muted() };
    let label = strong(text).color(fg);
    let b = match glyph {
        Some(g) => egui::Button::new((icon(g, 14.0).color(fg), label)),
        None => egui::Button::new(label),
    };
    let b = if !enabled {
        b.fill(surface2()).stroke(Stroke::new(1.0, line()))
    } else {
        b.fill(if was_hovered(ui) { hover_fill } else { fill }).stroke(Stroke::NONE)
    };
    let r = ui.add(b);
    focus_ring(ui, &r, 6);
    r
}

pub fn primary(ui: &mut Ui, text: &str) -> Response {
    filled(ui, text, None, p().accent_fill, ACCENT_HOVER)
}

pub fn primary_icon(ui: &mut Ui, glyph: char, text: &str) -> Response {
    filled(ui, text, Some(glyph), p().accent_fill, ACCENT_HOVER)
}

pub fn danger_primary(ui: &mut Ui, text: &str) -> Response {
    filled(ui, text, None, COUNT_FILL, DANGER_HOVER)
}

pub fn icon_button(ui: &mut Ui, glyph: char, text: &str) -> Response {
    ui.add(egui::Button::new((icon(glyph, 14.0).color(ink2()), RichText::new(text))))
}

pub fn small_button(ui: &mut Ui, text: &str) -> Response {
    ui.add(egui::Button::new(RichText::new(text).size(13.0)))
}

pub fn danger_button(ui: &mut Ui, text: &str) -> Response {
    ui.add(egui::Button::new(RichText::new(text).size(13.0).color(crit())))
}

/// Segmented choice, as tall as a button; returns true when the value changed.
pub fn segmented<T: PartialEq + Copy>(ui: &mut Ui, value: &mut T, options: &[(T, &str)]) -> bool {
    let mut changed = false;
    Frame::new().fill(surface2()).corner_radius(CornerRadius::same(8)).inner_margin(Margin::same(3)).show(ui, |ui| {
        ui.spacing_mut().interact_size.y -= 6.0;
        ui.spacing_mut().button_padding = egui::vec2(10.0, 0.0);
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 2.0;
            for (v, label) in options {
                let on = *value == *v;
                let text = if on { strong(*label).color(ink()) } else { RichText::new(*label).color(ink2()) };
                let fill = if on { surface() } else if was_hovered(ui) { hover() } else { Color32::TRANSPARENT };
                let b = egui::Button::new(text)
                    .fill(fill)
                    .stroke(if on { Stroke::new(1.0, p().control) } else { Stroke::NONE })
                    .corner_radius(CornerRadius::same(6));
                let r = ui.add(b);
                focus_ring(ui, &r, 6);
                if r.clicked() && !on {
                    *value = *v;
                    changed = true;
                }
            }
        });
    });
    changed
}

/// Places the widgets at the right edge while keeping their left-to-right (and Tab) order.
pub fn push_right(ui: &mut Ui, add: impl FnOnce(&mut Ui)) {
    let id = ui.scope_id().with("push_right");
    let width: f32 = ui.data(|d| d.get_temp(id)).unwrap_or(0.0);
    ui.add_space((ui.available_width() - width).max(0.0));
    let start = ui.cursor().min.x;
    add(ui);
    let used = ui.min_rect().max.x - start;
    if (used - width).abs() > 0.5 {
        ui.data_mut(|d| d.insert_temp(id, used));
        ui.ctx().request_repaint();
    }
}

/// Modal with a scrolling body and a fixed footer (`content` gets `true` for the footer); returns true on Esc or a click outside.
pub fn dialog(ctx: &egui::Context, id: &str, width: f32, heading: &str, mut content: impl FnMut(&mut Ui, bool)) -> bool {
    let screen = ctx.content_rect();
    let w = width.min(screen.width() - 80.0).max(260.0);
    let max_h = (screen.height() - 200.0).max(120.0);
    let shadow = Shadow { offset: [0, 8], blur: 32, spread: 0, color: Color32::from_black_alpha(if is_dark() { 140 } else { 36 }) };
    let frame = Frame::new().fill(surface()).stroke(Stroke::new(1.0, line())).corner_radius(CornerRadius::same(12)).inner_margin(Margin::same(24)).shadow(shadow);
    egui::Modal::new(egui::Id::unique(id))
        .frame(frame)
        .show(ctx, |ui| {
            ui.set_width(w);
            ui.label(title(heading));
            ui.add_space(8.0);
            egui::ScrollArea::vertical().id_salt("body").max_height(max_h).auto_shrink([false, true]).show(ui, |ui| content(ui, false));
            ui.add_space(16.0);
            ui.horizontal(|ui| content(ui, true));
        })
        .should_close()
}

pub fn empty(ui: &mut Ui, text: &str) {
    Frame::new().fill(surface()).stroke(Stroke::new(1.0, line())).corner_radius(CornerRadius::same(10)).inner_margin(Margin::symmetric(20, 24)).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.vertical_centered(|ui| {
            ui.label(RichText::new(sentence(text)).color(muted()));
        });
    });
}

/// Unix time for the engine's `YYYY-MM-DD HH:MM:SSZ` timestamps.
pub fn parse_iso(s: &str) -> Option<i64> {
    let n = |r: std::ops::Range<usize>| s.get(r).and_then(|t| t.parse::<i64>().ok());
    let (y, m, d, hh, mm, ss) = (n(0..4)?, n(5..7)?, n(8..10)?, n(11..13)?, n(14..16)?, n(17..19)?);
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some((era * 146_097 + doe - 719_468) * 86_400 + hh * 3600 + mm * 60 + ss)
}

/// Local date/time for a unix timestamp, using the Windows time zone settings.
pub fn local_time(ts: i64, with_time: bool) -> String {
    use windows_sys::Win32::Foundation::{FILETIME, SYSTEMTIME};
    use windows_sys::Win32::System::Time::{FileTimeToSystemTime, SystemTimeToTzSpecificLocalTime};
    if ts <= 0 {
        return "—".into();
    }
    let ft100 = (ts as u64 + 11_644_473_600) * 10_000_000;
    let ft = FILETIME { dwLowDateTime: ft100 as u32, dwHighDateTime: (ft100 >> 32) as u32 };
    let mut utc: SYSTEMTIME = unsafe { std::mem::zeroed() };
    let mut local: SYSTEMTIME = unsafe { std::mem::zeroed() };
    let ok = unsafe { FileTimeToSystemTime(&ft, &mut utc) != 0 && SystemTimeToTzSpecificLocalTime(std::ptr::null(), &utc, &mut local) != 0 };
    if !ok {
        return certsync::util::iso(ts);
    }
    if with_time {
        format!("{:04}-{:02}-{:02} {:02}:{:02}", local.wYear, local.wMonth, local.wDay, local.wHour, local.wMinute)
    } else {
        format!("{:04}-{:02}-{:02}", local.wYear, local.wMonth, local.wDay)
    }
}

pub fn relative(ts: i64, now: i64) -> String {
    if ts <= 0 {
        return "never".into();
    }
    let d = now - ts;
    let a = d.abs();
    let t = if a < 60 {
        format!("{a}s")
    } else if a < 3600 {
        format!("{}m", a / 60)
    } else if a < 86_400 {
        format!("{}h", a / 3600)
    } else {
        format!("{}d", a / 86_400)
    };
    if d >= 0 { format!("{t} ago") } else { format!("in {t}") }
}

/// Padlock icon for the window and taskbar, drawn at runtime so no image file is needed.
pub fn app_icon() -> egui::IconData {
    let n = 64usize;
    let mut rgba = vec![0u8; n * n * 4];
    let mut put = |x: usize, y: usize, c: [u8; 4]| {
        let i = (y * n + x) * 4;
        rgba[i..i + 4].copy_from_slice(&c);
    };
    let blue = [37, 99, 235, 255];
    let white = [255, 255, 255, 255];
    for y in 0..n {
        for x in 0..n {
            let (fx, fy) = (x as f32 + 0.5, y as f32 + 0.5);
            let body = (10.0..54.0).contains(&fx) && (28.0..58.0).contains(&fy);
            let dx = fx - 32.0;
            let dy = fy - 28.0;
            let r = (dx * dx + dy * dy).sqrt();
            let shackle = fy <= 28.0 && (12.0..19.0).contains(&r);
            if body || shackle {
                put(x, y, blue);
            }
            let check = |a: (f32, f32), b: (f32, f32)| {
                let (vx, vy) = (b.0 - a.0, b.1 - a.1);
                let t = (((fx - a.0) * vx + (fy - a.1) * vy) / (vx * vx + vy * vy)).clamp(0.0, 1.0);
                let (px, py) = (a.0 + t * vx - fx, a.1 + t * vy - fy);
                (px * px + py * py).sqrt() < 3.2
            };
            if body && (check((21.0, 43.0), (29.0, 50.0)) || check((29.0, 50.0), (43.0, 35.0))) {
                put(x, y, white);
            }
        }
    }
    egui::IconData { rgba, width: n as u32, height: n as u32 }
}
