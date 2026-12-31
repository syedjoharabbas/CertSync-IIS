use crate::app::{CertSyncApp, Confirm, Msg, ServerEdit};
use crate::client::{UiCert, UiServer};
use crate::theme::{self, crit, head, icons, ink, ink2, meta, muted, ok, warn};
use certsync::config::{Deployment, Server, ServerKind};
use certsync::iis::Binding;
use eframe::egui::{self, RichText, Ui};
use serde_json::{Value, json};

const ROW: f32 = 36.0;
const ROW2: f32 = 48.0;

fn empty(ui: &mut Ui, text: &str) {
    theme::empty(ui, text);
}

fn two_lines(ui: &mut Ui, top: RichText, bottom: RichText) {
    ui.vertical(|ui| {
        ui.spacing_mut().item_spacing.y = 1.0;
        ui.label(top);
        ui.label(bottom);
    });
}

fn health_text(c: &UiCert) -> &str {
    match c.health.as_str() {
        _ if c.unmonitored => "not monitored",
        "ok" => "healthy",
        "expired" if c.subject == "(missing from store)" => "missing",
        h => h,
    }
}

fn health_tone(c: &UiCert) -> &str {
    if c.unmonitored { "disabled" } else { &c.health }
}

fn short(s: &str, n: usize) -> String {
    if s.chars().count() > n { format!("{}…", s.chars().take(n).collect::<String>()) } else { s.to_string() }
}

fn days(n: i64) -> String {
    if n == 1 { "1 day".into() } else { format!("{n} days") }
}

/// Days left (or how long ago it expired) and the date.
fn expiry(c: &UiCert) -> (String, String) {
    match c.not_after {
        0 => ("—".into(), String::new()),
        t if c.days_left < 0 => (format!("{} ago", days(-c.days_left)), theme::local_time(t, false)),
        t => (days(c.days_left), theme::local_time(t, false)),
    }
}

/// A shortened thumbprint: full value on hover, click or right-click to copy. Returns true when clicked.
fn thumb(ui: &mut Ui, value: &str, n: usize) -> bool {
    if value.is_empty() {
        ui.label(meta("none"));
        return false;
    }
    let r = ui.link(RichText::new(short(value, n)).monospace().size(13.0)).on_hover_text(format!("{value}\nClick to copy"));
    theme::copy_menu(&r, value);
    r.clicked()
}

fn copyable(ui: &mut Ui, text: RichText, value: &str) {
    let r = ui.label(text);
    theme::copy_menu(&r, value);
}

/// Splits the engine's expiry message ("names [thumbprint] expires <UTC> — Site (binding), …").
fn alert_parts(message: &str) -> (Option<(&str, &str, i64)>, Vec<String>) {
    let (head, sites) = message.split_once(" — ").unwrap_or((message, ""));
    let cert = head.split_once(" [").and_then(|(names, rest)| {
        let (thumb, when) = rest.split_once("] expires ")?;
        Some((names, thumb, theme::parse_iso(when.trim())?))
    });
    let sites = if cert.is_some() && !sites.is_empty() {
        sites.split("), ").map(|s| if s.ends_with(')') { s.to_string() } else { format!("{s})") }).collect()
    } else {
        Vec::new()
    };
    (cert, sites)
}

fn kind_of(kind: &str) -> ServerKind {
    match kind {
        "npm" => ServerKind::Npm,
        "ssh" => ServerKind::Ssh,
        _ => ServerKind::Iis,
    }
}

fn noun(kind: ServerKind) -> (&'static str, &'static str) {
    match kind {
        ServerKind::Iis => ("site", "sites"),
        ServerKind::Npm => ("host", "hosts"),
        ServerKind::Ssh => ("location", "locations"),
    }
}

fn set_listed(list: &mut Vec<String>, name: &str, listed: bool) {
    list.retain(|x| !x.eq_ignore_ascii_case(name));
    if listed {
        list.push(name.to_string());
    }
}

fn site_checks(ui: &mut Ui, names: &[String], mut on: impl FnMut(&str) -> bool, mut set: impl FnMut(&str, bool)) {
    ui.scope(|ui| {
        ui.spacing_mut().item_spacing.y = 0.0;
        for name in names {
            let mut v = on(name);
            if ui.checkbox(&mut v, name).changed() {
                set(name, v);
            }
        }
    });
}

fn sync_cell(ui: &mut Ui, srv: &UiServer, b: &Binding) {
    if !b.managed_by.is_empty() {
        ui.label(RichText::new("No").color(muted())).on_hover_text(format!("{}; CertSync leaves it alone", theme::sentence(&b.managed_by)));
    } else if srv.sync_all_sites || srv.sync_sites.iter().any(|x| x.eq_ignore_ascii_case(&b.site)) {
        ui.label(RichText::new("Yes").color(ok()));
    } else {
        ui.label(RichText::new("No").color(muted())).on_hover_text("Not selected for sync on this server");
    }
}

fn binding_table(ui: &mut Ui, i: usize, srv: &UiServer, kind: ServerKind, copied: &mut Option<String>) {
    let (cols, names): (&[f32], &[&str]) = match kind {
        ServerKind::Iis => (&[0.26, 0.34, 56.0, 56.0, 0.40], &["Site", "Binding", "SNI", "Sync", "Certificate"]),
        ServerKind::Npm => (&[0.20, 0.30, 0.22, 56.0, 0.28], &["Host", "Names", "Renewed by", "Sync", "Certificate"]),
        ServerKind::Ssh => (&[0.22, 0.40, 56.0, 0.38], &["Location", "File", "Sync", "Certificate"]),
    };
    theme::table(ui, &format!("b{i}"), cols).header(30.0, |mut r| head(&mut r, names)).body(|mut body| {
        for b in &srv.bindings {
            body.row(ROW, |mut r| {
                r.col(|ui| {
                    if srv.unmonitored_sites.iter().any(|x| x.eq_ignore_ascii_case(&b.site)) {
                        ui.vertical(|ui| {
                            ui.spacing_mut().item_spacing.y = 0.0;
                            ui.label(&b.site);
                            ui.label(meta("Not monitored")).on_hover_text("No expiry or missing-certificate alerts for this one");
                        });
                    } else {
                        ui.label(&b.site);
                    }
                });
                match kind {
                    ServerKind::Iis => {
                        r.col(|ui| copyable(ui, RichText::new(&b.binding).monospace(), &b.binding));
                        r.col(|ui| {
                            ui.label(if b.ccs { "CCS" } else if b.sni { "Yes" } else { "No" });
                        });
                    }
                    ServerKind::Npm => {
                        r.col(|ui| {
                            let names = if b.names.is_empty() { b.host.clone() } else { b.names.join(", ") };
                            let r = ui.label(&names).on_hover_text(format!("{names}\n{}", b.binding));
                            theme::copy_menu(&r, &names);
                        });
                        r.col(|ui| {
                            if b.managed_by.is_empty() {
                                ui.label("CertSync");
                            } else {
                                ui.label(RichText::new(&b.managed_by).color(ink2())).on_hover_text(&b.managed_by);
                            }
                        });
                    }
                    ServerKind::Ssh => {
                        r.col(|ui| {
                            let r = ui.label(RichText::new(&b.binding).monospace()).on_hover_text(&b.binding);
                            theme::copy_menu(&r, &b.binding);
                        });
                    }
                }
                r.col(|ui| sync_cell(ui, srv, b));
                r.col(|ui| {
                    if thumb(ui, &b.thumbprint, 40) {
                        *copied = Some(b.thumbprint.clone());
                    }
                });
            });
        }
    });
}

/// Reads an SSH private key file as text, with line endings ssh.exe accepts.
fn read_key(path: &std::path::Path) -> Result<String, String> {
    let bytes = std::fs::read(path).map_err(|e| format!("Couldn't read {}: {e}", path.display()))?;
    if bytes.len() > 64 * 1024 {
        return Err("That file is too large to be a private key.".into());
    }
    let text = String::from_utf8(bytes).map_err(|_| "That file isn't a private key in text form (OpenSSH or PEM).".to_string())?;
    if text.contains("PuTTY-User-Key-File") {
        return Err("That's a PuTTY key. Export it with PuTTYgen (Conversions > Export OpenSSH key) and choose that file.".into());
    }
    if !text.contains("PRIVATE KEY") {
        return Err("That file isn't a private key. Choose the private key (e.g. id_ed25519), not the .pub file.".into());
    }
    if text.contains("ENCRYPTED") {
        return Err("That key has a passphrase. CertSync needs a key without one.".into());
    }
    let mut key = text.trim_start_matches('\u{feff}').replace("\r\n", "\n");
    if !key.ends_with('\n') {
        key.push('\n');
    }
    Ok(key)
}

impl CertSyncApp {
    fn copied(&mut self, value: Option<String>) {
        if let Some(t) = value {
            self.ctx.copy_text(t);
            self.toast("Thumbprint copied", false);
        }
    }

    fn cert_table(&mut self, ui: &mut Ui, id: &str, rows: &[UiCert], full: bool) {
        let compact = ui.available_width() < 900.0;
        let (cols, names): (Vec<f32>, Vec<&str>) = match (compact, full) {
            (true, _) => (vec![190.0, 0.45, 0.25, 0.30], vec!["Status", "Names", "Server", "Sites"]),
            (false, true) => (vec![128.0, 108.0, 0.34, 0.16, 0.26, 0.24, 118.0], vec!["Status", "Expires", "Names", "Server", "Sites", "Issuer", "Thumbprint"]),
            (false, false) => (vec![128.0, 108.0, 0.42, 0.22, 0.36], vec!["Status", "Expires", "Names", "Server", "Sites"]),
        };
        let mut copied = None;
        theme::table(ui, id, &cols).header(30.0, |mut r| head(&mut r, &names)).body(|mut body| {
            for c in rows {
                let (left, date) = expiry(c);
                body.row(ROW2, |mut r| {
                    r.col(|ui| {
                        if compact {
                            ui.vertical(|ui| {
                                ui.spacing_mut().item_spacing.y = 1.0;
                                theme::badge(ui, health_text(c), health_tone(c));
                                ui.label(meta(if date.is_empty() { left.clone() } else { format!("{left} · {date}") }));
                            });
                        } else {
                            theme::badge(ui, health_text(c), health_tone(c));
                        }
                    });
                    if !compact {
                        r.col(|ui| two_lines(ui, RichText::new(&left).color(ink()), meta(&date)));
                    }
                    r.col(|ui| {
                        let names = if c.dns_names.is_empty() { c.subject.clone() } else { c.dns_names.join(", ") };
                        if compact {
                            ui.vertical(|ui| {
                                ui.spacing_mut().item_spacing.y = 1.0;
                                ui.label(names).on_hover_text(&c.subject);
                                if thumb(ui, &c.thumbprint, 16) {
                                    copied = Some(c.thumbprint.clone());
                                }
                            });
                        } else {
                            ui.label(names).on_hover_text(&c.subject);
                        }
                    });
                    r.col(|ui| {
                        if c.kind == "endpoint" {
                            two_lines(ui, RichText::new(&c.server), meta("Endpoint"));
                        } else {
                            copyable(ui, RichText::new(&c.server), &c.server);
                        }
                    });
                    r.col(|ui| {
                        ui.label(c.sites.join(", ")).on_hover_text(c.bindings.join("\n"));
                    });
                    if full && !compact {
                        r.col(|ui| {
                            let r = ui.label(RichText::new(short(&c.issuer, 40)).color(ink2())).on_hover_text(&c.issuer);
                            theme::copy_menu(&r, &c.issuer);
                        });
                        r.col(|ui| {
                            if thumb(ui, &c.thumbprint, 12) {
                                copied = Some(c.thumbprint.clone());
                            }
                        });
                    }
                });
            }
        });
        self.copied(copied);
    }

    pub fn page_dashboard(&mut self, ui: &mut Ui) {
        let Some(s) = self.state.clone() else { return };
        let watched = || s.certs.iter().filter(|c| !c.unmonitored);
        let n_crit = watched().filter(|c| c.health == "critical" || c.health == "expired").count();
        let n_warn = watched().filter(|c| c.health == "warning").count();
        let up = s.servers.iter().filter(|x| x.status == "ok").count();
        let bound = s.certs.iter().filter(|c| c.kind == "binding").map(|c| (&c.server, &c.thumbprint)).collect::<std::collections::HashSet<_>>().len();
        let flag = |bad: bool, c: egui::Color32| bad.then_some(c);
        theme::page_header(ui, "Dashboard", "Certificate health across every server CertSync manages.", |_| {});
        let stats = [
            ("Servers reachable", format!("{up} of {}", s.servers.len()), String::new(), flag(up < s.servers.len(), warn())),
            ("Certificates in use", bound.to_string(), String::new(), None),
            ("Critical or expired", n_crit.to_string(), format!("{} days or less", s.critical_days), flag(n_crit > 0, crit())),
            ("Expiring soon", n_warn.to_string(), format!("Within {} days", s.warn_days), flag(n_warn > 0, warn())),
            ("Open alerts", s.open_alerts.to_string(), String::new(), flag(s.open_alerts > 0, crit())),
        ];
        let per_row = if ui.available_width() > 900.0 { 5 } else { 3 };
        for chunk in stats.chunks(per_row) {
            ui.columns(per_row, |cols| {
                for (ui, (label, value, detail, tone)) in cols.iter_mut().zip(chunk) {
                    theme::stat(ui, label, value, detail, *tone);
                }
            });
        }
        theme::section(ui, "Expiring soonest");
        let soon: Vec<UiCert> = watched().take(8).cloned().collect();
        if soon.is_empty() {
            empty(ui, "No certificates found yet. Add servers, then press Scan.");
        } else {
            theme::table_card(ui, |ui| self.cert_table(ui, "soon", &soon, false));
        }
        theme::section(ui, "Last runs");
        ui.columns(2, |cols| {
            for (ui, (title, run)) in cols.iter_mut().zip([("Sync", &s.last_sync), ("Scan", &s.last_scan)]) {
                theme::card(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.label(theme::title(title));
                        ui.add_space(4.0);
                        match run {
                            Some(r) if r.ok && r.dry_run => theme::badge(ui, "dry run", "info"),
                            Some(r) if r.ok => theme::badge(ui, "ok", "ok"),
                            Some(_) => theme::badge(ui, "problems", "error"),
                            None => theme::badge(ui, "not run yet", "pending"),
                        }
                    });
                    if let Some(r) = run {
                        ui.label(RichText::new(theme::sentence(&r.message)).color(ink2()));
                        ui.label(meta(format!("{} · {}", theme::local_time(r.finished, true), theme::relative(r.finished, s.now))));
                        for e in r.errors.iter().take(5) {
                            copyable(ui, RichText::new(e).size(13.0).color(crit()), e);
                        }
                        if r.errors.len() > 5 {
                            ui.label(meta(format!("and {} more in Activity", r.errors.len() - 5)));
                        }
                    }
                });
            }
        });
    }

    pub fn page_certificates(&mut self, ui: &mut Ui) {
        let Some(s) = self.state.clone() else { return };
        theme::page_header(ui, "Certificates", "Every certificate in use on your servers, plus the TLS endpoints you probe.", |_| {});
        let (query, filter) = (&mut self.cert_query, &mut self.cert_filter);
        let tools = |ui: &mut Ui| {
            let w = theme::text_width(ui, 380.0);
            theme::text_field(ui, query, "Search names, servers, sites or thumbprints", w);
            theme::segmented(ui, filter, &[(0, "All"), (1, "Needs attention"), (2, "Healthy")]);
        };
        if ui.available_width() < 760.0 {
            ui.vertical(tools);
        } else {
            ui.horizontal(tools);
        }
        ui.add_space(12.0);
        let q = self.cert_query.to_lowercase();
        let rows: Vec<UiCert> = s
            .certs
            .iter()
            .filter(|c| match self.cert_filter {
                1 => c.health != "ok" && !c.unmonitored,
                2 => c.health == "ok",
                _ => true,
            })
            .filter(|c| {
                q.is_empty()
                    || [c.server.as_str(), &c.subject, &c.issuer, &c.thumbprint]
                        .into_iter()
                        .chain(c.dns_names.iter().map(String::as_str))
                        .chain(c.sites.iter().map(String::as_str))
                        .chain(c.bindings.iter().map(String::as_str))
                        .any(|f| f.to_lowercase().contains(&q))
            })
            .cloned()
            .collect();
        if rows.is_empty() {
            empty(ui, "No certificates match.");
        } else {
            theme::table_card(ui, |ui| self.cert_table(ui, "certs", &rows, true));
        }
    }

    pub fn page_inbox(&mut self, ui: &mut Ui) {
        theme::page_header(
            ui,
            "Inbox",
            "Add the files you received (.pfx, .crt/.cer with a .key, .p7b or the CA's .zip). Each certificate is paired with its key and deployed on the next sync.",
            |_| {},
        );
        ui.columns(2, |cols| {
            theme::card(&mut cols[0], |ui| {
                ui.label(theme::title("Add certificates"));
                ui.add_space(8.0);
                theme::field(ui, "Password, if the files have one", |ui| {
                    let w = theme::text_width(ui, 320.0);
                    theme::secret_field(ui, &mut self.upload_pw, w);
                });
                if theme::icon_button(ui, icons::UPLOAD, "Choose files…").clicked()
                    && let Some(files) = rfd::FileDialog::new()
                        .set_title("Add certificates")
                        .add_filter("Certificates and keys", &["pfx", "p12", "crt", "cer", "pem", "der", "key", "p7b", "p7c", "zip", "txt"])
                        .add_filter("All files", &["*"])
                        .pick_files()
                {
                    self.upload(files);
                }
                theme::hint(ui, "You can also drag files onto this window.");
                if let Some(d) = &self.inbox {
                    ui.add_space(8.0);
                    let dirs = d.dirs.join(", ");
                    copyable(ui, meta(format!("Reading {dirs}")), &dirs);
                    if d.source_kind == certsync::config::SourceKind::None {
                        ui.add_space(4.0);
                        ui.label(
                            RichText::new("The certificate source is \"None (monitor only)\", so nothing is deployed. Choose \"Certificate folder\" in Settings.")
                                .size(13.0)
                                .color(warn()),
                        );
                    }
                }
            });
            theme::card(&mut cols[1], |ui| {
                ui.label(theme::title("Create a CSR"));
                theme::hint(ui, "Optional, for teams that order certificates themselves.");
                ui.add_space(8.0);
                let f = &mut self.csr;
                let full = |ui: &mut Ui, v: &mut String, hint: &str| {
                    theme::text_field(ui, v, hint, f32::INFINITY);
                };
                ui.columns(2, |c| {
                    theme::field(&mut c[0], "Common name", |ui| full(ui, &mut f.common_name, "e.g. shop.example.com"));
                    theme::field(&mut c[1], "Key", |ui| {
                        let w = ui.available_width();
                        egui::ComboBox::from_id_salt("keytype").width(w).selected_text(f.key_type.to_uppercase().replace("ECDSA-", "ECDSA ")).show_ui(ui, |ui| {
                            for k in ["rsa2048", "rsa3072", "rsa4096", "ecdsa-p256", "ecdsa-p384"] {
                                ui.selectable_value(&mut f.key_type, k.to_string(), k.to_uppercase().replace("ECDSA-", "ECDSA "));
                            }
                        });
                    });
                    theme::field(&mut c[0], "Organization", |ui| full(ui, &mut f.organization, ""));
                    theme::field(&mut c[1], "Department", |ui| full(ui, &mut f.org_unit, ""));
                    theme::field(&mut c[0], "City", |ui| full(ui, &mut f.locality, ""));
                    theme::field(&mut c[1], "State", |ui| full(ui, &mut f.state, ""));
                    theme::field(&mut c[0], "Country code", |ui| {
                        ui.horizontal(|ui| {
                            let r = ui.add(egui::TextEdit::singleline(&mut f.country).char_limit(2).hint_text("e.g. OM").desired_width(96.0));
                            theme::edit_menu(&r, &f.country, false);
                        });
                    });
                });
                theme::field(ui, "Additional names, one per line", |ui| {
                    let r = ui.add(egui::TextEdit::multiline(&mut f.sans).desired_rows(2).desired_width(f32::INFINITY).hint_text("e.g. www.shop.example.com"));
                    theme::edit_menu(&r, &f.sans, false);
                });
                if ui.button("Generate CSR").clicked() {
                    let body = json!({
                        "common_name": f.common_name, "key_type": f.key_type, "organization": f.organization, "org_unit": f.org_unit,
                        "locality": f.locality, "state": f.state, "country": f.country,
                        "sans": f.sans.split(|c: char| c.is_whitespace() || c == ',').filter(|s| !s.is_empty()).collect::<Vec<_>>(),
                    });
                    self.busy = Some("Generating key and CSR…".into());
                    self.request(move |c| Msg::CsrCreated(c.post("/api/requests", &body)));
                }
            });
        });

        ui.add_space(20.0);
        egui::Sides::new().height(32.0).shrink_left().truncate().show(
            ui,
            |ui| {
                ui.label(theme::title("Files found"));
                if let Some(d) = &self.inbox {
                    let needs = d.items.iter().filter(|i| i.status == "needs-key" || i.status == "error").count();
                    ui.label(meta(format!("{} ready to deploy{}", d.ready, if needs > 0 { format!(", {needs} need attention") } else { String::new() })));
                }
            },
            |ui| {
                if theme::icon_button(ui, icons::REFRESH, "Refresh").clicked() {
                    self.load_inbox();
                }
            },
        );
        ui.add_space(4.0);
        match self.inbox.clone() {
            None => {
                ui.spinner();
            }
            Some(d) if d.items.is_empty() => empty(ui, "Nothing here yet. Add the files you received."),
            Some(d) => theme::table_card(ui, |ui| {
                let cols = [104.0, 0.30, 0.22, 100.0, 0.48, 84.0];
                theme::table(ui, "inbox", &cols).header(30.0, |mut r| head(&mut r, &["Status", "File", "Names", "Expires", "Details", ""])).body(|mut body| {
                    for i in &d.items {
                        body.row(ROW2, |mut r| {
                            r.col(|ui| theme::badge(ui, &i.status.replace('-', " "), &i.status));
                            r.col(|ui| copyable(ui, RichText::new(&i.file).monospace(), &i.file));
                            r.col(|ui| {
                                ui.label(i.names.join(", "));
                            });
                            r.col(|ui| {
                                ui.label(if i.not_after > 0 { theme::local_time(i.not_after, false) } else { String::new() });
                            });
                            r.col(|ui| {
                                let r = ui.label(meta(theme::sentence(&i.message))).on_hover_text(&i.thumbprint);
                                theme::copy_menu(&r, if i.thumbprint.is_empty() { &i.message } else { &i.thumbprint });
                            });
                            r.col(|ui| {
                                if i.file.starts_with("inbox\\") && theme::small_button(ui, "Remove").clicked() {
                                    self.confirm = Some(Confirm::RemoveUpload(i.file.clone()));
                                }
                            });
                        });
                    }
                });
            }),
        }

        theme::section(ui, "Certificate requests");
        if self.requests.is_empty() {
            empty(ui, "No CSRs created in CertSync. This is optional; certificates you receive as files work without it.");
        } else {
            let reqs = self.requests.clone();
            theme::table_card(ui, |ui| {
                let cols = [140.0, 0.55, 90.0, 0.45, 170.0];
                theme::table(ui, "reqs", &cols).header(30.0, |mut r| head(&mut r, &["Created", "Names", "Key", "Status", ""])).body(|mut body| {
                    for q in &reqs {
                        body.row(ROW2, |mut r| {
                            r.col(|ui| {
                                ui.label(theme::local_time(q.created, true));
                            });
                            r.col(|ui| {
                                ui.label(q.sans.join(", "));
                            });
                            r.col(|ui| {
                                ui.label(&q.key_type);
                            });
                            r.col(|ui| {
                                if q.thumbprint.is_empty() {
                                    theme::badge(ui, "waiting for certificate", "pending");
                                } else {
                                    theme::badge(ui, "certificate received", "ready");
                                }
                            });
                            r.col(|ui| {
                                if theme::small_button(ui, "View CSR").clicked() {
                                    self.csr_view = Some(q.clone());
                                }
                                if theme::danger_button(ui, "Delete").clicked() {
                                    self.confirm = Some(Confirm::DeleteRequest(q.id.clone()));
                                }
                            });
                        });
                    }
                });
            });
        }
    }

    pub fn csr_dialog(&mut self, ctx: &egui::Context) {
        let Some(r) = self.csr_view.clone() else { return };
        let (mut close, mut copy, mut save) = (false, false, false);
        let closed = theme::dialog(ctx, "csr", 640.0, &format!("CSR for {}", r.common_name), |ui, footer| {
            if !footer {
                theme::hint(ui, "Send this to the certificate authority (or whoever orders certificates). Add the issued certificate in the Inbox when it comes back; it is matched to this request automatically.");
                ui.add_space(8.0);
                let resp = ui.add(egui::TextEdit::multiline(&mut r.csr_pem.as_str()).font(egui::TextStyle::Monospace).desired_width(f32::INFINITY));
                theme::copy_menu(&resp, &r.csr_pem);
                return;
            }
            save = ui.button("Save as…").clicked();
            theme::push_right(ui, |ui| {
                close = ui.button("Close").clicked();
                copy = theme::primary(ui, "Copy").clicked();
            });
        });
        if copy {
            ctx.copy_text(r.csr_pem.clone());
            self.toast("CSR copied", false);
        }
        if save {
            let name = format!("{}.csr", r.common_name.replace(|c: char| !c.is_ascii_alphanumeric() && c != '.' && c != '-', "_"));
            if let Some(path) = rfd::FileDialog::new().set_file_name(name).add_filter("CSR", &["csr", "txt"]).save_file() {
                match std::fs::write(&path, &r.csr_pem) {
                    Ok(()) => self.toast(format!("Saved {}", path.display()), false),
                    Err(e) => self.toast(e.to_string(), true),
                }
            }
        }
        if close || closed {
            self.csr_view = None;
        }
    }

    pub fn page_servers(&mut self, ui: &mut Ui) {
        let Some(s) = self.state.clone() else { return };
        theme::page_header(
            ui,
            "Servers",
            "Servers CertSync reads and updates: IIS on this machine (\"localhost\") or over WinRM, Nginx Proxy Manager, and Linux or Docker hosts over SSH.",
            |ui| {
                if theme::icon_button(ui, icons::ADD, "Add server").clicked() {
                    self.server_edit = Some(ServerEdit::new(None, Server::default(), Vec::new(), false));
                }
            },
        );
        if s.servers.is_empty() {
            empty(ui, "No servers yet. Add one to get started.");
        }
        let mut copied = None;
        for (i, srv) in s.servers.iter().enumerate() {
            let open = self.open_server == Some(i);
            let kind = kind_of(&srv.kind);
            theme::card(ui, |ui| {
                egui::Sides::new().height(32.0).shrink_left().show(
                    ui,
                    |ui| {
                        ui.vertical(|ui| {
                            ui.spacing_mut().item_spacing.y = 4.0;
                            ui.horizontal_wrapped(|ui| {
                                let status = match srv.status.as_str() {
                                    "ok" => "reachable",
                                    "error" => "unreachable",
                                    _ => "not checked",
                                };
                                ui.label(theme::title(&srv.name));
                                ui.add_space(4.0);
                                theme::badge(ui, status, &srv.status);
                                if !srv.enabled {
                                    theme::badge(ui, "disabled", "disabled");
                                }
                            });
                            let (mode, count) = match kind {
                                ServerKind::Iis => (if srv.local { "this machine" } else { "remote (WinRM)" }, "HTTPS binding(s)"),
                                ServerKind::Npm => ("Nginx Proxy Manager", "proxy host(s)"),
                                ServerKind::Ssh => ("SSH", "certificate location(s)"),
                            };
                            let iis = if kind == ServerKind::Iis && srv.status == "ok" && !srv.iis { " · IIS not installed" } else { "" };
                            copyable(ui, meta(format!("{} · {mode} · {} {count} · checked {}{iis}", srv.host, srv.bindings.len(), theme::relative(srv.checked, s.now))), &srv.host);
                            let scope = if srv.sync_all_sites { format!("Sync updates all {}", noun(kind).1) } else { format!("Sync updates only {}", srv.sync_sites.join(", ")) };
                            ui.label(RichText::new(scope).size(13.0).color(ink2()));
                            if !srv.error.is_empty() {
                                copyable(ui, RichText::new(&srv.error).size(13.0).color(crit()), &srv.error);
                            }
                        });
                    },
                    |ui| {
                        if theme::danger_button(ui, "Remove").clicked() {
                            self.confirm = Some(Confirm::RemoveServer(i));
                        }
                        if theme::small_button(ui, "Edit").clicked()
                            && let Some(cfg) = &self.cfg
                            && let Some(server) = cfg.servers.iter().find(|x| x.label() == srv.name)
                        {
                            let mut known_sites: Vec<String> = Vec::new();
                            for site in srv.bindings.iter().map(|b| &b.site).chain(&server.sync_sites).chain(&server.unmonitored_sites) {
                                if !known_sites.iter().any(|k| k.eq_ignore_ascii_case(site)) {
                                    known_sites.push(site.clone());
                                }
                            }
                            known_sites.sort_by_key(|s| s.to_lowercase());
                            let index = cfg.servers.iter().position(|x| x.label() == srv.name);
                            self.server_edit = Some(ServerEdit::new(index, server.clone(), known_sites, false));
                        }
                        let (show, hide) = match kind {
                            ServerKind::Iis => ("Bindings", "Hide bindings"),
                            ServerKind::Npm => ("Hosts", "Hide hosts"),
                            ServerKind::Ssh => ("Locations", "Hide locations"),
                        };
                        if theme::small_button(ui, if open { hide } else { show }).clicked() {
                            self.open_server = if open { None } else { Some(i) };
                        }
                    },
                );
                if open {
                    ui.add_space(12.0);
                    if srv.bindings.is_empty() {
                        theme::hint(
                            ui,
                            match kind {
                                ServerKind::Iis => "No HTTPS bindings.",
                                ServerKind::Npm => "No hosts with a certificate.",
                                ServerKind::Ssh => "No certificate locations.",
                            },
                        );
                    } else {
                        theme::wide(ui, |ui| binding_table(ui, i, srv, kind, &mut copied));
                    }
                }
            });
            ui.add_space(8.0);
        }
        self.copied(copied);

        theme::section(ui, "TLS endpoints");
        theme::hint(ui, "Extra hosts to probe over the network (load balancers, external sites). Their certificates are checked for expiry but never changed.");
        ui.add_space(8.0);
        theme::card(ui, |ui| {
            let eps = self.cfg.as_ref().map(|c| c.endpoints.clone()).unwrap_or_default();
            for (i, e) in eps.iter().enumerate() {
                let st = s.endpoints.iter().find(|x| x.host == e.host && x.port == e.port);
                egui::Sides::new().height(32.0).shrink_left().truncate().show(
                    ui,
                    |ui| {
                        let addr = format!("{}:{}", e.host, e.port);
                        copyable(ui, RichText::new(&addr).monospace().color(ink()), &addr);
                        if !e.sni.is_empty() {
                            ui.label(meta(format!("SNI {}", e.sni)));
                        }
                        match st {
                            Some(x) if x.ok => {
                                theme::badge(ui, "ok", "ok");
                                if let Some(c) = &x.cert {
                                    ui.label(meta(format!("expires {}", theme::local_time(c.not_after, false))));
                                }
                            }
                            Some(_) => theme::badge(ui, "error", "error"),
                            None => theme::badge(ui, "pending", "pending"),
                        }
                    },
                    |ui| {
                        if theme::danger_button(ui, "Remove").clicked() {
                            self.confirm = Some(Confirm::RemoveEndpoint(i));
                        }
                    },
                );
                if let Some(x) = st.filter(|x| !x.ok && !x.error.is_empty()) {
                    copyable(ui, RichText::new(&x.error).size(13.0).color(crit()), &x.error);
                }
                ui.separator();
            }
            ui.horizontal_wrapped(|ui| {
                let ne = &mut self.new_endpoint;
                theme::text_field(ui, &mut ne.host, "e.g. www.example.com", 220.0);
                ui.add(egui::DragValue::new(&mut ne.port).range(1..=65535).prefix("Port "));
                theme::text_field(ui, &mut ne.sni, "SNI name (optional)", 180.0);
                if ui.button("Add endpoint").clicked()
                    && !ne.host.trim().is_empty()
                    && let Some(mut cfg) = self.cfg.clone()
                {
                    let mut e = std::mem::take(&mut self.new_endpoint);
                    e.host = e.host.trim().to_string();
                    if e.port == 0 {
                        e.port = 443;
                    }
                    cfg.endpoints.push(e);
                    self.new_endpoint.port = 443;
                    self.save_config(cfg, "Endpoint added");
                }
            });
        });
    }

    pub fn server_dialog(&mut self, ctx: &egui::Context) {
        let Some(ed) = &mut self.server_edit else { return };
        let mut action = None;
        let heading = if ed.index.is_none() { "Add server" } else { "Edit server" };
        let width = if ed.server.kind == ServerKind::Ssh { 640.0 } else { 540.0 };
        let closed = theme::dialog(ctx, "server", width, heading, |ui, footer| {
            if footer {
                if ui.add_enabled(!ed.testing, egui::Button::new("Test connection")).clicked() {
                    action = Some("test");
                }
                theme::push_right(ui, |ui| {
                    if ui.button("Cancel").clicked() {
                        action = Some("cancel");
                    }
                    if theme::primary(ui, "Save").clicked() {
                        action = Some("save");
                    }
                });
                return;
            }
            let kinds = [(ServerKind::Iis, "IIS (Windows)"), (ServerKind::Npm, "Nginx Proxy Manager"), (ServerKind::Ssh, "Linux / Docker (SSH)")];
            if theme::segmented(ui, &mut ed.server.kind, &kinds) {
                ed.known_sites.clear();
                ed.new_site.clear();
                ed.test = None;
                ed.sites_requested = false;
                ed.key_error = None;
                ed.server.port = 0;
                ed.server.unmonitored_sites.clear();
                if ed.server.kind == ServerKind::Ssh && ed.server.deployments.is_empty() {
                    ed.server.deployments.push(Deployment::default());
                }
            }
            ui.add_space(12.0);
            let kind = ed.server.kind;
            let s = &mut ed.server;
            let text = |ui: &mut Ui, v: &mut String, hint: &str, password: bool| {
                let w = theme::text_width(ui, 320.0);
                if password {
                    theme::secret_field(ui, v, w);
                } else {
                    theme::text_field(ui, v, hint, w);
                }
            };
            let name_hint = match kind {
                ServerKind::Iis => "e.g. WEB01",
                ServerKind::Npm => "e.g. Proxy",
                ServerKind::Ssh => "e.g. DOCKER01",
            };
            theme::form_row(ui, "Display name", |ui| text(ui, &mut s.name, name_hint, false));
            match kind {
                ServerKind::Iis => {
                    theme::form_row(ui, "Host", |ui| text(ui, &mut s.host, "e.g. web01.corp.local or localhost", false));
                    theme::form_row(ui, "WinRM user", |ui| text(ui, &mut s.username, "Blank = the account CertSync runs as", false));
                    theme::form_row(ui, "WinRM password", |ui| text(ui, &mut s.password, "", true));
                    theme::form_row(ui, "WinRM port", |ui| {
                        ui.add(egui::DragValue::new(&mut s.port).range(0..=65535).custom_formatter(|v, _| if v == 0.0 { "default".into() } else { format!("{v}") }));
                    });
                    theme::form_row(ui, "", |ui| {
                        ui.checkbox(&mut s.use_ssl, "WinRM over HTTPS");
                        ui.checkbox(&mut s.enabled, "Enabled");
                    });
                }
                ServerKind::Npm => {
                    theme::form_row(ui, "Admin URL", |ui| text(ui, &mut s.host, "http://10.0.0.5:81", false));
                    let url = s.host.trim().to_ascii_lowercase();
                    if !url.is_empty() && !url.starts_with("http://") && !url.starts_with("https://") {
                        theme::form_row(ui, "", |ui| {
                            ui.label(RichText::new("Start with http:// or https://").color(warn()).size(13.0));
                        });
                    }
                    theme::form_row(ui, "Login email", |ui| text(ui, &mut s.username, "e.g. admin@example.com", false));
                    theme::form_row(ui, "Password", |ui| text(ui, &mut s.password, "", true));
                    theme::form_row(ui, "", |ui| {
                        ui.checkbox(&mut s.enabled, "Enabled");
                    });
                }
                ServerKind::Ssh => {
                    theme::form_row(ui, "Host", |ui| text(ui, &mut s.host, "e.g. docker01.example.com", false));
                    theme::form_row(ui, "Port", |ui| {
                        ui.add(egui::DragValue::new(&mut s.port).range(0..=65535).custom_formatter(|v, _| if v == 0.0 { "22".into() } else { format!("{v}") }));
                    });
                    theme::form_row(ui, "User", |ui| text(ui, &mut s.username, "e.g. deploy", false));
                    theme::form_row(ui, "Private key", |ui| {
                        if ui.button("Choose key file…").clicked()
                            && let Some(path) = rfd::FileDialog::new().set_title("Choose the SSH private key").pick_file()
                        {
                            match read_key(&path) {
                                Ok(key) => {
                                    s.private_key = key;
                                    ed.key_file = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
                                    ed.key_error = None;
                                }
                                Err(e) => ed.key_error = Some(e),
                            }
                        }
                        let status = if s.private_key.is_empty() {
                            "No key yet".to_string()
                        } else if s.private_key == certsync::secret::MASK || certsync::secret::is_sealed(&s.private_key) {
                            "Saved key (unchanged)".to_string()
                        } else if ed.key_file.is_empty() {
                            "Key loaded".to_string()
                        } else {
                            format!("Key loaded from {}", ed.key_file)
                        };
                        ui.label(meta(status));
                    });
                    if let Some(e) = &ed.key_error {
                        theme::form_row(ui, "", |ui| {
                            ui.add(egui::Label::new(RichText::new(e).color(crit()).size(13.0)).wrap());
                        });
                    }
                    theme::form_row(ui, "", |ui| {
                        ui.vertical(|ui| {
                            ui.spacing_mut().item_spacing.y = 4.0;
                            ui.checkbox(&mut s.sudo, "Run commands with sudo (needs passwordless sudo)");
                            ui.checkbox(&mut s.enabled, "Enabled");
                        });
                    });
                    ui.add_space(12.0);
                    ui.label(theme::strong("Certificate locations").color(ink()));
                    theme::hint(ui, "Each file set on the host that holds a certificate, and the command that makes the app load a new one.");
                    ui.add_space(4.0);
                    let mut remove = None;
                    for (n, d) in s.deployments.iter_mut().enumerate() {
                        let frame = egui::Frame::new()
                            .stroke(egui::Stroke::new(1.0, theme::line()))
                            .corner_radius(egui::CornerRadius::same(8))
                            .inner_margin(egui::Margin::same(12));
                        frame.show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            egui::Sides::new().height(28.0).shrink_left().truncate().show(
                                ui,
                                |ui| {
                                    let title = if d.name.trim().is_empty() { format!("Location {}", n + 1) } else { d.name.trim().to_string() };
                                    ui.label(theme::strong(title).color(ink()));
                                },
                                |ui| {
                                    if theme::danger_button(ui, "Remove").clicked() {
                                        remove = Some(n);
                                    }
                                },
                            );
                            let before = d.name.clone();
                            let full = |ui: &mut Ui, v: &mut String, hint: &str| {
                                theme::text_field(ui, v, hint, f32::INFINITY);
                            };
                            ui.columns(2, |c| {
                                theme::field(&mut c[0], "Name", |ui| full(ui, &mut d.name, "e.g. shop"));
                                theme::field(&mut c[1], "Reload command", |ui| full(ui, &mut d.reload, "e.g. docker restart web"));
                                theme::field(&mut c[0], "Certificate file", |ui| full(ui, &mut d.cert_path, "e.g. /etc/nginx/ssl/shop.crt"));
                                theme::field(&mut c[1], "Key file", |ui| full(ui, &mut d.key_path, "blank = in the certificate file"));
                                theme::field(&mut c[0], "Chain file", |ui| full(ui, &mut d.chain_path, "blank = full chain in the certificate file"));
                                theme::field(&mut c[1], "Check address", |ui| full(ui, &mut d.check, "optional, e.g. app.example.com:443"));
                            });
                            if d.name != before && !before.trim().is_empty() && !d.name.trim().is_empty() {
                                for x in s.sync_sites.iter_mut().chain(&mut s.unmonitored_sites).filter(|x| x.trim().eq_ignore_ascii_case(before.trim())) {
                                    *x = d.name.trim().to_string();
                                }
                            }
                            if [&d.cert_path, &d.key_path, &d.chain_path].iter().any(|p| !p.trim().is_empty() && !p.trim().starts_with('/')) {
                                ui.label(RichText::new("Paths are on the Linux host and start with /").color(warn()).size(13.0));
                            }
                        });
                        ui.add_space(6.0);
                    }
                    if let Some(n) = remove {
                        s.deployments.remove(n);
                    }
                    if theme::icon_button(ui, icons::ADD, "Add location").clicked() {
                        s.deployments.push(Deployment::default());
                    }
                }
            }
            let (one, many) = noun(kind);
            ui.add_space(12.0);
            ui.label(theme::strong(format!("{} to update", theme::sentence(many))).color(ink()));
            theme::hint(ui, &format!("This limits which {many} a sync may change. What you get alerts for is set separately below."));
            ui.horizontal_wrapped(|ui| {
                ui.radio_value(&mut s.sync_all_sites, true, format!("All {many}"));
                ui.radio_value(&mut s.sync_all_sites, false, format!("Only the {many} I select"));
            });
            if kind == ServerKind::Npm {
                theme::hint(ui, "Hosts on Let's Encrypt certificates are renewed by Nginx Proxy Manager and are never changed.");
            }
            let mut names: Vec<String> = Vec::new();
            if kind == ServerKind::Ssh {
                for d in &s.deployments {
                    let name = d.name.trim();
                    if !name.is_empty() && !names.iter().any(|k| k.eq_ignore_ascii_case(name)) {
                        names.push(name.to_string());
                    }
                }
            }
            if !s.sync_all_sites && kind == ServerKind::Ssh {
                if names.is_empty() {
                    theme::hint(ui, "Name the locations above to choose from them.");
                }
                let on = std::cell::RefCell::new(&mut s.sync_sites);
                site_checks(ui, &names, |n| on.borrow().iter().any(|x| x.eq_ignore_ascii_case(n)), |n, v| set_listed(&mut on.borrow_mut(), n, v));
                if !names.is_empty() && !s.sync_sites.iter().any(|x| names.iter().any(|k| k.eq_ignore_ascii_case(x))) {
                    ui.label(RichText::new("Select at least one location.").color(warn()).size(13.0));
                }
            } else if !s.sync_all_sites {
                let has_host = !s.host.trim().is_empty();
                let ready = has_host && (kind != ServerKind::Npm || (!s.username.trim().is_empty() && !s.password.is_empty()));
                if ed.known_sites.is_empty() && ready && !ed.sites_requested && !ed.testing {
                    action = Some("test");
                }
                ui.horizontal_wrapped(|ui| {
                    if ed.testing {
                        ui.spinner();
                        theme::hint(ui, &format!("Loading {many} from {}…", s.host.trim()));
                    } else if !has_host {
                        let field = if kind == ServerKind::Npm { "admin URL" } else { "host" };
                        theme::hint(ui, &format!("Enter the {field} above to load its {many}."));
                    } else if ed.known_sites.is_empty() {
                        match &ed.test {
                            Some(Err(_)) => theme::hint(ui, &format!("Couldn't load the {one} list. Check the connection settings above, then try again, or type a {one} name below.")),
                            Some(Ok(_)) if kind == ServerKind::Npm => theme::hint(ui, "No proxy hosts with a certificate in Nginx Proxy Manager. Type a host name below."),
                            Some(Ok(_)) => theme::hint(ui, "No sites with an HTTPS binding on this server. Type a site name below."),
                            None => {}
                        }
                    }
                    let label = if ed.known_sites.is_empty() { format!("Load {many}") } else { "Refresh list".to_string() };
                    let tip = if kind == ServerKind::Npm {
                        "Sign in to Nginx Proxy Manager and list its hosts that have a certificate"
                    } else {
                        "Connect to the server and list its sites that have HTTPS bindings"
                    };
                    if !ed.testing && ui.add_enabled(has_host, egui::Button::new(label)).on_hover_text(tip).clicked() {
                        action = Some("test");
                    }
                });
                let on = std::cell::RefCell::new(&mut s.sync_sites);
                site_checks(ui, &ed.known_sites, |n| on.borrow().iter().any(|x| x.eq_ignore_ascii_case(n)), |n, v| set_listed(&mut on.borrow_mut(), n, v));
                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    let placeholder = if kind == ServerKind::Npm { "e.g. app.example.com" } else { "e.g. Default Web Site" };
                    theme::text_field(ui, &mut ed.new_site, placeholder, 220.0);
                    let name = ed.new_site.trim().to_string();
                    if ui.add_enabled(!name.is_empty(), egui::Button::new(format!("Add {one}"))).clicked() {
                        if !ed.known_sites.iter().any(|k| k.eq_ignore_ascii_case(&name)) {
                            ed.known_sites.push(name.clone());
                        }
                        if !s.sync_sites.iter().any(|x| x.eq_ignore_ascii_case(&name)) {
                            s.sync_sites.push(name);
                        }
                        ed.new_site.clear();
                    }
                });
                if s.sync_sites.is_empty() {
                    ui.label(RichText::new(format!("Select at least one {one}.")).color(warn()).size(13.0));
                }
            }
            ui.add_space(12.0);
            ui.label(theme::strong(format!("{} to monitor", theme::sentence(many))).color(ink()));
            theme::hint(ui, &format!("An unticked {one} raises no expiry alerts and doesn't count on the Dashboard, so it can expire without warning."));
            let listed = if kind == ServerKind::Ssh { &names } else { &ed.known_sites };
            if listed.is_empty() {
                if kind == ServerKind::Ssh || !s.sync_all_sites {
                    theme::hint(ui, &format!("Every {one} is monitored. They're listed here once known."));
                } else if !ed.testing && ui.add_enabled(!s.host.trim().is_empty(), egui::Button::new(format!("Load {many}"))).clicked() {
                    action = Some("test");
                }
            } else {
                let off = std::cell::RefCell::new(&mut s.unmonitored_sites);
                site_checks(
                    ui,
                    listed,
                    |name| !off.borrow().iter().any(|x| x.eq_ignore_ascii_case(name)),
                    |name, on| set_listed(&mut off.borrow_mut(), name, !on),
                );
            }
            if kind == ServerKind::Ssh {
                ui.add_space(8.0);
                theme::hint(
                    ui,
                    "Uses Windows' built-in ssh.exe with this key; the host key is remembered on the first connect. Files are rewritten in place, so Docker single-file mounts keep working, and the old files are kept as timestamped backups.",
                );
            }
            ui.add_space(8.0);
            match &ed.test {
                _ if ed.testing => {
                    ui.horizontal(|ui| {
                        ui.spinner();
                        ui.label("Connecting…");
                    });
                }
                Some(Ok(t)) => copyable(ui, RichText::new(t).color(ok()), t),
                Some(Err(e)) => copyable(ui, RichText::new(e).color(crit()), e),
                None => {}
            }
        });
        if closed && action.is_none() {
            action = Some("cancel");
        }
        match action {
            Some("cancel") => self.server_edit = None,
            Some("test") => {
                let ed = self.server_edit.as_mut().unwrap();
                ed.testing = true;
                ed.sites_requested = true;
                ed.test = None;
                let kind = ed.server.kind;
                let body = serde_json::to_value(&ed.server).unwrap_or(Value::Null);
                self.request(move |c| {
                    Msg::ServerTest(c.post::<Value>("/api/servers/test", &body).and_then(|v| {
                        if v["ok"].as_bool() == Some(true) {
                            let sites: Vec<String> =
                                v["sites"].as_array().map(|a| a.iter().filter_map(|s| s.as_str().map(String::from)).collect()).unwrap_or_default();
                            let computer = v["computer"].as_str().unwrap_or("?");
                            let text = match kind {
                                ServerKind::Iis => {
                                    let iis = if v["iis"].as_bool() == Some(true) {
                                        format!("{} HTTPS site(s), {} HTTPS binding(s)", sites.len(), v["bindings"])
                                    } else {
                                        "IIS not installed".into()
                                    };
                                    format!("Connected to {computer}: {iis}, {} certificate(s) in store.", v["certs"])
                                }
                                ServerKind::Npm => format!("Connected to Nginx Proxy Manager: {} proxy host(s), {} certificate(s).", v["bindings"], v["certs"]),
                                ServerKind::Ssh => format!("Connected to {computer}: {} certificate location(s) read.", v["bindings"]),
                            };
                            Ok((text, sites))
                        } else {
                            Err(v["error"].as_str().unwrap_or("failed").to_string())
                        }
                    }))
                });
            }
            Some("save") => {
                let ed = self.server_edit.as_ref().unwrap();
                if ed.server.host.trim().is_empty() {
                    let msg = if ed.server.kind == ServerKind::Npm { "Admin URL is required" } else { "Host is required" };
                    self.toast(msg, true);
                    return;
                }
                if let Some(mut cfg) = self.cfg.clone() {
                    let mut s = ed.server.clone();
                    s.host = s.host.trim().to_string();
                    s.name = s.name.trim().to_string();
                    if s.kind == ServerKind::Ssh {
                        for d in &mut s.deployments {
                            for v in [&mut d.name, &mut d.cert_path, &mut d.key_path, &mut d.chain_path, &mut d.reload, &mut d.check] {
                                *v = v.trim().to_string();
                            }
                        }
                        for list in [&mut s.sync_sites, &mut s.unmonitored_sites] {
                            list.retain(|x| s.deployments.iter().any(|d| d.name.eq_ignore_ascii_case(x.trim())));
                        }
                    }
                    match ed.index {
                        Some(i) if i < cfg.servers.len() => cfg.servers[i] = s,
                        _ => cfg.servers.push(s),
                    }
                    self.save_config(cfg, "Server saved");
                }
            }
            _ => {}
        }
    }

    pub fn page_alerts(&mut self, ui: &mut Ui) {
        let Some(s) = self.state.clone() else { return };
        theme::page_header(ui, "Alerts", "Expiry warnings, failed syncs and everything else that needs a look.", |_| {});
        let mut filter = self.alert_filter;
        egui::Sides::new().height(32.0).shrink_left().show(
            ui,
            |ui| {
                theme::segmented(ui, &mut filter, &[("open", "Open"), ("all", "All"), ("critical", "Critical"), ("warning", "Warning"), ("info", "Info")]);
            },
            |ui| {
                ui.menu_button((RichText::new("More"), theme::icon(icons::CHEVRON_DOWN, 10.0).color(ink2())), |ui| {
                    if ui.button("Clear acknowledged and resolved").clicked() {
                        self.post_done("/api/alerts/clear", json!({}), "Cleared");
                    }
                    if ui.button("Send test alert").clicked() {
                        self.request(|c| {
                            Msg::Done(c.post::<Value>("/api/alerts/test", &json!({})).and_then(|v| {
                                if v["ok"].as_bool() == Some(true) {
                                    Ok("Test alert sent to all enabled channels".to_string())
                                } else {
                                    Err(format!("Some channels failed: {}", v["errors"]))
                                }
                            }))
                        });
                    }
                });
                if ui.button("Acknowledge all").clicked() {
                    self.post_done("/api/alerts/ack", json!({ "ids": [] }), "All alerts acknowledged");
                }
            },
        );
        self.alert_filter = filter;
        ui.add_space(12.0);
        let list: Vec<_> = s
            .alerts
            .iter()
            .filter(|a| match self.alert_filter {
                "open" => !a.resolved && !a.acknowledged,
                "all" => true,
                f => format!("{:?}", a.level).to_lowercase() == f,
            })
            .cloned()
            .collect();
        if list.is_empty() {
            empty(ui, if self.alert_filter == "open" { "No open alerts. All good." } else { "No alerts." });
        }
        let mut copied = None;
        for a in list {
            let level = format!("{:?}", a.level).to_lowercase();
            let frame = theme::card_frame().inner_margin(egui::Margin::symmetric(20, 16));
            let frame = if a.resolved || a.acknowledged { frame.fill(theme::bg()) } else { frame };
            frame.show(ui, |ui| {
                ui.set_width(ui.available_width());
                egui::Sides::new().height(32.0).shrink_left().show(
                    ui,
                    |ui| {
                        ui.vertical(|ui| {
                            ui.spacing_mut().item_spacing.y = 4.0;
                            ui.horizontal(|ui| {
                                theme::badge(ui, &level, &level);
                                if !a.server.is_empty() {
                                    ui.label(meta(&a.server));
                                }
                            });
                            ui.label(theme::title(&a.title));
                            let (cert, sites) = alert_parts(&a.message);
                            match cert {
                                Some((names, thumbprint, ts)) => {
                                    copyable(ui, RichText::new(format!("{names}, expires {}", theme::local_time(ts, true))).size(13.0).color(ink2()), &a.message);
                                    ui.horizontal(|ui| {
                                        ui.label(meta("Thumbprint"));
                                        if thumb(ui, thumbprint, 16) {
                                            copied = Some(thumbprint.to_string());
                                        }
                                    });
                                }
                                None => copyable(ui, RichText::new(&a.message).size(13.0).color(ink2()), &a.message),
                            }
                            if !sites.is_empty() {
                                let label = if sites.len() == 1 { "Used by 1 binding".to_string() } else { format!("Used by {} bindings", sites.len()) };
                                egui::CollapsingHeader::new(RichText::new(label).size(13.0).color(ink2())).id_salt(("alert-sites", a.id)).show(ui, |ui| {
                                    ui.spacing_mut().item_spacing.y = 2.0;
                                    for site in &sites {
                                        copyable(ui, RichText::new(site).size(13.0).color(ink2()), site);
                                    }
                                });
                            }
                            ui.label(meta(format!(
                                "First seen {} · last {}{} · {}",
                                theme::local_time(a.first_ts, true),
                                theme::relative(a.last_ts, s.now),
                                if a.count > 1 { format!(" · seen {}×", a.count) } else { String::new() },
                                a.category
                            )));
                        });
                    },
                    |ui| {
                        if a.resolved {
                            theme::badge(ui, "resolved", "ok");
                        } else if a.acknowledged {
                            theme::badge(ui, "acknowledged", "acknowledged");
                        } else if ui.button("Acknowledge").clicked() {
                            self.post_done("/api/alerts/ack", json!({ "ids": [a.id] }), "Acknowledged");
                        }
                    },
                );
            });
            ui.add_space(8.0);
        }
        self.copied(copied);
    }

    pub fn page_activity(&mut self, ui: &mut Ui) {
        let Some(s) = self.state.clone() else { return };
        theme::page_header(ui, "Activity", "What CertSync changed, what the last sync did, and the engine log.", |_| {});
        ui.label(theme::title("Change history"));
        theme::hint(ui, "Every binding change CertSync made. Roll back puts the previous certificate back and holds the new one so the next sync does not redeploy it; Release allows it again.");
        ui.add_space(8.0);
        let mut copied = None;
        if s.history.is_empty() {
            empty(ui, "No changes made yet.");
        } else {
            let line = ui.text_style_height(&egui::TextStyle::Body) + 2.0;
            theme::table_card(ui, |ui| {
                let cols = [40.0, 136.0, 0.14, 0.28, 0.24, 0.34, 170.0];
                theme::table(ui, "hist", &cols).header(30.0, |mut r| head(&mut r, &["#", "When", "Server", "Bindings", "Certificate", "Result", ""])).body(|mut body| {
                    for c in &s.history {
                        let h = 16.0 + line * c.bindings.len().max(2) as f32;
                        body.row(h, |mut r| {
                            r.col(|ui| {
                                ui.label(c.id.to_string());
                            });
                            r.col(|ui| {
                                ui.label(theme::local_time(c.ts, true));
                            });
                            r.col(|ui| {
                                ui.label(&c.server);
                            });
                            r.col(|ui| {
                                ui.vertical(|ui| {
                                    ui.spacing_mut().item_spacing.y = 2.0;
                                    for b in &c.bindings {
                                        let text = format!("{} {}", b.site, b.binding);
                                        let r = ui.label(&text).on_hover_text(format!("Was {}", if b.old_thumbprint.is_empty() { "none" } else { &b.old_thumbprint }));
                                        theme::copy_menu(&r, &text);
                                    }
                                });
                            });
                            r.col(|ui| {
                                ui.vertical(|ui| {
                                    ui.spacing_mut().item_spacing.y = 2.0;
                                    ui.label(c.names.join(", "));
                                    ui.horizontal(|ui| {
                                        if thumb(ui, &c.new_thumbprint, 12) {
                                            copied = Some(c.new_thumbprint.clone());
                                        }
                                        ui.label(meta(format!("expires {}", theme::local_time(c.new_not_after, false))));
                                    });
                                });
                            });
                            r.col(|ui| {
                                ui.vertical(|ui| {
                                    ui.spacing_mut().item_spacing.y = 2.0;
                                    ui.horizontal(|ui| {
                                        theme::badge(ui, &c.status.replace('-', " "), &c.status);
                                        if c.hold {
                                            theme::badge(ui, "held", "held");
                                        }
                                    });
                                    if !c.detail.is_empty() {
                                        let r = ui.label(meta(short(&theme::sentence(&c.detail), 90))).on_hover_text(&c.detail);
                                        theme::copy_menu(&r, &c.detail);
                                    }
                                });
                            });
                            r.col(|ui| {
                                if c.can_roll_back() && theme::danger_button(ui, "Roll back").clicked() {
                                    self.confirm = Some(Confirm::Rollback(c.id));
                                }
                                if c.hold && ui.button("Release").clicked() {
                                    let id = c.id;
                                    self.post_done("/api/history/release", json!({ "id": id }), "Released; the next sync may deploy it again");
                                }
                            });
                        });
                    }
                });
            });
        }

        theme::section(ui, "Last sync");
        match &s.last_sync {
            Some(r) if !r.changes.is_empty() => theme::table_card(ui, |ui| {
                let cols = [120.0, 0.18, 0.30, 0.22, 0.30];
                theme::table(ui, "last", &cols).header(30.0, |mut row| head(&mut row, &["Result", "Server", "Site / binding", "Old → new", "Details"])).body(|mut body| {
                    for c in &r.changes {
                        body.row(ROW, |mut row| {
                            row.col(|ui| theme::badge(ui, &c.status.replace('-', " "), &c.status));
                            row.col(|ui| {
                                ui.label(&c.server);
                            });
                            row.col(|ui| {
                                ui.label(format!("{} {}", c.site, c.binding));
                            });
                            row.col(|ui| {
                                if thumb(ui, &c.old_thumbprint, 8) {
                                    copied = Some(c.old_thumbprint.clone());
                                }
                                ui.label(meta("→"));
                                if thumb(ui, &c.new_thumbprint, 8) {
                                    copied = Some(c.new_thumbprint.clone());
                                }
                            });
                            row.col(|ui| {
                                let r = ui.label(meta(theme::sentence(&c.detail))).on_hover_text(&c.origin);
                                theme::copy_menu(&r, &c.detail);
                            });
                        });
                    }
                });
            }),
            Some(r) => empty(ui, &r.message),
            None => empty(ui, "No sync has run yet."),
        }
        self.copied(copied);

        theme::section(ui, "Log");
        theme::card(ui, |ui| {
            egui::ScrollArea::vertical().id_salt("log").max_height(420.0).auto_shrink([false, true]).show(ui, |ui| {
                ui.spacing_mut().item_spacing.y = 4.0;
                for l in &s.log {
                    let color = match l.level.as_str() {
                        "warn" => warn(),
                        "error" => crit(),
                        _ => ink2(),
                    };
                    let when = theme::local_time(l.ts, true);
                    let font = egui::FontId::monospace(13.0);
                    let mut job = egui::text::LayoutJob::default();
                    job.append(&when, 0.0, egui::TextFormat::simple(font.clone(), muted()));
                    job.append(&l.msg, 16.0, egui::TextFormat::simple(font, color));
                    let r = ui.label(job);
                    theme::copy_menu(&r, &format!("{when}  {}", l.msg));
                }
            });
        });
    }
}
