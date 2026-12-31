use crate::app::{CertSyncApp, Confirm, ThemePref};
use crate::backend::Mode;
use crate::theme::{self, form_row as row, ink, warn};
use certsync::config::{AcmeCert, Config, Https, LETSENCRYPT, Level, SourceKind, WebhookKind};
use eframe::egui::{self, RichText, Ui};

const LE_STAGING: &str = "https://acme-staging-v02.api.letsencrypt.org/directory";

pub struct AcmeBuf {
    name: String,
    domains: String,
    webroots: String,
}

/// Editable copy of the config plus text buffers for list fields.
pub struct SettingsBuf {
    pub cfg: Config,
    email_to: String,
    acme: Vec<AcmeBuf>,
}

impl SettingsBuf {
    pub fn from(c: &Config) -> Self {
        SettingsBuf {
            cfg: c.clone(),
            email_to: c.alerts.email.to.join(", "),
            acme: c
                .source
                .acme
                .certs
                .iter()
                .map(|a| AcmeBuf { name: a.name.clone(), domains: a.domains.join(", "), webroots: a.webroots.join("\n") })
                .collect(),
        }
    }

    pub fn to_config(&self) -> Config {
        let mut c = self.cfg.clone();
        let split = |s: &str| s.split(|ch: char| ch == ',' || ch.is_whitespace()).filter(|x| !x.is_empty()).map(String::from).collect::<Vec<_>>();
        c.alerts.email.to = split(&self.email_to);
        c.source.acme.certs = self
            .acme
            .iter()
            .map(|a| AcmeCert {
                name: a.name.trim().to_string(),
                domains: split(&a.domains),
                webroots: a.webroots.lines().map(str::trim).filter(|l| !l.is_empty()).map(String::from).collect(),
            })
            .collect();
        c
    }

    pub fn snapshot(&self) -> String {
        serde_json::to_string(&self.to_config()).unwrap_or_default()
    }
}

fn text(ui: &mut Ui, v: &mut String, hint: &str) {
    let w = theme::text_width(ui, 380.0);
    theme::text_field(ui, v, hint, w);
}

fn secret(ui: &mut Ui, v: &mut String) {
    let w = theme::text_width(ui, 260.0);
    theme::secret_field(ui, v, w);
}

impl CertSyncApp {
    pub fn settings_save_bar(&mut self, ui: &mut Ui) {
        ui.horizontal(|ui| {
            let dirty = self.settings_dirty();
            ui.label(if dirty { RichText::new("Unsaved changes").color(warn()) } else { theme::meta("All changes saved") });
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.add_enabled_ui(dirty, |ui| theme::primary(ui, "Save settings")).inner.clicked()
                    && let Some(s) = &self.settings
                {
                    self.save_config(s.to_config(), "Settings saved");
                }
                if ui.add_enabled(dirty, egui::Button::new("Revert")).clicked() {
                    self.settings = None;
                    self.load_config();
                }
            });
        });
    }

    fn run_mode_card(&mut self, ui: &mut Ui) {
        let mode = self.backend.as_ref().map(|b| b.mode);
        theme::card(ui, |ui| {
            match mode {
                Some(Mode::Service) => {
                    theme::badge(ui, "running as a Windows service", "ok");
                    theme::hint(ui, "The \"CertSync Manager\" service runs scans, syncs and alerts in the background, even when this window is closed or you sign out.");
                    ui.add_space(6.0);
                    if ui.button("Stop running as a service…").clicked() {
                        self.confirm = Some(Confirm::SwitchMode(Mode::Standalone));
                    }
                }
                _ => {
                    theme::badge(ui, "standalone, runs inside this app", "standalone");
                    theme::hint(ui, "CertSync runs inside this app; scans, syncs and alerts stop when the window is closed. Run it as a Windows service to keep monitoring around the clock.");
                    ui.add_space(6.0);
                    ui.vertical(|ui| {
                        row(ui, "Service account (optional)", |ui| {
                            let w = theme::text_width(ui, 260.0);
                            theme::text_field(ui, &mut self.svc_account, "Blank = LocalSystem", w);
                        });
                        row(ui, "Password", |ui| secret(ui, &mut self.svc_password));
                    });
                    theme::hint(ui, "LocalSystem is enough for this machine. To manage other servers over WinRM, use a domain account or gMSA (DOMAIN\\name$, no password) that is an administrator on them.");
                    ui.add_space(6.0);
                    if ui.button("Run as a Windows service…").clicked() {
                        self.confirm = Some(Confirm::SwitchMode(Mode::Service));
                    }
                }
            }
        });
    }

    pub fn page_settings(&mut self, ui: &mut Ui) {
        let info = self.access.clone();
        theme::page_header(ui, "Settings", "How CertSync runs, where certificates come from, and who gets told.", |_| {});
        ui.label(theme::section_title("Appearance"));
        ui.add_space(2.0);
        theme::card(ui, |ui| {
            row(ui, "Theme", |ui| {
                let mut pref = self.theme_pref;
                if theme::segmented(ui, &mut pref, &[(ThemePref::System, "Auto"), (ThemePref::Light, "Light"), (ThemePref::Dark, "Dark")]) {
                    self.set_theme_pref(pref);
                }
            });
            row(ui, "Zoom", |ui| {
                if ui.button(" − ").on_hover_text("Ctrl + minus").clicked() {
                    self.set_zoom((self.zoom * 10.0).round() / 10.0 - 0.1);
                }
                ui.label(theme::strong(format!("{:.0}%", self.zoom * 100.0)).color(ink()));
                if ui.button(" + ").on_hover_text("Ctrl + plus").clicked() {
                    self.set_zoom((self.zoom * 10.0).round() / 10.0 + 0.1);
                }
                if ui.button("Reset").on_hover_text("Ctrl + 0").clicked() {
                    self.set_zoom(1.0);
                }
            });
            row(ui, "", |ui| {
                theme::hint(ui, "Ctrl + mouse wheel also zooms.");
            });
        });

        theme::section(ui, "How CertSync runs");
        self.run_mode_card(ui);

        let server_names: Vec<String> = self.cfg.as_ref().map(|c| c.servers.iter().map(|s| s.label().to_string()).collect()).unwrap_or_default();
        let Some(buf) = self.settings.as_mut() else {
            ui.spinner();
            return;
        };
        let c = &mut buf.cfg;

        theme::section(ui, "Certificate source");
        theme::card(ui, |ui| {
            let kinds = [
                (SourceKind::None, "None (monitor only)"),
                (SourceKind::Folder, "Certificate folder"),
                (SourceKind::Acme, "ACME / Let's Encrypt"),
                (SourceKind::Master, "Master IIS server"),
            ];
            if ui.available_width() < 640.0 {
                let current = kinds.iter().find(|k| k.0 == c.source.kind).map(|k| k.1).unwrap_or_default();
                egui::ComboBox::from_id_salt("source").selected_text(current).width(theme::text_width(ui, 300.0)).show_ui(ui, |ui| {
                    for (k, label) in kinds {
                        ui.selectable_value(&mut c.source.kind, k, label);
                    }
                });
            } else {
                theme::segmented(ui, &mut c.source.kind, &kinds);
            }
            ui.add_space(8.0);
            match c.source.kind {
                SourceKind::None => theme::hint(ui, "CertSync only scans and alerts. No bindings are changed."),
                SourceKind::Folder => {
                    ui.vertical(|ui| {
                        row(ui, "Drop folder or share (optional)", |ui| text(ui, &mut c.source.folder.path, r"e.g. \\fileserver\certs$"));
                        row(ui, "Default password", |ui| secret(ui, &mut c.source.folder.password));
                    });
                    theme::hint(ui, "Files added in the Inbox are always used. Accepts .pfx/.p12, .crt/.cer/.pem with a .key, .p7b and .zip. Per-file passwords go in 'name.pfx.password' or a 'password.txt' next to the files.");
                }
                SourceKind::Acme => {
                    let a = &mut c.source.acme;
                    ui.vertical(|ui| {
                        row(ui, "Certificate authority", |ui| {
                            let label = match a.directory.as_str() {
                                LETSENCRYPT => "Let's Encrypt",
                                LE_STAGING => "Let's Encrypt (staging, for testing)",
                                _ => "Custom ACME directory",
                            };
                            egui::ComboBox::from_id_salt("acmedir").selected_text(label).width(300.0).show_ui(ui, |ui| {
                                ui.selectable_value(&mut a.directory, LETSENCRYPT.to_string(), "Let's Encrypt");
                                ui.selectable_value(&mut a.directory, LE_STAGING.to_string(), "Let's Encrypt (staging, for testing)");
                                if ui.selectable_label(a.directory != LETSENCRYPT && a.directory != LE_STAGING, "Custom ACME directory").clicked()
                                    && (a.directory == LETSENCRYPT || a.directory == LE_STAGING)
                                {
                                    a.directory = "https://".into();
                                }
                            });
                        });
                        if a.directory != LETSENCRYPT && a.directory != LE_STAGING {
                            row(ui, "Directory URL", |ui| text(ui, &mut a.directory, "e.g. https://acme.example.com/directory"));
                        }
                        row(ui, "Account email", |ui| text(ui, &mut a.email, "e.g. ops@example.com"));
                        row(ui, "Renew when fewer than (days)", |ui| {
                            ui.add(egui::DragValue::new(&mut a.renew_days).range(1..=180));
                        });
                        row(ui, "", |ui| {
                            ui.checkbox(&mut a.accept_tos, "I accept the certificate authority's terms of service");
                        });
                    });
                    theme::hint(ui, "Uses the HTTP-01 challenge written into each webroot, so the domain must reach that IIS site on port 80. Wildcards are not supported.");
                    ui.add_space(6.0);
                    let mut remove = None;
                    for (i, ab) in buf.acme.iter_mut().enumerate() {
                        theme::card(ui, |ui| {
                            ui.vertical(|ui| {
                                row(ui, "Name", |ui| text(ui, &mut ab.name, "e.g. shop"));
                                row(ui, "Domains", |ui| text(ui, &mut ab.domains, "e.g. shop.example.com, www.shop.example.com"));
                                row(ui, "Webroots (one per line)", |ui| {
                                    let w = theme::text_width(ui, 380.0);
                                    let r = ui.add(egui::TextEdit::multiline(&mut ab.webroots).desired_rows(2).desired_width(w).hint_text(r"e.g. \\web01\c$\inetpub\wwwroot"));
                                    theme::edit_menu(&r, &ab.webroots, false);
                                });
                            });
                            if theme::danger_button(ui, "Remove").clicked() {
                                remove = Some(i);
                            }
                        });
                    }
                    if let Some(i) = remove {
                        buf.acme.remove(i);
                    }
                    if ui.button("Add ACME certificate").clicked() {
                        buf.acme.push(AcmeBuf { name: String::new(), domains: String::new(), webroots: String::new() });
                    }
                }
                SourceKind::Master => {
                    let m = &mut c.source.master;
                    ui.vertical(|ui| {
                        row(ui, "Master server", |ui| {
                            egui::ComboBox::from_id_salt("master")
                                .selected_text(if m.server.is_empty() { "choose…" } else { m.server.as_str() })
                                .width(260.0)
                                .show_ui(ui, |ui| {
                                    for n in &server_names {
                                        ui.selectable_value(&mut m.server, n.clone(), n);
                                    }
                                });
                        });
                        row(ui, "", |ui| {
                            ui.checkbox(&mut m.only_bound, "Only certificates bound in IIS on the master");
                        });
                    });
                    theme::hint(ui, "Certificates with exportable private keys are exported from the master and pushed to every other server whose bindings they cover.");
                }
            }
            if c.source.kind != SourceKind::None {
                ui.add_space(8.0);
                ui.checkbox(&mut c.general.use_installed_certs, "Also use newer certificates already installed on each server")
                    .on_hover_text("Rebinds a site to a newer certificate that is already in that server's store, even if its private key can't be exported");
            }
        });

        let c = &mut buf.cfg;
        theme::section(ui, "Schedule & behaviour");
        theme::card(ui, |ui| {
            let g = &mut c.general;
            ui.vertical(|ui| {
                row(ui, "Run every (minutes)", |ui| {
                    ui.add(egui::DragValue::new(&mut g.interval_minutes).range(5..=1440));
                });
                row(ui, "Warn when fewer than (days)", |ui| {
                    ui.add(egui::DragValue::new(&mut g.warn_days).range(1..=365));
                });
                row(ui, "Critical when fewer than (days)", |ui| {
                    ui.add(egui::DragValue::new(&mut g.critical_days).range(0..=365));
                });
                row(ui, "Certificate store (LocalMachine)", |ui| text(ui, &mut g.store, "e.g. My"));
                row(ui, "Servers in parallel", |ui| {
                    ui.add(egui::DragValue::new(&mut g.parallelism).range(1..=64));
                });
                row(ui, "Per-server timeout (seconds)", |ui| {
                    ui.add(egui::DragValue::new(&mut g.timeout_seconds).range(10..=3600));
                });
                row(ui, "IIS config backups to keep", |ui| {
                    ui.add(egui::DragValue::new(&mut g.iis_backups).range(0..=100));
                });
            });
            ui.add_space(6.0);
            ui.checkbox(&mut g.auto_sync, "Sync automatically on schedule");
            ui.checkbox(&mut g.dry_run, "Dry run (plan only, change nothing)");
            ui.checkbox(&mut g.verify_after_deploy, "Verify each site serves the new certificate after a change");
            ui.add_enabled(g.verify_after_deploy, egui::Checkbox::new(&mut g.auto_rollback, "Roll back automatically if verification fails"));
            ui.checkbox(&mut g.remove_old_certs, "Remove replaced certificates from the store (rollback is then impossible)");
            ui.checkbox(&mut g.exportable_keys, "Import private keys as exportable");
            ui.checkbox(&mut g.alert_unbound_certs, "Also report expiring certificates not bound in IIS");
            ui.add_space(6.0);
            ui.label("Post-deploy PowerShell (runs on the server after a change; $Thumbprint and $Updated are set)");
            let r = ui.add(
                egui::TextEdit::multiline(&mut g.post_deploy_script)
                    .code_editor()
                    .desired_rows(3)
                    .desired_width(f32::INFINITY)
                    .hint_text("# e.g. Restart-WebAppPool -Name 'MyPool'"),
            );
            theme::edit_menu(&r, &g.post_deploy_script, false);
        });

        theme::section(ui, "Alerts");
        theme::card(ui, |ui| {
            let al = &mut c.alerts;
            ui.vertical(|ui| {
                row(ui, "Notify for", |ui| {
                    egui::ComboBox::from_id_salt("minlevel")
                        .selected_text(match al.min_level {
                            Level::Info => "Info and above (includes every update)",
                            Level::Warning => "Warning and above",
                            Level::Critical => "Critical only",
                        })
                        .width(300.0)
                        .show_ui(ui, |ui| {
                            ui.selectable_value(&mut al.min_level, Level::Info, "Info and above (includes every update)");
                            ui.selectable_value(&mut al.min_level, Level::Warning, "Warning and above");
                            ui.selectable_value(&mut al.min_level, Level::Critical, "Critical only");
                        });
                });
                row(ui, "Repeat unacknowledged alerts every (hours, 0 = never)", |ui| {
                    ui.add(egui::DragValue::new(&mut al.renotify_hours).range(0..=720));
                });
            });
        });
        ui.add_space(8.0);
        ui.columns(2, |cols| {
            let al = &mut c.alerts;
            theme::card(&mut cols[0], |ui| {
                ui.checkbox(&mut al.email.enabled, theme::strong("Email (SMTP)").color(ink()));
                ui.add_enabled_ui(al.email.enabled, |ui| {
                    ui.vertical(|ui| {
                        row(ui, "SMTP host", |ui| text(ui, &mut al.email.smtp_host, "e.g. smtp.corp.local"));
                        row(ui, "Port", |ui| {
                            ui.add(egui::DragValue::new(&mut al.email.port).range(1..=65535));
                            ui.checkbox(&mut al.email.use_ssl, "TLS");
                        });
                        row(ui, "From", |ui| text(ui, &mut al.email.from, "e.g. certsync@corp.local"));
                        row(ui, "To (comma separated)", |ui| text(ui, &mut buf.email_to, "e.g. ops@corp.local"));
                        row(ui, "Username", |ui| text(ui, &mut al.email.username, "Optional"));
                        row(ui, "Password", |ui| secret(ui, &mut al.email.password));
                    });
                });
            });
            let ui = &mut cols[1];
            theme::card(ui, |ui| {
                ui.checkbox(&mut al.webhook.enabled, theme::strong("Webhook").color(ink()));
                ui.add_enabled_ui(al.webhook.enabled, |ui| {
                    ui.vertical(|ui| {
                        row(ui, "Type", |ui| {
                            theme::segmented(ui, &mut al.webhook.kind, &[(WebhookKind::Teams, "Teams"), (WebhookKind::Slack, "Slack"), (WebhookKind::Generic, "Generic JSON")]);
                        });
                        row(ui, "URL", |ui| secret(ui, &mut al.webhook.url));
                    });
                });
            });
            ui.add_space(8.0);
            theme::card(ui, |ui| {
                ui.checkbox(&mut al.event_log.enabled, theme::strong("Windows Event Log").color(ink()));
                theme::hint(ui, "Application log, source \"CertSync Manager\", event IDs 1000 / 2000 / 3000.");
            });
            ui.add_space(8.0);
            theme::card(ui, |ui| {
                ui.checkbox(&mut al.report.enabled, theme::strong("HTML / JSON report after every scan").color(ink()));
                ui.add_enabled_ui(al.report.enabled, |ui| {
                    row(ui, "Folder", |ui| text(ui, &mut al.report.directory, "Blank = data folder\\reports"));
                });
            });
        });

        theme::section(ui, "Other machines");
        let live = |k: &str| info[k].as_str().unwrap_or_default().to_string();
        let shown = |ui: &mut Ui, label: &str, value: &str| {
            if !value.is_empty() {
                row(ui, label, |ui| {
                    let r = ui.add(egui::Label::new(RichText::new(value).monospace().color(ink())).wrap());
                    theme::copy_menu(&r, value);
                });
            }
        };
        theme::card(ui, |ui| {
            ui.checkbox(&mut c.access.enabled, theme::strong("Use CertSync in a browser").color(ink()));
            theme::hint(ui, "Opens the same pages in a browser, from this or other machines, with a user name and password. Keep it on your internal network.");
            if c.access.enabled {
                ui.add_space(6.0);
                row(ui, "Listen address", |ui| text(ui, &mut c.access.listen, "e.g. 0.0.0.0:7443"));
                row(ui, "HTTPS", |ui| {
                    theme::segmented(ui, &mut c.access.https, &[(Https::Auto, "Own certificate"), (Https::Files, "Certificate files"), (Https::Off, "Off")]);
                });
                match c.access.https {
                    Https::Auto => theme::hint(ui, "Browsers show a warning for CertSync's own certificate. Compare the fingerprint below once, or use certificate files."),
                    Https::Files => {
                        row(ui, "Certificate file", |ui| text(ui, &mut c.access.cert_path, "PEM, with the chain"));
                        row(ui, "Key file", |ui| text(ui, &mut c.access.key_path, "PEM, without a password"));
                    }
                    Https::Off => {
                        ui.label(RichText::new("Passwords and certificates would cross the network unencrypted. Only for use behind a proxy that adds HTTPS.").size(13.0).color(warn()));
                    }
                }
                shown(ui, "Address", &live("url"));
                shown(ui, "Fingerprint", &live("fingerprint"));
                shown(ui, "Setup code", &live("setup_code"));
                if !live("setup_code").is_empty() {
                    theme::hint(ui, "Open the address, enter this code once, and choose your user name and password.");
                }
                if !live("url").is_empty() && ui.button("Open in browser").clicked() {
                    let port = c.access.listen.rsplit(':').next().unwrap_or("7443");
                    let scheme = if c.access.https == Https::Off { "http" } else { "https" };
                    ui.ctx().open_url(egui::OpenUrl::new_tab(format!("{scheme}://localhost:{port}")));
                }
            }
        });
        ui.add_space(8.0);
        theme::card(ui, |ui| {
            ui.checkbox(&mut c.helper.enabled, theme::strong("Let a CertSync on another machine manage IIS through this one").color(ink()));
            theme::hint(ui, "For CertSync on Linux or in Docker, which can't manage IIS itself. Whoever has the pairing token can change IIS certificates here and on the servers this machine reaches.");
            if c.helper.enabled {
                ui.add_space(6.0);
                row(ui, "Listen address", |ui| text(ui, &mut c.helper.listen, "e.g. 0.0.0.0:7444"));
                shown(ui, "Address", &live("helper_url"));
                shown(ui, "Pairing token", &live("helper_token"));
                shown(ui, "Fingerprint", &live("helper_fingerprint"));
                theme::hint(ui, "On the other machine, add these under Settings > Windows helpers.");
            }
        });
        theme::hint(ui, "Save, then restart CertSync to apply. Windows Firewall must allow the port before other machines can connect.");

        theme::section(ui, "Local API (advanced)");
        theme::card(ui, |ui| {
            ui.vertical(|ui| {
                row(ui, "Listen address", |ui| text(ui, &mut c.web.listen, "e.g. 127.0.0.1:7380"));
                row(ui, "Access token", |ui| secret(ui, &mut c.web.token));
            });
            theme::hint(ui, "This app and the service talk over this address. The token is generated automatically and only administrators can read it. Changes apply after restarting CertSync.");
        });
        ui.add_space(20.0);
    }
}
