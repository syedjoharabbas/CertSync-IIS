use crate::app::{CertSyncApp, Msg, Review};
use crate::theme::{self, crit, ink, ink2, meta, muted, warn};
use eframe::egui::{self, RichText, Ui};
use serde_json::{Value, json};

fn short(s: &str) -> String {
    if s.chars().count() > 16 { format!("{}…", s.chars().take(16).collect::<String>()) } else { s.to_string() }
}

impl CertSyncApp {
    pub fn open_review(&mut self) {
        self.review = Some(Review { plan: None, error: None, picked: Vec::new() });
        self.request(|c| Msg::Plan(c.post("/api/plan", &json!({}))));
    }

    pub fn review_dialog(&mut self, ctx: &egui::Context) {
        let Some(rv) = &mut self.review else { return };
        let now = self.state.as_ref().map(|s| s.now).unwrap_or_else(certsync::util::now);
        let names_of = |thumb: &str| -> String {
            let Some(s) = self.state.as_ref() else { return String::new() };
            s.sources
                .iter()
                .find(|x| x.thumbprint.eq_ignore_ascii_case(thumb))
                .map(|x| x.dns_names.join(", "))
                .or_else(|| s.certs.iter().find(|x| x.thumbprint.eq_ignore_ascii_case(thumb)).map(|x| x.dns_names.join(", ")))
                .unwrap_or_default()
        };
        let dry_run_setting = self.state.as_ref().is_some_and(|s| s.dry_run);
        let mut action: Option<&str> = None;
        let mut copied = None;
        let thumb = |ui: &mut Ui, value: &str| -> bool {
            if value.is_empty() {
                ui.label(meta("none"));
                return false;
            }
            let r = ui.link(RichText::new(short(value)).monospace().size(13.0)).on_hover_text(format!("{value}\nClick to copy"));
            theme::copy_menu(&r, value);
            r.clicked()
        };

        let closed = theme::dialog(ctx, "review", 1000.0, "Review changes before syncing", |ui, footer| {
            let any = rv.plan.as_ref().is_some_and(|p| p.changes.iter().any(|c| c.status == "planned"));
            if footer {
                let count = rv.picked.iter().filter(|p| **p).count();
                if any {
                    if ui.button("Select all").clicked() {
                        action = Some("all");
                    }
                    if ui.button("Select none").clicked() {
                        action = Some("none");
                    }
                }
                theme::push_right(ui, |ui| {
                    if ui.button(if any { "Cancel" } else { "Close" }).clicked() {
                        action = Some("close");
                    }
                    if any && ui.add_enabled_ui(count > 0, |ui| theme::primary(ui, &format!("Apply {count} selected"))).inner.clicked() {
                        action = Some("apply");
                    }
                });
                return;
            }
            theme::hint(ui, "Nothing has been changed yet. Untick any binding you want to leave as it is, then apply.");
            if any && dry_run_setting {
                ui.label(RichText::new("Dry run is on in Settings, so applying will only plan.").size(13.0).color(warn()));
            }
            ui.add_space(8.0);
            if let Some(e) = &rv.error {
                ui.label(RichText::new(e).color(crit()));
            } else if let Some(plan) = &rv.plan {
                for e in plan.errors.iter().take(6) {
                    ui.label(RichText::new(e).size(13.0).color(warn()));
                }
                if plan.changes.is_empty() {
                    ui.add_space(8.0);
                    ui.label(RichText::new("Everything is up to date. No binding needs a newer certificate.").color(ink()));
                    theme::hint(ui, &theme::sentence(&plan.message));
                } else {
                    theme::wide(ui, |ui| {
                        theme::table(ui, "review", &[30.0, 0.14, 0.16, 0.20, 0.25, 0.25])
                            .header(30.0, |mut r| theme::head(&mut r, &["", "Server", "Site", "Binding", "Current certificate", "New certificate"]))
                            .body(|mut body| {
                                for (i, c) in plan.changes.iter().enumerate() {
                                    let selectable = c.status == "planned";
                                    body.row(66.0, |mut r| {
                                        r.col(|ui| {
                                            let mut on = rv.picked.get(i).copied().unwrap_or(false);
                                            if ui.add_enabled(selectable, egui::Checkbox::without_text(&mut on)).changed() {
                                                rv.picked[i] = on;
                                            }
                                        });
                                        r.col(|ui| {
                                            ui.label(&c.server);
                                        });
                                        r.col(|ui| {
                                            ui.label(theme::strong(&c.site).color(ink()));
                                        });
                                        r.col(|ui| {
                                            ui.label(RichText::new(&c.binding).monospace());
                                        });
                                        r.col(|ui| {
                                            ui.vertical(|ui| {
                                                ui.spacing_mut().item_spacing.y = 1.0;
                                                let names = names_of(&c.old_thumbprint);
                                                if !names.is_empty() {
                                                    ui.label(RichText::new(names).color(ink2()));
                                                }
                                                if thumb(ui, &c.old_thumbprint) {
                                                    copied = Some(c.old_thumbprint.clone());
                                                }
                                                if c.old_not_after > 0 {
                                                    let days = certsync::util::days_left(c.old_not_after, now);
                                                    let color = if days < 0 { crit() } else if days <= 30 { warn() } else { muted() };
                                                    let text = if days < 0 { "Expired".to_string() } else { format!("Expires in {days} days") };
                                                    ui.label(RichText::new(text).size(13.0).color(color));
                                                }
                                            });
                                        });
                                        r.col(|ui| {
                                            ui.vertical(|ui| {
                                                ui.spacing_mut().item_spacing.y = 1.0;
                                                if selectable {
                                                    let names = names_of(&c.new_thumbprint);
                                                    if !names.is_empty() {
                                                        ui.label(names);
                                                    }
                                                    if thumb(ui, &c.new_thumbprint) {
                                                        copied = Some(c.new_thumbprint.clone());
                                                    }
                                                    ui.label(meta(format!("Expires {} · {}", theme::local_time(c.new_not_after, false), c.origin)));
                                                } else {
                                                    theme::badge(ui, &c.status, &c.status);
                                                    ui.label(meta(theme::sentence(&c.detail))).on_hover_text(&c.detail);
                                                }
                                            });
                                        });
                                    });
                                }
                            });
                    });
                }
            } else {
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label("Working out what would change…");
                });
            }
        });
        if closed && action.is_none() {
            action = Some("close");
        }
        if let Some(t) = copied {
            ctx.copy_text(t);
            self.toast("Thumbprint copied", false);
        }

        match action {
            Some("all") | Some("none") => {
                let on = action == Some("all");
                if let (Some(rv), true) = (&mut self.review, true) {
                    let changes = rv.plan.as_ref().map(|p| p.changes.clone()).unwrap_or_default();
                    for (i, c) in changes.iter().enumerate() {
                        rv.picked[i] = on && c.status == "planned";
                    }
                }
            }
            Some("close") => self.review = None,
            Some("apply") => {
                let Some(rv) = self.review.take() else { return };
                let Some(plan) = rv.plan else { return };
                let only: Vec<Value> = plan
                    .changes
                    .iter()
                    .zip(&rv.picked)
                    .filter(|(c, p)| **p && c.status == "planned")
                    .map(|(c, _)| json!({ "server": c.server, "site": c.site, "binding": c.binding }))
                    .collect();
                let n = only.len();
                self.request(move |c| {
                    Msg::Done(c.post::<Value>("/api/run", &json!({ "job": "sync", "only": only })).map(|_| format!("Applying {n} change(s); results appear in Activity")))
                });
            }
            _ => {}
        }
    }
}
