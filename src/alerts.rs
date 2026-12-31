use crate::config::{Alerts as AlertCfg, Level, WebhookKind};
use crate::ps::{self, Target};
use crate::{secret, util};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::HashSet;
use std::path::Path;
use std::time::Duration;

const MAX_ALERTS: usize = 1000;

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct Alert {
    pub id: u64,
    pub key: String,
    pub category: String,
    pub level: Level,
    pub server: String,
    pub title: String,
    pub message: String,
    pub first_ts: i64,
    pub last_ts: i64,
    pub count: u32,
    pub acknowledged: bool,
    pub resolved: bool,
    pub notified_ts: i64,
}

#[derive(Serialize, Deserialize, Default)]
#[serde(default)]
pub struct AlertStore {
    pub next_id: u64,
    pub alerts: Vec<Alert>,
}

pub struct NewAlert<'a> {
    pub key: String,
    pub category: &'a str,
    pub level: Level,
    pub server: &'a str,
    pub title: String,
    pub message: String,
}

impl AlertStore {
    pub fn load(path: &Path) -> AlertStore {
        std::fs::read(path).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
    }

    pub fn save(&self, path: &Path) {
        if let Ok(data) = serde_json::to_vec(self)
            && let Err(e) = util::write_atomic(path, &data) {
                util::log_error(&format!("cannot save alerts: {e}"));
            }
    }

    /// Records an alert, de-duplicated by key. Returns a copy when it should be sent to the channels now.
    pub fn raise(&mut self, a: NewAlert, renotify_secs: i64) -> Option<Alert> {
        let now = util::now();
        if let Some(existing) = self.alerts.iter_mut().find(|x| x.key == a.key && !x.resolved) {
            existing.last_ts = now;
            existing.count += 1;
            existing.message = a.message;
            existing.title = a.title;
            let escalated = a.level > existing.level;
            existing.level = existing.level.max(a.level);
            if escalated {
                existing.acknowledged = false;
            }
            let due = escalated || (!existing.acknowledged && renotify_secs > 0 && now - existing.notified_ts >= renotify_secs);
            if due {
                existing.notified_ts = now;
                return Some(existing.clone());
            }
            return None;
        }
        self.next_id += 1;
        let alert = Alert {
            id: self.next_id,
            key: a.key,
            category: a.category.to_string(),
            level: a.level,
            server: a.server.to_string(),
            title: a.title,
            message: a.message,
            first_ts: now,
            last_ts: now,
            count: 1,
            acknowledged: false,
            resolved: false,
            notified_ts: now,
        };
        self.alerts.push(alert.clone());
        self.trim();
        Some(alert)
    }

    /// Resolves open alerts of the given categories whose condition was not seen in the latest run.
    pub fn resolve_missing(&mut self, categories: &[&str], seen: &HashSet<String>, scope_servers: Option<&HashSet<String>>) {
        let now = util::now();
        for a in self.alerts.iter_mut().filter(|a| !a.resolved && categories.contains(&a.category.as_str())) {
            if let Some(scope) = scope_servers
                && !scope.contains(&a.server) {
                    continue;
                }
            if !seen.contains(&a.key) {
                a.resolved = true;
                a.last_ts = now;
            }
        }
    }

    pub fn acknowledge(&mut self, ids: &[u64]) {
        for a in self.alerts.iter_mut().filter(|a| ids.is_empty() || ids.contains(&a.id)) {
            a.acknowledged = true;
        }
    }

    pub fn clear_closed(&mut self) {
        self.alerts.retain(|a| !(a.resolved || a.acknowledged));
    }

    pub fn open_count(&self) -> usize {
        self.alerts.iter().filter(|a| !a.resolved && !a.acknowledged).count()
    }

    fn trim(&mut self) {
        if self.alerts.len() > MAX_ALERTS {
            self.alerts.sort_by_key(|a| (!a.resolved, a.last_ts));
            let excess = self.alerts.len() - MAX_ALERTS;
            self.alerts.drain(..excess);
            self.alerts.sort_by_key(|a| a.id);
        }
    }
}

fn level_name(l: Level) -> &'static str {
    match l {
        Level::Info => "INFO",
        Level::Warning => "WARNING",
        Level::Critical => "CRITICAL",
    }
}

fn plain_lines(alerts: &[Alert]) -> Vec<String> {
    alerts
        .iter()
        .map(|a| {
            let server = if a.server.is_empty() { String::new() } else { format!(" [{}]", a.server) };
            format!("{}{}: {} - {}", level_name(a.level), server, a.title, a.message)
        })
        .collect()
}

fn esc(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

/// Sends one digest per channel for the alerts that reached the configured minimum level.
pub fn notify(cfg: &AlertCfg, alerts: &[Alert]) -> Vec<String> {
    let alerts: Vec<Alert> = alerts.iter().filter(|a| a.level >= cfg.min_level).cloned().collect();
    if alerts.is_empty() {
        return Vec::new();
    }
    let mut errors = Vec::new();
    let worst = alerts.iter().map(|a| a.level).max().unwrap_or(Level::Info);
    let host = std::env::var("COMPUTERNAME").unwrap_or_default();
    let subject = format!("[CertSync Manager] {} {} alert(s) from {host}", alerts.len(), level_name(worst).to_lowercase());

    if cfg.webhook.enabled
        && let Err(e) = send_webhook(cfg, &subject, &alerts) {
            errors.push(format!("webhook: {e}"));
        }

    let mut args = json!({});
    if cfg.email.enabled {
        let e = &cfg.email;
        let rows: String = alerts
            .iter()
            .map(|a| {
                format!(
                    "<tr><td><b>{}</b></td><td>{}</td><td>{}</td><td>{}</td></tr>",
                    level_name(a.level),
                    esc(&a.server),
                    esc(&a.title),
                    esc(&a.message)
                )
            })
            .collect();
        let body = format!(
            "<p>CertSync Manager on <b>{}</b> reported:</p><table border=\"1\" cellpadding=\"6\" cellspacing=\"0\" style=\"border-collapse:collapse;font-family:Segoe UI,Arial,sans-serif;font-size:13px\"><tr><th>Level</th><th>Server</th><th>Alert</th><th>Details</th></tr>{rows}</table>",
            esc(&host)
        );
        args["mail"] = json!({
            "smtp_host": e.smtp_host, "port": e.port, "use_ssl": e.use_ssl, "from": e.from, "to": e.to,
            "username": e.username, "password": secret::reveal_or_empty(&e.password),
            "subject": subject, "body": body,
        });
    }
    if cfg.event_log.enabled {
        let events: Vec<Value> = alerts
            .iter()
            .map(|a| {
                let (t, id) = match a.level {
                    Level::Info => ("Information", 1000),
                    Level::Warning => ("Warning", 2000),
                    Level::Critical => ("Error", 3000),
                };
                json!({ "type": t, "id": id, "message": format!("{}\r\n\r\nServer: {}\r\n{}", a.title, a.server, a.message) })
            })
            .collect();
        args["events"] = json!(events);
    }
    if (args.get("mail").is_some() || args.get("events").is_some())
        && let Err(e) = ps::run(&Target::local(), ps::NOTIFY, args, Duration::from_secs(90)) {
            errors.push(format!("email/event log: {e}"));
        }
    for e in &errors {
        util::log_error(&format!("alert delivery failed: {e}"));
    }
    errors
}

fn send_webhook(cfg: &AlertCfg, subject: &str, alerts: &[Alert]) -> Result<(), String> {
    let url = secret::reveal(&cfg.webhook.url)?;
    if url.is_empty() {
        return Err("no webhook URL configured".into());
    }
    let lines = plain_lines(alerts);
    let payload = match cfg.webhook.kind {
        WebhookKind::Slack => json!({ "text": format!("*{subject}*\n{}", lines.join("\n")) }),
        WebhookKind::Teams => {
            let mut body = vec![json!({ "type": "TextBlock", "size": "Medium", "weight": "Bolder", "wrap": true, "text": subject })];
            body.extend(alerts.iter().map(|a| {
                let color = match a.level {
                    Level::Critical => "Attention",
                    Level::Warning => "Warning",
                    Level::Info => "Default",
                };
                json!({ "type": "TextBlock", "wrap": true, "color": color,
                        "text": format!("**{}** {} — {}: {}", level_name(a.level), a.server, a.title, a.message) })
            }));
            json!({
                "type": "message",
                "attachments": [{
                    "contentType": "application/vnd.microsoft.card.adaptive",
                    "content": { "$schema": "http://adaptivecards.io/schemas/adaptive-card.json", "type": "AdaptiveCard", "version": "1.4", "body": body }
                }]
            })
        }
        WebhookKind::Generic => json!({ "source": "CertSync Manager", "subject": subject, "alerts": alerts }),
    };
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(30)))
        .tls_config(
            ureq::tls::TlsConfig::builder()
                .provider(ureq::tls::TlsProvider::NativeTls)
                .root_certs(ureq::tls::RootCerts::PlatformVerifier)
                .build(),
        )
        .build()
        .into();
    agent.post(&url).send_json(&payload).map(|_| ()).map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn new(key: &str, level: Level, server: &str) -> NewAlert<'static> {
        NewAlert {
            key: key.into(),
            category: "expiry",
            level,
            server: Box::leak(server.to_string().into_boxed_str()),
            title: "t".into(),
            message: "m".into(),
        }
    }

    #[test]
    fn dedups_and_escalates() {
        let mut s = AlertStore::default();
        assert!(s.raise(new("k", Level::Warning, "a"), 3600).is_some());
        assert!(s.raise(new("k", Level::Warning, "a"), 3600).is_none());
        assert_eq!(s.alerts.len(), 1);
        assert_eq!(s.alerts[0].count, 2);
        s.acknowledge(&[]);
        assert!(s.raise(new("k", Level::Critical, "a"), 3600).is_some());
        assert!(!s.alerts[0].acknowledged);
    }

    #[test]
    fn resolves_only_in_scope() {
        let mut s = AlertStore::default();
        s.raise(new("a1", Level::Warning, "a"), 0);
        s.raise(new("b1", Level::Warning, "b"), 0);
        let scope: HashSet<String> = ["a".to_string()].into();
        s.resolve_missing(&["expiry"], &HashSet::new(), Some(&scope));
        assert!(s.alerts[0].resolved);
        assert!(!s.alerts[1].resolved);
        assert!(s.raise(new("a1", Level::Warning, "a"), 0).is_some());
        assert_eq!(s.alerts.len(), 3);
    }
}
