use certsync::alerts::Alert;
use certsync::config::{Config, SourceKind};
use certsync::engine::{EndpointState, RunSummary, SourceSummary};
use certsync::history::ChangeSet;
use certsync::iis::Binding;
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::Value;
use std::time::Duration;

#[derive(Clone)]
pub struct Client {
    base: String,
    token: String,
    agent: ureq::Agent,
}

impl Client {
    pub fn new(listen: &str, token: String) -> Client {
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .timeout_global(Some(Duration::from_secs(600)))
            .build()
            .into();
        Client { base: format!("http://{}", listen.replace("0.0.0.0", "127.0.0.1")), token, agent }
    }

    fn finish<T: DeserializeOwned>(resp: Result<ureq::http::Response<ureq::Body>, ureq::Error>) -> Result<T, String> {
        let mut resp = resp.map_err(|e| format!("CertSync is not reachable: {e}"))?;
        let status = resp.status().as_u16();
        let text = resp.body_mut().with_config().limit(64 * 1024 * 1024).read_to_string().map_err(|e| e.to_string())?;
        if !(200..300).contains(&status) {
            let msg = serde_json::from_str::<Value>(&text)
                .ok()
                .and_then(|v| v["error"].as_str().map(String::from))
                .unwrap_or_else(|| format!("HTTP {status}"));
            return Err(msg);
        }
        serde_json::from_str(&text).map_err(|e| format!("unexpected response: {e}"))
    }

    pub fn get<T: DeserializeOwned>(&self, path: &str) -> Result<T, String> {
        Self::finish(self.agent.get(format!("{}{path}", self.base)).header("Authorization", format!("Bearer {}", self.token)).call())
    }

    pub fn post<T: DeserializeOwned>(&self, path: &str, body: &Value) -> Result<T, String> {
        Self::finish(
            self.agent
                .post(format!("{}{path}", self.base))
                .header("Authorization", format!("Bearer {}", self.token))
                .header("X-CertSync", "1")
                .send_json(body),
        )
    }

    pub fn put<T: DeserializeOwned>(&self, path: &str, body: &Value) -> Result<T, String> {
        Self::finish(
            self.agent
                .put(format!("{}{path}", self.base))
                .header("Authorization", format!("Bearer {}", self.token))
                .header("X-CertSync", "1")
                .send_json(body),
        )
    }
}

#[derive(Clone, Debug, Deserialize, Default)]
#[serde(default)]
pub struct UiServer {
    pub kind: String,
    pub name: String,
    pub host: String,
    pub enabled: bool,
    pub sync_all_sites: bool,
    pub sync_sites: Vec<String>,
    pub unmonitored_sites: Vec<String>,
    pub local: bool,
    pub status: String,
    pub error: String,
    pub checked: i64,
    pub computer: String,
    pub iis: bool,
    pub bindings: Vec<Binding>,
}

#[derive(Clone, Debug, Deserialize, Default)]
#[serde(default)]
pub struct UiCert {
    pub kind: String,
    pub server: String,
    pub sites: Vec<String>,
    pub bindings: Vec<String>,
    pub thumbprint: String,
    pub subject: String,
    pub issuer: String,
    pub dns_names: Vec<String>,
    pub not_after: i64,
    pub days_left: i64,
    pub health: String,
    pub unmonitored: bool,
}

#[derive(Clone, Debug, Deserialize, Default)]
#[serde(default)]
pub struct UiLog {
    pub ts: i64,
    pub level: String,
    pub msg: String,
}

#[derive(Clone, Debug, Deserialize, Default)]
#[serde(default)]
pub struct UiState {
    pub version: String,
    pub computer: String,
    pub now: i64,
    pub running: Option<String>,
    pub next_run: i64,
    pub source_kind: SourceKind,
    pub dry_run: bool,
    pub warn_days: i64,
    pub critical_days: i64,
    pub last_scan: Option<RunSummary>,
    pub last_sync: Option<RunSummary>,
    pub servers: Vec<UiServer>,
    pub endpoints: Vec<EndpointState>,
    pub sources: Vec<SourceSummary>,
    pub certs: Vec<UiCert>,
    pub alerts: Vec<Alert>,
    pub open_alerts: usize,
    pub log: Vec<UiLog>,
    pub history: Vec<ChangeSet>,
}

#[derive(Clone, Debug, Deserialize, Default)]
#[serde(default)]
pub struct InboxItem {
    pub file: String,
    pub status: String,
    pub names: Vec<String>,
    pub not_after: i64,
    pub thumbprint: String,
    pub message: String,
}

#[derive(Clone, Debug, Deserialize, Default)]
#[serde(default)]
pub struct InboxData {
    pub source_kind: SourceKind,
    pub dirs: Vec<String>,
    pub ready: usize,
    pub items: Vec<InboxItem>,
    pub saved: usize,
}

#[derive(Deserialize)]
pub struct ConfigSaved {
    pub restart_required: bool,
    pub config: Config,
}
