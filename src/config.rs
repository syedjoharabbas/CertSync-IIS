use crate::secret;
use crate::util;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct Config {
    pub general: General,
    pub web: Web,
    pub source: Source,
    pub alerts: Alerts,
    pub access: Access,
    pub helper: HelperServer,
    pub helpers: Vec<Helper>,
    pub servers: Vec<Server>,
    pub endpoints: Vec<Endpoint>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct General {
    pub interval_minutes: u64,
    pub auto_sync: bool,
    pub dry_run: bool,
    pub warn_days: i64,
    pub critical_days: i64,
    pub store: String,
    pub remove_old_certs: bool,
    pub exportable_keys: bool,
    pub parallelism: usize,
    pub timeout_seconds: u64,
    pub alert_unbound_certs: bool,
    pub use_installed_certs: bool,
    pub verify_after_deploy: bool,
    pub auto_rollback: bool,
    pub iis_backups: u32,
    pub post_deploy_script: String,
}

impl Default for General {
    fn default() -> Self {
        Self {
            interval_minutes: 60,
            auto_sync: false,
            dry_run: false,
            warn_days: 30,
            critical_days: 7,
            store: "My".into(),
            remove_old_certs: false,
            exportable_keys: false,
            parallelism: 8,
            timeout_seconds: 180,
            alert_unbound_certs: false,
            use_installed_certs: false,
            verify_after_deploy: true,
            auto_rollback: true,
            iis_backups: 10,
            post_deploy_script: String::new(),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct Web {
    pub listen: String,
    pub token: String,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum Https {
    #[default]
    Auto,
    Files,
    Off,
}

/// Opening CertSync in a browser, from this or other machines.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct Access {
    pub enabled: bool,
    pub listen: String,
    pub https: Https,
    pub cert_path: String,
    pub key_path: String,
}

impl Default for Access {
    fn default() -> Self {
        Self { enabled: cfg!(not(windows)), listen: "0.0.0.0:7443".into(), https: Https::Auto, cert_path: String::new(), key_path: String::new() }
    }
}

/// Lets a CertSync on another machine manage IIS through this one.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct HelperServer {
    pub enabled: bool,
    pub listen: String,
    pub token: String,
}

impl Default for HelperServer {
    fn default() -> Self {
        Self { enabled: false, listen: "0.0.0.0:7444".into(), token: String::new() }
    }
}

/// A Windows machine that runs the IIS work for this one.
#[derive(Clone, Debug, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct Helper {
    pub name: String,
    pub url: String,
    pub token: String,
    pub fingerprint: String,
}

impl Default for Web {
    fn default() -> Self {
        Self { listen: "127.0.0.1:7380".into(), token: String::new() }
    }
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum SourceKind {
    #[default]
    None,
    Folder,
    Acme,
    Master,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct Source {
    pub kind: SourceKind,
    pub folder: FolderSource,
    pub master: MasterSource,
    pub acme: AcmeSource,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct FolderSource {
    pub path: String,
    pub password: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct MasterSource {
    pub server: String,
    pub only_bound: bool,
}

impl Default for MasterSource {
    fn default() -> Self {
        Self { server: String::new(), only_bound: true }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct AcmeSource {
    pub directory: String,
    pub email: String,
    pub accept_tos: bool,
    pub renew_days: i64,
    pub certs: Vec<AcmeCert>,
}

pub const LETSENCRYPT: &str = "https://acme-v02.api.letsencrypt.org/directory";

impl Default for AcmeSource {
    fn default() -> Self {
        Self {
            directory: LETSENCRYPT.into(),
            email: String::new(),
            accept_tos: false,
            renew_days: 30,
            certs: Vec::new(),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct AcmeCert {
    pub name: String,
    pub domains: Vec<String>,
    pub webroots: Vec<String>,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, Default)]
#[serde(rename_all = "lowercase")]
pub enum Level {
    Info,
    #[default]
    Warning,
    Critical,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct Alerts {
    pub min_level: Level,
    pub renotify_hours: i64,
    pub email: EmailAlert,
    pub webhook: WebhookAlert,
    pub event_log: EventLogAlert,
    pub report: ReportAlert,
}

impl Default for Alerts {
    fn default() -> Self {
        Self {
            min_level: Level::Warning,
            renotify_hours: 24,
            email: EmailAlert::default(),
            webhook: WebhookAlert::default(),
            event_log: EventLogAlert { enabled: true },
            report: ReportAlert::default(),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct EmailAlert {
    pub enabled: bool,
    pub smtp_host: String,
    pub port: u16,
    pub use_ssl: bool,
    pub from: String,
    pub to: Vec<String>,
    pub username: String,
    pub password: String,
}

impl Default for EmailAlert {
    fn default() -> Self {
        Self {
            enabled: false,
            smtp_host: String::new(),
            port: 587,
            use_ssl: true,
            from: String::new(),
            to: Vec::new(),
            username: String::new(),
            password: String::new(),
        }
    }
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum WebhookKind {
    #[default]
    Teams,
    Slack,
    Generic,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct WebhookAlert {
    pub enabled: bool,
    pub kind: WebhookKind,
    pub url: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct EventLogAlert {
    pub enabled: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct ReportAlert {
    pub enabled: bool,
    pub directory: String,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum ServerKind {
    #[default]
    Iis,
    /// Nginx Proxy Manager, driven through its admin API.
    Npm,
    /// A Linux or Docker host reached with ssh.exe; certificates are files.
    Ssh,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct Server {
    pub kind: ServerKind,
    /// IIS: name of the Windows helper that reaches this server; empty = directly.
    pub helper: String,
    pub name: String,
    /// IIS and SSH: host name. NPM: admin URL, e.g. http://10.0.0.5:81.
    pub host: String,
    pub enabled: bool,
    /// NPM: login email.
    pub username: String,
    pub password: String,
    pub use_ssl: bool,
    pub port: u16,
    /// When false, sync only touches the sites in `sync_sites`; what is monitored is set separately.
    pub sync_all_sites: bool,
    pub sync_sites: Vec<String>,
    /// Sites that raise no alerts and don't count in the totals.
    pub unmonitored_sites: Vec<String>,
    /// SSH: private key text (OpenSSH or PEM, without a passphrase), sealed like a password.
    pub private_key: String,
    /// SSH: run the remote commands through `sudo -n`.
    pub sudo: bool,
    pub deployments: Vec<Deployment>,
}

impl Default for Server {
    fn default() -> Self {
        Self {
            kind: ServerKind::Iis,
            helper: String::new(),
            name: String::new(),
            host: String::new(),
            enabled: true,
            username: String::new(),
            password: String::new(),
            use_ssl: false,
            port: 0,
            sync_all_sites: true,
            sync_sites: Vec::new(),
            unmonitored_sites: Vec::new(),
            private_key: String::new(),
            sudo: false,
            deployments: Vec::new(),
        }
    }
}

impl Server {
    pub fn label(&self) -> &str {
        if self.name.is_empty() { &self.host } else { &self.name }
    }

    pub fn syncs_site(&self, site: &str) -> bool {
        self.sync_all_sites || self.sync_sites.iter().any(|s| s.eq_ignore_ascii_case(site))
    }

    pub fn monitors_site(&self, site: &str) -> bool {
        !self.unmonitored_sites.iter().any(|s| s.eq_ignore_ascii_case(site))
    }

    fn validate_kind(&self) -> Result<(), String> {
        let label = self.label();
        match self.kind {
            ServerKind::Iis => {}
            ServerKind::Npm => {
                let h = self.host.trim().to_ascii_lowercase();
                if !(h.starts_with("http://") || h.starts_with("https://")) {
                    return Err(format!("server '{label}': enter the Nginx Proxy Manager admin URL, e.g. http://10.0.0.5:81"));
                }
                if self.username.trim().is_empty() {
                    return Err(format!("server '{label}': enter the Nginx Proxy Manager login email"));
                }
            }
            ServerKind::Ssh => {
                if self.username.trim().is_empty() {
                    return Err(format!("server '{label}': enter the SSH user name"));
                }
                if [&self.host, &self.username].iter().any(|v| v.trim().starts_with('-') || v.trim().contains(char::is_whitespace)) {
                    return Err(format!("server '{label}': the SSH host and user can't contain spaces or start with '-'"));
                }
                if self.private_key.trim().is_empty() {
                    return Err(format!("server '{label}': choose the SSH private key"));
                }
                if self.deployments.is_empty() {
                    return Err(format!("server '{label}': add at least one certificate location"));
                }
                let mut names = std::collections::HashSet::new();
                for d in &self.deployments {
                    if d.name.trim().is_empty() {
                        return Err(format!("server '{label}': every certificate location needs a name"));
                    }
                    if !names.insert(d.name.trim().to_ascii_lowercase()) {
                        return Err(format!("server '{label}': duplicate certificate location name '{}'", d.name));
                    }
                    for (what, p) in [("certificate", &d.cert_path), ("key", &d.key_path), ("chain", &d.chain_path)] {
                        let p = p.trim();
                        if what == "certificate" && p.is_empty() {
                            return Err(format!("server '{label}', '{}': enter the certificate file path", d.name));
                        }
                        if !p.is_empty() && (!p.starts_with('/') || p.contains(['\'', '\n', '\r', '\0'])) {
                            return Err(format!("server '{label}', '{}': the {what} path must be an absolute Linux path like /etc/nginx/ssl/site.crt", d.name));
                        }
                    }
                    let files = [&d.cert_path, &d.key_path, &d.chain_path];
                    let set: std::collections::HashSet<&str> = files.iter().map(|f| f.trim()).filter(|f| !f.is_empty()).collect();
                    if set.len() != files.iter().filter(|f| !f.trim().is_empty()).count() {
                        return Err(format!("server '{label}', '{}': the certificate, key and chain paths must be different files", d.name));
                    }
                }
            }
        }
        Ok(())
    }
}

/// One certificate in use on an SSH host: the files an app reads and how to make it reload them.
#[derive(Clone, Debug, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(default)]
pub struct Deployment {
    pub name: String,
    pub cert_path: String,
    /// Empty: the key is written into `cert_path` after the certificates (combined PEM).
    pub key_path: String,
    /// Empty: `cert_path` gets the full chain; otherwise it gets the leaf and this file the intermediates.
    pub chain_path: String,
    pub reload: String,
    /// Optional host[:port] whose live certificate must match after the reload.
    pub check: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct Endpoint {
    pub host: String,
    pub port: u16,
    pub sni: String,
}

impl Default for Endpoint {
    fn default() -> Self {
        Self { host: String::new(), port: 443, sni: String::new() }
    }
}

#[derive(Clone, Debug)]
pub struct Paths {
    pub dir: PathBuf,
    pub config: PathBuf,
}

#[cfg(windows)]
fn default_dir() -> PathBuf {
    std::env::var_os("ProgramData").map(PathBuf::from).unwrap_or_else(|| PathBuf::from(r"C:\ProgramData")).join(DATA_DIR)
}

#[cfg(not(windows))]
fn default_dir() -> PathBuf {
    std::env::var_os("CERTSYNC_DATA").map(PathBuf::from).unwrap_or_else(|| PathBuf::from("/var/lib/certsync-manager"))
}

impl Paths {
    pub fn resolve(config_override: Option<PathBuf>) -> Self {
        match config_override {
            Some(config) => {
                let dir = config.parent().map(Path::to_path_buf).unwrap_or_else(|| PathBuf::from("."));
                Self { dir, config }
            }
            None => {
                let dir = default_dir();
                Self { config: dir.join("config.toml"), dir }
            }
        }
    }
    /// Where versions up to 0.2.0 kept the default data folder; None for a custom config path.
    pub fn old_dir(&self) -> Option<PathBuf> {
        (self.dir.file_name()? == DATA_DIR).then(|| self.dir.with_file_name("CertSync IIS"))
    }
    pub fn alerts(&self) -> PathBuf {
        self.dir.join("alerts.json")
    }
    pub fn state(&self) -> PathBuf {
        self.dir.join("state.json")
    }
    pub fn acme(&self) -> PathBuf {
        self.dir.join("acme")
    }
    pub fn logs(&self) -> PathBuf {
        self.dir.join("logs")
    }
    pub fn inbox(&self) -> PathBuf {
        self.dir.join("inbox")
    }
    pub fn history(&self) -> PathBuf {
        self.dir.join("history.json")
    }
    pub fn run(&self) -> PathBuf {
        self.dir.join("run")
    }
}

const DATA_DIR: &str = "CertSync Manager";
const HEADER: &str = "# CertSync Manager configuration. Edit here or in the web UI (Settings tab).\n\
# Secrets (passwords, webhook URL, web token) are sealed with machine DPAPI on first load;\n\
# you may type them in plain text and they will be encrypted automatically.\n\n";

impl Config {
    pub fn load_or_init(paths: &Paths) -> Result<Config, String> {
        if !paths.config.exists() {
            let mut cfg = Config::default();
            cfg.web.token = secret::seal(&util::random_token(24))?;
            #[cfg(windows)]
            cfg.servers.push(Server { name: "This server".into(), host: "localhost".into(), ..Server::default() });
            cfg.save(paths)?;
            harden_dir(paths, None);
            util::log_info(&format!("created default config at {}", paths.config.display()));
            return Ok(cfg);
        }
        let text = std::fs::read_to_string(&paths.config).map_err(|e| format!("read {}: {e}", paths.config.display()))?;
        let mut cfg: Config = toml::from_str(&text).map_err(|e| format!("invalid config {}: {e}", paths.config.display()))?;
        if cfg.web.token.is_empty() {
            cfg.web.token = util::random_token(24);
        }
        let mut changed = false;
        if cfg.helper.enabled && cfg.helper.token.is_empty() {
            cfg.helper.token = util::random_token(32);
            changed = true;
        }
        if cfg.seal_secrets()? || changed {
            cfg.save(paths)?;
        }
        cfg.validate()?;
        Ok(cfg)
    }

    /// Reads the config without changing it (for the desktop app, which must not race the engine).
    pub fn read(paths: &Paths) -> Result<Config, String> {
        let text = std::fs::read_to_string(&paths.config).map_err(|e| format!("read {}: {e}", paths.config.display()))?;
        toml::from_str(&text).map_err(|e| format!("invalid config {}: {e}", paths.config.display()))
    }

    pub fn save(&self, paths: &Paths) -> Result<(), String> {
        let body = toml::to_string_pretty(self).map_err(|e| format!("serialize config: {e}"))?;
        util::write_private(&paths.config, format!("{HEADER}{body}").as_bytes()).map_err(|e| format!("write config: {e}"))
    }

    fn secrets_mut(&mut self) -> Vec<&mut String> {
        let mut v = vec![
            &mut self.web.token,
            &mut self.source.folder.password,
            &mut self.alerts.email.password,
            &mut self.alerts.webhook.url,
            &mut self.helper.token,
        ];
        v.extend(self.helpers.iter_mut().map(|h| &mut h.token));
        for s in &mut self.servers {
            v.push(&mut s.password);
            v.push(&mut s.private_key);
        }
        v
    }

    fn seal_secrets(&mut self) -> Result<bool, String> {
        let mut changed = false;
        for s in self.secrets_mut() {
            if !s.is_empty() && !secret::is_sealed(s) {
                *s = secret::seal(s)?;
                changed = true;
            }
        }
        Ok(changed)
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.general.interval_minutes < 5 {
            return Err("general.interval_minutes must be at least 5".into());
        }
        if self.general.critical_days > self.general.warn_days {
            return Err("general.critical_days must not exceed general.warn_days".into());
        }
        if self.web.listen.parse::<std::net::SocketAddr>().is_err() {
            return Err(format!("web.listen '{}' is not an ip:port address", self.web.listen));
        }
        for s in &self.servers {
            if s.host.trim().is_empty() {
                return Err(format!("server '{}' has no host", s.label()));
            }
            if !s.sync_all_sites && s.sync_sites.is_empty() {
                return Err(format!("server '{}': choose at least one site to sync, or 'All sites'", s.label()));
            }
            s.validate_kind()?;
        }
        self.validate_access()?;
        let mut names = std::collections::HashSet::new();
        for s in &self.servers {
            if !names.insert(s.label().to_ascii_lowercase()) {
                return Err(format!("duplicate server name '{}'", s.label()));
            }
        }
        for c in &self.source.acme.certs {
            if c.domains.is_empty() {
                return Err(format!("ACME certificate '{}' has no domains", c.name));
            }
            if c.domains.iter().any(|d| d.starts_with("*.")) {
                return Err(format!("ACME certificate '{}': wildcard domains need DNS-01, which is not supported", c.name));
            }
        }
        Ok(())
    }

    fn validate_access(&self) -> Result<(), String> {
        for (what, on, listen) in [("Browser access", self.access.enabled, &self.access.listen), ("Helper", self.helper.enabled, &self.helper.listen)] {
            if on && listen.parse::<std::net::SocketAddr>().is_err() {
                return Err(format!("{what}: '{listen}' is not an ip:port address, e.g. 0.0.0.0:7443"));
            }
        }
        if self.access.enabled && self.access.https == Https::Files && (self.access.cert_path.trim().is_empty() || self.access.key_path.trim().is_empty()) {
            return Err("Browser access: enter the certificate and key files".into());
        }
        let mut names = std::collections::HashSet::new();
        for h in &self.helpers {
            if h.name.trim().is_empty() || !names.insert(h.name.to_ascii_lowercase()) {
                return Err("every Windows helper needs its own name".into());
            }
            if !h.url.trim().starts_with("https://") {
                return Err(format!("helper '{}': the address must start with https://", h.name));
            }
            if h.fingerprint.chars().filter(char::is_ascii_hexdigit).count() != 64 {
                return Err(format!("helper '{}': enter the certificate fingerprint shown on that machine", h.name));
            }
        }
        for s in self.servers.iter().filter(|s| !s.helper.trim().is_empty()) {
            if s.kind != ServerKind::Iis {
                return Err(format!("server '{}': only IIS servers use a Windows helper", s.label()));
            }
            if !self.helpers.iter().any(|h| h.name.eq_ignore_ascii_case(s.helper.trim())) {
                return Err(format!("server '{}' uses the Windows helper '{}', which does not exist", s.label(), s.helper));
            }
        }
        Ok(())
    }

    /// Copy for the UI with every secret replaced by a mask.
    pub fn masked(&self) -> Config {
        let mut c = self.clone();
        for s in c.secrets_mut() {
            *s = secret::masked(s);
        }
        c
    }

    /// Fills in masked secrets from the saved server. They stay with the address they were entered for, so a renamed
    /// server keeps them and nobody can have a saved password sent to another machine.
    pub fn restore_secrets(&self, s: &mut Server) -> Result<(), String> {
        let same: Vec<&Server> =
            self.servers.iter().filter(|o| o.kind == s.kind && o.host.trim().trim_end_matches('/').eq_ignore_ascii_case(s.host.trim().trim_end_matches('/'))).collect();
        let old = same
            .iter()
            .find(|o| o.label().eq_ignore_ascii_case(s.label()))
            .or_else(|| same.iter().find(|o| o.username.eq_ignore_ascii_case(&s.username)))
            .copied();
        let label = s.label().to_string();
        let key = s.kind == ServerKind::Ssh;
        for (what, used, value, saved) in [
            ("password", !key, &mut s.password, old.map(|o| &o.password)),
            ("private key", key, &mut s.private_key, old.map(|o| &o.private_key)),
        ] {
            if value == secret::MASK {
                *value = match saved {
                    Some(v) => v.clone(),
                    None if used => return Err(format!("server '{label}': its address or type changed, so enter the {what} again")),
                    None => String::new(),
                };
            }
        }
        Ok(())
    }

    pub fn restore_helper_token(&self, h: &mut Helper) -> Result<(), String> {
        if h.token == secret::MASK {
            let old = self.helpers.iter().find(|o| o.url.trim().eq_ignore_ascii_case(h.url.trim()));
            h.token = old.map(|o| o.token.clone()).ok_or(format!("helper '{}': its address changed, so enter the pairing token again", h.name))?;
        }
        Ok(())
    }

    /// Takes a config edited in the UI, keeping existing secrets wherever the mask came back.
    pub fn merge_from_ui(&self, mut incoming: Config) -> Result<Config, String> {
        incoming.web.token = secret::merge(&incoming.web.token, &self.web.token)?;
        incoming.source.folder.password = secret::merge(&incoming.source.folder.password, &self.source.folder.password)?;
        if incoming.alerts.email.password == secret::MASK && !incoming.alerts.email.smtp_host.trim().eq_ignore_ascii_case(self.alerts.email.smtp_host.trim()) {
            return Err("the SMTP host changed, so enter the email password again".into());
        }
        incoming.alerts.email.password = secret::merge(&incoming.alerts.email.password, &self.alerts.email.password)?;
        incoming.alerts.webhook.url = secret::merge(&incoming.alerts.webhook.url, &self.alerts.webhook.url)?;
        incoming.helper.token = secret::merge(&incoming.helper.token, &self.helper.token)?;
        for h in &mut incoming.helpers {
            self.restore_helper_token(h)?;
            h.token = secret::seal(&h.token)?;
        }
        for s in &mut incoming.servers {
            self.restore_secrets(s)?;
            s.password = secret::seal(&s.password)?;
            s.private_key = secret::seal(&s.private_key)?;
        }
        incoming.validate()?;
        Ok(incoming)
    }
}

#[cfg(not(windows))]
pub fn harden_dir(paths: &Paths, _account: Option<&str>) {
    use std::os::unix::fs::PermissionsExt;
    if let Err(e) = std::fs::set_permissions(&paths.dir, std::fs::Permissions::from_mode(0o700)) {
        util::log_warn(&format!("could not restrict {}: {e}", paths.dir.display()));
    }
}

/// Limits the data folder (config with sealed secrets, ACME keys, PFX files) to SYSTEM, Administrators and the service account.
#[cfg(windows)]
pub fn harden_dir(paths: &Paths, account: Option<&str>) {
    let dir = paths.dir.display().to_string();
    let mut args = vec![
        dir.clone(),
        "/inheritance:r".into(),
        "/grant:r".into(),
        "*S-1-5-18:(OI)(CI)F".into(),
        "/grant:r".into(),
        "*S-1-5-32-544:(OI)(CI)F".into(),
    ];
    if let Some(a) = account {
        args.push("/grant:r".into());
        args.push(format!("{a}:(OI)(CI)M"));
    }
    if let (Ok(domain), Ok(user)) = (std::env::var("USERDOMAIN"), std::env::var("USERNAME"))
        && !user.ends_with('$')
    {
        args.push("/grant:r".into());
        args.push(format!("{domain}\\{user}:(OI)(CI)F"));
    }
    match std::process::Command::new("icacls.exe").args(&args).output() {
        Ok(o) if o.status.success() => {}
        Ok(o) => util::log_warn(&format!("could not restrict {dir}: {}", String::from_utf8_lossy(&o.stdout).trim())),
        Err(e) => util::log_warn(&format!("could not run icacls: {e}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn site_selection() {
        let mut s = Server { host: "web01".into(), ..Default::default() };
        assert!(s.syncs_site("Shop"));
        s.sync_all_sites = false;
        s.sync_sites = vec!["Shop".into()];
        assert!(s.syncs_site("shop"));
        assert!(!s.syncs_site("Intranet"));

        let mut cfg = Config::default();
        cfg.servers.push(Server { sync_sites: vec![], ..s.clone() });
        assert!(cfg.validate().is_err());
        cfg.servers[0] = s;
        assert!(cfg.validate().is_ok());
    }

    #[test]
    fn npm_and_ssh_servers_are_validated() {
        let check = |s: Server| Config { servers: vec![s], ..Default::default() }.validate();
        let npm = Server { kind: ServerKind::Npm, host: "http://10.0.0.5:81".into(), username: "a@example.test".into(), ..Default::default() };
        assert!(check(npm.clone()).is_ok());
        assert!(check(Server { host: "10.0.0.5:81".into(), ..npm.clone() }).is_err());
        assert!(check(Server { username: String::new(), ..npm }).is_err());

        let d = Deployment { name: "web".into(), cert_path: "/etc/ssl/a.crt".into(), key_path: "/etc/ssl/a.key".into(), ..Default::default() };
        let ssh = Server { kind: ServerKind::Ssh, host: "web01".into(), username: "deploy".into(), private_key: "k".into(), deployments: vec![d.clone()], ..Default::default() };
        assert!(check(ssh.clone()).is_ok());
        assert!(check(Server { host: "-oProxyCommand=calc".into(), ..ssh.clone() }).is_err());
        assert!(check(Server { private_key: String::new(), ..ssh.clone() }).is_err());
        assert!(check(Server { deployments: vec![], ..ssh.clone() }).is_err());
        assert!(check(Server { deployments: vec![d.clone(), d.clone()], ..ssh.clone() }).is_err());
        assert!(check(Server { deployments: vec![Deployment { cert_path: "etc/a.crt".into(), ..d.clone() }], ..ssh.clone() }).is_err());
        assert!(check(Server { deployments: vec![Deployment { key_path: d.cert_path.clone(), ..d }], ..ssh }).is_err());
    }

    #[test]
    fn saved_secrets_stay_with_their_address() {
        let server = Server { host: "web01".into(), password: secret::seal("pw").unwrap(), private_key: secret::seal("key").unwrap(), ..Default::default() };
        let cfg = Config { servers: vec![server], ..Default::default() };
        let ui = cfg.masked();
        assert_eq!((ui.servers[0].password.as_str(), ui.servers[0].private_key.as_str()), (secret::MASK, secret::MASK));
        let kept = cfg.merge_from_ui(ui.clone()).unwrap();
        assert_eq!(secret::reveal(&kept.servers[0].private_key).unwrap(), "key");
        let mut npm = ui;
        npm.servers[0] = Server { kind: ServerKind::Npm, name: "web01".into(), host: "http://web01:81".into(), username: "a".into(), ..npm.servers[0].clone() };
        assert!(cfg.merge_from_ui(npm).unwrap_err().contains("enter the password again"));

        let edit = |f: fn(&mut Server)| {
            let mut c = cfg.masked();
            f(&mut c.servers[0]);
            cfg.merge_from_ui(c).map(|c| secret::reveal(&c.servers[0].password).unwrap())
        };
        assert_eq!(edit(|s| s.name = "Renamed".into()).unwrap(), "pw");
        assert!(edit(|s| s.host = "evil.example.test".into()).unwrap_err().contains("enter the password again"));
        assert_eq!(edit(|s| (s.host, s.password) = ("web02".into(), "new".into())).unwrap(), "new");

        let mut mail = cfg.clone();
        mail.alerts.email.password = secret::seal("mail").unwrap();
        mail.alerts.email.smtp_host = "smtp.example.test".into();
        let mut moved = mail.masked();
        assert!(mail.merge_from_ui(moved.clone()).is_ok());
        moved.alerts.email.smtp_host = "evil.example.test".into();
        assert!(mail.merge_from_ui(moved).is_err());
    }

    #[test]
    fn old_configs_default_to_all_sites() {
        let cfg: Config = toml::from_str("[[servers]]\nname = \"a\"\nhost = \"web01\"\n").unwrap();
        assert!(cfg.servers[0].sync_all_sites);
        assert_eq!(cfg.servers[0].kind, ServerKind::Iis);
    }
}
