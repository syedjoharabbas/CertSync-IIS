use crate::config::{Config, Helper, Server};
#[cfg(windows)]
use crate::powershell::run as run_here;
use crate::{helper, secret, util};
use serde_json::Value;
#[cfg(not(windows))]
use std::path::Path;
use std::time::Duration;

#[derive(Clone, Copy)]
pub struct Script {
    pub name: &'static str,
    #[cfg_attr(not(windows), allow(dead_code))]
    pub(crate) body: &'static str,
}

pub const INVENTORY: Script = Script { name: "inventory", body: include_str!("ps/inventory.ps1") };
pub const DEPLOY: Script = Script { name: "deploy", body: include_str!("ps/deploy.ps1") };
pub const EXPORT: Script = Script { name: "export", body: include_str!("ps/export.ps1") };
pub const PROBE: Script = Script { name: "probe", body: include_str!("ps/probe.ps1") };
pub const LOOKUP: Script = Script { name: "lookup", body: include_str!("ps/lookup.ps1") };
pub const NOTIFY: Script = Script { name: "notify", body: include_str!("ps/notify.ps1") };
pub const ROLLBACK: Script = Script { name: "rollback", body: include_str!("ps/rollback.ps1") };

#[cfg(windows)]
pub use crate::powershell::init;

#[cfg(not(windows))]
pub fn init(run_dir: &Path) -> Result<(), String> {
    std::fs::create_dir_all(run_dir).map_err(|e| format!("create {}: {e}", run_dir.display()))
}

#[derive(Clone, Debug)]
pub struct Target {
    pub label: String,
    pub host: String,
    pub local: bool,
    pub username: String,
    pub password: String,
    pub use_ssl: bool,
    pub port: u16,
    /// The Windows machine that runs the scripts for this target instead of this one.
    pub helper: Option<Helper>,
}

pub fn is_local_host(host: &str) -> bool {
    let h = host.trim().to_ascii_lowercase();
    if matches!(h.as_str(), "" | "." | "localhost" | "127.0.0.1" | "::1") {
        return true;
    }
    let me = util::computer_name().to_ascii_lowercase();
    !me.is_empty() && (h == me || h.strip_prefix(me.as_str()).is_some_and(|rest| rest.starts_with('.')))
}

impl Target {
    pub fn local() -> Self {
        Target {
            label: "localhost".into(),
            host: "localhost".into(),
            local: true,
            username: String::new(),
            password: String::new(),
            use_ssl: false,
            port: 0,
            helper: None,
        }
    }

    pub fn from_server(s: &Server, cfg: &Config) -> Self {
        let helper = (!s.helper.trim().is_empty()).then(|| {
            cfg.helpers.iter().find(|h| h.name.eq_ignore_ascii_case(s.helper.trim())).cloned().unwrap_or_else(|| Helper { name: s.helper.clone(), ..Default::default() })
        });
        Target {
            label: s.label().to_string(),
            host: s.host.clone(),
            local: helper.is_none() && is_local_host(&s.host),
            username: s.username.clone(),
            password: secret::reveal_or_empty(&s.password),
            use_ssl: s.use_ssl,
            port: s.port,
            helper,
        }
    }
}

/// Runs one of the embedded scripts on the target (locally or via Invoke-Command) and returns its JSON result.
pub fn run(target: &Target, script: Script, args: Value, timeout: Duration) -> Result<Value, String> {
    if let Some(h) = &target.helper {
        return helper::call(h, target, script.name, args, timeout).map_err(|e| format!("{}: {e}", target.label));
    }
    run_here(target, script, args, timeout)
}

#[cfg(not(windows))]
fn run_here(target: &Target, script: Script, args: Value, timeout: Duration) -> Result<Value, String> {
    let r = match script.name {
        "probe" => Ok(crate::net::probe(&args)),
        "lookup" => Ok(crate::net::lookup(&args)),
        "notify" => crate::net::notify(&args, timeout),
        _ => Err("IIS needs a Windows machine: add a Windows helper in Settings and choose it for this server".into()),
    };
    r.map_err(|e| format!("{}: {e}", target.label))
}
