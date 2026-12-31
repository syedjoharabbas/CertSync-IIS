use crate::config::Server;
use crate::secret;
use serde_json::{Value, json};
use std::io::Read;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

const RUNNER: &str = include_str!("ps/runner.ps1");
const PRELUDE: &str = include_str!("ps/prelude.ps1");
pub const INVENTORY: &str = include_str!("ps/inventory.ps1");
pub const DEPLOY: &str = include_str!("ps/deploy.ps1");
pub const EXPORT: &str = include_str!("ps/export.ps1");
pub const PROBE: &str = include_str!("ps/probe.ps1");
pub const LOOKUP: &str = include_str!("ps/lookup.ps1");
pub const NOTIFY: &str = include_str!("ps/notify.ps1");
pub const ROLLBACK: &str = include_str!("ps/rollback.ps1");

const MARKER: &str = "@@CERTSYNC@@";
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

static RUN_DIR: OnceLock<PathBuf> = OnceLock::new();
static SEQ: AtomicU64 = AtomicU64::new(0);

pub fn init(run_dir: &Path) -> Result<(), String> {
    std::fs::create_dir_all(run_dir).map_err(|e| format!("create {}: {e}", run_dir.display()))?;
    std::fs::write(run_dir.join("runner.ps1"), RUNNER).map_err(|e| format!("write runner: {e}"))?;
    let _ = RUN_DIR.set(run_dir.to_path_buf());
    Ok(())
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
}

pub fn is_local_host(host: &str) -> bool {
    let h = host.trim().to_ascii_lowercase();
    if matches!(h.as_str(), "" | "." | "localhost" | "127.0.0.1" | "::1") {
        return true;
    }
    let me = std::env::var("COMPUTERNAME").unwrap_or_default().to_ascii_lowercase();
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
        }
    }

    pub fn from_server(s: &Server) -> Self {
        Target {
            label: s.label().to_string(),
            host: s.host.clone(),
            local: is_local_host(&s.host),
            username: s.username.clone(),
            password: secret::reveal_or_empty(&s.password),
            use_ssl: s.use_ssl,
            port: s.port,
        }
    }
}

/// Runs one of the embedded scripts on the target (locally or via Invoke-Command) and returns its JSON result.
pub fn run(target: &Target, body: &str, args: Value, timeout: Duration) -> Result<Value, String> {
    let run_dir = RUN_DIR.get().ok_or("PowerShell runner not initialised")?;
    let script = format!("param($a)\n{PRELUDE}\n{body}");
    let req = json!({
        "local": target.local,
        "host": target.host,
        "username": target.username,
        "password": target.password,
        "use_ssl": target.use_ssl,
        "port": target.port,
        "script": script,
        "args": args,
    });
    let n = SEQ.fetch_add(1, Ordering::SeqCst);
    let req_path = run_dir.join(format!("req-{}-{n}.json", std::process::id()));
    std::fs::write(&req_path, serde_json::to_vec(&req).map_err(|e| e.to_string())?)
        .map_err(|e| format!("write request: {e}"))?;

    let result = execute(&run_dir.join("runner.ps1"), &req_path, timeout);
    let _ = std::fs::remove_file(&req_path);
    let out = result.map_err(|e| format!("{}: {e}", target.label))?;
    let v: Value = serde_json::from_str(&out).map_err(|e| format!("{}: unreadable script output ({e})", target.label))?;
    if v.get("ok").and_then(Value::as_bool) == Some(false) {
        let err = v.get("error").and_then(Value::as_str).unwrap_or("unknown error");
        return Err(format!("{}: {}", target.label, err.trim()));
    }
    Ok(v)
}

fn execute(runner: &Path, req_path: &Path, timeout: Duration) -> Result<String, String> {
    let mut child = Command::new("powershell.exe")
        .args(["-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File"])
        .arg(runner)
        .arg(req_path)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .creation_flags(CREATE_NO_WINDOW)
        .spawn()
        .map_err(|e| format!("cannot start powershell.exe: {e}"))?;

    let mut stdout = child.stdout.take().unwrap();
    let mut stderr = child.stderr.take().unwrap();
    let out_t = std::thread::spawn(move || {
        let mut s = Vec::new();
        let _ = stdout.read_to_end(&mut s);
        s
    });
    let err_t = std::thread::spawn(move || {
        let mut s = Vec::new();
        let _ = stderr.read_to_end(&mut s);
        s
    });

    let start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) if start.elapsed() > timeout => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("timed out after {}s", timeout.as_secs()));
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(50)),
            Err(e) => return Err(e.to_string()),
        }
    }
    let out = String::from_utf8_lossy(&out_t.join().unwrap_or_default()).into_owned();
    let err = String::from_utf8_lossy(&err_t.join().unwrap_or_default()).into_owned();
    match out.lines().rev().find_map(|l| l.trim_start_matches('\u{feff}').strip_prefix(MARKER)) {
        Some(json) if !json.trim().is_empty() => Ok(json.trim().to_string()),
        Some(_) => Err("script produced no result".into()),
        None => {
            let detail = if err.trim().is_empty() { out.trim() } else { err.trim() };
            Err(format!("PowerShell failed: {}", detail.chars().take(800).collect::<String>()))
        }
    }
}
