use crate::config::{Deployment, Paths, Server};
use crate::history::ChangeSet;
use crate::iis::{Binding, CertInfo, DeployOptions, DeployResult, Inventory, PlannedChange, RollbackResult, SourceCert, UpdatedBinding, VerifyResult};
use crate::pfx::{self, PemParts};
use crate::{secret, targets, util};
use base64::Engine;
use std::io::{Read, Write};
#[cfg(any(windows, test))]
use std::path::Path;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

const HEREDOC: &str = "CERTSYNC_EOF_5e2b";
static SEQ: AtomicU64 = AtomicU64::new(0);

pub fn sh_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

#[cfg(windows)]
fn hidden(cmd: &mut Command) -> &mut Command {
    std::os::windows::process::CommandExt::creation_flags(cmd, 0x0800_0000)
}

#[cfg(not(windows))]
fn hidden(cmd: &mut Command) -> &mut Command {
    cmd
}

#[cfg(not(windows))]
pub fn ssh_exe() -> Option<PathBuf> {
    ["/usr/bin/ssh", "/usr/local/bin/ssh"].iter().map(PathBuf::from).find(|p| p.exists())
}

#[cfg(windows)]
pub fn ssh_exe() -> Option<PathBuf> {
    let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
    let p = Path::new(&root).join(r"System32\OpenSSH\ssh.exe");
    p.exists().then_some(p)
}

struct KeyFile(PathBuf);

impl Drop for KeyFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// A way to run a POSIX shell script on the target: ssh.exe in production, a local sh in tests.
pub struct Shell {
    label: String,
    program: PathBuf,
    args: Vec<String>,
    _key: Option<KeyFile>,
}

impl Shell {
    pub fn connect(server: &Server, paths: &Paths) -> Result<Shell, String> {
        let label = server.label().to_string();
        let exe = ssh_exe().ok_or(if cfg!(windows) { "ssh.exe was not found; install the Windows optional feature \"OpenSSH Client\"" } else { "ssh was not found; install the OpenSSH client" })?;
        let key = secret::reveal(&server.private_key).map_err(|e| format!("{label}: cannot read the saved SSH key: {e}"))?;
        if !key.contains("PRIVATE KEY") {
            return Err(format!("{label}: no SSH private key is saved for this server"));
        }
        let key = write_key(paths, &key).map_err(|e| format!("{label}: {e}"))?;
        let ssh_dir = paths.dir.join("ssh");
        std::fs::create_dir_all(&ssh_dir).map_err(|e| format!("create {}: {e}", ssh_dir.display()))?;
        let known_hosts = ssh_dir.join("known_hosts").display().to_string().replace('\\', "/");
        let port = if server.port == 0 { 22 } else { server.port };
        let mut args: Vec<String> = [
            "-T",
            "-o",
            "BatchMode=yes",
            "-o",
            "StrictHostKeyChecking=accept-new",
            "-o",
            &format!("UserKnownHostsFile=\"{known_hosts}\""),
            "-o",
            "GlobalKnownHostsFile=none",
            "-o",
            "ConnectTimeout=15",
            "-o",
            "ServerAliveInterval=15",
            "-o",
            "IdentitiesOnly=yes",
            "-o",
            "LogLevel=ERROR",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        args.extend(["-i".into(), key.0.display().to_string(), "-p".into(), port.to_string(), "-l".into(), server.username.trim().to_string()]);
        args.push(server.host.trim().to_string());
        args.push(if server.sudo { "sudo -n sh -s".into() } else { "sh -s".into() });
        Ok(Shell { label, program: exe, args, _key: Some(key) })
    }

    #[cfg(test)]
    pub fn local(sh: &Path) -> Shell {
        Shell { label: "test".into(), program: sh.to_path_buf(), args: vec!["-s".into()], _key: None }
    }

    /// Runs the script; output with an @@ERROR line is returned as Ok so the caller can report it.
    pub fn run(&self, script: &str, timeout: Duration) -> Result<String, String> {
        let mut child = hidden(&mut Command::new(&self.program))
            .args(&self.args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("{}: cannot start {}: {e}", self.label, self.program.display()))?;
        let mut stdin = child.stdin.take().unwrap();
        let input = script.replace("\r\n", "\n").into_bytes();
        let in_t = std::thread::spawn(move || {
            let _ = stdin.write_all(&input);
        });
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
        let status = loop {
            match child.try_wait() {
                Ok(Some(s)) => break s,
                Ok(None) if start.elapsed() > timeout => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!("{}: SSH command timed out after {}s", self.label, timeout.as_secs()));
                }
                Ok(None) => std::thread::sleep(Duration::from_millis(50)),
                Err(e) => return Err(format!("{}: {e}", self.label)),
            }
        };
        let _ = in_t.join();
        let out = String::from_utf8_lossy(&out_t.join().unwrap_or_default()).replace("\r\n", "\n");
        let err = String::from_utf8_lossy(&err_t.join().unwrap_or_default()).trim().to_string();
        if status.success() || out.lines().any(|l| l.starts_with("@@ERROR")) {
            return Ok(out);
        }
        let detail = if err.is_empty() { out.trim().to_string() } else { err };
        let hint = if detail.contains("Permission denied (publickey") {
            " (the server did not accept the key; check the user name and authorized_keys, and that the key has no passphrase)"
        } else if detail.contains("REMOTE HOST IDENTIFICATION HAS CHANGED") {
            " (the host key changed; if that is expected, remove its line from ssh/known_hosts in the data folder)"
        } else if detail.contains("sudo") && detail.contains("password") {
            " (sudo needs a password; allow this user passwordless sudo or turn sudo off)"
        } else {
            ""
        };
        Err(format!("{}: {}{hint}", self.label, detail.chars().take(600).collect::<String>()))
    }
}

/// OpenSSH refuses keys other accounts can read, so the temporary copy is limited to SYSTEM, Administrators and this account.
fn write_key(paths: &Paths, key: &str) -> Result<KeyFile, String> {
    let dir = paths.run();
    std::fs::create_dir_all(&dir).map_err(|e| format!("create {}: {e}", dir.display()))?;
    let path = dir.join(format!("ssh-{}-{}.key", std::process::id(), SEQ.fetch_add(1, Ordering::SeqCst)));
    let mut text = key.replace("\r\n", "\n").trim().to_string();
    text.push('\n');
    util::write_private(&path, text.as_bytes()).map_err(|e| format!("write {}: {e}", path.display()))?;
    let file = KeyFile(path);
    #[cfg(windows)]
    lock_key(&file.0)?;
    Ok(file)
}

#[cfg(windows)]
fn lock_key(path: &Path) -> Result<(), String> {
    let grant = |args: &[&str]| hidden(&mut Command::new("icacls.exe")).arg(path).args(args).output().is_ok_and(|o| o.status.success());
    if !grant(&["/inheritance:r", "/grant:r", "*S-1-5-18:F", "*S-1-5-32-544:F"]) {
        return Err("cannot restrict access to the temporary SSH key file".into());
    }
    if let (Ok(domain), Ok(user)) = (std::env::var("USERDOMAIN"), std::env::var("USERNAME"))
        && !user.ends_with('$')
    {
        grant(&["/grant", &format!("{domain}\\{user}:F")]);
    }
    Ok(())
}

pub fn inventory(server: &Server, paths: &Paths, timeout: Duration) -> Result<Inventory, String> {
    let shell = Shell::connect(server, paths)?;
    read_inventory(&shell, &server.deployments, timeout)
}

fn read_inventory(shell: &Shell, deployments: &[Deployment], timeout: Duration) -> Result<Inventory, String> {
    let out = shell.run(&inventory_script(deployments), timeout)?;
    parse_inventory(&out, deployments).map_err(|e| format!("{}: {e}", shell.label))
}

pub fn inventory_script(deployments: &[Deployment]) -> String {
    let mut s = String::from("echo \"@@HOST $(uname -n 2>/dev/null || hostname)\"\n");
    for (i, d) in deployments.iter().enumerate() {
        let p = sh_quote(d.cert_path.trim());
        s.push_str(&format!(
            "if [ -r {p} ]; then echo '@@BEGIN {i}'; sed -n '/-----BEGIN CERTIFICATE-----/,/-----END CERTIFICATE-----/p' {p}; echo '@@END {i}'; \
             elif [ -e {p} ]; then echo '@@UNREADABLE {i}'; else echo '@@MISSING {i}'; fi\n"
        ));
    }
    s.push_str("echo '@@OK'\n");
    s
}

pub fn parse_inventory(out: &str, deployments: &[Deployment]) -> Result<Inventory, String> {
    if let Some(e) = error_of(out) {
        return Err(e);
    }
    if !out.lines().any(|l| l == "@@OK") {
        return Err(format!("unexpected reply: {}", out.trim().chars().take(300).collect::<String>()));
    }
    let mut inv = Inventory { iis: true, ..Default::default() };
    let mut pem: Vec<String> = vec![String::new(); deployments.len()];
    let mut state: Vec<&str> = vec!["missing"; deployments.len()];
    let mut current: Option<usize> = None;
    for line in out.lines() {
        if let Some(h) = line.strip_prefix("@@HOST ") {
            inv.computer = h.trim().to_string();
        } else if let Some(i) = line.strip_prefix("@@BEGIN ").and_then(|i| i.trim().parse::<usize>().ok()) {
            current = (i < deployments.len()).then_some(i);
            if let Some(i) = current {
                state[i] = "read";
            }
        } else if line.starts_with("@@END ") {
            current = None;
        } else if let Some(i) = line.strip_prefix("@@UNREADABLE ").and_then(|i| i.trim().parse::<usize>().ok()) {
            if i < deployments.len() {
                state[i] = "unreadable";
            }
        } else if let Some(i) = current {
            pem[i].push_str(line);
            pem[i].push('\n');
        }
    }
    for (i, d) in deployments.iter().enumerate() {
        if state[i] == "unreadable" {
            return Err(format!("cannot read {} (permission denied; turn on sudo or let this user read it)", d.cert_path));
        }
        let mut thumbprint = String::new();
        if let Some(der) = pfx::pem_to_der_chain(&pem[i]).into_iter().next() {
            let mut info: CertInfo = pfx::cert_info(&der).map_err(|e| format!("{}: {e}", d.cert_path))?;
            info.has_private_key = true;
            info.store = "ssh".into();
            info.friendly_name = d.name.clone();
            thumbprint = info.thumbprint.clone();
            if inv.cert(&thumbprint).is_none() {
                inv.certs.push(info);
            }
        }
        inv.bindings.push(Binding {
            site: d.name.clone(),
            binding: d.cert_path.trim().to_string(),
            thumbprint,
            store: "ssh".into(),
            ..Default::default()
        });
    }
    Ok(inv)
}

fn error_of(out: &str) -> Option<String> {
    let mut lines = out.lines().skip_while(|l| !l.starts_with("@@ERROR"));
    let first = lines.next()?.trim_start_matches("@@ERROR").trim().to_string();
    let rest: Vec<&str> = lines.filter(|l| !l.starts_with("@@")).map(str::trim).filter(|l| !l.is_empty()).collect();
    let msg = if rest.is_empty() { first } else { format!("{first} {}", rest.join(" ")) };
    Some(msg.chars().take(800).collect())
}

/// The files one deployment needs, in write order.
pub fn files_for(d: &Deployment, parts: &PemParts) -> Vec<(String, String)> {
    let mut cert = if d.chain_path.trim().is_empty() { parts.full_chain() } else { parts.leaf.clone() };
    if d.key_path.trim().is_empty() {
        cert.push_str(&parts.key);
    }
    let mut files = vec![(d.cert_path.trim().to_string(), cert)];
    if !d.key_path.trim().is_empty() {
        files.push((d.key_path.trim().to_string(), parts.key.clone()));
    }
    if !d.chain_path.trim().is_empty() {
        files.push((d.chain_path.trim().to_string(), parts.chain.clone()));
    }
    files
}

fn reloads<'a>(deps: &[&'a Deployment]) -> Vec<&'a str> {
    let mut out: Vec<&str> = Vec::new();
    for d in deps {
        let r = d.reload.trim();
        if !r.is_empty() && !out.contains(&r) {
            out.push(r);
        }
    }
    out
}

/// As a function, nothing runs until the whole script has arrived, and a dropped connection doesn't stop it half way.
fn atomic(body: &str) -> String {
    format!("cs_main() {{\ntrap '' HUP PIPE\n{body}}}\ncs_main\n")
}

fn backup_of(path: &str, ts: i64) -> String {
    sh_quote(&format!("{path}.certsync-{ts}"))
}

/// Backs up, writes every file in place (keeping owner, mode and inode for Docker file mounts), then reloads; any failure restores the old files.
pub fn deploy_script(deps: &[&Deployment], parts: &PemParts, ts: i64, keep: u32) -> Result<String, String> {
    let mut files: Vec<(String, String)> = Vec::new();
    for d in deps {
        for (path, content) in files_for(d, parts) {
            match files.iter().find(|(p, _)| *p == path) {
                Some((_, c)) if *c != content => return Err(format!("{path} is used for different parts by two certificate locations")),
                Some(_) => {}
                None => files.push((path, content)),
            }
        }
    }
    let reloads = reloads(deps);
    let mut s = String::from("umask 077\ncs_bad=0\n");
    for i in 0..files.len() {
        s.push_str(&format!("cs_had_{i}=2\n"));
    }
    s.push_str("cs_restore() {\n");
    for (i, (path, _)) in files.iter().enumerate() {
        let p = sh_quote(path);
        s.push_str(&format!(
            "  if [ \"$cs_had_{i}\" = 1 ]; then cat -- {b} > {p} || cs_bad=1; elif [ \"$cs_had_{i}\" = 0 ]; then rm -f -- {p}; fi\n",
            b = backup_of(path, ts)
        ));
    }
    s.push_str("  [ \"$cs_bad\" = 0 ] || echo '@@NOTRESTORED'\n}\n");
    s.push_str("cs_fail() { printf '@@ERROR %s\\n' \"$1\"; cs_restore; exit 1; }\n");
    for (i, (path, _)) in files.iter().enumerate() {
        s.push_str(&format!(
            "cs_p={p}\nif [ -e \"$cs_p\" ]; then cp -p -- \"$cs_p\" {b} || cs_fail \"cannot back up $cs_p\"; cs_had_{i}=1; \
             else mkdir -p -- \"$(dirname -- \"$cs_p\")\" || cs_fail \"cannot create the folder for $cs_p\"; cs_had_{i}=0; fi\n",
            p = sh_quote(path),
            b = backup_of(path, ts)
        ));
    }
    for (path, content) in &files {
        let b64 = base64::engine::general_purpose::STANDARD.encode(content.as_bytes());
        s.push_str(&format!("cs_p={}\nbase64 -d > \"$cs_p.certsync-tmp\" <<'{HEREDOC}' || cs_fail \"cannot write $cs_p\"\n", sh_quote(path)));
        for chunk in b64.as_bytes().chunks(76) {
            s.push_str(std::str::from_utf8(chunk).unwrap_or_default());
            s.push('\n');
        }
        s.push_str(&format!(
            "{HEREDOC}\ncat -- \"$cs_p.certsync-tmp\" > \"$cs_p\" || {{ rm -f -- \"$cs_p.certsync-tmp\"; cs_fail \"cannot write $cs_p\"; }}\nrm -f -- \"$cs_p.certsync-tmp\"\n"
        ));
    }
    for r in &reloads {
        let q = sh_quote(r);
        s.push_str(&format!(
            "if ! cs_out=$(sh -c {q} 2>&1 </dev/null); then printf '@@ERROR reload failed: %s\\n%s\\n' {q} \"$cs_out\"; cs_restore;\n"
        ));
        for again in &reloads {
            s.push_str(&format!("  sh -c {} >/dev/null 2>&1 </dev/null\n", sh_quote(again)));
        }
        s.push_str("  exit 1\nfi\n");
    }
    for (path, _) in &files {
        s.push_str(&format!(
            "ls -1d -- {}.certsync-[0-9]* 2>/dev/null | sort -r | tail -n +{} | while IFS= read -r cs_b; do rm -f -- \"$cs_b\"; done\n",
            sh_quote(path),
            keep.max(1) + 1
        ));
    }
    s.push_str("echo '@@OK'\n");
    Ok(atomic(&s))
}

/// Puts back the files saved by the deploy at `ts` and reloads; the certificate files' backups must exist.
pub fn restore_script(deps: &[&Deployment], ts: i64) -> String {
    let mut s = String::new();
    let mut paths: Vec<(String, bool)> = Vec::new();
    for d in deps {
        for (p, required) in [(&d.cert_path, true), (&d.key_path, false), (&d.chain_path, false)] {
            let p = p.trim().to_string();
            if !p.is_empty() && !paths.iter().any(|(x, _)| *x == p) {
                paths.push((p, required));
            }
        }
    }
    for (p, required) in &paths {
        if *required {
            s.push_str(&format!(
                "[ -e {b} ] || {{ printf '@@ERROR %s\\n' {msg}; exit 1; }}\n",
                b = backup_of(p, ts),
                msg = sh_quote(&format!("the backup of {p} from this change no longer exists"))
            ));
        }
    }
    for (p, _) in &paths {
        let q = sh_quote(p);
        s.push_str(&format!(
            "if [ -e {b} ]; then cat -- {b} > {q} || {{ printf '@@ERROR %s\\n' {msg}; exit 1; }}; fi\n",
            b = backup_of(p, ts),
            msg = sh_quote(&format!("cannot restore {p}"))
        ));
    }
    for r in reloads(deps) {
        let q = sh_quote(r);
        s.push_str(&format!(
            "if ! cs_out=$(sh -c {q} 2>&1 </dev/null); then printf '@@ERROR files restored, but reload failed: %s\\n%s\\n' {q} \"$cs_out\"; exit 1; fi\n"
        ));
    }
    s.push_str("echo '@@OK'\n");
    atomic(&s)
}

fn deployments_for<'a>(server: &'a Server, sites: impl Iterator<Item = &'a str>) -> Result<Vec<&'a Deployment>, String> {
    let mut out: Vec<&Deployment> = Vec::new();
    for site in sites {
        let d = server
            .deployments
            .iter()
            .find(|d| d.name.eq_ignore_ascii_case(site))
            .ok_or(format!("certificate location '{site}' is no longer configured on {}", server.label()))?;
        if !out.iter().any(|x| std::ptr::eq(*x, d)) {
            out.push(d);
        }
    }
    Ok(out)
}

pub fn deploy(server: &Server, paths: &Paths, cert: &SourceCert, changes: &[PlannedChange], opt: &DeployOptions) -> Result<DeployResult, String> {
    let shell = Shell::connect(server, paths)?;
    deploy_with(&shell, server, cert, changes, opt, util::now())
}

fn deploy_with(shell: &Shell, server: &Server, cert: &SourceCert, changes: &[PlannedChange], opt: &DeployOptions, ts: i64) -> Result<DeployResult, String> {
    if cert.pfx.is_empty() {
        return Err(format!("{}: {} is only installed on another server, so it can't be copied here", shell.label, cert.info.thumbprint));
    }
    let parts = pfx::pem_parts(&cert.pfx, &cert.password)?;
    let deps = deployments_for(server, changes.iter().map(|c| c.site.as_str()))?;
    let out = shell.run(&deploy_script(&deps, &parts, ts, opt.backups)?, opt.timeout)?;
    if let Some(e) = error_of(&out) {
        let undone = if out.lines().any(|l| l == "@@NOTRESTORED") {
            format!("the previous files could NOT all be put back; restore them from the .certsync-{ts} copies")
        } else {
            "the previous files were put back".into()
        };
        return Err(format!("{}: {e} ({undone})", shell.label));
    }
    if !out.lines().any(|l| l == "@@OK") {
        return Err(format!("{}: unexpected reply: {}", shell.label, out.trim().chars().take(300).collect::<String>()));
    }
    let mut r = DeployResult {
        imported: true,
        updated: changes.iter().map(|c| UpdatedBinding { site: c.site.clone(), binding: c.binding.clone(), old: c.old_thumbprint.clone() }).collect(),
        iis_backup: format!("ssh:{ts}"),
        ..Default::default()
    };
    if opt.verify {
        let (verify, failed) = verify_checks(&deps, &cert.info.thumbprint, opt.timeout);
        r.verify = verify;
        if !failed.is_empty() {
            r.verify_error = failed.join("; ");
            if opt.auto_rollback {
                match shell.run(&restore_script(&deps, ts), opt.timeout).map(|o| error_of(&o)) {
                    Ok(None) => r.rolled_back = true,
                    Ok(Some(e)) | Err(e) => r.warnings.push(format!("automatic rollback failed: {e}")),
                }
            }
        }
    }
    Ok(r)
}

/// host, host:port or [v6]:port; the port defaults to 443.
pub fn parse_check(check: &str) -> Option<(String, u16)> {
    let c = check.trim();
    if c.is_empty() {
        return None;
    }
    if let Some(rest) = c.strip_prefix('[') {
        let (h, tail) = rest.split_once(']')?;
        let port = tail.strip_prefix(':').map(|p| p.parse().ok()).unwrap_or(Some(443))?;
        return Some((h.to_string(), port));
    }
    match c.rsplit_once(':') {
        Some((h, p)) if !h.contains(':') => Some((h.to_string(), p.parse().ok()?)),
        _ => Some((c.to_string(), 443)),
    }
}

/// Probes each deployment's check address until it serves `thumbprint`, allowing time for containers to restart.
fn verify_checks(deps: &[&Deployment], thumbprint: &str, timeout: Duration) -> (Vec<VerifyResult>, Vec<String>) {
    let checks: Vec<(&Deployment, String, u16)> = deps.iter().filter_map(|d| parse_check(&d.check).map(|(h, p)| (*d, h, p))).collect();
    let mut results: Vec<VerifyResult> = Vec::new();
    for attempt in 0..6 {
        if attempt > 0 {
            std::thread::sleep(Duration::from_secs(5));
        }
        let pending: Vec<&(&Deployment, String, u16)> =
            checks.iter().filter(|(d, _, _)| !results.iter().any(|r| r.ok && r.site == d.name)).collect();
        if pending.is_empty() {
            break;
        }
        let probes: Vec<(String, u16, String)> = pending.iter().map(|(_, h, p)| (h.clone(), *p, String::new())).collect();
        for ((d, h, p), res) in pending.iter().zip(targets::probe(&probes, timeout)) {
            results.retain(|r| r.site != d.name);
            let binding = format!("{h}:{p}");
            results.push(match res {
                Ok(c) => VerifyResult {
                    site: d.name.clone(),
                    binding,
                    ok: c.thumbprint.eq_ignore_ascii_case(thumbprint),
                    served: c.thumbprint,
                    error: String::new(),
                },
                Err(e) => VerifyResult { site: d.name.clone(), binding, ok: false, served: String::new(), error: e },
            });
        }
    }
    let failed = results
        .iter()
        .filter(|r| !r.ok)
        .map(|r| if r.error.is_empty() { format!("{} serves {}", r.binding, r.served) } else { format!("{}: {}", r.binding, r.error) })
        .collect();
    (results, failed)
}

pub fn rollback(server: &Server, paths: &Paths, set: &ChangeSet, opt: &DeployOptions) -> Result<RollbackResult, String> {
    let shell = Shell::connect(server, paths)?;
    rollback_with(&shell, server, set, opt)
}

fn rollback_with(shell: &Shell, server: &Server, set: &ChangeSet, opt: &DeployOptions) -> Result<RollbackResult, String> {
    let ts: i64 = set
        .iis_backup
        .strip_prefix("ssh:")
        .and_then(|t| t.parse().ok())
        .ok_or("this change has no file backups to restore")?;
    let deps = deployments_for(server, set.bindings.iter().map(|b| b.site.as_str()))?;
    let out = shell.run(&restore_script(&deps, ts), opt.timeout)?;
    if let Some(e) = error_of(&out) {
        return Err(format!("{}: {e}", shell.label));
    }
    let mut r = RollbackResult { iis_backup: set.iis_backup.clone(), ..Default::default() };
    if opt.verify {
        let wanted: Vec<&str> = set.bindings.iter().map(|b| b.old_thumbprint.as_str()).collect();
        let (verify, failed) = verify_checks(&deps, wanted.first().copied().unwrap_or_default(), opt.timeout);
        r.verify = verify;
        r.verify_error = failed.join("; ");
    }
    Ok(r)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn git_sh() -> Option<PathBuf> {
        [r"C:\Program Files\Git\usr\bin\sh.exe", r"C:\Program Files\Git\bin\sh.exe", "/bin/sh"].iter().map(PathBuf::from).find(|p| p.exists())
    }

    fn unix(p: &Path) -> String {
        let s = p.display().to_string().replace('\\', "/");
        match s.split_once(":/") {
            Some((drive, rest)) => format!("/{}/{rest}", drive.to_ascii_lowercase()),
            None => s,
        }
    }

    fn pfx_for(name: &str, days: i64) -> (Vec<u8>, String) {
        let ca_key = rcgen::KeyPair::generate().unwrap();
        let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        ca_params.distinguished_name.push(rcgen::DnType::CommonName, "Test Intermediate");
        let ca = ca_params.self_signed(&ca_key).unwrap();
        let issuer = rcgen::Issuer::new(ca_params, ca_key);
        let key = rcgen::KeyPair::generate().unwrap();
        let mut p = rcgen::CertificateParams::new(vec![name.to_string()]).unwrap();
        p.not_after = rcgen::date_time_ymd(2030, 1, 1) + std::time::Duration::from_secs(days as u64 * 86_400);
        let leaf = p.signed_by(&key, &issuer).unwrap();
        let pfx = pfx::build(&key.serialize_der(), &[leaf.der().to_vec(), ca.der().to_vec()], "pw").unwrap();
        (pfx, pfx::thumbprint(leaf.der()))
    }

    fn opts(verify: bool) -> DeployOptions<'static> {
        DeployOptions {
            store: "",
            exportable: false,
            remove_old: false,
            verify,
            auto_rollback: true,
            backups: 2,
            hook: "",
            timeout: Duration::from_secs(60),
        }
    }

    #[test]
    fn quoting_survives_single_quotes() {
        assert_eq!(sh_quote("/a b/it's"), "'/a b/it'\\''s'");
    }

    #[test]
    fn check_addresses() {
        assert_eq!(parse_check("app.example.test"), Some(("app.example.test".into(), 443)));
        assert_eq!(parse_check("app.example.test:8443"), Some(("app.example.test".into(), 8443)));
        assert_eq!(parse_check("[::1]:9443"), Some(("::1".into(), 9443)));
        assert_eq!(parse_check(" "), None);
        assert_eq!(parse_check("host:notaport"), None);
    }

    #[test]
    fn files_follow_layout() {
        let parts = PemParts { key: "K\n".into(), leaf: "L\n".into(), chain: "C\n".into() };
        let d = |k: &str, c: &str| Deployment { name: "x".into(), cert_path: "/c".into(), key_path: k.into(), chain_path: c.into(), ..Default::default() };
        assert_eq!(files_for(&d("/k", ""), &parts), vec![("/c".into(), "L\nC\n".into()), ("/k".into(), "K\n".into())]);
        assert_eq!(files_for(&d("", ""), &parts), vec![("/c".into(), "L\nC\nK\n".into())]);
        assert_eq!(
            files_for(&d("/k", "/ch"), &parts),
            vec![("/c".into(), "L\n".into()), ("/k".into(), "K\n".into()), ("/ch".into(), "C\n".into())]
        );
    }

    #[test]
    fn parses_inventory_reply() {
        let (pfx, thumb) = pfx_for("app.example.test", 0);
        let leaf = pfx::pem_parts(&pfx, "pw").unwrap().leaf;
        let deps = vec![
            Deployment { name: "app".into(), cert_path: "/etc/ssl/app.pem".into(), ..Default::default() },
            Deployment { name: "gone".into(), cert_path: "/etc/ssl/gone.pem".into(), ..Default::default() },
        ];
        let out = format!("@@HOST web01\n@@BEGIN 0\n{leaf}@@END 0\n@@MISSING 1\n@@OK\n");
        let inv = parse_inventory(&out, &deps).unwrap();
        assert_eq!(inv.computer, "web01");
        assert_eq!(inv.bindings.len(), 2);
        assert_eq!(inv.bindings[0].thumbprint, thumb);
        assert_eq!(inv.bindings[1].thumbprint, "");
        assert_eq!(inv.certs.len(), 1);
        assert!(parse_inventory("@@HOST x\n@@UNREADABLE 0\n@@OK\n", &deps[..1]).unwrap_err().contains("permission"));
        assert!(parse_inventory("@@ERROR boom\ndetail\n", &deps).unwrap_err().contains("boom detail"));
    }

    fn setup(root: &Path, reload: &str) -> (Server, Deployment, Vec<u8>, String) {
        let ssl = root.join("ssl dir");
        std::fs::create_dir_all(&ssl).unwrap();
        let (old_pfx, _) = pfx_for("app.example.test", 0);
        let old = pfx::pem_parts(&old_pfx, "pw").unwrap();
        std::fs::write(ssl.join("app's.crt"), old.full_chain()).unwrap();
        std::fs::write(ssl.join("app.key"), &old.key).unwrap();
        let d = Deployment {
            name: "app".into(),
            cert_path: format!("{}/app's.crt", unix(&ssl)),
            key_path: format!("{}/app.key", unix(&ssl)),
            chain_path: String::new(),
            reload: reload.into(),
            check: String::new(),
        };
        let server = Server { name: "web01".into(), deployments: vec![d.clone()], ..Default::default() };
        let (new_pfx, new_thumb) = pfx_for("app.example.test", 200);
        (server, d, new_pfx, new_thumb)
    }

    fn scratch(name: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("certsync-ssh-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn deploy_then_rollback_with_local_shell() {
        let Some(sh) = git_sh() else { return };
        let root = scratch("deploy");
        let log = format!("{}/reload.log", unix(&root));
        let (server, d, new_pfx, new_thumb) = setup(&root, &format!("echo reloaded >> '{log}'"));
        let shell = Shell::local(&sh);
        let before = read_inventory(&shell, &server.deployments, Duration::from_secs(60)).unwrap();
        let old_thumb = before.bindings[0].thumbprint.clone();
        assert!(!old_thumb.is_empty());

        let src = SourceCert { origin: "inbox".into(), info: pfx::inspect(&new_pfx, "pw").unwrap(), pfx: new_pfx.clone(), password: "pw".into() };
        let change = PlannedChange { site: "app".into(), binding: d.cert_path.clone(), old_thumbprint: old_thumb.clone(), old_not_after: 0 };
        let r = deploy_with(&shell, &server, &src, std::slice::from_ref(&change), &opts(false), 1_900_000_001).unwrap();
        assert_eq!(r.iis_backup, "ssh:1900000001");
        assert_eq!(r.updated[0].old, old_thumb);
        let after = read_inventory(&shell, &server.deployments, Duration::from_secs(60)).unwrap();
        assert_eq!(after.bindings[0].thumbprint, new_thumb);
        let key_on_disk = std::fs::read_to_string(root.join("ssl dir").join("app.key")).unwrap();
        assert_eq!(key_on_disk, pfx::pem_parts(&new_pfx, "pw").unwrap().key);
        assert_eq!(std::fs::read_to_string(root.join("reload.log")).unwrap().trim(), "reloaded");
        assert!(root.join("ssl dir").join("app's.crt.certsync-1900000001").exists());

        let set = ChangeSet {
            server: "web01".into(),
            new_thumbprint: new_thumb.clone(),
            bindings: vec![crate::history::BindingChange { site: "app".into(), binding: d.cert_path.clone(), old_thumbprint: old_thumb.clone() }],
            iis_backup: r.iis_backup.clone(),
            status: "applied".into(),
            ..Default::default()
        };
        rollback_with(&shell, &server, &set, &opts(false)).unwrap();
        let restored = read_inventory(&shell, &server.deployments, Duration::from_secs(60)).unwrap();
        assert_eq!(restored.bindings[0].thumbprint, old_thumb);
        assert_eq!(std::fs::read_to_string(root.join("reload.log")).unwrap().lines().count(), 2);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn failed_reload_puts_old_files_back() {
        let Some(sh) = git_sh() else { return };
        let root = scratch("reloadfail");
        let (server, d, new_pfx, _) = setup(&root, "echo config test failed >&2; exit 3");
        let shell = Shell::local(&sh);
        let crt = root.join("ssl dir").join("app's.crt");
        let before = std::fs::read(&crt).unwrap();
        let src = SourceCert { origin: "inbox".into(), info: pfx::inspect(&new_pfx, "pw").unwrap(), pfx: new_pfx, password: "pw".into() };
        let change = PlannedChange { site: "app".into(), binding: d.cert_path.clone(), old_thumbprint: "OLD".into(), old_not_after: 0 };
        let err = deploy_with(&shell, &server, &src, &[change], &opts(false), 1_900_000_002).unwrap_err();
        assert!(err.contains("reload failed") && err.contains("config test failed"), "{err}");
        assert_eq!(std::fs::read(&crt).unwrap(), before);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_cut_off_script_changes_nothing() {
        let Some(sh) = git_sh() else { return };
        let root = scratch("cut");
        let (server, _, new_pfx, _) = setup(&root, "");
        let crt = root.join("ssl dir").join("app's.crt");
        let before = std::fs::read(&crt).unwrap();
        let script = deploy_script(&[&server.deployments[0]], &pfx::pem_parts(&new_pfx, "pw").unwrap(), 1_900_000_003, 1).unwrap();
        let _ = Shell::local(&sh).run(&script[..script.len() - 40], Duration::from_secs(60));
        assert_eq!(std::fs::read(&crt).unwrap(), before);
        assert_eq!(std::fs::read_dir(root.join("ssl dir")).unwrap().count(), 2);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn ssh_exe_accepts_the_options_and_the_key_file() {
        let (Some(exe), root) = (ssh_exe(), scratch("args")) else { return };
        let dir = root.join("Cert Sync");
        let paths = Paths { config: dir.join("config.toml"), dir: dir.clone() };
        let seed = root.join("seed");
        let made = Command::new(exe.with_file_name(format!("ssh-keygen{}", std::env::consts::EXE_SUFFIX))).args(["-q", "-t", "ed25519", "-N", "", "-f"]).arg(&seed).status().unwrap();
        assert!(made.success());
        let key = std::fs::read_to_string(&seed).unwrap().replace('\n', "\r\n");
        let server = Server { host: "web01.example.test".into(), username: "deploy".into(), port: 2222, private_key: key, ..Default::default() };
        let shell = Shell::connect(&server, &paths).unwrap();
        let out = Command::new(&exe).arg("-G").args(&shell.args).output().unwrap();
        let text = String::from_utf8_lossy(&out.stdout).to_lowercase();
        assert!(text.contains("cert sync/ssh/known_hosts"), "{text}{}", String::from_utf8_lossy(&out.stderr));
        assert!(text.contains("port 2222") && text.contains("user deploy") && text.contains("batchmode yes"), "{text}");
        let key_path = shell._key.as_ref().unwrap().0.clone();
        let public = Command::new(exe.with_file_name(format!("ssh-keygen{}", std::env::consts::EXE_SUFFIX))).args(["-y", "-f"]).arg(&key_path).output().unwrap();
        assert!(public.status.success(), "{}", String::from_utf8_lossy(&public.stderr));
        drop(shell);
        assert!(!key_path.exists());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn keeps_only_recent_backups() {
        let Some(sh) = git_sh() else { return };
        let root = scratch("prune");
        let (server, d, new_pfx, _) = setup(&root, "");
        let shell = Shell::local(&sh);
        let src = SourceCert { origin: "inbox".into(), info: pfx::inspect(&new_pfx, "pw").unwrap(), pfx: new_pfx, password: "pw".into() };
        let change = PlannedChange { site: "app".into(), binding: d.cert_path.clone(), old_thumbprint: "OLD".into(), old_not_after: 0 };
        for ts in [1_900_000_010, 1_900_000_020, 1_900_000_030] {
            deploy_with(&shell, &server, &src, std::slice::from_ref(&change), &opts(false), ts).unwrap();
        }
        let mut backups: Vec<String> = std::fs::read_dir(root.join("ssl dir"))
            .unwrap()
            .filter_map(|e| e.ok()?.file_name().into_string().ok())
            .filter(|n| n.starts_with("app's.crt.certsync-"))
            .collect();
        backups.sort();
        assert_eq!(backups, vec!["app's.crt.certsync-1900000020", "app's.crt.certsync-1900000030"]);
        let _ = std::fs::remove_dir_all(&root);
    }
}
