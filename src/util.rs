use serde::Serialize;
use std::collections::VecDeque;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

pub const DAY: i64 = 86_400;

pub fn now() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

pub fn iso(ts: i64) -> String {
    let days = ts.div_euclid(DAY);
    let secs = ts.rem_euclid(DAY);
    let (y, m, d) = civil_from_days(days);
    format!("{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02}Z", secs / 3600, secs % 3600 / 60, secs % 60)
}

pub fn date(ts: i64) -> String {
    let (y, m, d) = civil_from_days(ts.div_euclid(DAY));
    format!("{y:04}-{m:02}-{d:02}")
}

// Howard Hinnant's days-to-civil algorithm.
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

pub fn days_left(not_after: i64, now: i64) -> i64 {
    (not_after - now).div_euclid(DAY)
}

pub fn random_token(bytes: usize) -> String {
    use base64::Engine;
    use ring::rand::SecureRandom;
    let mut buf = vec![0u8; bytes];
    ring::rand::SystemRandom::new().fill(&mut buf).expect("system RNG");
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(buf)
}

pub fn write_atomic(path: &Path, data: &[u8]) -> std::io::Result<()> {
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir)?;
    }
    let tmp = path.with_extension("tmp");
    fs::write(&tmp, data)?;
    fs::rename(&tmp, path)
}

/// Like `write_atomic`, but on Linux only the owner may read the file.
pub fn write_private(path: &Path, data: &[u8]) -> std::io::Result<()> {
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir)?;
    }
    let tmp = path.with_extension("tmp");
    let _ = fs::remove_file(&tmp);
    let mut opt = OpenOptions::new();
    opt.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut opt, 0o600);
    opt.open(&tmp)?.write_all(data)?;
    fs::rename(&tmp, path)
}

pub fn computer_name() -> String {
    #[cfg(windows)]
    return std::env::var("COMPUTERNAME").unwrap_or_default();
    #[cfg(not(windows))]
    return fs::read_to_string("/proc/sys/kernel/hostname").unwrap_or_default().trim().to_string();
}

pub fn eq_ct(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

#[derive(Clone, Serialize)]
pub struct LogEntry {
    pub ts: i64,
    pub level: &'static str,
    pub msg: String,
}

struct Logger {
    file: Option<PathBuf>,
    recent: VecDeque<LogEntry>,
    echo: bool,
}

static LOGGER: OnceLock<Mutex<Logger>> = OnceLock::new();

fn logger() -> &'static Mutex<Logger> {
    LOGGER.get_or_init(|| Mutex::new(Logger { file: None, recent: VecDeque::new(), echo: true }))
}

pub fn init_log(dir: &Path, echo: bool) {
    let _ = fs::create_dir_all(dir);
    let mut l = logger().lock().unwrap();
    l.file = Some(dir.join("certsync.log"));
    l.echo = echo;
}

fn log(level: &'static str, msg: &str) {
    let entry = LogEntry { ts: now(), level, msg: msg.to_string() };
    let mut l = logger().lock().unwrap_or_else(|p| p.into_inner());
    let line = format!("{} [{}] {}", iso(entry.ts), level, msg);
    if l.echo {
        eprintln!("{line}");
    }
    if let Some(path) = &l.file {
        if fs::metadata(path).map(|m| m.len() > 5 * 1024 * 1024).unwrap_or(false) {
            let _ = fs::rename(path, path.with_extension("log.1"));
        }
        if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(path) {
            let _ = writeln!(f, "{line}");
        }
    }
    if l.recent.len() >= 500 {
        l.recent.pop_front();
    }
    l.recent.push_back(entry);
}

pub fn log_info(msg: &str) {
    log("info", msg)
}
/// Shown on the console only, never written to the log file or the Activity page.
pub fn log_note(msg: &str) {
    if logger().lock().unwrap_or_else(|p| p.into_inner()).echo {
        eprintln!("{} [note] {msg}", iso(now()));
    }
}
pub fn log_warn(msg: &str) {
    log("warn", msg)
}
pub fn log_error(msg: &str) {
    log("error", msg)
}

pub fn recent_log() -> Vec<LogEntry> {
    logger().lock().map(|l| l.recent.iter().cloned().collect()).unwrap_or_default()
}

/// Runs `f` over `items` on at most `workers` threads, keeping result order.
pub fn par_map<T: Sync, R: Send>(items: &[T], workers: usize, f: impl Fn(&T) -> R + Sync) -> Vec<R> {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let next = AtomicUsize::new(0);
    let results: Mutex<Vec<Option<R>>> = Mutex::new((0..items.len()).map(|_| None).collect());
    std::thread::scope(|s| {
        for _ in 0..workers.clamp(1, items.len().max(1)) {
            s.spawn(|| {
                loop {
                    let i = next.fetch_add(1, Ordering::SeqCst);
                    if i >= items.len() {
                        break;
                    }
                    let r = f(&items[i]);
                    results.lock().unwrap()[i] = Some(r);
                }
            });
        }
    });
    results.into_inner().unwrap().into_iter().map(|r| r.expect("worker result")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn iso_formats_known_timestamps() {
        assert_eq!(iso(0), "1970-01-01 00:00:00Z");
        assert_eq!(iso(1_798_502_400), "2026-12-29 00:00:00Z");
        assert_eq!(date(951_782_400), "2000-02-29");
    }

    #[test]
    fn days_left_rounds_down() {
        assert_eq!(days_left(DAY * 10 + 5, 0), 10);
        assert_eq!(days_left(-1, 0), -1);
    }

    #[test]
    fn par_map_keeps_order() {
        let v: Vec<i32> = (0..50).collect();
        assert_eq!(par_map(&v, 4, |x| x * 2), v.iter().map(|x| x * 2).collect::<Vec<_>>());
    }
}
