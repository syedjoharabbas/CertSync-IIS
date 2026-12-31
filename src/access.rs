//! Browser access: users, logins, sessions and the record of who did what.
use crate::config::{Access, Https, Paths};
use crate::engine::App;
use crate::httpd::{self, Handler, OwnCert, Req, Resp};
use crate::{secret, util, web};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use ring::pbkdf2;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::io::Write;
use std::net::IpAddr;
use std::num::NonZeroU32;
use std::sync::{Arc, Mutex, MutexGuard};

const ROUNDS: u32 = 600_000;
const MIN_PASSWORD: usize = 12;
const IDLE: i64 = 8 * 3600;
const LIFETIME: i64 = 7 * 86_400;
const COOKIE: &str = "certsync_session";
const FREE_TRIES: u32 = 5;
const MAX_BODY: usize = 1024 * 1024;
const MAX_UPLOAD: usize = 40 * 1024 * 1024;

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct User {
    pub name: String,
    pub password: String,
    pub read_only: bool,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

static USERS: Mutex<()> = Mutex::new(());

pub fn users(paths: &Paths) -> Vec<User> {
    std::fs::read(paths.dir.join("users.json")).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
}

fn save_users(paths: &Paths, list: &[User]) -> Result<(), String> {
    let data = serde_json::to_vec_pretty(list).map_err(|e| e.to_string())?;
    util::write_private(&paths.dir.join("users.json"), &data).map_err(|e| format!("cannot save users: {e}"))
}

fn hash(password: &str, rounds: u32) -> String {
    let salt = util::random_token(16);
    let mut out = [0u8; 32];
    pbkdf2::derive(pbkdf2::PBKDF2_HMAC_SHA256, NonZeroU32::new(rounds).unwrap(), salt.as_bytes(), password.as_bytes(), &mut out);
    format!("pbkdf2${rounds}${salt}${}", STANDARD.encode(out))
}

fn matches(password: &str, stored: &str) -> bool {
    let parts: Vec<&str> = stored.split('$').collect();
    let ["pbkdf2", rounds, salt, want] = parts[..] else { return false };
    let (Some(rounds), Ok(want)) = (rounds.parse().ok().and_then(NonZeroU32::new), STANDARD.decode(want)) else { return false };
    pbkdf2::verify(pbkdf2::PBKDF2_HMAC_SHA256, rounds, salt.as_bytes(), password.as_bytes(), &want).is_ok()
}

/// Creates a user or updates an existing one; an empty password keeps the current one.
pub fn set_user(paths: &Paths, name: &str, password: &str, read_only: bool) -> Result<(), String> {
    let name = name.trim();
    if name.is_empty() || name.chars().count() > 60 || name.chars().any(char::is_control) {
        return Err("enter a user name of up to 60 characters".into());
    }
    if !password.is_empty() && password.chars().count() < MIN_PASSWORD {
        return Err(format!("use a password of at least {MIN_PASSWORD} characters"));
    }
    if password.len() > 1000 {
        return Err("that password is too long".into());
    }
    let hashed = if password.is_empty() { String::new() } else { hash(password, ROUNDS) };
    let _g = lock(&USERS);
    let mut list = users(paths);
    match list.iter_mut().find(|u| u.name.eq_ignore_ascii_case(name)) {
        Some(u) => {
            u.read_only = read_only;
            if !hashed.is_empty() {
                u.password = hashed;
            }
        }
        None if hashed.is_empty() => return Err("enter a password for the new user".into()),
        None => list.push(User { name: name.into(), password: hashed, read_only }),
    }
    if list.iter().all(|u| u.read_only) {
        return Err("at least one user must be able to make changes".into());
    }
    save_users(paths, &list)
}

pub fn delete_user(paths: &Paths, name: &str) -> Result<(), String> {
    let _g = lock(&USERS);
    let mut list = users(paths);
    let before = list.len();
    list.retain(|u| !u.name.eq_ignore_ascii_case(name.trim()));
    if list.len() == before {
        return Err(format!("there is no user '{name}'"));
    }
    if list.iter().all(|u| u.read_only) {
        return Err("at least one user must be able to make changes".into());
    }
    save_users(paths, &list)
}

#[derive(Serialize, Deserialize)]
struct AuditEntry {
    ts: i64,
    user: String,
    ip: String,
    action: String,
}

static AUDIT: Mutex<()> = Mutex::new(());

pub fn audit(paths: &Paths, user: &str, ip: &str, action: &str) {
    let _g = lock(&AUDIT);
    let path = paths.dir.join("audit.jsonl");
    if std::fs::metadata(&path).is_ok_and(|m| m.len() > 5 * 1024 * 1024) {
        let _ = std::fs::rename(&path, path.with_extension("1.jsonl"));
    }
    let entry = AuditEntry { ts: util::now(), user: user.into(), ip: ip.into(), action: action.into() };
    let line = serde_json::to_string(&entry).unwrap_or_default();
    if let Err(e) = std::fs::OpenOptions::new().create(true).append(true).open(&path).and_then(|mut f| writeln!(f, "{line}")) {
        util::log_warn(&format!("cannot write {}: {e}", path.display()));
    }
}

pub fn audit_log(paths: &Paths) -> Vec<Value> {
    let text = std::fs::read_to_string(paths.dir.join("audit.jsonl")).unwrap_or_default();
    text.lines().rev().filter_map(|l| serde_json::from_str(l).ok()).take(500).collect()
}

/// What a changing request did, for the record; None for requests that change nothing.
pub fn describe(method: &str, path: &str, body: &str) -> Option<String> {
    if method == "GET" {
        return None;
    }
    let v: Value = serde_json::from_str(body).unwrap_or_default();
    let text = |k: &str| v[k].as_str().unwrap_or("?").to_string();
    Some(match path {
        "/api/config" => "saved settings".into(),
        "/api/run" => {
            let picked = v["only"].as_array().map(|a| format!(" of {} selected site(s)", a.len())).unwrap_or_default();
            match v["job"].as_str().unwrap_or_default() {
                "sync" => format!("started a sync{picked}"),
                "dryrun" => format!("started a dry run{picked}"),
                _ => "started a scan".into(),
            }
        }
        "/api/inbox/upload" => {
            let names: Vec<&str> = v["files"].as_array().into_iter().flatten().filter_map(|f| f["name"].as_str()).collect();
            format!("uploaded {}", names.join(", "))
        }
        "/api/inbox/delete" => format!("removed {} from the inbox", text("file")),
        "/api/requests" => format!("created a certificate request for {}", text("common_name")),
        "/api/requests/delete" => "deleted a certificate request".into(),
        "/api/history/rollback" => format!("rolled back change {}", v["id"]),
        "/api/history/release" => format!("released change {}", v["id"]),
        "/api/alerts/ack" => "acknowledged alerts".into(),
        "/api/alerts/clear" => "cleared closed alerts".into(),
        "/api/alerts/test" => "sent a test alert".into(),
        "/api/users" => format!("saved user {}", text("name")),
        "/api/users/delete" => format!("deleted user {}", text("name")),
        "/api/password" => "changed their password".into(),
        _ => return None,
    })
}

struct Session {
    user: String,
    created: i64,
    seen: i64,
}

#[derive(Default)]
struct Failures {
    count: u32,
    until: i64,
}

/// The one-time code that allows creating the first user; also shown by the desktop app.
static SETUP_CODE: Mutex<Option<String>> = Mutex::new(None);

pub fn setup_code(paths: &Paths) -> Option<String> {
    if !users(paths).is_empty() {
        return None;
    }
    Some(lock(&SETUP_CODE).get_or_insert_with(|| util::random_token(12)).clone())
}

pub struct Service {
    app: Arc<App>,
    https: bool,
    sessions: Mutex<HashMap<String, Session>>,
    failures: Mutex<HashMap<String, Failures>>,
    checking: Mutex<()>,
}

pub fn certificate(a: &Access, paths: &Paths) -> Result<Option<OwnCert>, String> {
    match a.https {
        Https::Auto => httpd::own_cert(paths).map(Some),
        Https::Files => httpd::cert_from_files(&a.cert_path, &a.key_path).map(Some),
        Https::Off => Ok(None),
    }
}

fn key_of(token: &str) -> String {
    STANDARD.encode(ring::digest::digest(&ring::digest::SHA256, token.as_bytes()))
}

impl Service {
    pub fn new(app: Arc<App>, https: bool) -> Service {
        Service { app, https, sessions: Mutex::default(), failures: Mutex::default(), checking: Mutex::default() }
    }

    fn user_of(&self, r: &Req) -> Option<User> {
        let token = r.header("Cookie")?.split(';').find_map(|c| c.trim().strip_prefix(COOKIE)?.strip_prefix('='))?;
        let now = util::now();
        let mut sessions = lock(&self.sessions);
        sessions.retain(|_, s| now - s.seen < IDLE && now - s.created < LIFETIME);
        let s = sessions.get_mut(&key_of(token))?;
        s.seen = now;
        let name = s.user.clone();
        drop(sessions);
        users(&self.app.paths).into_iter().find(|u| u.name == name)
    }

    fn wait_seconds(&self, keys: &[String]) -> i64 {
        let now = util::now();
        let f = lock(&self.failures);
        keys.iter().filter_map(|k| f.get(k)).map(|x| x.until - now).max().unwrap_or(0).max(0)
    }

    fn failed(&self, keys: &[String]) {
        let now = util::now();
        let mut f = lock(&self.failures);
        f.retain(|_, x| now - x.until < 3600);
        for k in keys {
            let x = f.entry(k.clone()).or_insert(Failures { count: 0, until: now });
            x.count += 1;
            x.until = if x.count < FREE_TRIES { now } else { now + (30i64 << (x.count - FREE_TRIES).min(5)).min(900) };
        }
    }

    fn cookie(&self, value: &str, age: i64) -> (&'static str, String) {
        let secure = if self.https { "; Secure" } else { "" };
        ("Set-Cookie", format!("{COOKIE}={value}; Path=/; HttpOnly; SameSite=Strict; Max-Age={age}{secure}"))
    }

    fn begin(&self, u: &User) -> Resp {
        let token = util::random_token(32);
        let now = util::now();
        lock(&self.sessions).insert(key_of(&token), Session { user: u.name.clone(), created: now, seen: now });
        let mut r = Resp::json(200, &json!({ "user": { "name": u.name, "read_only": u.read_only } }));
        r.headers.push(self.cookie(&token, LIFETIME));
        r
    }

    fn end_sessions(&self, user: &str, keep: Option<&str>) {
        lock(&self.sessions).retain(|k, s| !s.user.eq_ignore_ascii_case(user) || Some(k.as_str()) == keep);
    }

    /// Runs `check` with the brute-force limits applied; one password is checked at a time.
    fn guarded(&self, peer: IpAddr, user: &str, check: impl FnOnce() -> Option<User>, wrong: &str) -> Result<User, Resp> {
        let keys = [format!("ip:{peer}"), format!("user:{}", user.to_lowercase())];
        let _one = lock(&self.checking);
        let wait = self.wait_seconds(&keys);
        if wait > 0 {
            return Err(Resp::error(429, &format!("too many attempts; try again in {wait} seconds")));
        }
        match check() {
            Some(u) => {
                let mut f = lock(&self.failures);
                keys.iter().for_each(|k| {
                    f.remove(k);
                });
                Ok(u)
            }
            None => {
                self.failed(&keys);
                let shown: String = user.chars().filter(|c| !c.is_control()).take(60).collect();
                audit(&self.app.paths, &shown, &peer.to_string(), "failed to sign in");
                Err(Resp::error(401, wrong))
            }
        }
    }

    fn login(&self, r: &Req, v: &Value) -> Resp {
        let (name, password) = (v["user"].as_str().unwrap_or_default().trim(), v["password"].as_str().unwrap_or_default());
        let check = || {
            let found = users(&self.app.paths).into_iter().find(|u| u.name.eq_ignore_ascii_case(name));
            // An unknown name costs the same time as a wrong password.
            let stored = found.as_ref().map_or_else(|| format!("pbkdf2${ROUNDS}$none${}", STANDARD.encode([0u8; 32])), |u| u.password.clone());
            let ok = matches(password, &stored);
            found.filter(|_| ok)
        };
        match self.guarded(r.peer, name, check, "wrong user name or password") {
            Ok(u) => {
                audit(&self.app.paths, &u.name, &r.peer.to_string(), "signed in");
                self.begin(&u)
            }
            Err(resp) => resp,
        }
    }

    fn setup(&self, r: &Req, v: &Value) -> Resp {
        let Some(code) = setup_code(&self.app.paths) else { return Resp::error(403, "setup is already done; sign in instead") };
        let text = |k: &str| v[k].as_str().unwrap_or_default();
        let given = text("code").trim().to_string();
        if let Err(resp) = self.guarded(r.peer, "(setup)", || util::eq_ct(&given, &code).then(User::default), "that setup code is not right") {
            return if resp.code == 401 { Resp { code: 403, ..resp } } else { resp };
        }
        if text("password").is_empty() {
            return Resp::error(400, "enter a password");
        }
        if let Err(e) = set_user(&self.app.paths, text("user"), text("password"), false) {
            return Resp::error(400, &e);
        }
        *lock(&SETUP_CODE) = None;
        let u = User { name: text("user").trim().into(), ..Default::default() };
        audit(&self.app.paths, &u.name, &r.peer.to_string(), "created the first user");
        self.begin(&u)
    }

    fn own_password(&self, r: &Req, u: &User, v: &Value) -> Resp {
        let (current, new) = (v["current"].as_str().unwrap_or_default(), v["new"].as_str().unwrap_or_default());
        if let Err(resp) = self.guarded(r.peer, &u.name, || matches(current, &u.password).then(|| u.clone()), "the current password is not right") {
            return if resp.code == 401 { Resp { code: 400, ..resp } } else { resp };
        }
        if new.is_empty() {
            return Resp::error(400, "enter a new password");
        }
        match set_user(&self.app.paths, &u.name, new, u.read_only) {
            Ok(()) => {
                self.end_sessions(&u.name, None);
                self.begin(u)
            }
            Err(e) => Resp::error(400, &e),
        }
    }
}

/// A page on another site can't forge these: the header needs script access, and browsers always send Origin with it.
fn same_origin(r: &Req) -> bool {
    let from_here = match (r.header("Origin"), r.header("Host")) {
        (Some(o), Some(h)) => o.split_once("://").is_some_and(|(_, o)| o.eq_ignore_ascii_case(h)),
        (Some(_), None) => false,
        (None, _) => true,
    };
    from_here && r.header("X-CertSync") == Some("1")
}

fn page(path: &str) -> Option<Resp> {
    let (kind, text) = match path {
        "/" | "/index.html" => ("text/html; charset=utf-8", include_str!("webui/index.html")),
        "/app.css" => ("text/css; charset=utf-8", include_str!("webui/app.css")),
        "/app.js" => ("text/javascript; charset=utf-8", include_str!("webui/app.js")),
        _ => return None,
    };
    Some(Resp { code: 200, kind, body: text.as_bytes().to_vec(), headers: Vec::new() })
}

impl Handler for Service {
    fn body_limit(&self, head: &Req) -> usize {
        match self.user_of(head) {
            Some(u) if head.path == "/api/inbox/upload" && !u.read_only => MAX_UPLOAD,
            Some(_) => MAX_BODY,
            None => 8 * 1024,
        }
    }

    fn handle(&self, r: Req) -> Resp {
        let (method, path) = (r.method.clone(), r.path.clone());
        if (method == "GET" || method == "HEAD")
            && let Some(p) = page(&path)
        {
            return p;
        }
        if !path.starts_with("/api/") {
            return Resp::error(404, "not found");
        }
        if method != "GET" && !same_origin(&r) {
            return Resp::error(403, "this request did not come from the CertSync page");
        }
        let user = self.user_of(&r);
        let body = String::from_utf8_lossy(&r.body).into_owned();
        let v: Value = serde_json::from_str(&body).unwrap_or_default();
        match (method.as_str(), path.as_str()) {
            ("GET", "/api/session") => {
                return Resp::json(
                    200,
                    &json!({
                        "setup": users(&self.app.paths).is_empty(),
                        "user": user.map(|u| json!({ "name": u.name, "read_only": u.read_only })),
                        "version": env!("CARGO_PKG_VERSION"),
                        "computer": util::computer_name(),
                        "https": self.https,
                    }),
                );
            }
            ("POST", "/api/login") => return self.login(&r, &v),
            ("POST", "/api/setup") => return self.setup(&r, &v),
            _ => {}
        }
        let Some(user) = user else { return Resp::error(401, "sign in first") };
        let harmless = method == "GET" || matches!(path.as_str(), "/api/logout" | "/api/password" | "/api/lookup");
        if user.read_only && !harmless {
            return Resp::error(403, "your account can view but not change things");
        }
        let resp = match (method.as_str(), path.as_str()) {
            ("POST", "/api/logout") => {
                if let Some(t) = r.header("Cookie").and_then(|c| c.split(';').find_map(|c| c.trim().strip_prefix(COOKIE)?.strip_prefix('='))) {
                    lock(&self.sessions).remove(&key_of(t));
                }
                let mut resp = Resp::json(200, &json!({ "ok": true }));
                resp.headers.push(self.cookie("", 0));
                resp
            }
            ("POST", "/api/password") => self.own_password(&r, &user, &v),
            _ => {
                let (code, v2) = web::route(&self.app, &method, &path, &body);
                if code == 200 && matches!(path.as_str(), "/api/users" | "/api/users/delete") && method == "POST" {
                    let name = v["name"].as_str().unwrap_or_default().trim();
                    let changed = path.ends_with("delete") || v["password"].as_str().is_some_and(|p| !p.is_empty());
                    if changed && !name.eq_ignore_ascii_case(&user.name) {
                        self.end_sessions(name, None);
                    }
                }
                Resp::json(code, &v2)
            }
        };
        if resp.code < 300
            && let Some(what) = describe(&method, &path, &body)
        {
            audit(&self.app.paths, &user.name, &r.peer.to_string(), &what);
        }
        resp
    }
}

/// Where a browser on another machine would reach this one.
pub fn url(listen: &str, https: bool) -> String {
    let scheme = if https { "https" } else { "http" };
    match listen.parse::<std::net::SocketAddr>() {
        Ok(a) if a.ip().is_unspecified() => format!("{scheme}://{}:{}", util::computer_name().to_lowercase(), a.port()),
        _ => format!("{scheme}://{listen}"),
    }
}

/// Everything the desktop app shows about browser access and helping other machines, secrets included.
pub fn overview(app: &App) -> Value {
    let cfg = app.config();
    let own = |on: bool| if on { httpd::own_cert(&app.paths).map(|c| c.fingerprint).unwrap_or_default() } else { String::new() };
    json!({
        "url": url(&cfg.access.listen, cfg.access.https != Https::Off),
        "fingerprint": own(cfg.access.enabled && cfg.access.https == Https::Auto),
        "setup_code": if cfg.access.enabled { setup_code(&app.paths) } else { None },
        "users": users(&app.paths).len(),
        "helper_url": url(&cfg.helper.listen, true),
        "helper_fingerprint": own(cfg.helper.enabled),
        "helper_token": if cfg.helper.enabled { secret::reveal_or_empty(&cfg.helper.token) } else { String::new() },
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;

    fn service(name: &str) -> (Service, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!("certsync-access-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let app = Arc::new(App::new(Paths { config: dir.join("config.toml"), dir: dir.clone() }, Config::default()));
        (Service::new(app, true), dir)
    }

    fn quick_user(s: &Service, name: &str, read_only: bool) {
        let mut list = users(&s.app.paths);
        list.push(User { name: name.into(), password: hash("correct horse battery", 1000), read_only });
        save_users(&s.app.paths, &list).unwrap();
    }

    fn req(method: &str, path: &str, cookie: &str, body: Value) -> Req {
        let mut headers = vec![("Host".into(), "cs.example.test".into()), ("Origin".into(), "https://cs.example.test".into()), ("X-CertSync".into(), "1".into())];
        if !cookie.is_empty() {
            headers.push(("Cookie".into(), format!("other=1; {COOKIE}={cookie}")));
        }
        Req { method: method.into(), path: path.into(), headers, body: body.to_string().into_bytes(), peer: "10.0.0.9".parse().unwrap() }
    }

    fn login(s: &Service, user: &str, password: &str) -> (u16, String) {
        let r = s.handle(req("POST", "/api/login", "", json!({ "user": user, "password": password })));
        let token = r.headers.iter().find(|(k, _)| *k == "Set-Cookie").map(|(_, v)| v.split(['=', ';']).nth(1).unwrap().to_string()).unwrap_or_default();
        (r.code, token)
    }

    #[test]
    fn everything_needs_a_login_and_our_own_page() {
        let (s, dir) = service("gate");
        quick_user(&s, "admin", false);
        for path in ["/api/state", "/api/config", "/api/users", "/api/audit", "/api/nothing"] {
            assert_eq!(s.handle(req("GET", path, "", json!(null))).code, 401, "{path}");
            assert_eq!(s.handle(req("GET", path, "guess", json!(null))).code, 401, "{path}");
        }
        assert_eq!(s.handle(req("GET", "/", "", json!(null))).code, 200);
        assert_eq!(s.body_limit(&req("POST", "/api/inbox/upload", "", json!(null))), 8 * 1024);
        let (code, token) = login(&s, "ADMIN", "correct horse battery");
        assert_eq!(code, 200);
        assert_eq!(s.handle(req("GET", "/api/state", &token, json!(null))).code, 200);
        assert_eq!(s.body_limit(&req("POST", "/api/inbox/upload", &token, json!(null))), MAX_UPLOAD);

        let mut foreign = req("POST", "/api/alerts/clear", &token, json!({}));
        foreign.headers[1].1 = "https://evil.example".into();
        assert_eq!(s.handle(foreign).code, 403);
        let mut plain = req("POST", "/api/alerts/clear", &token, json!({}));
        plain.headers.remove(2);
        assert_eq!(s.handle(plain).code, 403);
        assert_eq!(s.handle(req("POST", "/api/alerts/clear", &token, json!({}))).code, 200);
        let log = audit_log(&s.app.paths);
        assert_eq!((log[0]["user"].as_str(), log[0]["action"].as_str()), (Some("admin"), Some("cleared closed alerts")));

        assert_eq!(s.handle(req("POST", "/api/logout", &token, json!({}))).code, 200);
        assert_eq!(s.handle(req("GET", "/api/state", &token, json!(null))).code, 401);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn repeated_wrong_passwords_are_slowed_down() {
        let (s, dir) = service("brute");
        quick_user(&s, "admin", false);
        for _ in 0..FREE_TRIES {
            assert_eq!(login(&s, "admin", "nope").0, 401);
        }
        assert_eq!(login(&s, "admin", "correct horse battery").0, 429);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn view_only_users_change_nothing_and_deleted_users_are_out() {
        let (s, dir) = service("roles");
        quick_user(&s, "admin", false);
        quick_user(&s, "viewer", true);
        let (_, viewer) = login(&s, "viewer", "correct horse battery");
        let (_, admin) = login(&s, "admin", "correct horse battery");
        assert_eq!(s.handle(req("GET", "/api/state", &viewer, json!(null))).code, 200);
        for path in ["/api/run", "/api/users", "/api/plan", "/api/inbox/upload", "/api/history/rollback", "/api/helpers/test"] {
            assert_eq!(s.handle(req("POST", path, &viewer, json!({}))).code, 403, "{path}");
        }
        assert_eq!(s.handle(req("PUT", "/api/config", &viewer, json!({}))).code, 403);
        assert_eq!(s.handle(req("POST", "/api/users/delete", &admin, json!({ "name": "admin" }))).code, 400);
        assert_eq!(s.handle(req("POST", "/api/users/delete", &admin, json!({ "name": "viewer" }))).code, 200);
        assert_eq!(s.handle(req("GET", "/api/state", &viewer, json!(null))).code, 401);
        let shown = String::from_utf8(s.handle(req("GET", "/api/users", &admin, json!(null))).body).unwrap();
        assert!(shown.contains("admin") && !shown.contains("pbkdf2"), "{shown}");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn first_user_needs_the_setup_code() {
        let (s, dir) = service("setup");
        let body = |code: &str, pw: &str| json!({ "code": code, "user": "owner", "password": pw });
        assert_eq!(s.handle(req("POST", "/api/setup", "", body("wrong", "correct horse battery"))).code, 403);
        let code = setup_code(&s.app.paths).unwrap();
        assert_eq!(s.handle(req("POST", "/api/setup", "", body(&code, "short"))).code, 400);
        assert_eq!(s.handle(req("POST", "/api/setup", "", body(&code, "correct horse battery"))).code, 200);
        assert_eq!(s.handle(req("POST", "/api/setup", "", body(&code, "correct horse battery"))).code, 403);
        assert_eq!(login(&s, "owner", "correct horse battery").0, 200);
        let _ = std::fs::remove_dir_all(dir);
    }
}
