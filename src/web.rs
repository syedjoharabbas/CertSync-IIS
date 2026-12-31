use crate::alerts::NewAlert;
use crate::config::{Config, Level, Server};
use crate::engine::{self, App, Job, Selection};
use crate::{requests, secret, util};
use serde::Deserialize;
use serde_json::{Value, json};
use std::io::Read;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tiny_http::{Header, Method, Request, Response};

const MAX_BODY: u64 = 1024 * 1024;
const MAX_UPLOAD: u64 = 40 * 1024 * 1024;

pub fn check_listen(cfg: &Config) -> Result<SocketAddr, String> {
    let addr: SocketAddr = cfg.web.listen.parse().map_err(|_| format!("web.listen '{}' is invalid", cfg.web.listen))?;
    if secret::reveal(&cfg.web.token)?.is_empty() {
        return Err("web.token is empty; restart CertSync so it can generate one".into());
    }
    Ok(addr)
}
pub fn serve(app: Arc<App>) -> Result<(), String> {
    let addr = check_listen(&app.config())?;
    let server = Arc::new(tiny_http::Server::http(addr).map_err(|e| format!("cannot listen on {addr}: {e}"))?);
    util::log_info(&format!("API listening on http://{addr}/"));

    let watcher = {
        let (app, server) = (app.clone(), server.clone());
        std::thread::spawn(move || {
            while !app.stopping() {
                std::thread::sleep(Duration::from_millis(300));
            }
            server.unblock();
        })
    };
    for req in server.incoming_requests() {
        let app = app.clone();
        std::thread::spawn(move || handle(&app, req));
    }
    let _ = watcher.join();
    Ok(())
}

fn header<'a>(req: &'a Request, name: &str) -> Option<&'a str> {
    req.headers().iter().find(|h| h.field.as_str().as_str().eq_ignore_ascii_case(name)).map(|h| h.value.as_str())
}

fn send(req: Request, code: u16, content_type: &str, body: String) {
    let mut resp = Response::from_string(body).with_status_code(code);
    for (k, v) in [
        ("Content-Type", content_type),
        ("Cache-Control", "no-store"),
        ("X-Content-Type-Options", "nosniff"),
        ("Content-Security-Policy", "default-src 'none'"),
    ] {
        resp.add_header(Header::from_bytes(k, v).unwrap());
    }
    let _ = req.respond(resp);
}

fn send_json(req: Request, code: u16, v: Value) {
    send(req, code, "application/json; charset=utf-8", v.to_string());
}

fn fail(req: Request, code: u16, msg: impl Into<String>) {
    send_json(req, code, json!({ "error": msg.into() }));
}

fn handle(app: &App, mut req: Request) {
    let path = req.url().split('?').next().unwrap_or("/").to_string();
    let method = req.method().clone();
    let token = secret::reveal_or_empty(&app.cfg.read().unwrap().web.token);
    if !path.starts_with("/api/") {
        return fail(req, 404, "CertSync Manager API; use the desktop app");
    }
    let given = header(&req, "Authorization").and_then(|v| v.strip_prefix("Bearer ")).unwrap_or("");
    if token.is_empty() || !util::eq_ct(given, &token) {
        return fail(req, 401, "token required");
    }
    if method != Method::Get && header(&req, "X-CertSync") != Some("1") {
        return fail(req, 403, "missing X-CertSync header");
    }

    let mut body = String::new();
    let limit = if path == "/api/inbox/upload" { MAX_UPLOAD } else { MAX_BODY };
    if method != Method::Get && req.as_reader().take(limit).read_to_string(&mut body).is_err() {
        return fail(req, 400, "unreadable body");
    }

    match (method, path.as_str()) {
        (Method::Get, "/api/state") => send_json(req, 200, state_json(app)),
        (Method::Get, "/api/config") => send_json(req, 200, json!(app.config().masked())),
        (Method::Put, "/api/config") => match save_config(app, &body) {
            Ok(v) => send_json(req, 200, v),
            Err(e) => fail(req, 400, e),
        },
        (Method::Post, "/api/run") => {
            let v: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
            let only = match v.get("only") {
                None | Some(Value::Null) => None,
                Some(list) => match serde_json::from_value::<Vec<Selection>>(list.clone()) {
                    Ok(l) if !l.is_empty() => Some(l),
                    Ok(_) => return fail(req, 400, "nothing selected"),
                    Err(e) => return fail(req, 400, format!("bad selection: {e}")),
                },
            };
            let job = match v["job"].as_str() {
                Some("sync") => Job::Sync { dry_run: false, only },
                Some("dryrun") => Job::Sync { dry_run: true, only },
                Some("scan") => Job::Scan,
                _ => return fail(req, 400, "job must be sync, dryrun or scan"),
            };
            app.trigger(job);
            send_json(req, 202, json!({ "queued": true }))
        }
        (Method::Post, "/api/plan") => match app.run_job(Job::Plan) {
            Ok(mut runs) => send_json(req, 200, json!(runs.pop())),
            Err(e) => fail(req, 409, e),
        },
        (Method::Post, "/api/alerts/ack") => {
            #[derive(Deserialize, Default)]
            #[serde(default)]
            struct Ack {
                ids: Vec<u64>,
            }
            let ack: Ack = serde_json::from_str(&body).unwrap_or_default();
            app.with_alerts(|s| s.acknowledge(&ack.ids));
            send_json(req, 200, json!({ "ok": true }))
        }
        (Method::Post, "/api/alerts/clear") => {
            app.with_alerts(|s| s.clear_closed());
            send_json(req, 200, json!({ "ok": true }))
        }
        (Method::Post, "/api/alerts/test") => {
            let cfg = app.config();
            let alert = app.with_alerts(|s| {
                s.raise(
                    NewAlert {
                        key: format!("test:{}", util::now()),
                        category: "test",
                        level: Level::Critical,
                        server: "",
                        title: "Test alert".into(),
                        message: "This is a test from CertSync Manager. If you can read this, the channel works.".into(),
                    },
                    0,
                )
            });
            let errors = crate::alerts::notify(&cfg.alerts, &alert.into_iter().collect::<Vec<_>>());
            send_json(req, 200, json!({ "ok": errors.is_empty(), "errors": errors }))
        }
        (Method::Post, "/api/servers/test") => {
            let cfg = app.config();
            let mut server: Server = match serde_json::from_str(&body) {
                Ok(s) => s,
                Err(e) => return fail(req, 400, format!("bad server: {e}")),
            };
            let saved = cfg.servers.iter().find(|s| s.kind == server.kind && s.label().eq_ignore_ascii_case(server.label()));
            if server.password == secret::MASK {
                server.password = saved.map(|s| s.password.clone()).unwrap_or_default();
            }
            if server.private_key == secret::MASK {
                server.private_key = saved.map(|s| s.private_key.clone()).unwrap_or_default();
            }
            match engine::test_server(&server, &cfg, &app.paths) {
                Ok(inv) => {
                    let mut sites: Vec<String> = Vec::new();
                    for s in inv.bindings.iter().map(|b| &b.site) {
                        if !s.trim().is_empty() && !sites.iter().any(|k| k.eq_ignore_ascii_case(s)) {
                            sites.push(s.clone());
                        }
                    }
                    sites.sort_by_key(|s| s.to_lowercase());
                    send_json(
                        req,
                        200,
                        json!({ "ok": true, "kind": server.kind, "computer": inv.computer, "iis": inv.iis, "bindings": inv.bindings.len(), "certs": inv.certs.len(), "sites": sites }),
                    )
                }
                Err(e) => send_json(req, 200, json!({ "ok": false, "error": e })),
            }
        }
        (Method::Post, "/api/lookup") => {
            let query = serde_json::from_str::<Value>(&body).ok().and_then(|v| v["query"].as_str().map(String::from)).unwrap_or_default();
            match crate::lookup::lookup(app, &query) {
                Ok(r) => send_json(req, 200, json!(r)),
                Err(e) => fail(req, 400, e),
            }
        }
        (Method::Get, "/api/inbox") => send_json(req, 200, inbox_json(app)),
        (Method::Post, "/api/inbox/upload") => match upload(app, &body) {
            Ok(n) => {
                let mut v = inbox_json(app);
                v["saved"] = json!(n);
                send_json(req, 200, v)
            }
            Err(e) => fail(req, 400, e),
        },
        (Method::Post, "/api/inbox/delete") => {
            let file = serde_json::from_str::<Value>(&body).ok().and_then(|v| v["file"].as_str().map(String::from)).unwrap_or_default();
            match delete_upload(app, &file) {
                Ok(()) => send_json(req, 200, inbox_json(app)),
                Err(e) => fail(req, 400, e),
            }
        }
        (Method::Get, "/api/requests") => send_json(req, 200, json!(requests::list(&app.paths.dir))),
        (Method::Post, "/api/requests") => match serde_json::from_str::<requests::NewRequest>(&body)
            .map_err(|e| format!("invalid request: {e}"))
            .and_then(|n| requests::create(&app.paths.dir, n))
        {
            Ok(mut r) => {
                r.key.clear();
                send_json(req, 200, json!(r))
            }
            Err(e) => fail(req, 400, e),
        },
        (Method::Post, "/api/requests/delete") => {
            let id = serde_json::from_str::<Value>(&body).ok().and_then(|v| v["id"].as_str().map(String::from)).unwrap_or_default();
            match requests::delete(&app.paths.dir, &id) {
                Ok(()) => send_json(req, 200, json!({ "ok": true })),
                Err(e) => fail(req, 400, e),
            }
        }
        (Method::Post, "/api/history/rollback") | (Method::Post, "/api/history/release") => {
            let Some(id) = serde_json::from_str::<Value>(&body).ok().and_then(|v| v["id"].as_u64()) else {
                return fail(req, 400, "id required");
            };
            let r = if path.ends_with("rollback") { app.rollback(id).map(|s| json!(s)) } else { app.release(id).map(|_| json!({ "ok": true })) };
            match r {
                Ok(v) => send_json(req, 200, v),
                Err(e) => fail(req, 409, e),
            }
        }
        _ => fail(req, 404, "not found"),
    }
}

fn inbox_json(app: &App) -> Value {
    let cfg = app.config();
    let found = crate::sources::run_intake(&cfg, &app.paths);
    json!({
        "source_kind": cfg.source.kind,
        "dirs": crate::sources::intake_dirs(&cfg, &app.paths).iter().map(|d| d.display().to_string()).collect::<Vec<_>>(),
        "ready": found.certs.len(),
        "items": found.items,
    })
}

fn safe_file_name(name: &str) -> Result<String, String> {
    let base = name.rsplit(['/', '\\']).next().unwrap_or("").trim();
    let clean: String = base.chars().map(|c| if c.is_ascii_alphanumeric() || "-_. ()".contains(c) { c } else { '_' }).collect();
    if clean.is_empty() || clean.starts_with('.') || clean.ends_with(".password") || clean.len() > 120 {
        return Err(format!("unsupported file name '{name}'"));
    }
    Ok(clean)
}

fn upload(app: &App, body: &str) -> Result<usize, String> {
    #[derive(Deserialize)]
    struct File {
        name: String,
        data: String,
    }
    #[derive(Deserialize)]
    struct Upload {
        files: Vec<File>,
        #[serde(default)]
        password: String,
    }
    use base64::Engine;
    let up: Upload = serde_json::from_str(body).map_err(|e| format!("invalid upload: {e}"))?;
    let dir = app.paths.inbox();
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    for f in &up.files {
        let name = safe_file_name(&f.name)?;
        let bytes = base64::engine::general_purpose::STANDARD.decode(&f.data).map_err(|_| format!("{name}: bad file data"))?;
        if bytes.len() > 10 * 1024 * 1024 {
            return Err(format!("{name} is too large"));
        }
        std::fs::write(dir.join(&name), &bytes).map_err(|e| format!("{name}: {e}"))?;
        if !up.password.is_empty() {
            std::fs::write(dir.join(format!("{name}.password")), secret::seal(&up.password)?).map_err(|e| e.to_string())?;
        }
        util::log_info(&format!("uploaded {name} to the inbox"));
    }
    Ok(up.files.len())
}

fn delete_upload(app: &App, file: &str) -> Result<(), String> {
    let rest = file.strip_prefix("inbox\\").ok_or("only uploaded files can be removed here")?;
    let name = safe_file_name(rest.split('\\').next().unwrap_or(""))?;
    let dir = app.paths.inbox();
    std::fs::remove_file(dir.join(&name)).map_err(|e| format!("{name}: {e}"))?;
    let _ = std::fs::remove_file(dir.join(format!("{name}.password")));
    util::log_info(&format!("removed {name} from the inbox"));
    Ok(())
}

fn save_config(app: &App, body: &str) -> Result<Value, String> {
    let incoming: Config = serde_json::from_str(body).map_err(|e| format!("invalid settings: {e}"))?;
    let mut guard = app.cfg.write().unwrap();
    let merged = guard.merge_from_ui(incoming)?;
    crate::web::check_listen(&merged)?;
    merged.save(&app.paths)?;
    let restart = merged.web.listen != guard.web.listen || merged.web.token != guard.web.token;
    let monitored = |c: &Config| c.servers.iter().map(|s| (s.label().to_string(), s.unmonitored_sites.clone())).filter(|(_, u)| !u.is_empty()).collect::<Vec<_>>();
    let rescan = monitored(&merged) != monitored(&guard);
    *guard = merged;
    if rescan {
        app.trigger(Job::Scan);
    }
    util::log_info("settings saved from web UI");
    Ok(json!({ "ok": true, "restart_required": restart, "config": guard.masked() }))
}

fn state_json(app: &App) -> Value {
    let cfg = app.config();
    let state = app.state.lock().unwrap().clone();
    let rows = engine::cert_rows(&state, &cfg);
    let servers: Vec<Value> = cfg
        .servers
        .iter()
        .map(|s| {
            let st = state.servers.iter().find(|x| x.name.eq_ignore_ascii_case(s.label()));
            let inv = st.and_then(|x| x.inventory.as_ref());
            json!({
                "name": s.label(),
                "kind": s.kind,
                "host": s.host,
                "enabled": s.enabled,
                "sync_all_sites": s.sync_all_sites,
                "sync_sites": s.sync_sites,
                "unmonitored_sites": s.unmonitored_sites,
                "local": s.kind == crate::config::ServerKind::Iis && crate::ps::is_local_host(&s.host),
                "status": match st { None => "pending", Some(x) if x.ok => "ok", Some(_) => "error" },
                "error": st.map(|x| x.error.clone()).unwrap_or_default(),
                "checked": st.map(|x| x.checked).unwrap_or(0),
                "computer": inv.map(|i| i.computer.clone()).unwrap_or_default(),
                "iis": inv.map(|i| i.iis).unwrap_or(false),
                "bindings": inv.map(|i| json!(i.bindings)).unwrap_or(json!([])),
            })
        })
        .collect();
    let (alerts, open) = app.read_alerts(|s| {
        let mut list = s.alerts.clone();
        list.sort_by_key(|a| std::cmp::Reverse(a.last_ts));
        (list, s.open_count())
    });
    let mut log = util::recent_log();
    log.reverse();
    json!({
        "version": env!("CARGO_PKG_VERSION"),
        "computer": std::env::var("COMPUTERNAME").unwrap_or_default(),
        "now": util::now(),
        "running": *app.running.lock().unwrap(),
        "next_run": state.next_run,
        "source_kind": cfg.source.kind,
        "dry_run": cfg.general.dry_run,
        "auto_sync": cfg.general.auto_sync,
        "warn_days": cfg.general.warn_days,
        "critical_days": cfg.general.critical_days,
        "last_scan": state.last_scan,
        "last_sync": state.last_sync,
        "servers": servers,
        "endpoints": state.endpoints,
        "sources": state.sources,
        "certs": rows,
        "alerts": alerts,
        "open_alerts": open,
        "history": app.history().into_iter().take(100).collect::<Vec<_>>(),
        "verify_after_deploy": cfg.general.verify_after_deploy,
        "log": log,
    })
}
