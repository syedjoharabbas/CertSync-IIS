//! IIS work on behalf of a CertSync on another machine: the client side, and the service a Windows machine offers.
use crate::config::Helper;
use crate::engine::App;
use crate::httpd::{Handler, Req, Resp};
use crate::ps::{self, Script, Target};
use crate::{net, secret, util};
use serde_json::{Value, json};
use std::sync::Arc;
use std::sync::Mutex;
use std::time::Duration;

/// The only scripts a helper runs, always its own copies.
const ALLOWED: [Script; 4] = [ps::INVENTORY, ps::DEPLOY, ps::ROLLBACK, ps::EXPORT];

pub fn call(h: &Helper, target: &Target, op: &str, args: Value, timeout: Duration) -> Result<Value, String> {
    if h.url.is_empty() {
        return Err(format!("the Windows helper '{}' is not set up", h.name));
    }
    let body = json!({
        "op": op,
        "timeout": timeout.as_secs(),
        "target": { "host": target.host, "username": target.username, "password": target.password, "use_ssl": target.use_ssl, "port": target.port },
        "args": args,
    });
    let token = secret::reveal(&h.token)?;
    let (_, reply) = net::helper_request(h, &token, "POST", "/helper/run", &body, timeout + Duration::from_secs(20))?;
    reply.ok_or(format!("the Windows helper '{}' has no certificate fingerprint yet", h.name))
}

/// Checks the address, and the token once a fingerprint is known.
pub fn test(h: &Helper) -> Value {
    let r = secret::reveal(&h.token).and_then(|t| net::helper_request(h, &t, "GET", "/helper/info", &Value::Null, Duration::from_secs(20)));
    match r {
        Ok((seen, reply)) => {
            let v = reply.unwrap_or_default();
            json!({ "ok": true, "fingerprint": seen, "computer": v["computer"].as_str().unwrap_or(""), "version": v["version"].as_str().unwrap_or("") })
        }
        Err(e) => json!({ "ok": false, "error": e }),
    }
}

pub struct Service {
    app: Arc<App>,
    failures: Mutex<()>,
}

impl Service {
    pub fn new(app: Arc<App>) -> Service {
        Service { app, failures: Mutex::new(()) }
    }

    fn authorized(&self, r: &Req) -> bool {
        let token = secret::reveal_or_empty(&self.app.cfg.read().unwrap_or_else(|p| p.into_inner()).helper.token);
        let given = r.header("Authorization").and_then(|v| v.strip_prefix("Bearer ")).unwrap_or("");
        !token.is_empty() && util::eq_ct(given, &token)
    }

    fn run(&self, body: &[u8]) -> Result<Value, String> {
        let v: Value = serde_json::from_slice(body).map_err(|e| format!("bad request: {e}"))?;
        let op = v["op"].as_str().unwrap_or_default();
        let script = ALLOWED.into_iter().find(|s| s.name == op).ok_or(format!("'{op}' is not something a helper does"))?;
        let t = &v["target"];
        let text = |k: &str| t[k].as_str().unwrap_or_default().to_string();
        let host = text("host");
        let target = Target {
            label: "helper".into(),
            local: ps::is_local_host(&host),
            host: host.clone(),
            username: text("username"),
            password: text("password"),
            use_ssl: t["use_ssl"].as_bool().unwrap_or(false),
            port: t["port"].as_u64().unwrap_or(0) as u16,
            helper: None,
        };
        let mut args = v["args"].clone();
        if op == "deploy" {
            args["hook"] = json!(self.app.config().general.post_deploy_script);
        }
        if op != "inventory" {
            util::log_info(&format!("helper: {op} on {host}"));
        }
        let timeout = Duration::from_secs(v["timeout"].as_u64().unwrap_or(120).clamp(10, 1800));
        ps::run(&target, script, args, timeout).map_err(|e| e.strip_prefix("helper: ").unwrap_or(&e).to_string())
    }
}

impl Handler for Service {
    fn body_limit(&self, head: &Req) -> usize {
        if self.authorized(head) { 32 * 1024 * 1024 } else { 0 }
    }

    fn handle(&self, r: Req) -> Resp {
        if !self.authorized(&r) {
            let _one_at_a_time = self.failures.lock().unwrap_or_else(|p| p.into_inner());
            std::thread::sleep(Duration::from_millis(500));
            util::log_warn(&format!("helper: refused a request from {} (wrong pairing token)", r.peer));
            return Resp::error(401, "the pairing token is wrong");
        }
        match (r.method.as_str(), r.path.as_str()) {
            ("GET", "/helper/info") => Resp::json(200, &json!({ "computer": util::computer_name(), "version": env!("CARGO_PKG_VERSION") })),
            ("POST", "/helper/run") => match self.run(&r.body) {
                Ok(v) => Resp::json(200, &v),
                Err(e) => Resp::error(400, &e),
            },
            _ => Resp::error(404, "not found"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Config, Paths};
    use crate::httpd;

    #[test]
    fn pins_the_certificate_and_checks_the_token() {
        let dir = std::env::temp_dir().join(format!("certsync-helper-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let paths = Paths { config: dir.join("config.toml"), dir: dir.clone() };
        let mut cfg = Config::default();
        cfg.helper.token = "right".into();
        let own = httpd::own_cert(&paths).unwrap();
        let app = Arc::new(App::new(paths, cfg));
        let (addr, stop) = httpd::tests::start(Some(own.identity), Arc::new(Service::new(app)));
        let mut h = Helper { name: "win01".into(), url: format!("https://{addr}"), token: "right".into(), fingerprint: String::new() };

        let first = test(&h);
        assert_eq!((first["ok"].as_bool(), first["computer"].as_str()), (Some(true), Some("")));
        h.fingerprint = first["fingerprint"].as_str().unwrap().to_string();
        assert_eq!(h.fingerprint, own.fingerprint);
        let paired = test(&h);
        assert_eq!(paired["computer"], json!(util::computer_name()));
        assert_eq!(paired["version"], json!(env!("CARGO_PKG_VERSION")));

        let target = Target { helper: Some(h.clone()), host: "web01.example.test".into(), ..Target::local() };
        for op in ["notify", "lookup", "anything"] {
            assert!(call(&h, &target, op, json!({}), Duration::from_secs(10)).unwrap_err().contains("not something a helper does"));
        }
        let wrong = Helper { token: "wrong".into(), ..h.clone() };
        assert!(test(&wrong)["error"].as_str().unwrap().contains("pairing token"));
        let other = Helper { fingerprint: "00".repeat(32), ..h };
        assert!(test(&other)["error"].as_str().unwrap().contains("different certificate"));
        stop.store(true, std::sync::atomic::Ordering::SeqCst);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
