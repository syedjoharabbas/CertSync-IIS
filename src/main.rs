use certsync::config::{self, Config, Paths};
use certsync::engine::{self, App, Job, RunSummary};
use certsync::iis::Health;
use certsync::lookup::{self, LookupResult};
#[cfg(windows)]
use certsync::service;
use certsync::{access, alerts, ps, sources, util, web};
use std::path::PathBuf;
use std::sync::Arc;

const USAGE: &str = "CertSync Manager - certificate sync and expiry monitor for IIS, Nginx Proxy Manager and Linux/Docker hosts

USAGE:
    certsyncmgr [--config <file>] [command]

COMMANDS:
    ui                 Open the CertSync Manager desktop app
    run                Run the scheduler and local API in the foreground (what the app starts in standalone mode)
    sync [--dry-run]   Deploy newer certificates from the configured source, then scan
    scan               Check every server and endpoint; exit code 0 ok, 1 warning, 2 critical
    check <host>       Test the connection to one server and list its HTTPS bindings
    lookup <site>      Show which certificate a site serves and which server and IIS binding serve it
    inbox              Show what the drop folder / uploads contain and whether each certificate has its key
    history            List recent binding changes
    rollback <id>      Put the bindings of change <id> back on their previous certificate
    release <id>       Allow a rolled-back certificate to be deployed again
    test-alert         Send a test alert to every enabled channel
    user list | add <name> [--view-only] | delete <name>   Who may sign in with a browser
    health             Exit code 0 when the engine is running
    config             Print the config and data folder locations
    service install [--account DOMAIN\\user --password ...]
    service uninstall | start | stop | status
    version

Data folder: %ProgramData%\\CertSync Manager (config.toml, alerts, logs, ACME state).
Run from an elevated prompt: reading and changing IIS bindings needs administrator rights.
";

fn main() {
    let code = match real_main() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("error: {e}");
            1
        }
    };
    std::process::exit(code);
}

fn real_main() -> Result<i32, String> {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    let mut config_path = None;
    if let Some(i) = args.iter().position(|a| a == "--config") {
        if i + 1 >= args.len() {
            return Err("--config needs a file path".into());
        }
        config_path = Some(PathBuf::from(args.remove(i + 1)));
        args.remove(i);
    }
    let cmd = args.first().cloned().unwrap_or_else(|| "help".into());
    let rest: Vec<String> = args.iter().skip(1).cloned().collect();

    match cmd.as_str() {
        "help" | "-h" | "--help" | "/?" => {
            print!("{USAGE}");
            return Ok(0);
        }
        "version" | "--version" | "-V" => {
            println!("certsyncmgr {}", env!("CARGO_PKG_VERSION"));
            return Ok(0);
        }
        #[cfg(windows)]
        "service-run" => return service::run_as_service(config_path),
        #[cfg(windows)]
        "service" => return service::manage(&rest, config_path),
        "health" => return health(config_path),
        #[cfg(windows)]
        "ui" => {
            let gui = std::env::current_exe().map_err(|e| e.to_string())?.with_file_name(certsync::GUI_EXE);
            std::process::Command::new(&gui).spawn().map_err(|e| format!("cannot start {}: {e}", gui.display()))?;
            return Ok(0);
        }
        "run" | "sync" | "scan" | "check" | "lookup" | "test-alert" | "config" | "inbox" | "history" | "rollback" | "release" | "user" => {}
        other => return Err(format!("unknown command '{other}'. Run 'certsyncmgr help'.")),
    }

    let paths = Paths::resolve(config_path);
    if cmd == "config" {
        println!("config file : {}", paths.config.display());
        println!("data folder : {}", paths.dir.display());
        return Ok(0);
    }
    #[cfg(windows)]
    service::adopt_old_data(&paths)?;
    std::fs::create_dir_all(&paths.dir)
        .map_err(|e| format!("cannot create {} ({e}); run from an elevated prompt", paths.dir.display()))?;
    #[cfg(not(windows))]
    certsync::secret::init(&paths.dir)?;
    util::init_log(&paths.logs(), true);
    ps::init(&paths.run())?;
    let cfg = Config::load_or_init(&paths)?;
    let app = Arc::new(App::new(paths, cfg));

    match cmd.as_str() {
        "run" => run_foreground(app),
        "user" => manage_user(&app.paths, &rest),
        "sync" => {
            let dry = rest.iter().any(|a| a == "--dry-run");
            let runs = app.run_job(Job::Sync { dry_run: dry, only: None })?;
            print_runs(&runs);
            Ok(if runs.iter().all(|r| r.ok) { 0 } else { 1 })
        }
        "scan" => {
            let runs = app.run_job(Job::Scan)?;
            print_runs(&runs);
            let cfg = app.config();
            let rows = app.cert_rows(&cfg);
            print_certs(&rows);
            let worst = rows.iter().filter(|r| !r.unmonitored).map(|r| r.health).max().unwrap_or(Health::Ok);
            let reachable = runs.iter().all(|r| r.errors.is_empty());
            Ok(match worst {
                Health::Critical | Health::Expired => 2,
                Health::Warning => 1,
                Health::Ok if !reachable => 1,
                Health::Ok => 0,
            })
        }
        "check" => {
            let host = rest.first().ok_or("usage: certsyncmgr check <host>")?;
            let cfg = app.config();
            let server = cfg
                .servers
                .iter()
                .find(|s| s.host.eq_ignore_ascii_case(host) || s.label().eq_ignore_ascii_case(host))
                .cloned()
                .unwrap_or_else(|| config::Server { name: host.clone(), host: host.clone(), ..Default::default() });
            let inv = engine::test_server(&server, &cfg, &app.paths)?;
            match server.kind {
                config::ServerKind::Iis => println!("{} ({}) - IIS {}", server.host, inv.computer, if inv.iis { "installed" } else { "not installed" }),
                _ => println!("{} ({})", server.host, inv.computer),
            }
            for b in &inv.bindings {
                let c = inv.cert(&b.thumbprint);
                println!(
                    "  {:<28} {:<36} {} {}",
                    b.site,
                    b.binding,
                    if b.thumbprint.is_empty() { "(no certificate)" } else { &b.thumbprint },
                    c.map(|c| format!("expires {}", util::date(c.not_after))).unwrap_or_default()
                );
            }
            Ok(0)
        }
        "lookup" => {
            let site = rest.first().ok_or("usage: certsyncmgr lookup <site>")?;
            print_lookup(&lookup::lookup(&app, site)?);
            Ok(0)
        }
        "inbox" => {
            let cfg = app.config();
            let found = sources::run_intake(&cfg, &app.paths);
            for d in sources::intake_dirs(&cfg, &app.paths) {
                println!("reading {}", d.display());
            }
            for i in &found.items {
                let names = if i.names.is_empty() { String::new() } else { format!(" [{}]", i.names.join(", ")) };
                let exp = if i.not_after > 0 { format!(" expires {}", util::date(i.not_after)) } else { String::new() };
                println!("  {:<10} {}{names}{exp}\n             {}", i.status, i.file, i.message);
            }
            println!("{} certificate(s) ready to deploy", found.certs.len());
            Ok(if found.items.iter().any(|i| matches!(i.status, "error" | "needs-key")) { 1 } else { 0 })
        }
        "history" => {
            for s in app.history().iter().take(50) {
                println!(
                    "#{:<5} {}  {:<18} {:<16} {} -> {}{}",
                    s.id,
                    util::iso(s.ts),
                    s.status,
                    s.server,
                    s.bindings.iter().map(|b| format!("{} {}", b.site, b.binding)).collect::<Vec<_>>().join(", "),
                    s.new_thumbprint,
                    if s.hold { "  (held)" } else { "" }
                );
            }
            Ok(0)
        }
        "rollback" | "release" => {
            let id: u64 = rest.first().and_then(|s| s.trim_start_matches('#').parse().ok()).ok_or(format!("usage: certsync {cmd} <change id>"))?;
            if cmd == "rollback" {
                let s = app.rollback(id)?;
                println!("change #{id} on {}: {}", s.server, s.detail);
            } else {
                app.release(id)?;
                println!("hold released; the next sync may deploy that certificate again");
            }
            Ok(0)
        }
        "test-alert" => {
            let cfg = app.config();
            let alert = alerts::Alert {
                level: config::Level::Critical,
                title: "Test alert".into(),
                message: "This is a test from CertSync Manager.".into(),
                ..Default::default()
            };
            let errors = alerts::notify(&cfg.alerts, &[alert]);
            if errors.is_empty() {
                println!("Test alert sent to all enabled channels.");
                Ok(0)
            } else {
                for e in &errors {
                    eprintln!("failed: {e}");
                }
                Ok(1)
            }
        }
        _ => unreachable!(),
    }
}

/// Exit code 0 when the engine on this machine answers; used as the container health check.
fn health(config: Option<PathBuf>) -> Result<i32, String> {
    let cfg = Config::read(&Paths::resolve(config))?;
    let addr = cfg.web.listen.parse().map_err(|_| "web.listen is invalid".to_string())?;
    std::net::TcpStream::connect_timeout(&addr, std::time::Duration::from_secs(3)).map_err(|e| format!("not running: {e}"))?;
    Ok(0)
}

fn manage_user(paths: &Paths, rest: &[String]) -> Result<i32, String> {
    let usage = "usage: certsyncmgr user list | add <name> [--view-only] | delete <name>   (add reads the password from standard input)";
    match (rest.first().map(String::as_str), rest.get(1)) {
        (Some("list"), _) => {
            for u in access::users(paths) {
                println!("{}{}", u.name, if u.read_only { "  (view only)" } else { "" });
            }
        }
        (Some("add"), Some(name)) => {
            eprint!("Password for {name}: ");
            let mut pw = String::new();
            std::io::stdin().read_line(&mut pw).map_err(|e| e.to_string())?;
            access::set_user(paths, name, pw.trim_end_matches(['\r', '\n']), rest.iter().any(|a| a == "--view-only"))?;
            access::audit(paths, "command line", "this computer", &format!("saved user {name}"));
            println!("Saved {name}.");
        }
        (Some("delete"), Some(name)) => {
            access::delete_user(paths, name)?;
            access::audit(paths, "command line", "this computer", &format!("deleted user {name}"));
            println!("Deleted {name}.");
        }
        _ => return Err(usage.into()),
    }
    Ok(0)
}

fn run_foreground(app: Arc<App>) -> Result<i32, String> {
    let cfg = app.config();
    let addr = web::check_listen(&cfg)?;
    if std::net::TcpListener::bind(addr).is_err() {
        return Err(format!("CertSync is already running (as the service or another instance) on {addr}"));
    }
    let sched_app = app.clone();
    let scheduler = std::thread::spawn(move || sched_app.scheduler());
    println!("CertSync Manager {} running, API on {addr} (Ctrl+C to stop)", env!("CARGO_PKG_VERSION"));
    web::serve(app.clone())?;
    let _ = scheduler.join();
    Ok(0)
}

fn print_runs(runs: &[RunSummary]) {
    for r in runs {
        println!("{}{}: {}", r.kind, if r.dry_run { " (dry run)" } else { "" }, r.message);
        for c in &r.changes {
            println!(
                "  [{}] {} / {} {}  {} -> {}  {}",
                c.status,
                c.server,
                c.site,
                c.binding,
                if c.old_thumbprint.is_empty() { "-" } else { &c.old_thumbprint },
                c.new_thumbprint,
                c.detail
            );
        }
        for e in &r.errors {
            println!("  ! {e}");
        }
    }
}

fn print_lookup(r: &LookupResult) {
    let host = if r.host.contains(':') { format!("[{}]", r.host) } else { r.host.clone() };
    println!("{host}:{}", r.port);
    if !r.check_error.is_empty() {
        println!("  live check {}", r.check_error);
    }
    if !r.dns_error.is_empty() {
        println!("  DNS        {}", r.dns_error);
    }
    for a in &r.addresses {
        let name = r.reverse.iter().find(|x| &x.ip == a).map(|x| x.name.as_str()).filter(|n| !n.is_empty()).unwrap_or("no reverse name");
        println!("  address    {a} ({name})");
    }
    if !r.server_header.is_empty() {
        println!("  server     {}", r.server_header);
    }
    for p in &r.probes {
        match &p.cert {
            Some(c) if p.ok => println!("  live :{:<5} {}, expires {}, {} (from {})", p.port, c.subject, util::date(c.not_after), c.thumbprint, p.ip),
            _ => println!("  live :{:<5} {} (from {})", p.port, p.error, p.ip),
        }
    }
    if r.matches.is_empty() {
        let on_port = if r.port_given { format!(" on port {}", r.port) } else { String::new() };
        println!("  in IIS     no binding for {}{on_port} in the last scan", r.host);
        if !r.other_ports.is_empty() {
            let ports: Vec<String> = r.other_ports.iter().map(u16::to_string).collect();
            println!("             it has bindings on port {}", ports.join(", "));
        }
    }
    for m in &r.matches {
        let cert = if m.thumbprint.is_empty() && m.ccs {
            "Centralized Certificate Store".to_string()
        } else if m.not_after > 0 {
            format!("{}, expires {}", m.subject, util::date(m.not_after))
        } else {
            format!("{} (not in the store)", m.thumbprint)
        };
        println!("  in IIS     {} / {} / {}  {cert}  [{}, served: {}]", m.server, m.site, m.binding, m.kind, m.served);
    }
    if !r.known_server.is_empty() {
        println!("  points at  {}", r.known_server);
    }
    if !r.suggest_host.is_empty() {
        println!("  suggest    {} ({}) isn't in your server list; add it as a server", r.suggest_host, r.suggest_ip);
    } else if r.matches.is_empty() && r.known_server.is_empty() && !r.addresses.is_empty() && r.check_error.is_empty() {
        println!("  suggest    couldn't identify the IIS server (a load balancer, or not IIS?)");
    }
    if r.monitored {
        println!("  monitored  yes, as an endpoint on port {}", r.monitor_port);
    }
    for n in &r.not_searched {
        println!("  not searched: {} ({})", n.server, n.reason);
    }
    for n in &r.stale {
        println!("  older data: {} ({})", n.server, n.reason);
    }
}

fn print_certs(rows: &[engine::CertRow]) {
    if rows.is_empty() {
        return;
    }
    println!("\n{:<9} {:>6}  {:<11} {:<22} NAMES", "STATUS", "DAYS", "EXPIRES", "SERVER");
    for r in rows {
        let status = match r.health {
            _ if r.unmonitored => "skipped",
            Health::Ok => "ok",
            Health::Warning => "WARNING",
            Health::Critical => "CRITICAL",
            Health::Expired => "EXPIRED",
        };
        println!(
            "{:<9} {:>6}  {:<11} {:<22} {}",
            status,
            r.days_left,
            util::date(r.not_after),
            r.server,
            if r.dns_names.is_empty() { r.subject.clone() } else { r.dns_names.join(", ") }
        );
    }
}
