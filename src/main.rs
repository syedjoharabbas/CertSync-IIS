use certsync::config::{self, Config, Paths};
use certsync::engine::{self, App, Job, RunSummary};
use certsync::iis::Health;
use certsync::{alerts, ps, service, sources, util, web};
use std::path::PathBuf;
use std::sync::Arc;

const USAGE: &str = "CertSync IIS - certificate sync and expiry monitor for IIS

USAGE:
    certsync [--config <file>] [command]

COMMANDS:
    ui                 Open the CertSync IIS desktop app
    run                Run the scheduler and local API in the foreground (what the app starts in standalone mode)
    sync [--dry-run]   Deploy newer certificates from the configured source, then scan
    scan               Check every server and endpoint; exit code 0 ok, 1 warning, 2 critical
    check <host>       Test the connection to one server and list its HTTPS bindings
    inbox              Show what the drop folder / uploads contain and whether each certificate has its key
    history            List recent binding changes
    rollback <id>      Put the bindings of change <id> back on their previous certificate
    release <id>       Allow a rolled-back certificate to be deployed again
    test-alert         Send a test alert to every enabled channel
    config             Print the config and data folder locations
    service install [--account DOMAIN\\user --password ...]
    service uninstall | start | stop | status
    version

Data folder: %ProgramData%\\CertSync IIS (config.toml, alerts, logs, ACME state).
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
            println!("certsync {}", env!("CARGO_PKG_VERSION"));
            return Ok(0);
        }
        "service-run" => return service::run_as_service(config_path),
        "service" => return service::manage(&rest, config_path),
        "ui" => {
            let gui = std::env::current_exe().map_err(|e| e.to_string())?.with_file_name(certsync::GUI_EXE);
            std::process::Command::new(&gui).spawn().map_err(|e| format!("cannot start {}: {e}", gui.display()))?;
            return Ok(0);
        }
        "run" | "sync" | "scan" | "check" | "test-alert" | "config" | "inbox" | "history" | "rollback" | "release" => {}
        other => return Err(format!("unknown command '{other}'. Run 'certsync help'.")),
    }

    let paths = Paths::resolve(config_path);
    if cmd == "config" {
        println!("config file : {}", paths.config.display());
        println!("data folder : {}", paths.dir.display());
        return Ok(0);
    }
    std::fs::create_dir_all(&paths.dir)
        .map_err(|e| format!("cannot create {} ({e}); run from an elevated prompt", paths.dir.display()))?;
    util::init_log(&paths.logs(), true);
    ps::init(&paths.run())?;
    let cfg = Config::load_or_init(&paths)?;
    let app = Arc::new(App::new(paths, cfg));

    match cmd.as_str() {
        "run" => run_foreground(app),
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
            let worst = rows.iter().map(|r| r.health).max().unwrap_or(Health::Ok);
            let reachable = runs.iter().all(|r| r.errors.is_empty());
            Ok(match worst {
                Health::Critical | Health::Expired => 2,
                Health::Warning => 1,
                Health::Ok if !reachable => 1,
                Health::Ok => 0,
            })
        }
        "check" => {
            let host = rest.first().ok_or("usage: certsync check <host>")?;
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
                message: "This is a test from CertSync IIS.".into(),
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

fn run_foreground(app: Arc<App>) -> Result<i32, String> {
    let cfg = app.config();
    let addr = web::check_listen(&cfg)?;
    if std::net::TcpListener::bind(addr).is_err() {
        return Err(format!("CertSync is already running (as the service or another instance) on {addr}"));
    }
    let sched_app = app.clone();
    let scheduler = std::thread::spawn(move || sched_app.scheduler());
    println!("CertSync IIS {} running, API on {addr} (Ctrl+C to stop)", env!("CARGO_PKG_VERSION"));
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

fn print_certs(rows: &[engine::CertRow]) {
    if rows.is_empty() {
        return;
    }
    println!("\n{:<9} {:>6}  {:<11} {:<22} NAMES", "STATUS", "DAYS", "EXPIRES", "SERVER");
    for r in rows {
        let status = match r.health {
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
