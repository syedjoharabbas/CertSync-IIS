use crate::config::{self, Config, Paths};
use crate::engine::App;
use crate::{ps, util, web};
use std::ffi::OsString;
use std::path::PathBuf;
use std::os::windows::process::CommandExt;
use std::process::Command;
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use windows_service::service::{
    ServiceAccess, ServiceAction, ServiceActionType, ServiceControl, ServiceControlAccept, ServiceErrorControl,
    ServiceExitCode, ServiceFailureActions, ServiceFailureResetPeriod, ServiceInfo, ServiceStartType, ServiceState,
    ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
use windows_service::{define_windows_service, service_dispatcher};

pub const NAME: &str = "CertSyncIIS";
const DISPLAY: &str = "CertSync IIS";

static CONFIG_OVERRIDE: OnceLock<Option<PathBuf>> = OnceLock::new();

define_windows_service!(ffi_service_main, service_main);

pub fn run_as_service(config: Option<PathBuf>) -> Result<i32, String> {
    let _ = CONFIG_OVERRIDE.set(config);
    service_dispatcher::start(NAME, ffi_service_main)
        .map_err(|e| format!("not started by the service manager ({e}); use 'certsync service start'"))?;
    Ok(0)
}

fn service_main(_args: Vec<OsString>) {
    if let Err(e) = run_service() {
        util::log_error(&format!("service failed: {e}"));
    }
}

fn status(state: ServiceState, code: u32) -> ServiceStatus {
    ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: state,
        controls_accepted: if state == ServiceState::Running {
            ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN
        } else {
            ServiceControlAccept::empty()
        },
        exit_code: ServiceExitCode::Win32(code),
        checkpoint: 0,
        wait_hint: Duration::from_secs(if state == ServiceState::Running { 0 } else { 30 }),
        process_id: None,
    }
}

fn run_service() -> Result<(), String> {
    let paths = Paths::resolve(CONFIG_OVERRIDE.get().cloned().flatten());
    util::init_log(&paths.logs(), false);
    let app_slot: Arc<OnceLock<Arc<App>>> = Arc::new(OnceLock::new());
    let slot = app_slot.clone();
    let handle = service_control_handler::register(NAME, move |ev| match ev {
        ServiceControl::Stop | ServiceControl::Shutdown => {
            if let Some(app) = slot.get() {
                app.shutdown();
            }
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    })
    .map_err(|e| e.to_string())?;

    let started = (|| -> Result<Arc<App>, String> {
        ps::init(&paths.run())?;
        let cfg = Config::load_or_init(&paths)?;
        Ok(Arc::new(App::new(paths.clone(), cfg)))
    })();
    let app = match started {
        Ok(a) => a,
        Err(e) => {
            let _ = handle.set_service_status(status(ServiceState::Stopped, 1));
            return Err(e);
        }
    };
    let _ = app_slot.set(app.clone());
    handle.set_service_status(status(ServiceState::Running, 0)).map_err(|e| e.to_string())?;
    util::log_info(&format!("service started (data folder {})", paths.dir.display()));

    let web_app = app.clone();
    let web_thread = std::thread::spawn(move || {
        if let Err(e) = web::serve(web_app) {
            util::log_error(&format!("web UI disabled: {e}"));
        }
    });
    app.scheduler();
    app.shutdown();
    let _ = web_thread.join();
    util::log_info("service stopped");
    handle.set_service_status(status(ServiceState::Stopped, 0)).map_err(|e| e.to_string())?;
    Ok(())
}

pub fn manage(args: &[String], config: Option<PathBuf>) -> Result<i32, String> {
    let sub = args.first().map(String::as_str).unwrap_or("status");
    match sub {
        "install" => {
            let exe = std::env::current_exe().map_err(|e| e.to_string())?;
            let account = flag(args, "--account");
            println!("{}", install(&exe, config, account.as_deref(), flag(args, "--password").as_deref())?);
            println!("Start it with: certsync service start");
            if account.is_none() {
                println!("Note: LocalSystem works for agent mode (localhost). For central mode over WinRM, reinstall with");
                println!("      --account DOMAIN\\svc-certsync --password ... (or a gMSA: --account DOMAIN\\gmsa$) that is admin on the targets.");
            }
        }
        "uninstall" => {
            uninstall()?;
            println!("Service {NAME} removed. Data in the data folder was kept.");
        }
        "start" => {
            start()?;
            println!("Service {NAME} started.");
        }
        "stop" => {
            stop()?;
            println!("Service {NAME} stopped.");
        }
        "status" => match query()? {
            Some(s) => println!("{NAME}: {s:?}"),
            None => println!("{NAME}: not installed"),
        },
        other => return Err(format!("unknown service command '{other}' (install | uninstall | start | stop | status)")),
    }
    Ok(0)
}

fn open(access: ServiceAccess) -> Result<windows_service::service::Service, String> {
    let mgr = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .map_err(|e| format!("cannot open service manager (run as administrator): {e}"))?;
    mgr.open_service(NAME, access).map_err(|e| format!("service {NAME}: {e}"))
}

fn flag(args: &[String], name: &str) -> Option<String> {
    args.iter().position(|a| a == name).and_then(|i| args.get(i + 1)).cloned()
}

/// Current service state, or None when it is not installed.
pub fn query() -> Result<Option<ServiceState>, String> {
    let mgr = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .map_err(|e| format!("cannot open service manager: {e}"))?;
    match mgr.open_service(NAME, ServiceAccess::QUERY_STATUS) {
        Ok(svc) => Ok(Some(svc.query_status().map_err(|e| e.to_string())?.current_state)),
        Err(windows_service::Error::Winapi(e)) if e.raw_os_error() == Some(1060) => Ok(None),
        Err(e) => Err(format!("service {NAME}: {e}")),
    }
}

fn wait_for(state: ServiceState, secs: u64) -> Result<(), String> {
    for _ in 0..secs * 4 {
        if query()? == Some(state) {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    Err(format!("service did not reach {state:?} within {secs}s"))
}

pub fn start() -> Result<(), String> {
    if query()? == Some(ServiceState::Running) {
        return Ok(());
    }
    open(ServiceAccess::START)?.start::<&str>(&[]).map_err(|e| format!("start: {e}"))?;
    wait_for(ServiceState::Running, 30)
}

pub fn stop() -> Result<(), String> {
    if matches!(query()?, None | Some(ServiceState::Stopped)) {
        return Ok(());
    }
    open(ServiceAccess::STOP)?.stop().map_err(|e| format!("stop: {e}"))?;
    wait_for(ServiceState::Stopped, 60)
}

pub fn uninstall() -> Result<(), String> {
    stop()?;
    open(ServiceAccess::DELETE)?.delete().map_err(|e| format!("delete service: {e}"))?;
    for _ in 0..40 {
        if query()?.is_none() {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    Ok(())
}

/// Installs the service around `exe` (the certsync.exe command-line binary).
pub fn install(exe: &std::path::Path, config: Option<PathBuf>, account: Option<&str>, password: Option<&str>) -> Result<String, String> {
    let mut launch: Vec<OsString> = Vec::new();
    if let Some(c) = &config {
        let abs = std::path::absolute(c).map_err(|e| e.to_string())?;
        launch.push("--config".into());
        launch.push(abs.into_os_string());
    }
    launch.push("service-run".into());
    let account = account.filter(|a| !a.trim().is_empty());

    let mgr = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE)
        .map_err(|e| format!("cannot open service manager (run as administrator): {e}"))?;
    let info = ServiceInfo {
        name: NAME.into(),
        display_name: DISPLAY.into(),
        service_type: ServiceType::OWN_PROCESS,
        start_type: ServiceStartType::AutoStart,
        error_control: ServiceErrorControl::Normal,
        executable_path: exe.to_path_buf(),
        launch_arguments: launch,
        dependencies: vec![],
        account_name: account.map(OsString::from),
        account_password: password.filter(|p| !p.is_empty()).map(OsString::from),
    };
    let svc = mgr
        .create_service(&info, ServiceAccess::CHANGE_CONFIG | ServiceAccess::START)
        .map_err(|e| format!("create service: {e}"))?;
    let _ = svc.set_description("Keeps IIS certificates in sync across servers and alerts before they expire.");
    let _ = svc.update_failure_actions(ServiceFailureActions {
        reset_period: ServiceFailureResetPeriod::After(Duration::from_secs(86_400)),
        reboot_msg: None,
        command: None,
        actions: Some(vec![
            ServiceAction { action_type: ServiceActionType::Restart, delay: Duration::from_secs(60) };
            3
        ]),
    });

    let paths = Paths::resolve(config);
    std::fs::create_dir_all(&paths.dir).map_err(|e| e.to_string())?;
    config::harden_dir(&paths, account);
    let _ = Command::new("powershell.exe")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "if (-not [Diagnostics.EventLog]::SourceExists('CertSync IIS')) { New-EventLog -LogName Application -Source 'CertSync IIS' }",
        ])
        .creation_flags(0x0800_0000)
        .status();

    Ok(format!(
        "Service {NAME} installed as {} (executable {}, data folder {}).",
        account.unwrap_or("LocalSystem"),
        exe.display(),
        paths.dir.display()
    ))
}
