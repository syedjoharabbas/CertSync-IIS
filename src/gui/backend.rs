use crate::client::{Client, UiState};
use certsync::config::{Config, Paths};
use certsync::service;
use std::os::windows::io::AsRawHandle;
use std::os::windows::process::CommandExt;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};
use windows_service::service::ServiceState;
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
    JobObjectExtendedLimitInformation, SetInformationJobObject,
};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Mode {
    Standalone,
    Service,
}

/// The engine this window talks to. In standalone mode it owns a hidden `certsyncmgr.exe run` process
/// inside a kill-on-close job, so the engine never outlives the window.
pub struct Backend {
    pub mode: Mode,
    child: Option<Child>,
    job: HANDLE,
}

// The job handle is only used to keep the job alive and is closed exactly once in Drop.
unsafe impl Send for Backend {}

impl Drop for Backend {
    fn drop(&mut self) {
        if let Some(mut c) = self.child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
        if !self.job.is_null() {
            unsafe { CloseHandle(self.job) };
        }
    }
}

pub fn cli_exe() -> Result<PathBuf, String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?.with_file_name(certsync::CLI_EXE);
    if !exe.exists() {
        return Err(format!("{} was not found next to the app ({})", certsync::CLI_EXE, exe.display()));
    }
    Ok(exe)
}

fn client(paths: &Paths) -> Result<Client, String> {
    let cfg = Config::read(paths)?;
    let token = certsync::secret::reveal(&cfg.web.token)?;
    Ok(Client::new(&cfg.web.listen, token))
}

fn wait_ready(paths: &Paths, secs: u64, mut alive: impl FnMut() -> Result<(), String>) -> Result<Client, String> {
    let start = Instant::now();
    let mut last = String::from("not started");
    while start.elapsed() < Duration::from_secs(secs) {
        alive()?;
        if paths.config.exists() {
            match client(paths).and_then(|c| c.get::<UiState>("/api/state").map(|_| c)) {
                Ok(c) => return Ok(c),
                Err(e) => last = e,
            }
        }
        std::thread::sleep(Duration::from_millis(300));
    }
    Err(format!("CertSync did not start within {secs}s: {last}"))
}

fn start_child(paths: &Paths) -> Result<Backend, String> {
    let exe = cli_exe()?;
    std::fs::create_dir_all(paths.run()).map_err(|e| e.to_string())?;
    let errlog = paths.run().join("engine-output.log");
    let err = std::fs::File::create(&errlog).map_err(|e| e.to_string())?;
    let mut child = Command::new(&exe)
        .arg("run")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::from(err))
        .creation_flags(0x0800_0000)
        .spawn()
        .map_err(|e| format!("cannot start {}: {e}", exe.display()))?;

    let job = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
    if !job.is_null() {
        let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        unsafe {
            SetInformationJobObject(
                job,
                JobObjectExtendedLimitInformation,
                &info as *const _ as *const _,
                std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            );
            AssignProcessToJobObject(job, child.as_raw_handle() as HANDLE);
        }
    }

    let ready = wait_ready(paths, 30, || match child.try_wait() {
        Ok(Some(status)) => {
            let out = std::fs::read_to_string(&errlog).unwrap_or_default();
            let reason = out.lines().rev().find(|l| l.contains("error")).unwrap_or(out.lines().last().unwrap_or("")).trim().to_string();
            Err(format!("the CertSync engine stopped ({status}): {reason}"))
        }
        _ => Ok(()),
    });
    let backend = Backend { mode: Mode::Standalone, child: Some(child), job };
    ready.map(|_| backend)
}

/// Picks the mode from the machine: an installed service wins, otherwise a private engine is started.
pub fn connect() -> Result<(Backend, Client), String> {
    let paths = Paths::resolve(None);
    service::adopt_old_data(&paths)?;
    match service::query()? {
        Some(state) => {
            if state != ServiceState::Running {
                service::start()?;
            }
            let c = wait_ready(&paths, 30, || Ok(()))?;
            Ok((Backend { mode: Mode::Service, child: None, job: std::ptr::null_mut() }, c))
        }
        None => {
            if let Ok(c) = client(&paths)
                && c.get::<UiState>("/api/state").is_ok() {
                    // Another CertSync window or a manual `certsyncmgr run` already serves this machine.
                    return Ok((Backend { mode: Mode::Standalone, child: None, job: std::ptr::null_mut() }, c));
                }
            let b = start_child(&paths)?;
            let c = client(&paths)?;
            Ok((b, c))
        }
    }
}

pub fn switch_to_service(old: Backend, account: String, password: String) -> Result<(Backend, Client), String> {
    let paths = Paths::resolve(None);
    drop(old);
    std::thread::sleep(Duration::from_millis(500));
    let exe = cli_exe()?;
    service::install(&exe, None, Some(account.trim()), Some(&password))?;
    service::start()?;
    let c = wait_ready(&paths, 30, || Ok(()))?;
    Ok((Backend { mode: Mode::Service, child: None, job: std::ptr::null_mut() }, c))
}

pub fn switch_to_standalone(old: Backend) -> Result<(Backend, Client), String> {
    let paths = Paths::resolve(None);
    drop(old);
    service::uninstall()?;
    std::thread::sleep(Duration::from_millis(500));
    let b = start_child(&paths)?;
    let c = client(&paths)?;
    Ok((b, c))
}
