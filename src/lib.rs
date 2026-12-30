pub mod config;
pub mod iis;
pub mod ps;
pub mod secret;
pub mod util;

/// Executable name of the command-line tool and service, next to the desktop app.
pub const CLI_EXE: &str = "certsync.exe";
pub const GUI_EXE: &str = "CertSyncIIS.exe";