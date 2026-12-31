pub mod acme;
pub mod alerts;
pub mod config;
pub mod engine;
pub mod history;
pub mod iis;
pub mod intake;
pub mod keys;
pub mod lookup;
pub mod npm;
pub mod pfx;
pub mod ps;
pub mod requests;
pub mod secret;
pub mod service;
pub mod sources;
pub mod ssh;
pub mod targets;
pub mod util;
pub mod web;

/// Executable name of the command-line tool and service, next to the desktop app.
pub const CLI_EXE: &str = "certsyncmgr.exe";
pub const GUI_EXE: &str = "CertSyncManager.exe";
