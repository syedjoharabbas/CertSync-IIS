#![cfg_attr(windows, windows_subsystem = "windows")]

#[cfg(windows)]
mod app;
#[cfg(windows)]
mod backend;
#[cfg(windows)]
mod board;
#[cfg(windows)]
mod client;
#[cfg(windows)]
mod find;
#[cfg(windows)]
mod pages;
#[cfg(windows)]
mod review;
#[cfg(windows)]
mod settings;
#[cfg(windows)]
mod theme;

#[cfg(windows)]
fn main() -> eframe::Result {
    let options = eframe::NativeOptions {
        viewport: eframe::egui::ViewportBuilder::default()
            .with_title("CertSync Manager")
            .with_inner_size([1280.0, 820.0])
            .with_min_inner_size([900.0, 560.0])
            .with_icon(theme::app_icon()),
        ..Default::default()
    };
    eframe::run_native("CertSync Manager", options, Box::new(|cc| Ok(Box::new(app::CertSyncApp::new(cc)))))
}

#[cfg(not(windows))]
fn main() {
    eprintln!("The desktop app is for Windows; use certsyncmgr and a browser instead.");
}
