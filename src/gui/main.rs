#![windows_subsystem = "windows"]

mod app;
mod backend;
mod board;
mod client;
mod find;
mod pages;
mod review;
mod settings;
mod theme;

fn main() -> eframe::Result {
    let options = eframe::NativeOptions {
        viewport: eframe::egui::ViewportBuilder::default()
            .with_title("CertSync IIS")
            .with_inner_size([1280.0, 820.0])
            .with_min_inner_size([900.0, 560.0])
            .with_icon(theme::app_icon()),
        ..Default::default()
    };
    eframe::run_native("CertSync IIS", options, Box::new(|cc| Ok(Box::new(app::CertSyncApp::new(cc)))))
}
