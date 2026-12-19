// Di Windows (release) jangan munculkan jendela konsol hitam.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod app;
mod crypto;
mod jobs;
mod theme;
mod ui_dialogs;
mod ui_explorer;
mod ui_lock;
mod util;
mod vault;

use app::{App, Screen};
use eframe::egui;

fn load_icon() -> Option<egui::IconData> {
    let img = image::load_from_memory(include_bytes!("../assets/icon.png")).ok()?.to_rgba8();
    Some(egui::IconData { width: img.width(), height: img.height(), rgba: img.into_raw() })
}

fn main() -> eframe::Result {
    let mut viewport = egui::ViewportBuilder::default()
        .with_title(app::APP_NAME)
        .with_inner_size([1180.0, 740.0])
        .with_min_inner_size([860.0, 540.0])
        .with_drag_and_drop(true);
    if let Some(icon) = load_icon() {
        viewport = viewport.with_icon(icon);
    }
    let options = eframe::NativeOptions { viewport, ..Default::default() };
    eframe::run_native(app::APP_NAME, options, Box::new(|cc| Ok(Box::new(App::new(cc)))))
}

impl eframe::App for App {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        self.tick();
        let ctx = ui.ctx().clone();
        match self.screen {
            Screen::Unlocked => {
                self.ui_main(ui);
                self.ui_dialogs(&ctx);
            }
            Screen::Setup | Screen::Locked => {
                self.ui_lock(ui);
                self.draw_toasts(&ctx);
            }
        }
    }

    fn clear_color(&self, _visuals: &egui::Visuals) -> [f32; 4] {
        theme::BG.to_normalized_gamma_f32()
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        App::on_exit(self);
    }
}
