// no windows_subsystem attribute: the binary doubles as a CLI for cron/CI

mod api;
mod backup;
mod cli;
mod config;
mod diff;
mod restore;
mod retention;
mod snapshot;
#[cfg(feature = "gui")]
mod app;
#[cfg(feature = "gui")]
mod theme;
#[cfg(feature = "gui")]
mod ui;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if let Some(code) = cli::run(&args) {
        std::process::exit(code);
    }
    #[cfg(feature = "gui")]
    {
        let opts = eframe::NativeOptions {
            viewport: eframe::egui::ViewportBuilder::default()
                .with_title("Vault Backup")
                .with_app_id("vault-backup")
                .with_inner_size([1240.0, 780.0])
                .with_min_inner_size([900.0, 560.0]),
            ..Default::default()
        };
        if let Err(e) = eframe::run_native("Vault Backup", opts, Box::new(|cc| Ok(Box::new(app::App::new(cc))))) {
            eprintln!("vault-backup: {e}");
            std::process::exit(1);
        }
    }
    #[cfg(not(feature = "gui"))]
    {
        eprintln!("built without the gui, see vault-backup --help");
        std::process::exit(2);
    }
}
