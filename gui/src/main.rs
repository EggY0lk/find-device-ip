#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
// Front end for find-device-ip.exe, which sits next to this binary.
use eframe::egui;
use std::process::Command;
use std::sync::mpsc::{Receiver, channel};

fn main() -> eframe::Result {
    eframe::run_native(
        "Find Device IP",
        Default::default(),
        Box::new(|cc| {
            cc.egui_ctx.set_zoom_factor(1.25);
            let mut app = App {
                timeout: 30,
                ..Default::default()
            };
            app.run(&cc.egui_ctx, vec!["--list".into()]);
            Ok(Box::new(app))
        }),
    )
}

#[derive(Default)]
struct App {
    iface: String,
    targets: String,
    full_range: bool,
    all_hits: bool,
    timeout: u32,
    output: String,
    pending: Option<Receiver<String>>,
}

fn discover(args: &[String]) -> String {
    let exe = std::env::current_exe()
        .map(|p| p.with_file_name(format!("find-device-ip{}", std::env::consts::EXE_SUFFIX)));
    let result = exe.and_then(|exe| {
        let mut cmd = Command::new(exe);
        cmd.args(args).env("PYTHONIOENCODING", "utf-8");
        #[cfg(windows)]
        std::os::windows::process::CommandExt::creation_flags(&mut cmd, 0x0800_0000); // no console
        cmd.output()
    });
    match result {
        Ok(out) => format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        ),
        Err(e) => format!("Could not run find-device-ip: {e}"),
    }
}

impl App {
    fn run(&mut self, ctx: &egui::Context, args: Vec<String>) {
        let (tx, rx) = channel();
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let _ = tx.send(discover(&args));
            ctx.request_repaint();
        });
        self.output = "Working...".into();
        self.pending = Some(rx);
    }
}

impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, _: &mut eframe::Frame) {
        if let Some(text) = self.pending.as_ref().and_then(|rx| rx.try_recv().ok()) {
            self.output = text;
            self.pending = None;
        }
        egui::CentralPanel::default().show(ctx, |ui| {
            egui::widgets::global_theme_preference_buttons(ui);
            ui.add_enabled_ui(self.pending.is_none(), |ui| {
                ui.horizontal(|ui| {
                    ui.label("Adapter (index or name):");
                    ui.text_edit_singleline(&mut self.iface);
                    if ui.button("List adapters").clicked() {
                        self.run(ctx, vec!["--list".into()]);
                    }
                });
                ui.horizontal(|ui| {
                    ui.label("Target IPs (optional):");
                    ui.text_edit_singleline(&mut self.targets);
                });
                ui.horizontal(|ui| {
                    ui.checkbox(&mut self.full_range, "Full 192.168/16");
                    ui.checkbox(&mut self.all_hits, "Find all");
                    ui.label("Timeout (s):");
                    ui.add(egui::DragValue::new(&mut self.timeout).range(1..=3600));
                });
                let ready = !self.iface.trim().is_empty();
                if ui.add_enabled(ready, egui::Button::new("Scan")).clicked() {
                    let mut args = vec![
                        format!("--iface={}", self.iface.trim()),
                        format!("--timeout={}", self.timeout),
                    ];
                    if !self.targets.trim().is_empty() {
                        args.push(format!("--target-ips={}", self.targets.trim()));
                    }
                    if self.full_range {
                        args.push("--full-range".into());
                    }
                    if self.all_hits {
                        args.push("--all".into());
                    }
                    self.run(ctx, args);
                }
            });
            ui.separator();
            egui::ScrollArea::both().show(ui, |ui| ui.label(egui::RichText::new(&self.output).monospace().strong()));
        });
    }
}
