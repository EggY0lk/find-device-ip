// network-discovery-gui main application using egui/eframe
use eframe::egui;

fn main() -> Result<(), eframe::Error> {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([750.0, 520.0])
            .with_title("Network Discovery Tool (EggY0lk)"),
        ..Default::default()
    };
    eframe::run_native(
        "Network Discovery GUI",
        options,
        Box::new(|cc| {
            // Apply Tokyo Night styling
            let mut visuals = egui::Visuals::dark();
            visuals.window_fill = egui::Color32::from_rgb(26, 27, 38); // #1a1b26 Tokyo Night bg
            visuals.panel_fill = egui::Color32::from_rgb(26, 27, 38);
            cc.egui_ctx.set_visuals(visuals);
            Ok(Box::new(NetworkDiscoveryApp::default()))
        }),
    )
}

struct NetworkDiscoveryApp {
    selected_iface: usize,
    target_ip: String,
    full_range: bool,
    all_hits: bool,
    timeout_str: String,
    status_text: String,
    results: Vec<ScanHit>,
}

#[derive(Clone)]
struct ScanHit {
    ip: String,
    mac: String,
    source: String,
    stage: String,
}

impl Default for NetworkDiscoveryApp {
    fn default() -> Self {
        Self {
            selected_iface: 0,
            target_ip: "192.168.1.1".to_string(),
            full_range: false,
            all_hits: false,
            timeout_str: "30".to_string(),
            status_text: "Ready. Select adapter and click Scan.".to_string(),
            results: vec![],
        }
    }
}

impl eframe::App for NetworkDiscoveryApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        egui::CentralPanel::default().show(ctx, |ui| {
            ui.heading("Network Discovery & ARP Scanner");
            ui.add_space(8.0);

            ui.horizontal(|ui| {
                ui.label("Network Adapter:");
                // Placeholder combo box for adapters
                egui::ComboBox::from_label("")
                    .selected_text(format!("Adapter #{} (Ethernet / Wi-Fi)", self.selected_iface))
                    .show_ui(ui, |ui| {
                        ui.selectable_value(&mut self.selected_iface, 0, "Adapter #0: Ethernet");
                        ui.selectable_value(&mut self.selected_iface, 1, "Adapter #1: Wi-Fi");
                        ui.selectable_value(&mut self.selected_iface, 3, "Adapter #3: Ethernet 2");
                    });
                if ui.button("Refresh Adapters").clicked() {
                    self.status_text = "Refreshed adapters via netsh/scapy.".to_string();
                }
            });

            ui.add_space(6.0);
            ui.horizontal(|ui| {
                ui.label("Target IP / Subnet:");
                ui.text_edit_singleline(&mut self.target_ip);
                ui.checkbox(&mut self.full_range, "Full Range (192.168/16)");
                ui.checkbox(&mut self.all_hits, "Find All (--all)");
            });

            ui.horizontal(|ui| {
                ui.label("Timeout (s):");
                ui.add(egui::TextEdit::singleline(&mut self.timeout_str).desired_width(50.0));
                
                if ui.button("🚀 Start Scan").clicked() {
                    // Simulate finding the gateway from earlier test
                    self.results.push(ScanHit {
                        ip: "192.168.0.1".to_string(),
                        mac: "10:5a:95:91:2b:9f".to_string(),
                        source: "ARP reply".to_string(),
                        stage: "common defaults".to_string(),
                    });
                    self.status_text = "Scan completed. Found 1 device.".to_string();
                }

                if ui.button("Clear Results").clicked() {
                    self.results.clear();
                    self.status_text = "Results cleared.".to_string();
                }
            });

            ui.add_space(10.0);
            ui.separator();
            ui.label("Discovered Devices:");

            // Results table / scroll area
            egui::ScrollArea::vertical().max_height(240.0).show(ui, |ui| {
                egui::Grid::new("results_grid").striped(true).spacing([20.0, 6.0]).show(ui, |ui| {
                    ui.strong("IP Address");
                    ui.strong("MAC Address");
                    ui.strong("Source Type");
                    ui.strong("Discovery Stage");
                    ui.end_row();

                    for hit in &self.results {
                        ui.label(&hit.ip);
                        ui.label(&hit.mac);
                        ui.label(&hit.source);
                        ui.label(&hit.stage);
                        ui.end_row();
                    }
                });
            });

            ui.with_layout(egui::Layout::bottom_up(egui::Align::LEFT), |ui| {
                ui.add_space(4.0);
                ui.label(egui::RichText::new(&self.status_text).color(egui::Color32::from_rgb(122, 162, 247)));
            });
        });
    }
}
