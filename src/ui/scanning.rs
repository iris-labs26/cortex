//! # TACTICAL SCANNING SEQUENCER & SENSOR RADAR
//!
//! Renders the live tactical scanning sequence with an authentic 60 FPS rotating
//! radar reticle, concurrent sensor task matrix, elapsed timer, and streaming event ticker.

use super::icons::paint_radar;
use super::theme::active_palette;
use super::widgets::{PillLevel, status_pill};
use eframe::egui::{self, Pos2, Rect, RichText, Rounding, Sense, Stroke, Ui, Vec2};

/// All 19 sensors dispatched concurrently by the Cortex Engine.
pub const DISPATCHED_SENSORS: &[(&str, &str)] = &[
    ("WATCHERS", "SecurityCenter2 & Agent Monitor"),
    ("ARMOR", "Secure Boot, VBS & TPM Policy"),
    ("REGISTRY", "LSA PPL, WDigest & SMBv1 Audit"),
    ("INTEGRITY", "BYOVD Vulnerable Driver Blocklist"),
    ("SURFACE", "Extended TCP Sockets & Exposure"),
    ("VITALS", "Host Telemetry, CPU & RAM Load"),
    ("STIG_CG", "Credential Guard & Isolated LSA"),
    ("STIG_CET", "Hardware CET Shadow Stacks & DEP"),
    ("STIG_WDAC", "Windows Defender Application Control"),
    ("EDR_HOOKS", "In-Memory NTDLL Inline Detours"),
    ("EDR_FLT", "Kernel Minifilter Altitude Radar"),
    ("EDR_ETW", "Threat-Intelligence Autologgers"),
    ("DRIVER_RADAR", "Unsigned & BYOVD Kernel Drivers"),
    ("ETW_TI", "ETW-TI Provider & Session Integrity"),
    ("UEFI", "UEFI Secure Boot & Firmware Audit"),
    ("MEM_ANOMALY", "Unbacked RX Memory & Hollowing"),
    ("NET_RADAR", "Stealth Listener & Socket Telemetry"),
    ("HVCI", "Hypervisor Code Integrity (VBS/HVCI)"),
    ("PQC_RADAR", "Post-Quantum Crypto & Hybrid KEM"),
];

/// Operator action triggered from the Scanner / Sensor Matrix view.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScannerAction {
    None,
    ScanAll,
    RunSensor(&'static str),
    OpenDecrypt,
    ToggleHelp,
}

pub(crate) fn sanitize_ticker_text(input: &str) -> String {
    input
        .replace('\u{FE0F}', "")
        .replace('✅', "[OK]")
        .replace("⚠️", "[!]")
        .replace('⚠', "[!]")
        .replace('❌', "[X]")
        .replace('ℹ', "[i]")
        .replace('⏱', "[TIME]")
        .replace('🧠', "[MEM]")
        .replace('🔥', "[PROC]")
        .replace('🌐', "[NET]")
        .replace('🛡', "[ARMOR]")
        .replace('👥', "[USER]")
        .replace('⚡', "")
}

/// Renders the tactical scanner interface (backward-compatible wrapper).
#[allow(dead_code)]
pub fn render_tactical_scanner(
    ui: &mut Ui,
    current_progress: f32,
    last_message: &str,
    recent_messages: &[String],
    sweep_angle: f32,
    elapsed_secs: f32,
) {
    let _ = render_tactical_scanner_interactive(
        ui,
        current_progress,
        last_message,
        recent_messages,
        sweep_angle,
        elapsed_secs,
        true,
    );
}

/// Renders the interactive Scanner & 19-Sensor Launcher view, returning any `ScannerAction`.
pub fn render_tactical_scanner_interactive(
    ui: &mut Ui,
    current_progress: f32,
    last_message: &str,
    recent_messages: &[String],
    sweep_angle: f32,
    elapsed_secs: f32,
    is_scanning: bool,
) -> ScannerAction {
    let pal = active_palette(ui.ctx());
    let mut action = ScannerAction::None;

    ui.vertical_centered(|ui| {
        ui.add_space(12.0);

        ui.label(
            RichText::new("NON-INVASIVE FORENSIC AUDIT · ASYMMETRIC COMPUTE · READ-ONLY")
                .size(11.0)
                .italics()
                .color(pal.text_muted),
        );
        ui.add_space(12.0);

        // Radar Reticle (Central Visualizer)
        let radar_size = 120.0;
        let (radar_rect, _) = ui.allocate_exact_size(Vec2::splat(radar_size), Sense::hover());
        let painter = ui.painter();
        painter.rect_filled(radar_rect, 6.0, pal.card);
        painter.rect_stroke(radar_rect, 6.0, Stroke::new(1.0_f32, pal.border));
        paint_radar(painter, radar_rect, sweep_angle, pal.accent);

        ui.add_space(10.0);

        // Status, Primary SCAN ALL Action & Elapsed Time
        ui.horizontal(|ui| {
            ui.add_space(ui.available_width() * 0.22);
            if is_scanning {
                status_pill(ui, "SCANNING ACTIVE", PillLevel::Info);
            } else {
                status_pill(
                    ui,
                    "READY — SELECT SCAN ALL OR RUN MODULE",
                    PillLevel::Secure,
                );
                if ui
                    .add(
                        egui::Button::new(
                            RichText::new("SCAN ALL (19 SENSORS)")
                                .strong()
                                .size(12.0)
                                .color(pal.text_primary),
                        )
                        .fill(super::theme::ThemePalette::blend(
                            pal.elevated,
                            pal.accent,
                            0.25,
                        ))
                        .stroke(Stroke::new(1.5_f32, pal.accent)),
                    )
                    .clicked()
                {
                    action = ScannerAction::ScanAll;
                }
                if ui
                    .add(
                        egui::Button::new(
                            RichText::new("DECRYPT (.DAT) [D]")
                                .strong()
                                .size(12.0)
                                .color(pal.text_primary),
                        )
                        .fill(pal.elevated)
                        .stroke(Stroke::new(1.0_f32, pal.border)),
                    )
                    .on_hover_text(
                        "Open and decrypt an encrypted Cortex .dat or .txt.dat report (Hotkey: D)",
                    )
                    .clicked()
                {
                    action = ScannerAction::OpenDecrypt;
                }
                if ui
                    .add(
                        egui::Button::new(
                            RichText::new("SHORTCUTS [?]")
                                .strong()
                                .size(12.0)
                                .color(pal.text_primary),
                        )
                        .fill(pal.elevated)
                        .stroke(Stroke::new(1.0_f32, pal.border)),
                    )
                    .on_hover_text("Show keyboard & Vim shortcuts (Hotkey: ? or F1)")
                    .clicked()
                {
                    action = ScannerAction::ToggleHelp;
                }
            }
            ui.label(
                RichText::new(format!("ELAPSED: {:04.1}s", elapsed_secs))
                    .size(12.0)
                    .monospace()
                    .strong()
                    .color(pal.text_primary),
            );
            ui.label(
                RichText::new(format!("{:.0}%", current_progress * 100.0))
                    .size(12.0)
                    .monospace()
                    .strong()
                    .color(pal.emerald),
            );
        });

        ui.add_space(10.0);

        // Tactical Progress Bar
        let bar_width = (ui.available_width() - 80.0).max(200.0);
        let (bar_rect, _) = ui.allocate_exact_size(Vec2::new(bar_width, 10.0), Sense::hover());
        let painter = ui.painter();
        painter.rect_filled(bar_rect, 4.0, pal.card);
        painter.rect_stroke(bar_rect, 4.0, Stroke::new(1.0_f32, pal.border));

        let filled_width = bar_rect.width() * current_progress.clamp(0.0, 1.0);
        if filled_width > 0.0 {
            let filled_rect = Rect::from_min_max(
                bar_rect.min,
                Pos2::new(bar_rect.min.x + filled_width, bar_rect.max.y),
            );
            painter.rect_filled(filled_rect, 4.0, pal.accent);
        }

        ui.add_space(8.0);

        // Current Active Operation Message
        ui.label(
            RichText::new(sanitize_ticker_text(last_message).to_uppercase())
                .monospace()
                .size(12.0)
                .strong()
                .color(pal.text_primary),
        );

        ui.add_space(12.0);

        // Concurrent Sensor Task Matrix & Streaming Ticker Container
        let frame = egui::Frame::none()
            .fill(pal.card)
            .stroke(Stroke::new(1.0_f32, pal.border))
            .rounding(Rounding::same(6.0))
            .inner_margin(egui::Margin::same(12.0));

        frame.show(ui, |ui| {
            ui.columns(2, |columns| {
                // Column 1: Concurrent 19-Sensor Dispatch Matrix (2 compact sub-columns)
                columns[0].vertical(|ui| {
                    ui.label(
                        RichText::new("19-SENSOR DISPATCH MATRIX (CLICK RUN PER MODULE):")
                            .strong()
                            .size(11.0)
                            .color(pal.text_muted),
                    );
                    ui.add_space(4.0);

                    let mid = DISPATCHED_SENSORS.len().div_ceil(2);
                    ui.columns(2, |subcols| {
                        for (col_idx, chunk) in DISPATCHED_SENSORS.chunks(mid).enumerate() {
                            subcols[col_idx].vertical(|ui| {
                                for (sensor_id, name) in chunk {
                                    let is_done = recent_messages
                                        .iter()
                                        .any(|m| m.contains(sensor_id) || m.contains(name));
                                    ui.horizontal(|ui| {
                                        if is_done {
                                            status_pill(ui, "DONE", PillLevel::Secure);
                                        } else if is_scanning {
                                            status_pill(ui, "RUN", PillLevel::Info);
                                        } else if ui
                                            .add(
                                                egui::Button::new(
                                                    RichText::new("RUN")
                                                        .small()
                                                        .monospace()
                                                        .strong()
                                                        .color(pal.accent),
                                                )
                                                .fill(pal.elevated)
                                                .stroke(Stroke::new(1.0_f32, pal.accent)),
                                            )
                                            .on_hover_text(format!(
                                                "Run {sensor_id} ({name}) individually"
                                            ))
                                            .clicked()
                                        {
                                            action = ScannerAction::RunSensor(sensor_id);
                                        }
                                        ui.label(
                                            RichText::new(*sensor_id)
                                                .monospace()
                                                .strong()
                                                .size(9.5)
                                                .color(pal.text_primary),
                                        )
                                        .on_hover_text(*name);
                                    });
                                    ui.add_space(2.0);
                                }
                            });
                        }
                    });
                });

                // Column 2: Live Telemetry Event Ticker
                columns[1].vertical(|ui| {
                    ui.label(
                        RichText::new("LIVE TELEMETRY EVENT STREAM:")
                            .strong()
                            .size(11.0)
                            .color(pal.text_muted),
                    );
                    ui.add_space(4.0);

                    let ticker_frame = egui::Frame::none()
                        .fill(pal.bg)
                        .stroke(Stroke::new(1.0_f32, pal.border))
                        .rounding(Rounding::same(4.0))
                        .inner_margin(egui::Margin::same(8.0));

                    ticker_frame.show(ui, |ui| {
                        ui.set_min_height(180.0);
                        if recent_messages.is_empty() {
                            ui.label(
                                RichText::new("Click SCAN ALL or RUN on any sensor to begin...")
                                    .monospace()
                                    .small()
                                    .color(pal.text_muted),
                            );
                        } else {
                            for msg in recent_messages.iter().rev().take(7) {
                                ui.label(
                                    RichText::new(format!("> {}", sanitize_ticker_text(msg)))
                                        .monospace()
                                        .size(10.0)
                                        .color(pal.text_primary),
                                );
                                ui.add_space(2.0);
                            }
                        }
                    });
                });
            });
        });
    });

    action
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_tactical_scanner_renders_cleanly_without_title_or_logo() {
        let ctx = egui::Context::default();
        let recent = vec![
            "DISPATCH: Watchers Sensor".to_string(),
            "COMPLETE: Watchers Sensor".to_string(),
        ];

        let out = ctx.run(egui::RawInput::default(), |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| {
                render_tactical_scanner(ui, 0.45, "Scanning", &recent, 1.25, 2.4);
            });
        });
        let texts = super::super::widgets::collect_egui_text(&out.shapes);
        assert!(
            !texts
                .iter()
                .any(|t| t.contains("AUTONOMOUS RECONNAISSANCE ENGINE")),
            "Scanner view should omit the removed title"
        );
        assert!(
            texts
                .iter()
                .any(|t| t.contains("NON-INVASIVE FORENSIC AUDIT")),
            "Scanner view should retain the subtitle"
        );
    }
}
