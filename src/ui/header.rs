//! # GLOBAL TACTICAL HUD HEADER
//!
//! Renders the top-level persistent HUD header for Cortex:
//! * Host metadata, privilege level, and architecture badges.
//! * Executive Triad Radial Gauges:
//!   - Hardening Index (0–100%)
//!   - Watcher Scrutiny (0–100%)
//!   - Adversary Feasibility Index (AFI, 0–100%)

use super::theme::posture_tag;
use super::widgets::{PillLevel, radial_gauge, status_pill};
use crate::models::Snapshot;
use eframe::egui::{self, Align, Layout, RichText, Ui};

/// Renders the complete tactical cockpit header HUD (backward-compatible wrapper).
#[allow(dead_code)]
pub fn render_header(ui: &mut Ui, snapshot: &Snapshot, afi_score: f32) {
    let mut guided = true;
    let mut light = false;
    render_header_with_controls(ui, snapshot, afi_score, &mut guided, &mut light);
}

/// Renders the tactical cockpit header HUD with Guided/Analyst lens and Dark/Light theme controls.
pub fn render_header_with_controls(
    ui: &mut Ui,
    snapshot: &Snapshot,
    afi_score: f32,
    guided_mode: &mut bool,
    light_theme: &mut bool,
) {
    let pal = super::theme::active_palette(ui.ctx());
    let frame = egui::Frame::none()
        .fill(pal.card)
        .stroke(egui::Stroke::new(1.0_f32, pal.border))
        .rounding(egui::Rounding::same(6.0))
        .inner_margin(egui::Margin::symmetric(14.0, 10.0));

    frame.show(ui, |ui| {
        // --- 1. Top Metadata Bar ---
        ui.horizontal(|ui| {
            // Right-aligned Controls, Host & Security Badges
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                let theme_label = if *light_theme { "DARK MODE" } else { "LIGHT MODE" };
                if ui
                    .button(RichText::new(theme_label).small())
                    .on_hover_text("Switch between Obsidian Dark and High-Clarity Light palette")
                    .clicked()
                {
                    *light_theme = !*light_theme;
                }

                let lens_label = if *guided_mode {
                    "VIEW: GUIDED BRIEF"
                } else {
                    "VIEW: TECHNICAL ANALYST"
                };
                if ui
                    .button(RichText::new(lens_label).small().strong().color(pal.accent))
                    .on_hover_text("Toggle between plain-English Guided Brief and raw Technical Analyst telemetry")
                    .clicked()
                {
                    *guided_mode = !*guided_mode;
                }

                // Engine Mode Badge
                status_pill(ui, "READ-ONLY", PillLevel::Info);

                // Admin Privilege Badge
                let is_admin = crate::utils::is_admin();
                if is_admin {
                    status_pill(ui, "ELEVATED ADMIN", PillLevel::Secure);
                } else {
                    status_pill(ui, "RESTRICTED USER", PillLevel::Warning).on_hover_text(
                        "Run elevated (Administrator) for full DriverRadar, EtwTiScanner, UefiSensor, HVCI, and Credential Guard telemetry.",
                    );
                }

                // Hostname Badge
                let host = std::env::var("COMPUTERNAME")
                    .or_else(|_| std::env::var("HOSTNAME"))
                    .unwrap_or_else(|_| "TARGET-HOST".to_string());
                ui.label(
                    RichText::new(format!("HOST: {host}"))
                        .size(11.0)
                        .monospace()
                        .color(pal.text_muted),
                );
            });
        });

        ui.add_space(8.0);
        ui.separator();
        ui.add_space(8.0);

        // --- 2. Executive Triad Radial Gauges (Balanced 3-Column Grid) ---
        ui.columns(3, |cols| {
            // Triad 1 (Left): Hardening Posture
            let hard_score = snapshot.confidence_score;
            let hard_color = if hard_score >= 0.8 {
                pal.emerald
            } else if hard_score >= 0.5 {
                pal.amber
            } else {
                pal.crimson
            };
            let hard_tag = posture_tag(hard_score);
            cols[0].vertical_centered(|ui| {
                radial_gauge(ui, hard_score, "HARDENING", hard_color, 76.0);
                ui.add_space(2.0);
                ui.label(
                    RichText::new(format!("[{hard_tag}] Defense Strength · Higher = Safer"))
                        .size(10.5)
                        .strong()
                        .color(hard_color),
                );
            });

            // Triad 2 (Center): Watcher Scrutiny
            let scrut_score = snapshot.scrutiny_score;
            let scrut_color = pal.amber;
            cols[1].vertical_centered(|ui| {
                radial_gauge(ui, scrut_score, "SCRUTINY", scrut_color, 76.0);
                ui.add_space(2.0);
                let scrut_tag = if scrut_score >= 0.7 {
                    "HEAVY"
                } else if scrut_score >= 0.4 {
                    "MODERATE"
                } else {
                    "LOW"
                };
                ui.label(
                    RichText::new(format!("[{scrut_tag}] AV/EDR Monitoring Activity"))
                        .size(10.5)
                        .strong()
                        .color(scrut_color),
                );
            });

            // Triad 3 (Right): Adversary Feasibility Index (AFI)
            let clamped_afi = afi_score.clamp(0.0, 1.0);
            let afi_color = if clamped_afi >= 0.6 {
                pal.crimson
            } else if clamped_afi >= 0.3 {
                pal.amber
            } else {
                pal.emerald
            };
            cols[2].vertical_centered(|ui| {
                radial_gauge(ui, clamped_afi, "FEASIBILITY", afi_color, 76.0);
                ui.add_space(2.0);
                let afi_tag = if clamped_afi >= 0.6 {
                    "HIGH RISK"
                } else if clamped_afi >= 0.3 {
                    "ELEVATED"
                } else {
                    "LOW RISK"
                };
                ui.label(
                    RichText::new(format!("[{afi_tag}] Attack Risk · Lower = Safer"))
                        .size(10.5)
                        .strong()
                        .color(afi_color),
                );
            });
        });
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{SensorCategory, SensorResult, Snapshot};

    #[test]
    fn test_header_renders_without_panic_and_omits_cortex_brand_label() {
        let ctx = egui::Context::default();
        let snapshot =
            Snapshot::from_results(vec![SensorResult::new(SensorCategory::Armor, "Hardened")]);

        let out = ctx.run(egui::RawInput::default(), |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| {
                render_header(ui, &snapshot, 0.25);
            });
        });
        let texts = super::super::widgets::collect_egui_text(&out.shapes);
        assert!(
            !texts.iter().any(|t| t.trim() == "CORTEX"),
            "Header should not render standalone CORTEX label"
        );
    }
}
