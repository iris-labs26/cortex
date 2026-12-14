//! # KERNEL MINIFILTER ALTITUDE LADDER VISUALIZER
//!
//! Renders an interactive vertical altitude ladder visualizing registered filesystem
//! minifilter drivers and kernel interceptors across Microsoft Standard Altitude Bands (400,000 to 0).

use super::super::theme::{ALERT_CRIMSON, TACTICAL_AMBER, TELEMETRY_CYAN, active_palette};
use super::super::widgets::tactical_card;
use crate::sensors::countermeasures::minifilter::KNOWN_EDR_ALTITUDES;
use eframe::egui::{self, Color32, Pos2, Rect, RichText, Sense, Stroke, Ui, Vec2};

/// Minifilter altitude band definition.
pub struct AltitudeBand {
    pub min_alt: u32,
    pub max_alt: u32,
    pub name: &'static str,
    pub purpose: &'static str,
    pub color: Color32,
}

pub const ALTITUDE_BANDS: &[AltitudeBand] = &[
    AltitudeBand {
        min_alt: 320_000,
        max_alt: 329_999,
        name: "FSFilter Anti-Virus / EDR",
        purpose: "Activity Monitors & Threat Interception",
        color: ALERT_CRIMSON,
    },
    AltitudeBand {
        min_alt: 260_000,
        max_alt: 269_999,
        name: "FSFilter Continuous Backup",
        purpose: "System Forensics & Shadow Volume",
        color: TACTICAL_AMBER,
    },
    AltitudeBand {
        min_alt: 140_000,
        max_alt: 149_999,
        name: "FSFilter Encryption / DLP",
        purpose: "Data Loss Prevention & File Encryption",
        color: TELEMETRY_CYAN,
    },
    AltitudeBand {
        min_alt: 40_000,
        max_alt: 49_999,
        name: "FSFilter Virtualization",
        purpose: "Container & VHD Filesystem Emulation",
        color: Color32::from_rgb(129, 140, 248),
    },
];

/// Renders the complete Minifilter Altitude Stack Visualizer.
pub fn render_minifilter_ladder(ui: &mut Ui, watchers_text: &str) {
    let pal = active_palette(ui.ctx());
    tactical_card(
        ui,
        "KERNEL MINIFILTER ALTITUDE STACK (FLTMGR.SYS)",
        Some("Kernel Interception Depth: 400,000 to 0"),
        TELEMETRY_CYAN,
        |ui| {
            ui.label(
                RichText::new(
                    "The Windows Filter Manager organizes kernel drivers strictly by altitude. \
                     EDR and Antivirus sensors occupy the highest non-filter band (320,000–329,999) \
                     to intercept all file I/O operations before child drivers."
                ).small().color(pal.text_muted)
            );
            ui.add_space(10.0);

            // 1. Interactive Altitude Ladder Canvas
            let ladder_height = 220.0;
            let (rect, _) = ui.allocate_exact_size(
                Vec2::new(ui.available_width(), ladder_height),
                Sense::hover(),
            );
            let painter = ui.painter();

            // Background canvas
            painter.rect_filled(rect, 4.0, pal.bg);
            painter.rect_stroke(rect, 4.0, Stroke::new(1.0_f32, pal.border));

            // Axis line (left margin)
            let axis_x = rect.left() + 90.0;
            painter.line_segment(
                [
                    Pos2::new(axis_x, rect.top() + 15.0),
                    Pos2::new(axis_x, rect.bottom() - 15.0),
                ],
                Stroke::new(2.0_f32, pal.border),
            );

            // Draw Standard Altitude Bands
            for band in ALTITUDE_BANDS {
                let y_top =
                    map_altitude_to_y(band.max_alt, rect.top() + 15.0, rect.bottom() - 15.0);
                let y_bottom =
                    map_altitude_to_y(band.min_alt, rect.top() + 15.0, rect.bottom() - 15.0);
                let band_rect = Rect::from_min_max(
                    Pos2::new(axis_x + 10.0, y_top),
                    Pos2::new(rect.right() - 15.0, y_bottom),
                );

                // Band fill & border
                let band_bg = Color32::from_rgba_unmultiplied(
                    band.color.r(),
                    band.color.g(),
                    band.color.b(),
                    25,
                );
                painter.rect_filled(band_rect, 0.0, band_bg);
                painter.rect_stroke(
                    band_rect,
                    0.0,
                    Stroke::new(1.0_f32, band.color.gamma_multiply(0.7)),
                );

                // Band label
                painter.text(
                    Pos2::new(axis_x + 16.0, y_top + 4.0),
                    egui::Align2::LEFT_TOP,
                    format!("{} [{} - {}]", band.name, band.min_alt, band.max_alt),
                    egui::FontId::monospace(10.0),
                    band.color,
                );

                // Altitude ticks on axis
                painter.line_segment(
                    [
                        Pos2::new(axis_x - 5.0, y_top),
                        Pos2::new(axis_x + 5.0, y_top),
                    ],
                    Stroke::new(1.2_f32, band.color),
                );
                painter.text(
                    Pos2::new(axis_x - 8.0, y_top),
                    egui::Align2::RIGHT_CENTER,
                    format!("{}", band.max_alt),
                    egui::FontId::monospace(9.0),
                    pal.text_muted,
                );
            }

            ui.add_space(10.0);

            // 2. Known Registered EDR Sensors Table
            ui.label(
                RichText::new("KNOWN EDR/AV REGISTERED ALTITUDE ASSIGNMENTS:")
                    .strong()
                    .size(11.0)
                    .color(pal.text_primary),
            );
            ui.add_space(4.0);

            let detected_any = watchers_text.contains("Kernel Minifilter Radar")
                && watchers_text.contains("REGISTERED");

            ui.columns(2, |columns| {
                for (idx, (alt, name)) in KNOWN_EDR_ALTITUDES.iter().enumerate() {
                    let col_idx = idx % 2;
                    let is_active = watchers_text.contains(alt) || watchers_text.contains(name);
                    let color = if is_active {
                        pal.crimson
                    } else if detected_any {
                        pal.text_muted
                    } else {
                        pal.emerald
                    };

                    columns[col_idx].horizontal(|ui| {
                        ui.label(
                            RichText::new(format!("[{alt}]"))
                                .monospace()
                                .strong()
                                .color(color),
                        );
                        ui.label(RichText::new(*name).small().color(if is_active {
                            pal.text_primary
                        } else {
                            pal.text_muted
                        }));
                    });
                }
            });
        },
    );
}

/// Maps altitude number (400,000 down to 0) to screen pixel Y coordinates.
fn map_altitude_to_y(altitude: u32, y_top: f32, y_bottom: f32) -> f32 {
    let clamped = altitude.min(400_000) as f32;
    let fraction = 1.0 - (clamped / 400_000.0);
    y_top + fraction * (y_bottom - y_top)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_altitude_mapping() {
        let top = 10.0;
        let bottom = 210.0;
        assert_eq!(map_altitude_to_y(400_000, top, bottom), top);
        assert_eq!(map_altitude_to_y(0, top, bottom), bottom);
        assert!((map_altitude_to_y(200_000, top, bottom) - 110.0).abs() < 1.0);
    }

    #[test]
    fn test_minifilter_ladder_renders_without_panic() {
        let ctx = egui::Context::default();
        let _ = ctx.run(egui::RawInput::default(), |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| {
                render_minifilter_ladder(ui, "No active minifilters");
            });
        });
    }
}
