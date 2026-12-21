//! # IN-APP REPORT & POCKET-BRAIN INSPECTOR
//!
//! Provides a syntax-highlighted in-app inspector for offline ZeroClaw / Pocket-Brain
//! envelopes, tamper-evident custody seals, and plain-text forensic summaries.

use super::theme::{MATRIX_VIOLET, active_palette};
use super::widgets::{PillLevel, copy_button, status_pill, tactical_card};
use crate::exporter::attestation::create_forensic_custody_seal;
use crate::exporter::mitre::{evaluate_mitre_matrix, generate_embedding_hints};
use crate::models::Snapshot;
use eframe::egui::{self, RichText, Stroke, Ui};

/// Sub-view options within the In-App Report Preview Inspector.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum InspectorView {
    #[default]
    PlainTextReport,
    CustodySealJson,
    PocketBrainV2,
}

impl InspectorView {
    pub fn label(&self) -> &'static str {
        match self {
            Self::PlainTextReport => "1. FORMATTED REPORT",
            Self::CustodySealJson => "2. CUSTODY SEAL JSON",
            Self::PocketBrainV2 => "3. AI INTAKE SCHEMA",
        }
    }

    pub const ALL: [InspectorView; 3] = [
        InspectorView::PlainTextReport,
        InspectorView::CustodySealJson,
        InspectorView::PocketBrainV2,
    ];
}

/// Renders the complete In-App Report Preview & Payload Inspector view.
pub fn render_report_inspector(ui: &mut Ui, snapshot: &Snapshot, current_view: &mut InspectorView) {
    let pal = active_palette(ui.ctx());
    tactical_card(
        ui,
        "REPORT PREVIEW & CRYPTOGRAPHIC ARTIFACT INSPECTOR",
        Some("Formatted Summary, Custody Seal & Optional AI Schema"),
        MATRIX_VIOLET,
        |ui| {
            ui.label(
                RichText::new(
                    "Preview the formatted audit report, tamper-evident Merkle/TPM custody seal, or optional \
                     offline AI intake schema before sealing to an encrypted CRTXPQC1 (.dat) archive.",
                )
                .small()
                .color(pal.text_muted),
            );
            ui.add_space(8.0);

            // Sub-view selector tabs
            ui.horizontal(|ui| {
                for view in InspectorView::ALL {
                    let is_active = *current_view == view;
                    let bg = if is_active { pal.elevated } else { pal.card };
                    let color = if is_active {
                        pal.accent
                    } else {
                        pal.text_muted
                    };

                    let btn = egui::Button::new(
                        RichText::new(view.label())
                            .size(11.0)
                            .monospace()
                            .color(color),
                    )
                    .fill(bg)
                    .stroke(Stroke::new(
                        1.0_f32,
                        if is_active { pal.accent } else { pal.border },
                    ));

                    if ui.add(btn).clicked() {
                        *current_view = view;
                    }
                }
            });

            ui.add_space(10.0);

            // Content Viewer
            match *current_view {
                InspectorView::PocketBrainV2 => render_pocket_v2_preview(ui, snapshot),
                InspectorView::CustodySealJson => render_seal_json_preview(ui, snapshot),
                InspectorView::PlainTextReport => render_plain_text_preview(ui, snapshot),
            }
        },
    );
}

/// Previews the Pocket-Brain v2 RAG JSON payload.
fn render_pocket_v2_preview(ui: &mut Ui, snapshot: &Snapshot) {
    let pal = active_palette(ui.ctx());
    let matrix = evaluate_mitre_matrix(snapshot);
    let hints = generate_embedding_hints(snapshot, &matrix);

    ui.horizontal(|ui| {
        status_pill(
            ui,
            "OPTIONAL AI INTAKE SCHEMA (USE --pocket OR cortex --decode --llm-prompt)",
            PillLevel::Info,
        );
        ui.label(
            RichText::new(format!("Summary Hints: {}", hints.len()))
                .small()
                .color(pal.text_muted),
        );
    });
    ui.add_space(6.0);

    let json_preview = format!(
        "{{\n  \"schema\": \"iris.pocket-brain.snapshot.v2\",\n  \"scores\": {{\n    \"confidence\": {:.4},\n    \"scrutiny\": {:.4}\n  }},\n  \"mitre_matrix_count\": {},\n  \"embedding_chunks\": [\n{}\n  ]\n}}",
        snapshot.confidence_score,
        snapshot.scrutiny_score,
        matrix.len(),
        hints
            .iter()
            .map(|h| format!("    \"{}\"", h.replace('"', "\\\"")))
            .collect::<Vec<_>>()
            .join(",\n")
    );

    render_code_box(ui, &json_preview);
}

/// Previews the tamper-evident Forensic Custody Seal JSON.
fn render_seal_json_preview(ui: &mut Ui, snapshot: &Snapshot) {
    let seal = create_forensic_custody_seal(snapshot);
    let seal_json =
        serde_json::to_string_pretty(&seal).unwrap_or_else(|_| "Serialization error".to_string());

    ui.horizontal(|ui| {
        status_pill(ui, "SCHEMA: iris.attestation.v1", PillLevel::Secure);
        ui.label(
            RichText::new(format!("Merkle Root: {}", seal.merkle_root_hex))
                .small()
                .monospace(),
        );
    });
    ui.add_space(6.0);

    render_code_box(ui, &seal_json);
}

/// Previews the human-readable plain text audit report.
fn render_plain_text_preview(ui: &mut Ui, snapshot: &Snapshot) {
    let pal = active_palette(ui.ctx());
    ui.horizontal(|ui| {
        status_pill(
            ui,
            "FORMATTED REPORT PREVIEW (ENCRYPTED ON EXPORT)",
            PillLevel::Secure,
        );
        ui.label(
            RichText::new("Sealed as CRTXPQC1 (.txt.dat) when exported from UI")
                .small()
                .color(pal.text_muted),
        );
    });
    ui.add_space(6.0);

    let timestamp = chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
    let report = crate::exporter::report::format_comprehensive_report(snapshot, &timestamp, false);

    render_code_box(ui, &report);
}

/// Renders a monospace code box with a copy-to-clipboard action.
fn render_code_box(ui: &mut Ui, code: &str) {
    let pal = active_palette(ui.ctx());
    ui.horizontal(|ui| {
        ui.label(
            RichText::new(format!("PAYLOAD SIZE: {} bytes", code.len()))
                .monospace()
                .small()
                .color(pal.text_muted),
        );
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            copy_button(ui, code);
        });
    });
    ui.add_space(4.0);

    let frame = egui::Frame::none()
        .fill(pal.bg)
        .stroke(Stroke::new(1.0_f32, pal.border))
        .rounding(eframe::egui::Rounding::same(4.0))
        .inner_margin(egui::Margin::same(10.0));

    frame.show(ui, |ui| {
        ui.set_min_height(200.0);
        egui::ScrollArea::vertical().show(ui, |ui| {
            ui.label(
                RichText::new(code)
                    .monospace()
                    .size(10.5)
                    .color(pal.text_primary),
            );
        });
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{SensorCategory, SensorResult};

    #[test]
    fn test_report_inspector_renders_all_views() {
        let ctx = egui::Context::default();
        let snapshot =
            Snapshot::from_results(vec![SensorResult::new(SensorCategory::Armor, "Hardened")]);

        for view in InspectorView::ALL {
            let mut current = view;
            let _ = ctx.run(egui::RawInput::default(), |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| {
                    render_report_inspector(ui, &snapshot, &mut current);
                });
            });
        }
    }
}
