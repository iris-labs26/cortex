//! # FORENSIC MERKLE TREE GRAPH & TPM ATTESTATION VISUALIZER
//!
//! Renders an interactive visual node graph of the deterministic Merkle tree envelope
//! and displays hardware-rooted TPM 2.0 Platform Configuration Register (PCR) quotes.

use super::super::theme::{SIGNAL_EMERALD, TELEMETRY_CYAN, active_palette};
use super::super::widgets::{PillLevel, copy_button, status_pill, tactical_card};
use crate::exporter::attestation::{
    MerkleTree, TpmAttestationStatus, create_forensic_custody_seal, hex_encode,
};
use crate::models::Snapshot;
use eframe::egui::{self, Pos2, RichText, Sense, Stroke, Ui, Vec2};

/// Renders the Merkle Tree Graph & Hardware Attestation view.
pub fn render_merkle_graph_view(ui: &mut Ui, snapshot: &Snapshot) {
    let pal = active_palette(ui.ctx());
    let seal = create_forensic_custody_seal(snapshot);
    let tree = MerkleTree::from_snapshot(snapshot);

    // --- Card 1: TPM 2.0 Hardware Platform Attestation ---
    tactical_card(
        ui,
        "TPM 2.0 HARDWARE PLATFORM ATTESTATION (TBS API)",
        Some("Hardware-Rooted Non-Volatile Platform Measurements"),
        TELEMETRY_CYAN,
        |ui| {
            ui.label(
                RichText::new(
                    "Directly queries hardware Platform Configuration Registers (PCR) via Windows TBS (tbs.dll). \
                     Provides cryptographically sealed proof that BIOS/firmware (PCR 0), Secure Boot policies (PCR 7), \
                     and BitLocker access keys (PCR 11) have not been altered."
                ).small().color(pal.text_muted)
            );
            ui.add_space(8.0);

            let status_label = seal.tpm_attestation.status_label();
            ui.horizontal(|ui| {
                let pill_level = match &seal.tpm_attestation {
                    TpmAttestationStatus::Present(_) => PillLevel::Secure,
                    TpmAttestationStatus::Disabled => PillLevel::Warning,
                    TpmAttestationStatus::NotDetected => PillLevel::Critical,
                    TpmAttestationStatus::Unsupported(_) => PillLevel::Muted,
                };
                status_pill(ui, status_label, pill_level);
                ui.label(
                    RichText::new(format!("Signer: {}", seal.signer_identity))
                        .small()
                        .monospace(),
                );
            });
            ui.add_space(8.0);

            // PCR Values Table
            match &seal.tpm_attestation {
                TpmAttestationStatus::Present(quote) => {
                    ui.label(
                        RichText::new(format!("TPM Chip Version: {}", quote.tpm_version))
                            .monospace()
                            .strong(),
                    );
                    ui.add_space(4.0);
                    for pcr in &quote.pcr_values {
                        ui.horizontal(|ui| {
                            ui.label(
                                RichText::new(format!(
                                    "PCR[{:02}] ({}):",
                                    pcr.pcr_index, pcr.algorithm
                                ))
                                .monospace()
                                .strong()
                                .color(TELEMETRY_CYAN),
                            );
                            ui.label(RichText::new(&pcr.digest_hex).monospace().small());
                            copy_button(ui, &pcr.digest_hex);
                        });
                    }
                }
                TpmAttestationStatus::Disabled => {
                    ui.label(RichText::new("TPM 2.0 interface is present on motherboard but disabled in firmware settings.").small().color(pal.text_muted));
                }
                TpmAttestationStatus::NotDetected => {
                    ui.label(
                        RichText::new("No TPM 2.0 cryptoprocessor detected on host system.")
                            .small()
                            .color(pal.text_muted),
                    );
                }
                TpmAttestationStatus::Unsupported(reason) => {
                    ui.label(
                        RichText::new(format!("Host platform attestation note: {reason}"))
                            .small()
                            .color(pal.text_muted),
                    );
                }
            }
        },
    );

    ui.add_space(14.0);

    // --- Card 2: Interactive Merkle Tree Visualizer ---
    tactical_card(
        ui,
        "DETERMINISTIC MERKLE INTEGRITY TREE (SHA-256)",
        Some("Tamper-Evident Multi-Pillar Chain of Custody"),
        SIGNAL_EMERALD,
        |ui| {
            ui.label(
                RichText::new(
                    "Constructs a deterministic binary Merkle tree over all 5 audit pillars (Armor, Scores, Surface, Vitals, Watchers). \
                     Any modification or tampering with any single metric alters the Merkle Root Hash."
                ).small().color(pal.text_muted)
            );
            ui.add_space(10.0);

            let root_hex = tree.root_hex();
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new("MERKLE ROOT HASH:")
                        .strong()
                        .monospace()
                        .color(pal.text_primary),
                );
                ui.label(
                    RichText::new(&root_hex)
                        .strong()
                        .monospace()
                        .color(pal.emerald),
                );
                copy_button(ui, &root_hex);
            });
            ui.add_space(8.0);

            // Visual Tree Graph Canvas
            let canvas_height = 140.0;
            let (canvas_rect, _) = ui.allocate_exact_size(
                Vec2::new(ui.available_width(), canvas_height),
                Sense::hover(),
            );
            let painter = ui.painter();

            painter.rect_filled(canvas_rect, 4.0, pal.bg);
            painter.rect_stroke(canvas_rect, 4.0, Stroke::new(1.0_f32, pal.border));

            // Root Node (Top Center)
            let root_pos = Pos2::new(canvas_rect.center().x, canvas_rect.top() + 20.0);
            painter.circle_filled(root_pos, 5.0, pal.emerald);
            painter.text(
                Pos2::new(root_pos.x, root_pos.y - 12.0),
                egui::Align2::CENTER_BOTTOM,
                "ROOT (SHA-256)",
                egui::FontId::monospace(9.0),
                pal.emerald,
            );

            // Leaf Nodes (Bottom Horizontal Strip)
            let num_leaves = tree.leaf_categories.len();
            let leaf_spacing = (canvas_rect.width() - 40.0) / (num_leaves as f32);
            let leaf_y = canvas_rect.bottom() - 25.0;

            for (idx, cat) in tree.leaf_categories.iter().enumerate() {
                let leaf_x = canvas_rect.left() + 20.0 + (idx as f32 + 0.5) * leaf_spacing;
                let leaf_pos = Pos2::new(leaf_x, leaf_y);

                // Branch line from root to leaf
                painter.line_segment([root_pos, leaf_pos], Stroke::new(1.0_f32, pal.border));

                // Leaf circle node
                painter.circle_filled(leaf_pos, 4.0, pal.accent);
                painter.text(
                    Pos2::new(leaf_pos.x, leaf_pos.y + 10.0),
                    egui::Align2::CENTER_TOP,
                    cat.as_str(),
                    egui::FontId::monospace(9.0),
                    pal.text_primary,
                );
            }

            ui.add_space(10.0);

            // Audit Pillars Leaf Hashes Table
            ui.label(
                RichText::new("AUDIT PILLAR LEAF DIGESTS:")
                    .strong()
                    .size(11.0)
                    .color(pal.text_primary),
            );
            ui.add_space(4.0);

            for (idx, cat) in tree.leaf_categories.iter().enumerate() {
                let leaf_hex = hex_encode(&tree.leaf_hashes[idx]);
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new(format!("* {cat}:"))
                            .monospace()
                            .strong()
                            .color(pal.text_muted),
                    );
                    ui.label(
                        RichText::new(&leaf_hex)
                            .monospace()
                            .small()
                            .color(pal.text_primary),
                    );
                    copy_button(ui, &leaf_hex);
                });
            }
        },
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{SensorCategory, SensorResult};

    #[test]
    fn test_merkle_graph_view_renders_cleanly() {
        let ctx = egui::Context::default();
        let snapshot =
            Snapshot::from_results(vec![SensorResult::new(SensorCategory::Armor, "Hardened")]);

        let _ = ctx.run(egui::RawInput::default(), |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| {
                render_merkle_graph_view(ui, &snapshot);
            });
        });
    }
}
