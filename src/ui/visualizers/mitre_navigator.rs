//! # MITRE ATT&CK ENTERPRISE MATRIX NAVIGATOR
//!
//! Provides an interactive ATT&CK matrix view displaying tactics as columns
//! and evaluated enterprise techniques as risk-colored cards with drill-down findings.

use super::super::theme::{MATRIX_VIOLET, active_palette};
use super::super::widgets::{PillLevel, horizontal_metric_bar, status_pill, tactical_card};
use crate::exporter::mitre::{MitreTactic, MitreTechnique};
use crate::exporter::playbook::synthesize_attack_paths;
use eframe::egui::{self, Color32, RichText, Rounding, Stroke, Ui};

/// Tactical matrix columns in standard kill-chain order.
pub const MATRIX_TACTICS: &[MitreTactic] = &[
    MitreTactic::InitialAccess,
    MitreTactic::Execution,
    MitreTactic::Persistence,
    MitreTactic::PrivilegeEscalation,
    MitreTactic::DefenseEvasion,
    MitreTactic::CredentialAccess,
    MitreTactic::Discovery,
    MitreTactic::LateralMovement,
];

/// Renders the complete MITRE ATT&CK Matrix Navigator view.
pub fn render_mitre_matrix_navigator(
    ui: &mut Ui,
    matrix: &[MitreTechnique],
    afi_map: &std::collections::HashMap<String, f32>,
) {
    let pal = active_palette(ui.ctx());
    tactical_card(
        ui,
        "MITRE ATT&CK ENTERPRISE MATRIX (V15)",
        Some("Tactical Kill-Chain Posture & Adversary Feasibility Breakdown"),
        MATRIX_VIOLET,
        |ui| {
            ui.label(
                RichText::new(
                    "Synthesizes target telemetry across the MITRE ATT&CK Enterprise Matrix. \
                     Techniques are highlighted in Crimson when defensive controls are unconfigured or vulnerable, \
                     and in Emerald when verified hardened or actively mitigated."
                ).small().color(pal.text_muted)
            );
            ui.add_space(8.0);

            // 1. Sorted Tactic Feasibility Risk Bar Graph (Highest Attack Risk First)
            let mut ranked_tactics: Vec<(&MitreTactic, f32)> = MATRIX_TACTICS
                .iter()
                .map(|t| {
                    let score = afi_map.get(t.display_name()).copied().unwrap_or(0.0);
                    (t, score)
                })
                .collect();
            ranked_tactics.sort_by(|a, b| b.1.total_cmp(&a.1));

            ui.columns(2, |columns| {
                for (idx, (tactic, score)) in ranked_tactics.iter().enumerate() {
                    let col = if *score >= 0.6 {
                        pal.crimson
                    } else if *score >= 0.3 {
                        pal.amber
                    } else {
                        pal.emerald
                    };
                    let target_col = &mut columns[idx % 2];
                    horizontal_metric_bar(
                        target_col,
                        tactic.display_name(),
                        *score,
                        col,
                        "Adversary Feasibility Index: Lower % means stronger defense against this tactic.",
                    );
                    target_col.add_space(4.0);
                }
            });

            ui.add_space(14.0);
            ui.separator();
            ui.add_space(8.0);

            // 1.5 Projected Adversary Attack Paths (Kill-Chain Synthesis)
            let attack_paths = synthesize_attack_paths(matrix);
            ui.label(
                RichText::new("PROJECTED ATTACK PATHS (KILL-CHAIN SYNTHESIS):")
                    .strong()
                    .size(12.0)
                    .color(pal.text_primary),
            );
            ui.add_space(6.0);
            if attack_paths.is_empty() {
                status_pill(
                    ui,
                    "DEFENSIVE POSTURE ROBUST — NO EXPOSED ATTACK PATHS",
                    PillLevel::Secure,
                );
            } else {
                for path in attack_paths {
                    let border = if path.critical {
                        pal.crimson
                    } else {
                        pal.amber
                    };
                    let frame = egui::Frame::none()
                        .fill(pal.elevated)
                        .stroke(Stroke::new(1.0_f32, border))
                        .rounding(Rounding::same(4.0))
                        .inner_margin(egui::Margin::same(10.0));
                    frame.show(ui, |ui| {
                        ui.horizontal_wrapped(|ui| {
                            status_pill(
                                ui,
                                path.vector_id,
                                if path.critical {
                                    PillLevel::Critical
                                } else {
                                    PillLevel::Warning
                                },
                            );
                            ui.label(
                                RichText::new(path.title)
                                    .strong()
                                    .size(12.0)
                                    .color(pal.text_primary),
                            );
                            status_pill(
                                ui,
                                path.feasibility_label,
                                if path.critical {
                                    PillLevel::Critical
                                } else {
                                    PillLevel::Warning
                                },
                            );
                        });
                        ui.add_space(6.0);
                        ui.horizontal_wrapped(|ui| {
                            for (idx, step) in path.steps.iter().enumerate() {
                                if idx > 0 {
                                    ui.label(
                                        RichText::new("->").strong().monospace().color(pal.accent),
                                    );
                                }
                                let step_frame = egui::Frame::none()
                                    .fill(pal.card)
                                    .stroke(Stroke::new(1.0_f32, pal.border))
                                    .rounding(Rounding::same(4.0))
                                    .inner_margin(egui::Margin::symmetric(8.0, 4.0));
                                step_frame.show(ui, |ui| {
                                    ui.vertical(|ui| {
                                        ui.label(
                                            RichText::new(format!(
                                                "{}. [{}] {}",
                                                idx + 1,
                                                step.technique_id,
                                                step.label
                                            ))
                                            .monospace()
                                            .strong()
                                            .size(10.5)
                                            .color(pal.text_primary),
                                        );
                                        ui.label(
                                            RichText::new(step.detail)
                                                .small()
                                                .color(pal.text_muted),
                                        );
                                    });
                                });
                            }
                        });
                    });
                    ui.add_space(6.0);
                }
            }

            ui.add_space(10.0);
            ui.separator();
            ui.add_space(8.0);

            // 2. Evaluated Techniques Drill-down Grid
            ui.label(
                RichText::new("EVALUATED ENTERPRISE TECHNIQUES:")
                    .strong()
                    .size(12.0)
                    .color(pal.text_primary),
            );
            ui.add_space(6.0);

            for tech in matrix {
                let border = if tech.exposed {
                    pal.crimson
                } else {
                    pal.border
                };
                let bg = if tech.exposed {
                    Color32::from_rgba_unmultiplied(
                        pal.crimson.r(),
                        pal.crimson.g(),
                        pal.crimson.b(),
                        24,
                    )
                } else {
                    pal.card
                };

                let frame = egui::Frame::none()
                    .fill(bg)
                    .stroke(Stroke::new(1.0_f32, border))
                    .rounding(Rounding::same(4.0))
                    .inner_margin(egui::Margin::same(10.0));

                frame.show(ui, |ui| {
                    ui.horizontal(|ui| {
                        if tech.exposed {
                            status_pill(ui, "EXPOSED", PillLevel::Critical);
                        } else {
                            status_pill(ui, "DEFENDED", PillLevel::Secure);
                        }

                        ui.label(
                            RichText::new(format!("[{}] {}", tech.technique_id, tech.name))
                                .strong()
                                .monospace()
                                .color(if tech.exposed {
                                    pal.crimson
                                } else {
                                    pal.text_primary
                                }),
                        );

                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            ui.label(
                                RichText::new(format!("Tactic: {}", tech.tactic.display_name()))
                                    .small()
                                    .color(MATRIX_VIOLET),
                            );
                        });
                    });

                    ui.add_space(4.0);
                    ui.label(
                        RichText::new(format!("Finding: {}", tech.finding))
                            .small()
                            .color(pal.text_primary),
                    );
                });
                ui.add_space(6.0);
            }
        },
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    #[test]
    fn test_mitre_navigator_renders_without_panic() {
        let ctx = egui::Context::default();
        let matrix = vec![MitreTechnique {
            technique_id: "T1059.001".to_string(),
            name: "PowerShell".to_string(),
            tactic: MitreTactic::Execution,
            exposed: false,
            risk_weight: 0.8,
            finding: "ScriptBlock logging enabled".to_string(),
        }];
        let mut afi_map = HashMap::new();
        afi_map.insert("Execution".to_string(), 0.1);

        let _ = ctx.run(egui::RawInput::default(), |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| {
                render_mitre_matrix_navigator(ui, &matrix, &afi_map);
            });
        });
    }
}
