//! # INCIDENT RESPONSE PLAYBOOK VISUALIZER
//!
//! Renders prioritized DISA STIG CAT I / II / III remediation actions derived from
//! exposed MITRE ATT&CK techniques and AFI scores, with one-click `[COPY]` buttons
//! for commands and verification queries.

use super::super::theme::{TACTICAL_AMBER, active_palette};
use super::super::widgets::{PillLevel, copy_button, status_pill, tactical_card};
use crate::exporter::mitre::MitreTechnique;
use crate::exporter::playbook::{PlaybookAction, PlaybookCategory, generate_response_playbook};
use crate::models::Snapshot;
use eframe::egui::{self, RichText, Rounding, Stroke, Ui};
use std::collections::HashMap;

/// Renders the Incident Response Playbook tab (`6. PLAYBOOK`).
pub fn render_playbook_view(
    ui: &mut Ui,
    snapshot: &Snapshot,
    matrix: &[MitreTechnique],
    afi_map: &HashMap<String, f32>,
    filter_q: &str,
) {
    let pal = active_palette(ui.ctx());
    let actions = generate_response_playbook(snapshot, matrix, afi_map);

    let cat1_count = actions
        .iter()
        .filter(|a| a.category == PlaybookCategory::CatI)
        .count();
    let cat2_count = actions
        .iter()
        .filter(|a| a.category == PlaybookCategory::CatII)
        .count();
    let cat3_count = actions
        .iter()
        .filter(|a| a.category == PlaybookCategory::CatIII)
        .count();

    tactical_card(
        ui,
        "AUTOMATED INCIDENT RESPONSE PLAYBOOK",
        Some("Read-Only Remediation & Verification Directives (CAT I / II / III)"),
        TACTICAL_AMBER,
        |ui| {
            let shell_hint = if cfg!(target_os = "linux") {
                "an elevated root/sudo shell"
            } else {
                "an elevated PowerShell session"
            };
            ui.label(
                RichText::new(format!(
                    "Prioritizes endpoint hardening and recovery actions based on exposed MITRE ATT&CK \
                     techniques and Adversary Feasibility scores. Commands are never auto-executed; use [COPY] \
                     to run in {shell_hint}.",
                ))
                .small()
                .color(pal.text_muted),
            );
            ui.add_space(8.0);

            ui.horizontal_wrapped(|ui| {
                status_pill(
                    ui,
                    &format!("{cat1_count} CAT I CRITICAL"),
                    PillLevel::Critical,
                );
                status_pill(ui, &format!("{cat2_count} CAT II HIGH"), PillLevel::Warning);
                status_pill(
                    ui,
                    &format!("{cat3_count} CAT III BASELINE"),
                    PillLevel::Secure,
                );
            });
            ui.add_space(10.0);

            let filtered: Vec<&PlaybookAction> = actions
                .iter()
                .filter(|a| {
                    filter_q.is_empty()
                        || a.title.to_ascii_lowercase().contains(filter_q)
                        || a.technique.to_ascii_lowercase().contains(filter_q)
                        || a.impact.to_ascii_lowercase().contains(filter_q)
                        || a.command.to_ascii_lowercase().contains(filter_q)
                })
                .collect();

            if filtered.is_empty() {
                let msg = if actions.is_empty() {
                    "All audited controls verified — no remediation directives required."
                } else {
                    "No playbook actions match the active filter."
                };
                ui.label(RichText::new(msg).small().color(pal.text_muted));
                return;
            }

            for action in filtered {
                let (pill_level, border_col) = match action.category {
                    PlaybookCategory::CatI => (PillLevel::Critical, pal.crimson),
                    PlaybookCategory::CatII => (PillLevel::Warning, pal.amber),
                    PlaybookCategory::CatIII => (PillLevel::Secure, pal.border),
                };

                let frame = egui::Frame::none()
                    .fill(pal.elevated)
                    .stroke(Stroke::new(1.0_f32, border_col))
                    .rounding(Rounding::same(4.0))
                    .inner_margin(egui::Margin::same(10.0));

                frame.show(ui, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        status_pill(ui, action.category.badge(), pill_level);
                        ui.label(
                            RichText::new(action.title)
                                .strong()
                                .size(12.5)
                                .color(pal.text_primary),
                        );
                    });
                    ui.add_space(4.0);
                    ui.label(
                        RichText::new(format!(
                            "MITRE: {}  |  Impact: {}",
                            action.technique, action.impact
                        ))
                        .small()
                        .color(pal.text_muted),
                    );
                    ui.add_space(6.0);

                    ui.horizontal_wrapped(|ui| {
                        ui.label(RichText::new("Command:").small().strong().color(pal.accent));
                        ui.label(
                            RichText::new(action.command)
                                .monospace()
                                .small()
                                .color(pal.text_primary),
                        );
                        copy_button(ui, action.command);
                    });
                    ui.add_space(3.0);
                    ui.horizontal_wrapped(|ui| {
                        ui.label(
                            RichText::new("Verification:")
                                .small()
                                .strong()
                                .color(pal.emerald),
                        );
                        ui.label(
                            RichText::new(action.verification)
                                .monospace()
                                .small()
                                .color(pal.text_muted),
                        );
                        copy_button(ui, action.verification);
                    });
                });
                ui.add_space(6.0);
            }
        },
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::exporter::mitre::{calculate_adversary_feasibility, evaluate_mitre_matrix};
    use crate::models::{SensorCategory, SensorResult};

    #[test]
    fn test_playbook_view_renders_cleanly() {
        let snap = Snapshot::from_results(vec![SensorResult::new(
            SensorCategory::Armor,
            "Secure Boot: Disabled; SMBv1: Enabled",
        )]);
        let matrix = evaluate_mitre_matrix(&snap);
        let afi_map = calculate_adversary_feasibility(&matrix);
        let ctx = egui::Context::default();
        let _ = ctx.run(egui::RawInput::default(), |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| {
                render_playbook_view(ui, &snap, &matrix, &afi_map, "");
            });
        });
    }
}
