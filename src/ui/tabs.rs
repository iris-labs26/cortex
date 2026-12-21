//! # TACTICAL COCKPIT MULTI-TAB NAVIGATION
//!
//! Provides the primary operational navigation system for Cortex v1.1.0:
//! * 6 Specialized Functional Tabs (Overview, EDR Radar, DISA STIG, MITRE ATT&CK, Custody, Pocket-Brain).
//! * Keyboard hotkey routing (`1`-`6` and `Alt+1`-`Alt+6`).
//! * Visual active indicators and responsive layout routing.

use super::theme::active_palette;
use eframe::egui::{self, Key, Sense, Stroke, Ui, Vec2};

/// The primary functional operational tabs in the Cortex Tactical Cockpit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DashboardTab {
    #[default]
    Overview,
    EdrRadar,
    StigArmor,
    MitreAttack,
    ChainOfCustody,
    PocketBrain,
    KernelPqc,
    Playbook,
}

impl DashboardTab {
    /// Human-readable title for the tab selector.
    pub fn title(&self) -> &'static str {
        match self {
            Self::Overview => "1. OVERVIEW",
            Self::EdrRadar => "2. EDR RADAR",
            Self::KernelPqc => "3. KERNEL & PQC",
            Self::StigArmor => "4. DISA STIG",
            Self::MitreAttack => "5. MITRE ATT&CK",
            Self::Playbook => "6. PLAYBOOK",
            Self::PocketBrain => "7. REPORT PREVIEW",
            Self::ChainOfCustody => "8. CUSTODY & MERKLE",
        }
    }

    /// Subtitle or operational purpose description.
    pub fn subtitle(&self) -> &'static str {
        match self {
            Self::Overview => "Executive Security Grid",
            Self::EdrRadar => "Minifilter Altitudes & NTDLL Inline Hooks",
            Self::KernelPqc => "Deep-Kernel Drivers, ETW-TI, HVCI & PQC Readiness",
            Self::StigArmor => "DoD Compliance, Credential Guard & CET",
            Self::MitreAttack => "Adversary Feasibility Matrix & Attack Paths",
            Self::Playbook => "Incident Response CAT I/II/III Playbook",
            Self::PocketBrain => "Formatted Report, Custody Seal & AI Schema",
            Self::ChainOfCustody => "TPM 2.0 PCR Attestation & Merkle Proofs",
        }
    }

    /// All available tabs in presentation order.
    pub const ALL: [DashboardTab; 8] = [
        DashboardTab::Overview,
        DashboardTab::EdrRadar,
        DashboardTab::KernelPqc,
        DashboardTab::StigArmor,
        DashboardTab::MitreAttack,
        DashboardTab::Playbook,
        DashboardTab::PocketBrain,
        DashboardTab::ChainOfCustody,
    ];
    /// Cycles forward (`+1`) or backward (`-1`) across `DashboardTab::ALL` with wrap-around.
    pub fn step(&self, delta: isize) -> Self {
        let len = Self::ALL.len() as isize;
        let idx = Self::ALL.iter().position(|t| t == self).unwrap_or(0) as isize;
        let next = ((idx + delta).rem_euclid(len)) as usize;
        Self::ALL[next]
    }
}

/// Checks keyboard shortcuts and switches active tab accordingly when no text input holds focus.
pub fn process_tab_hotkeys(ctx: &egui::Context, current_tab: &mut DashboardTab) {
    if ctx.wants_keyboard_input() {
        return;
    }
    ctx.input(|i| {
        if i.key_pressed(Key::Num1) {
            *current_tab = DashboardTab::Overview;
        } else if i.key_pressed(Key::Num2) {
            *current_tab = DashboardTab::EdrRadar;
        } else if i.key_pressed(Key::Num3) {
            *current_tab = DashboardTab::KernelPqc;
        } else if i.key_pressed(Key::Num4) {
            *current_tab = DashboardTab::StigArmor;
        } else if i.key_pressed(Key::Num5) {
            *current_tab = DashboardTab::MitreAttack;
        } else if i.key_pressed(Key::Num6) {
            *current_tab = DashboardTab::Playbook;
        } else if i.key_pressed(Key::Num7) {
            *current_tab = DashboardTab::PocketBrain;
        } else if i.key_pressed(Key::Num8) {
            *current_tab = DashboardTab::ChainOfCustody;
        } else if i.key_pressed(Key::ArrowRight)
            || (!i.modifiers.ctrl && !i.modifiers.alt && i.key_pressed(Key::L))
        {
            *current_tab = current_tab.step(1);
        } else if i.key_pressed(Key::ArrowLeft)
            || (!i.modifiers.ctrl && !i.modifiers.alt && i.key_pressed(Key::H))
        {
            *current_tab = current_tab.step(-1);
        }
    });
}

/// Renders the horizontal tactical tab selection bar.
pub fn render_tab_bar(ui: &mut Ui, current_tab: &mut DashboardTab) {
    let pal = active_palette(ui.ctx());
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 4.0;

        let num_tabs = DashboardTab::ALL.len() as f32;
        let tab_width = ((ui.available_width() - (num_tabs - 1.0) * 4.0) / num_tabs).max(90.0);

        for tab in DashboardTab::ALL {
            let is_selected = *current_tab == tab;
            let bg = if is_selected { pal.elevated } else { pal.card };
            let border = if is_selected { pal.accent } else { pal.border };
            let text_color = if is_selected {
                pal.accent
            } else {
                pal.text_muted
            };

            let (rect, response) =
                ui.allocate_exact_size(Vec2::new(tab_width, 32.0), Sense::click());

            // Draw tab container
            ui.painter().rect_filled(rect, 4.0, bg);
            ui.painter()
                .rect_stroke(rect, 4.0, Stroke::new(1.0_f32, border));

            // Top active accent highlight
            if is_selected {
                let accent_rect = egui::Rect::from_min_max(
                    rect.min,
                    egui::Pos2::new(rect.max.x, rect.min.y + 2.0),
                );
                ui.painter().rect_filled(accent_rect, 2.0, pal.accent);
            }

            // Tab label text
            ui.painter().text(
                rect.center(),
                egui::Align2::CENTER_CENTER,
                tab.title(),
                egui::FontId::monospace(11.0),
                text_color,
            );

            if response.clicked() {
                *current_tab = tab;
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_tab_order_and_titles() {
        assert_eq!(DashboardTab::ALL.len(), 8);
        assert_eq!(DashboardTab::Overview.title(), "1. OVERVIEW");
        assert_eq!(DashboardTab::EdrRadar.title(), "2. EDR RADAR");
        assert_eq!(DashboardTab::KernelPqc.title(), "3. KERNEL & PQC");
        assert_eq!(DashboardTab::StigArmor.title(), "4. DISA STIG");
        assert_eq!(DashboardTab::MitreAttack.title(), "5. MITRE ATT&CK");
        assert_eq!(DashboardTab::Playbook.title(), "6. PLAYBOOK");
        assert_eq!(DashboardTab::PocketBrain.title(), "7. REPORT PREVIEW");
        assert_eq!(DashboardTab::ChainOfCustody.title(), "8. CUSTODY & MERKLE");
    }

    #[test]
    fn test_tab_bar_renders_without_panic() {
        let ctx = egui::Context::default();
        let mut tab = DashboardTab::Overview;

        let _ = ctx.run(egui::RawInput::default(), |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| {
                render_tab_bar(ui, &mut tab);
            });
        });
        assert_eq!(tab, DashboardTab::Overview);
    }

    #[test]
    fn test_arrow_key_tab_cycling_wraps_cleanly() {
        let mut tab = DashboardTab::Overview;
        tab = tab.step(1);
        assert_eq!(tab, DashboardTab::EdrRadar);
        tab = tab.step(-1);
        assert_eq!(tab, DashboardTab::Overview);
        tab = tab.step(-1);
        assert_eq!(tab, DashboardTab::ChainOfCustody);
        tab = tab.step(1);
        assert_eq!(tab, DashboardTab::Overview);

        let ctx = egui::Context::default();
        let mut input = egui::RawInput::default();
        input.events.push(egui::Event::Key {
            key: Key::ArrowRight,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers: egui::Modifiers::NONE,
        });
        let _ = ctx.run(input, |ctx| {
            process_tab_hotkeys(ctx, &mut tab);
        });
        assert_eq!(tab, DashboardTab::EdrRadar);
    }
}
