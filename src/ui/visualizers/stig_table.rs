//! # DISA STIG COMPLIANCE TABLE & HARDWARE SHIELDS VISUALIZER
//!
//! Renders an interactive compliance table for DoD DISA STIG benchmarks,
//! Credential Guard isolated user mode, Hardware CET Shadow Stacks, and WDAC policies.

use super::super::theme::{
    ALERT_CRIMSON, BORDER_COLOR, SIGNAL_EMERALD, TEXT_MUTED, active_palette,
};
use super::super::widgets::{PillLevel, copy_button, status_pill, tactical_card};
use eframe::egui::{self, RichText, Rounding, Stroke, Ui};

/// Benchmark item for DISA STIG compliance rules.
pub struct StigRuleItem {
    pub rule_id: &'static str,
    pub keyword: &'static str,
    pub title: &'static str,
    pub cat: &'static str,
    pub description: &'static str,
    pub remediation: &'static str,
}

pub const CORE_STIG_RULES: &[StigRuleItem] = &[
    StigRuleItem {
        rule_id: "WN11-CC-000075",
        keyword: "Credential Guard",
        title: "Windows 11 Credential Guard with UEFI Lock",
        cat: "CAT I",
        description: "Protects Windows login secrets inside a hardware-isolated vault (LsaIso.exe) against Pass-the-Hash and Mimikatz.",
        remediation: r#"reg add "HKLM\SYSTEM\CurrentControlSet\Control\DeviceGuard" /v "EnableVirtualizationBasedSecurity" /t REG_DWORD /d 1 /f; reg add "HKLM\SYSTEM\CurrentControlSet\Control\Lsa" /v "LsaCfgFlags" /t REG_DWORD /d 1 /f"#,
    },
    StigRuleItem {
        rule_id: "WN11-CC-000080",
        keyword: "CET",
        title: "Hardware-Enforced Stack Protection (CET / Shadow Stacks)",
        cat: "CAT I",
        description: "Uses CPU hardware shadow stacks to block return-oriented memory corruption exploits.",
        remediation: "Set-ProcessMitigation -System -Enable UserShadowStack",
    },
    StigRuleItem {
        rule_id: "WN11-CC-000090",
        keyword: "WDAC",
        title: "Windows Defender Application Control (WDAC) Whitelisting",
        cat: "CAT I",
        description: "Restricts execution to trusted, cryptographically signed enterprise binaries and drivers.",
        remediation: r#"reg add "HKLM\SYSTEM\CurrentControlSet\Control\CI\Policy" /v "UpgradedSystem" /t REG_DWORD /d 1 /f"#,
    },
    StigRuleItem {
        rule_id: "WN11-CC-000100",
        keyword: "RunAsPPL",
        title: "LSA Protection RunAsPPL Enforcement",
        cat: "CAT II",
        description: "Locks the Local Security Authority process so unprivileged tools cannot read password hashes from RAM.",
        remediation: r#"reg add "HKLM\SYSTEM\CurrentControlSet\Control\Lsa" /v "RunAsPPL" /t REG_DWORD /d 1 /f"#,
    },
    StigRuleItem {
        rule_id: "WN11-CC-000110",
        keyword: "WDigest",
        title: "WDigest UseLogonCredential Disabled",
        cat: "CAT I",
        description: "Stops Windows from caching cleartext user passwords in memory.",
        remediation: r#"reg add "HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest" /v "UseLogonCredential" /t REG_DWORD /d 0 /f"#,
    },
    StigRuleItem {
        rule_id: "WN11-CC-000120",
        keyword: "SMBv1",
        title: "Legacy SMBv1 Protocol Driver Disabled",
        cat: "CAT I",
        description: "Disables the legacy SMBv1 file-sharing protocol vulnerable to EternalBlue / WannaCry worms.",
        remediation: "Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force",
    },
    StigRuleItem {
        rule_id: "WN11-CC-000130",
        keyword: "Script Block",
        title: "PowerShell Script Block Logging Enabled",
        cat: "CAT II",
        description: "Records decoded PowerShell commands so obfuscated scripts leave an audit trail.",
        remediation: r#"reg add "HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging" /v "EnableScriptBlockLogging" /t REG_DWORD /d 1 /f"#,
    },
    StigRuleItem {
        rule_id: "WN11-CC-000140",
        keyword: "Driver Blocklist",
        title: "Microsoft Recommended Driver Blocklist Enforced",
        cat: "CAT I",
        description: "Blocks known vulnerable third-party kernel drivers (BYOVD protection).",
        remediation: r#"reg add "HKLM\SYSTEM\CurrentControlSet\Control\CI\Config" /v "VulnerableDriverBlocklistEnable" /t REG_DWORD /d 1 /f"#,
    },
];

/// Renders the complete DISA STIG Compliance Table view.
pub fn render_stig_compliance_table(ui: &mut Ui, armor_text: &str) {
    tactical_card(
        ui,
        "DEPARTMENT OF DEFENSE DISA STIG COMPLIANCE BENCHMARK",
        Some("Zero-Trust Architecture & Hardware-Enforced Isolation Matrix"),
        SIGNAL_EMERALD,
        |ui| {
            ui.label(
                RichText::new(
                    "Audits endpoint posture against DoD DISA Security Technical Implementation Guides. \
                     Enforces mandatory zero-trust controls: Credential Guard with UEFI Lock, CET Shadow Stacks, \
                     WDAC Application Control, and BYOVD Driver Blocklists."
                ).small().color(TEXT_MUTED)
            );
            ui.add_space(8.0);

            let pal = active_palette(ui.ctx());
            for rule in CORE_STIG_RULES {
                // Evaluate compliance per matching rule line (avoid false-negative from unrelated lines)
                let matching_line = armor_text
                    .lines()
                    .find(|l| l.contains(rule.rule_id) || l.contains(rule.keyword));
                let (is_compliant, is_unsupported) = match matching_line {
                    Some(line) => {
                        let na = line.contains("not applicable")
                            || line.contains("not read")
                            || line.contains("ℹ️");
                        let bad = line.contains("Disabled")
                            || line.contains("Enabled") && rule.keyword == "SMBv1"
                            || line.contains("Enabled") && rule.keyword == "WDigest"
                            || line.contains("vulnerable")
                            || line.contains("⚠️")
                            || line.contains("❌");
                        (!na && !bad, na)
                    }
                    None => (false, true),
                };

                let border_col = if is_compliant {
                    SIGNAL_EMERALD
                } else if is_unsupported {
                    BORDER_COLOR
                } else {
                    ALERT_CRIMSON
                };

                let frame = egui::Frame::none()
                    .fill(pal.card)
                    .stroke(Stroke::new(1.0_f32, border_col))
                    .rounding(Rounding::same(4.0))
                    .inner_margin(egui::Margin::same(10.0));

                frame.show(ui, |ui| {
                    ui.horizontal(|ui| {
                        // Severity Pill
                        status_pill(
                            ui,
                            rule.cat,
                            if rule.cat == "CAT I" {
                                PillLevel::Critical
                            } else {
                                PillLevel::Warning
                            },
                        );

                        // Status Pill
                        if is_compliant {
                            status_pill(ui, "COMPLIANT", PillLevel::Secure);
                        } else if is_unsupported {
                            status_pill(ui, "NOT APPLICABLE", PillLevel::Muted);
                        } else {
                            status_pill(ui, "ACTION NEEDED", PillLevel::Critical);
                        }

                        // Title & Rule ID
                        ui.label(
                            RichText::new(format!("[{}] {}", rule.rule_id, rule.title))
                                .monospace()
                                .strong()
                                .color(pal.text_primary),
                        );
                    });

                    ui.add_space(4.0);
                    ui.label(
                        RichText::new(rule.description)
                            .small()
                            .color(pal.text_muted),
                    );
                    if !is_compliant && !is_unsupported {
                        ui.add_space(4.0);
                        ui.horizontal_wrapped(|ui| {
                            ui.label(
                                RichText::new(format!("Fix: {}", rule.remediation))
                                    .monospace()
                                    .small()
                                    .color(pal.accent),
                            );
                            copy_button(ui, rule.remediation);
                        });
                    }
                });
                ui.add_space(6.0);
            }
        },
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_stig_table_renders_cleanly() {
        let ctx = egui::Context::default();
        let _ = ctx.run(egui::RawInput::default(), |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| {
                render_stig_compliance_table(ui, "Clean STIG audit baseline");
            });
        });
    }
}
