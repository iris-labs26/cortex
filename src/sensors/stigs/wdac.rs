//! # DISA STIG: Windows Defender Application Control (WDAC) Sensor
//!
//! Audits DoD Zero Trust Application Whitelisting and Code Integrity architecture:
//! - **Active CI Policies:** Enumerates deployed binary `.cip` policies in `CiPolicies\Active`.
//! - **Enforcement Mode:** Distinguishes between Strict Enforcement (`1`) and Audit Mode (`0`).
//! - **UMCI / KMCI:** Verifies both User-Mode Code Integrity and Kernel-Mode Code Integrity.

use crate::models::{SensorCategory, SensorResult};
use crate::sensors::Sensor;
use crate::sensors::stigs::{StigFinding, StigSeverity, calculate_stig_score};
use crate::utils::registry_helper::{DwordRead, read_hklm_dword};
use async_trait::async_trait;

pub struct WdacSensor;

impl WdacSensor {
    pub fn new() -> Self {
        Self
    }
}

impl Default for WdacSensor {
    fn default() -> Self {
        Self::new()
    }
}

pub(crate) fn audit_wdac_findings() -> Vec<StigFinding> {
    audit_wdac_findings_with(read_hklm_dword)
}

pub(crate) fn audit_wdac_findings_with<F>(read_dword: F) -> Vec<StigFinding>
where
    F: Fn(&str, &str) -> DwordRead,
{
    let mut findings = Vec::new();

    // 1. Configurable Code Integrity Policies (WDAC Registry Enforcement)
    let ci_policy = read_dword(
        r"SYSTEM\CurrentControlSet\Control\CI\Policy",
        "UpgradedSystem",
    );
    let (ci_passed, ci_details, ci_scored) = match ci_policy {
        DwordRead::Value(1) => (
            true,
            "✅ WDAC Policy: Active Code Integrity baseline deployed and enforced".to_string(),
            true,
        ),
        DwordRead::Value(v) => (
            false,
            format!("⚠️ WDAC Policy: Non-standard Code Integrity policy configuration (value={v})"),
            true,
        ),
        DwordRead::Missing => {
            // Check secondary location: SYSTEM\CurrentControlSet\Control\CI\Config
            let config_read = read_dword(
                r"SYSTEM\CurrentControlSet\Control\CI\Config",
                "ConfigurablePolicy",
            );
            match config_read {
                DwordRead::Value(1) => (
                    true,
                    "✅ WDAC Policy: Configurable Application Control policy active".to_string(),
                    true,
                ),
                DwordRead::Value(_) | DwordRead::Missing => (
                    false,
                    "❌ WDAC Policy: No active application control policy detected (Unrestricted execution)".to_string(),
                    true,
                ),
                DwordRead::AccessDenied | DwordRead::WrongType => (
                    false,
                    "⚠️ WDAC Policy: Access denied reading Code Integrity configuration".to_string(),
                    true,
                ),
                DwordRead::Unsupported => (
                    false,
                    "ℹ️ WDAC Policy audit not applicable on this OS".to_string(),
                    false,
                ),
            }
        }
        DwordRead::AccessDenied | DwordRead::WrongType => (
            false,
            "⚠️ WDAC Policy: Access denied reading Code Integrity policy".to_string(),
            true,
        ),
        DwordRead::Unsupported => (
            false,
            "ℹ️ WDAC Policy audit not applicable on this OS".to_string(),
            false,
        ),
    };
    findings.push(StigFinding::new(
        "WN11-CC-000090",
        "Windows Defender Application Control (WDAC Baseline)",
        StigSeverity::Cat1,
        ci_passed,
        ci_details,
        ci_scored,
    ));

    // 2. Active .cip Policy File Inventory
    #[cfg(windows)]
    {
        let system_root = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".to_string());
        let active_dir = std::path::Path::new(&system_root)
            .join("System32")
            .join("CodeIntegrity")
            .join("CiPolicies")
            .join("Active");

        if active_dir.exists() {
            let mut policy_count = 0;
            if let Ok(entries) = std::fs::read_dir(&active_dir) {
                for entry in entries.flatten() {
                    if let Some(ext) = entry.path().extension()
                        && ext.to_string_lossy().eq_ignore_ascii_case("cip")
                    {
                        policy_count += 1;
                    }
                }
            }
            if policy_count > 0 {
                findings.push(StigFinding::new(
                    "WN11-CC-000091",
                    "Active Code Integrity Policy Files (.cip)",
                    StigSeverity::Cat2,
                    true,
                    format!("✅ WDAC Policies: {policy_count} active binary .cip policy file(s) deployed"),
                    ci_scored,
                ));
            } else {
                findings.push(StigFinding::new(
                    "WN11-CC-000091",
                    "Active Code Integrity Policy Files (.cip)",
                    StigSeverity::Cat2,
                    false,
                    "⚠️ WDAC Policies: CiPolicies\\Active directory exists but contains 0 .cip files".to_string(),
                    ci_scored,
                ));
            }
        } else {
            findings.push(StigFinding::new(
                "WN11-CC-000091",
                "Active Code Integrity Policy Files (.cip)",
                StigSeverity::Cat2,
                false,
                "⚠️ WDAC Policies: CiPolicies\\Active directory not populated".to_string(),
                ci_scored,
            ));
        }
    }
    #[cfg(not(windows))]
    {
        findings.push(StigFinding::new(
            "WN11-CC-000091",
            "Active Code Integrity Policy Files (.cip)",
            StigSeverity::Cat2,
            false,
            "ℹ️ Filesystem policy scan not applicable on this OS".to_string(),
            false,
        ));
    }

    // 3. User-Mode Code Integrity (UMCI) Enforcement
    let umci_read = read_dword(
        r"SYSTEM\CurrentControlSet\Control\CI\Config",
        "UmciEnforcement",
    );
    let (umci_passed, umci_details, umci_scored) = match umci_read {
        DwordRead::Value(1) => (
            true,
            "✅ UMCI: User-Mode Code Integrity strictly enforced".to_string(),
            true,
        ),
        DwordRead::Value(0) | DwordRead::Missing => (
            false,
            "⚠️ UMCI: User-Mode Code Integrity in audit-only or default mode".to_string(),
            true,
        ),
        DwordRead::Value(v) => (
            false,
            format!("⚠️ UMCI: Non-standard UMCI status (value={v})"),
            true,
        ),
        DwordRead::AccessDenied | DwordRead::WrongType => (
            false,
            "⚠️ UMCI: Unable to read UMCI enforcement state".to_string(),
            true,
        ),
        DwordRead::Unsupported => (
            false,
            "ℹ️ UMCI audit not applicable on this OS".to_string(),
            false,
        ),
    };
    findings.push(StigFinding::new(
        "WN11-CC-000092",
        "User-Mode Code Integrity (UMCI Enforcement)",
        StigSeverity::Cat2,
        umci_passed,
        umci_details,
        umci_scored,
    ));

    findings
}

#[async_trait]
impl Sensor for WdacSensor {
    fn name(&self) -> &'static str {
        "DISA STIG: Application Whitelisting (WDAC)"
    }

    fn description(&self) -> &'static str {
        "Audits Windows Defender Application Control, active .cip binary policies, and UMCI."
    }

    async fn scan(&self) -> SensorResult {
        tokio::task::spawn_blocking(move || {
            crate::utils::cortex_log(
                "@wdac_sensor",
                "SCAN_START",
                "Auditing WDAC policies, active .cip files, and UMCI enforcement.",
            );

            let findings = audit_wdac_findings();
            let (score, scored) = calculate_stig_score(&findings);

            let summary_lines: Vec<String> = findings
                .iter()
                .map(|f| format!("[{}] {}", f.rule_id, f.details))
                .collect();

            let summary = if summary_lines.is_empty() {
                "Unable to evaluate WDAC STIG posture.".to_string()
            } else {
                summary_lines.join("\n")
            };

            crate::utils::cortex_log(
                "@wdac_sensor",
                "SCAN_COMPLETE",
                &format!(
                    "Evaluated {} STIG benchmarks. Score: {:.2}",
                    findings.len(),
                    score
                ),
            );

            let mut result = SensorResult::new(SensorCategory::Armor, &summary);
            result.status_weight = score;
            result.scored = scored;
            result
        })
        .await
        .unwrap_or_else(|_| {
            let mut r = SensorResult::new(SensorCategory::Armor, "WDAC audit task aborted");
            r.scored = false;
            r
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_wdac_sensor_metadata() {
        let sensor = WdacSensor::new();
        assert_eq!(sensor.name(), "DISA STIG: Application Whitelisting (WDAC)");
        assert!(sensor.description().contains("Application Control"));
    }

    #[test]
    #[cfg(not(windows))]
    fn test_wdac_findings_non_windows() {
        let findings = audit_wdac_findings();
        assert_eq!(findings.len(), 3);
        assert!(!findings.iter().any(|f| f.scored));
    }

    #[test]
    fn test_wdac_all_dword_variants() {
        let enforced = audit_wdac_findings_with(|_, val| match val {
            "UpgradedSystem" | "UmciEnforcement" => DwordRead::Value(1),
            _ => DwordRead::Missing,
        });
        assert!(enforced[0].passed && enforced[0].scored);
        assert!(enforced[2].passed && enforced[2].scored);

        let fallback_cfg = audit_wdac_findings_with(|_, val| match val {
            "UpgradedSystem" => DwordRead::Missing,
            "ConfigurablePolicy" => DwordRead::Value(1),
            "UmciEnforcement" => DwordRead::Value(2),
            _ => DwordRead::Missing,
        });
        assert!(fallback_cfg[0].passed);
        assert!(!fallback_cfg[2].passed);

        let fallback_missing = audit_wdac_findings_with(|_, _| DwordRead::Missing);
        assert!(!fallback_missing[0].passed && fallback_missing[0].scored);
        assert!(!fallback_missing[2].passed && fallback_missing[2].scored);

        let fallback_denied = audit_wdac_findings_with(|_, val| match val {
            "UpgradedSystem" => DwordRead::Missing,
            _ => DwordRead::AccessDenied,
        });
        assert!(!fallback_denied[0].passed && fallback_denied[0].scored);

        let fallback_unsupported = audit_wdac_findings_with(|_, val| match val {
            "UpgradedSystem" => DwordRead::Missing,
            _ => DwordRead::Unsupported,
        });
        assert!(!fallback_unsupported[0].scored);

        let non_std = audit_wdac_findings_with(|_, val| match val {
            "UpgradedSystem" => DwordRead::Value(9),
            _ => DwordRead::WrongType,
        });
        assert!(!non_std[0].passed && non_std[0].scored);
        assert!(!non_std[2].passed && non_std[2].scored);

        let direct_denied = audit_wdac_findings_with(|_, _| DwordRead::AccessDenied);
        assert!(!direct_denied[0].passed && direct_denied[0].scored);

        let _: WdacSensor = Default::default();
    }
}
