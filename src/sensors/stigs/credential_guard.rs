//! # DISA STIG: Credential Guard & Isolated LSA Sensor
//!
//! Audits Windows 11/Server DISA STIG mandates for Virtualization-Based Security (VBS)
//! and Isolated User Mode (IUM) protection of LSASS:
//! - **WN11-CC-000075:** Credential Guard must be enabled with UEFI Lock (`LsaCfgFlags` = 2).
//! - **LsaIso.exe:** Isolated LSA process must be active within VSM Trustlet.
//! - **Kerberos FAST:** Kerberos armoring must be enforced to prevent offline dictionary attacks.
//! - **Remote Credential Guard:** Restricted Remote Administration must be configured.

use crate::models::{SensorCategory, SensorResult};
use crate::sensors::Sensor;
use crate::sensors::stigs::{StigFinding, StigSeverity, calculate_stig_score};
use crate::utils::registry_helper::{DwordRead, read_hklm_dword};
use async_trait::async_trait;

pub struct CredentialGuardSensor;

impl CredentialGuardSensor {
    pub fn new() -> Self {
        Self
    }
}

impl Default for CredentialGuardSensor {
    fn default() -> Self {
        Self::new()
    }
}

pub(crate) fn audit_credential_guard_findings() -> Vec<StigFinding> {
    audit_credential_guard_findings_with(read_hklm_dword)
}

pub(crate) fn audit_credential_guard_findings_with<F>(read_dword: F) -> Vec<StigFinding>
where
    F: Fn(&str, &str) -> DwordRead,
{
    let mut findings = Vec::new();

    // 1. WN11-CC-000075: LsaCfgFlags (Credential Guard)
    let lsa_read = read_dword(r"SYSTEM\CurrentControlSet\Control\Lsa", "LsaCfgFlags");
    let (passed, details, scored) = match lsa_read {
        DwordRead::Value(2) => (
            true,
            "✅ WN11-CC-000075: Credential Guard enabled with UEFI lock (LsaCfgFlags=2)".to_string(),
            true,
        ),
        DwordRead::Value(1) => (
            false,
            "⚠️ WN11-CC-000075: Credential Guard enabled WITHOUT UEFI lock (LsaCfgFlags=1, downgrade possible)".to_string(),
            true,
        ),
        DwordRead::Value(v) => (
            false,
            format!("❌ WN11-CC-000075: Credential Guard disabled (LsaCfgFlags={v})"),
            true,
        ),
        DwordRead::Missing => (
            false,
            "❌ WN11-CC-000075: Credential Guard not configured (LsaCfgFlags absent)".to_string(),
            true,
        ),
        DwordRead::AccessDenied | DwordRead::WrongType => (
            false,
            "⚠️ WN11-CC-000075: Unable to read LsaCfgFlags (Access Denied or invalid type)".to_string(),
            true,
        ),
        DwordRead::Unsupported => (
            false,
            "ℹ️ WN11-CC-000075: Credential Guard registry audit not applicable on this OS".to_string(),
            false,
        ),
    };
    findings.push(StigFinding::new(
        "WN11-CC-000075",
        "Virtualization-Based Protection of LSASS (Credential Guard)",
        StigSeverity::Cat1,
        passed,
        details,
        scored,
    ));

    // 2. LsaIso.exe VSM Trustlet Execution
    #[cfg(windows)]
    {
        let processes = crate::utils::process_helper::enumerate_processes().unwrap_or_default();
        let lsaiso_active = processes
            .iter()
            .any(|p| p.eq_ignore_ascii_case("lsaiso.exe"));
        let (passed, details) = if lsaiso_active {
            (
                true,
                "✅ LsaIso.exe active: Isolated LSA process executing in VSM Trustlet".to_string(),
            )
        } else if scored {
            (
                false,
                "❌ LsaIso.exe inactive: VSM Isolated LSA Trustlet not executing".to_string(),
            )
        } else {
            (false, "ℹ️ LsaIso.exe check not applicable".to_string())
        };
        findings.push(StigFinding::new(
            "WN11-CC-000076",
            "Isolated LSA Trustlet Execution (LsaIso.exe)",
            StigSeverity::Cat1,
            passed,
            details,
            scored,
        ));
    }
    #[cfg(not(windows))]
    {
        findings.push(StigFinding::new(
            "WN11-CC-000076",
            "Isolated LSA Trustlet Execution (LsaIso.exe)",
            StigSeverity::Cat1,
            false,
            "ℹ️ Process audit not applicable on this OS".to_string(),
            false,
        ));
    }

    // 3. Kerberos FAST / Armoring (Flexible Authentication Secure Tunneling)
    let fast_read = read_dword(
        r"SYSTEM\CurrentControlSet\Control\Lsa\Kerberos\Parameters",
        "RequireKerberosArmoring",
    );
    let (fast_passed, fast_details, fast_scored) = match fast_read {
        DwordRead::Value(1) => (
            true,
            "✅ Kerberos FAST: Kerberos Armoring is strictly enforced (RequireKerberosArmoring=1)"
                .to_string(),
            true,
        ),
        DwordRead::Value(v) => (
            false,
            format!("⚠️ Kerberos FAST: Kerberos Armoring not enforced (value={v})"),
            true,
        ),
        DwordRead::Missing => (
            false,
            "⚠️ Kerberos FAST: RequireKerberosArmoring not set; defaults to unarmored".to_string(),
            true,
        ),
        DwordRead::AccessDenied | DwordRead::WrongType => (
            false,
            "⚠️ Kerberos FAST: Unable to read Kerberos parameters".to_string(),
            true,
        ),
        DwordRead::Unsupported => (
            false,
            "ℹ️ Kerberos FAST audit not applicable on this OS".to_string(),
            false,
        ),
    };
    findings.push(StigFinding::new(
        "WN11-CC-000077",
        "Kerberos Armoring (FAST Enforcement)",
        StigSeverity::Cat2,
        fast_passed,
        fast_details,
        fast_scored,
    ));

    // 4. Remote Credential Guard (Restricted Administration)
    let restricted_admin = read_dword(
        r"SYSTEM\CurrentControlSet\Control\Lsa",
        "RestrictedRemoteAdministration",
    );
    let (rcg_passed, rcg_details, rcg_scored) = match restricted_admin {
        DwordRead::Value(1) => (
            true,
            "✅ Remote Credential Guard: Restricted Remote Administration enabled".to_string(),
            true,
        ),
        DwordRead::Value(_) | DwordRead::Missing => (
            false,
            "⚠️ Remote Credential Guard: Restricted Remote Administration not enforced".to_string(),
            true,
        ),
        DwordRead::AccessDenied | DwordRead::WrongType => (
            false,
            "⚠️ Remote Credential Guard: Restricted Remote Administration unreadable".to_string(),
            true,
        ),
        DwordRead::Unsupported => (
            false,
            "ℹ️ Remote Credential Guard audit not applicable on this OS".to_string(),
            false,
        ),
    };
    findings.push(StigFinding::new(
        "WN11-CC-000078",
        "Remote Credential Guard / Restricted Admin",
        StigSeverity::Cat2,
        rcg_passed,
        rcg_details,
        rcg_scored,
    ));

    findings
}

#[async_trait]
impl Sensor for CredentialGuardSensor {
    fn name(&self) -> &'static str {
        "DISA STIG: Credential Guard & Isolated LSA"
    }

    fn description(&self) -> &'static str {
        "Audits DISA STIG mandates for Credential Guard, LsaIso.exe VSM trustlets, and Kerberos Armoring."
    }

    async fn scan(&self) -> SensorResult {
        tokio::task::spawn_blocking(move || {
            crate::utils::cortex_log(
                "@credential_guard_sensor",
                "SCAN_START",
                "Auditing Credential Guard, LsaIso.exe, and Kerberos FAST.",
            );

            let findings = audit_credential_guard_findings();
            let (score, scored) = calculate_stig_score(&findings);

            let summary_lines: Vec<String> = findings
                .iter()
                .map(|f| format!("[{}] {}", f.rule_id, f.details))
                .collect();

            let summary = if summary_lines.is_empty() {
                "Unable to evaluate Credential Guard STIG posture.".to_string()
            } else {
                summary_lines.join("\n")
            };

            crate::utils::cortex_log(
                "@credential_guard_sensor",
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
            let mut r =
                SensorResult::new(SensorCategory::Armor, "Credential Guard audit task aborted");
            r.scored = false;
            r
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_credential_guard_sensor_metadata() {
        let sensor = CredentialGuardSensor::new();
        assert_eq!(sensor.name(), "DISA STIG: Credential Guard & Isolated LSA");
        assert!(sensor.description().contains("Credential Guard"));
    }

    #[test]
    #[cfg(not(windows))]
    fn test_credential_guard_findings_non_windows() {
        let findings = audit_credential_guard_findings();
        assert_eq!(findings.len(), 4);
        // Non-windows runs should be unscored
        assert!(!findings.iter().any(|f| f.scored));
    }

    #[test]
    fn test_credential_guard_all_dword_variants() {
        let uefi_locked = audit_credential_guard_findings_with(|_, val| match val {
            "LsaCfgFlags" => DwordRead::Value(2),
            "RequireKerberosArmoring" | "RestrictedRemoteAdministration" => DwordRead::Value(1),
            _ => DwordRead::Missing,
        });
        assert!(uefi_locked[0].passed && uefi_locked[0].scored);
        assert!(uefi_locked[2].passed && uefi_locked[2].scored);
        assert!(uefi_locked[3].passed && uefi_locked[3].scored);

        let no_lock = audit_credential_guard_findings_with(|_, val| match val {
            "LsaCfgFlags" => DwordRead::Value(1),
            _ => DwordRead::Value(0),
        });
        assert!(!no_lock[0].passed && no_lock[0].details.contains("WITHOUT UEFI lock"));
        assert!(!no_lock[2].passed && !no_lock[3].passed);

        let disabled = audit_credential_guard_findings_with(|_, _| DwordRead::Value(0));
        assert!(!disabled[0].passed && disabled[0].details.contains("disabled"));

        let missing = audit_credential_guard_findings_with(|_, _| DwordRead::Missing);
        assert!(missing.iter().all(|f| !f.passed));

        let denied = audit_credential_guard_findings_with(|_, _| DwordRead::AccessDenied);
        assert!(!denied[0].passed && denied[0].scored);

        let wrong_type = audit_credential_guard_findings_with(|_, _| DwordRead::WrongType);
        assert!(!wrong_type[0].passed && wrong_type[0].scored);

        let _: CredentialGuardSensor = Default::default();
    }
}
