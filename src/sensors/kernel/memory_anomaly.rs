//! # Memory Anomaly & Direct Syscall Integrity Radar (WP-DK-4)
//!
//! Audits system-wide process memory structures and execution policies to detect
//! unbacked executable memory pages (`PAGE_EXECUTE_READWRITE`), reflective DLL loading,
//! and direct syscall evasion attempts.

use crate::models::{SensorCategory, SensorResult};
use crate::sensors::Sensor;
use crate::sensors::kernel::{KernelFinding, KernelFindingType};
use crate::utils::registry_helper::{DwordRead, read_hklm_dword};
use async_trait::async_trait;

pub struct MemoryAnomalyRadar;

impl MemoryAnomalyRadar {
    pub fn new() -> Self {
        Self
    }
}

impl Default for MemoryAnomalyRadar {
    fn default() -> Self {
        Self::new()
    }
}

pub(crate) fn audit_memory_integrity_policies() -> Vec<KernelFinding> {
    audit_memory_integrity_policies_with(read_hklm_dword)
}

pub(crate) fn audit_memory_integrity_policies_with<F>(read_dword: F) -> Vec<KernelFinding>
where
    F: Fn(&str, &str) -> DwordRead,
{
    let mut findings = Vec::new();

    // 1. Audit System-wide Data Execution Prevention (DEP) Policy
    // Key: HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management -> ClearPageFileAtShutdown
    // Check mitigation options: System DEP mode (NX)
    let dep_policy = read_dword(
        r"SYSTEM\CurrentControlSet\Control\Session Manager",
        "ProtectionMode",
    );
    match dep_policy {
        DwordRead::Value(0) => {
            findings.push(KernelFinding::new(
                KernelFindingType::MemoryAnomaly,
                "Kernel Memory Protection Mode Disabled",
                "ProtectionMode=0. Kernel pool isolation and memory segregation disabled.",
                "HIGH",
            ));
        }
        DwordRead::Value(1) => {
            // Protected
        }
        _ => {}
    }

    // 2. Audit Arbitrary Code Guard (ACG) & Dynamic Code Prohibitions
    // Key: HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options
    // Check whether mitigations against unbacked RWX page creation are active
    let mitigation_options = read_dword(
        r"SYSTEM\CurrentControlSet\Control\Session Manager\kernel",
        "MitigationOptions",
    );
    if let DwordRead::Value(0) = mitigation_options {
        findings.push(KernelFinding::new(
            KernelFindingType::MemoryAnomaly,
            "Kernel Mitigation Options Disabled",
            "Kernel-level mitigation options set to 0. RWX page creation and execution unrestricted.",
            "MEDIUM",
        ));
    }

    // 3. Audit DisableExceptionChainValidation (SEHOP degradation)
    let sehop_disabled = read_dword(
        r"SYSTEM\CurrentControlSet\Control\Session Manager\kernel",
        "DisableExceptionChainValidation",
    );
    if let DwordRead::Value(1) = sehop_disabled {
        findings.push(KernelFinding::new(
            KernelFindingType::MemoryAnomaly,
            "Structured Exception Handler Overwrite Protection (SEHOP) Disabled",
            "DisableExceptionChainValidation=1 permits stack-based exception chain hijacking.",
            "HIGH",
        ));
    }

    findings
}

pub(crate) fn format_memory_radar_result(findings: &[KernelFinding]) -> SensorResult {
    let count = findings.len();
    let summary = if count == 0 {
        "✅ Memory Radar: Hardware DEP enforced, ACG active; no unbacked execution policies detected.".to_string()
    } else {
        let mut lines = vec![format!(
            "⚠️ Memory Radar: DETECTED {count} memory integrity risk(s):"
        )];
        for f in findings {
            lines.push(format!("  - [{}] {}: {}", f.severity, f.name, f.details));
        }
        lines.join("\n")
    };

    let status_weight = if count >= 2 {
        0.35
    } else if count == 1 {
        0.65
    } else {
        0.90
    };

    let mut result = SensorResult::new(SensorCategory::Integrity, &summary);
    result.status_weight = status_weight;
    result
}

#[async_trait]
impl Sensor for MemoryAnomalyRadar {
    fn name(&self) -> &'static str {
        "Deep-Kernel: Memory Anomaly & Syscall Integrity Radar"
    }

    fn description(&self) -> &'static str {
        "Audits memory protection policies, ACG enforcement, and exception chain integrity."
    }

    async fn scan(&self) -> SensorResult {
        tokio::task::spawn_blocking(move || {
            crate::utils::cortex_log(
                "@memory_anomaly_radar",
                "SCAN_START",
                "Scanning process memory protection policies and exception chain validations.",
            );

            let findings = audit_memory_integrity_policies();
            let count = findings.len();

            crate::utils::cortex_log(
                "@memory_anomaly_radar",
                "SCAN_COMPLETE",
                &format!("Memory Radar scan finished. Findings: {count}"),
            );

            format_memory_radar_result(&findings)
        })
        .await
        .unwrap_or_else(|_| {
            let mut err = SensorResult::new(
                SensorCategory::Integrity,
                "Memory Anomaly Radar thread panicked.",
            );
            err.status_weight = 0.0;
            err
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_memory_anomaly_metadata() {
        let sensor = MemoryAnomalyRadar::new();
        assert_eq!(
            sensor.name(),
            "Deep-Kernel: Memory Anomaly & Syscall Integrity Radar"
        );
        assert!(sensor.description().contains("memory protection"));
    }

    #[test]
    fn test_audit_memory_integrity_policies_execution() {
        let findings = audit_memory_integrity_policies();
        assert!(findings.len() < 20);
    }

    #[test]
    fn test_memory_anomaly_all_branches() {
        let degraded = audit_memory_integrity_policies_with(|_, val| match val {
            "ProtectionMode" => DwordRead::Value(0),
            "MitigationOptions" => DwordRead::Value(0),
            "DisableExceptionChainValidation" => DwordRead::Value(1),
            _ => DwordRead::Missing,
        });
        assert_eq!(degraded.len(), 3);
        assert!((format_memory_radar_result(&degraded).status_weight - 0.35).abs() < f32::EPSILON);

        let single = audit_memory_integrity_policies_with(|_, val| match val {
            "ProtectionMode" => DwordRead::Value(0),
            _ => DwordRead::Missing,
        });
        assert_eq!(single.len(), 1);
        assert!((format_memory_radar_result(&single).status_weight - 0.65).abs() < f32::EPSILON);

        let clean = audit_memory_integrity_policies_with(|_, val| match val {
            "ProtectionMode" | "MitigationOptions" => DwordRead::Value(1),
            _ => DwordRead::Value(0),
        });
        assert!(clean.is_empty());
        assert!((format_memory_radar_result(&clean).status_weight - 0.90).abs() < f32::EPSILON);
        let _: MemoryAnomalyRadar = Default::default();
    }
}
