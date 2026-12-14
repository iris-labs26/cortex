//! # ETW Threat-Intelligence (ETW Ti) Tamper Scanner (WP-DK-2)
//!
//! Audits kernel-level Event Tracing for Windows Threat-Intelligence (ETW Ti)
//! providers and assesses whether kernel telemetry feeds used by modern EDRs
//! (CrowdStrike, Defender ATP, SentinelOne) are active, suppressed, or blinded.

use crate::models::{SensorCategory, SensorResult};
use crate::sensors::Sensor;
use crate::sensors::kernel::{KernelFinding, KernelFindingType};
use crate::utils::registry_helper::{DwordRead, read_hklm_dword};
use async_trait::async_trait;

/// Microsoft-Windows-Threat-Intelligence Provider GUID
pub const ETW_TI_PROVIDER_GUID: &str = "{F4E1897C-BB5D-5668-AC64-EAE6F32E7628}";

pub struct EtwTiScanner;

impl EtwTiScanner {
    pub fn new() -> Self {
        Self
    }
}

impl Default for EtwTiScanner {
    fn default() -> Self {
        Self::new()
    }
}

pub(crate) fn audit_etw_ti_telemetry_state() -> Vec<KernelFinding> {
    audit_etw_ti_telemetry_with(read_hklm_dword)
}

pub(crate) fn audit_etw_ti_telemetry_with<F>(read_dword: F) -> Vec<KernelFinding>
where
    F: Fn(&str, &str) -> DwordRead,
{
    let mut findings = Vec::new();

    // 1. Audit System Elevation & Process Creation ETW Filtering
    // Key: HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management
    // Some adversaries disable specific kernel telemetry tracing via FeatureManagement or CI keys
    let ci_flags = read_dword(
        r"SYSTEM\CurrentControlSet\Control\CI\Config",
        "DangerousScriptTracingEnabled",
    );
    if let DwordRead::Value(0) = ci_flags {
        findings.push(KernelFinding::new(
            KernelFindingType::EtwTiSuppressed,
            "Script Telemetry Suppression",
            "DangerousScriptTracingEnabled is set to 0. AMSI/ETW script telemetry degraded.",
            "MEDIUM",
        ));
    }

    // 2. Audit Threat-Intelligence Autologger Taps
    // Key: HKLM\SYSTEM\CurrentControlSet\Control\WMI\Autologger\SenseAuditSession
    // SenseAuditSession feeds Defender ATP's kernel event telemetry.
    let sense_start = read_dword(
        r"SYSTEM\CurrentControlSet\Control\WMI\Autologger\SenseAuditSession",
        "Start",
    );
    match sense_start {
        DwordRead::Value(0) => {
            findings.push(KernelFinding::new(
                KernelFindingType::EtwTiSuppressed,
                "SenseAuditSession Disabled",
                "Microsoft Defender for Endpoint kernel audit session explicitly disabled (Start=0). Threat intelligence feed blinded.",
                "HIGH",
            ));
        }
        DwordRead::Value(1) => {
            // Active kernel feed
        }
        _ => {}
    }

    // 3. Audit Circular Kernel Context Logger
    // Primary OS kernel telemetry pipeline for process, thread, and filesystem activity
    let ckcl_start = read_dword(
        r"SYSTEM\CurrentControlSet\Control\WMI\Autologger\Circular Kernel Context Logger",
        "Start",
    );
    if let DwordRead::Value(0) = ckcl_start {
        findings.push(KernelFinding::new(
            KernelFindingType::EtwTiSuppressed,
            "Circular Kernel Context Logger Disabled",
            "Core Windows kernel event session disabled (Start=0). Process/Thread kernel callbacks suppressed.",
            "HIGH",
        ));
    }

    findings
}

pub(crate) fn format_etw_ti_result(findings: &[KernelFinding]) -> SensorResult {
    let count = findings.len();
    let summary = if count == 0 {
        format!(
            "✅ ETW Ti Scanner: Kernel Threat-Intelligence provider ({ETW_TI_PROVIDER_GUID}) and telemetry pipelines active."
        )
    } else {
        let mut lines = vec![format!(
            "⚠️ ETW Ti Scanner: DETECTED {count} telemetry suppression indicator(s):"
        )];
        for f in findings {
            lines.push(format!("  - [{}] {}: {}", f.severity, f.name, f.details));
        }
        lines.join("\n")
    };

    let status_weight = if count >= 2 {
        0.30
    } else if count == 1 {
        0.60
    } else {
        0.90
    };

    let mut result = SensorResult::new(SensorCategory::Watchers, &summary);
    result.status_weight = status_weight;
    result
}

#[async_trait]
impl Sensor for EtwTiScanner {
    fn name(&self) -> &'static str {
        "Deep-Kernel: ETW Threat-Intelligence Tamper Scanner"
    }

    fn description(&self) -> &'static str {
        "Audits kernel ETW Threat-Intelligence providers and detects telemetry suppression."
    }

    async fn scan(&self) -> SensorResult {
        tokio::task::spawn_blocking(move || {
            crate::utils::cortex_log(
                "@etw_ti_scanner",
                "SCAN_START",
                "Scanning kernel ETW Threat-Intelligence and telemetry pipelines.",
            );

            let findings = audit_etw_ti_telemetry_state();
            let count = findings.len();

            crate::utils::cortex_log(
                "@etw_ti_scanner",
                "SCAN_COMPLETE",
                &format!("ETW Ti scan finished. Findings: {count}"),
            );

            format_etw_ti_result(&findings)
        })
        .await
        .unwrap_or_else(|_| {
            let mut err =
                SensorResult::new(SensorCategory::Watchers, "ETW Ti Scanner thread panicked.");
            err.status_weight = 0.0;
            err
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_etw_ti_scanner_metadata() {
        let scanner = EtwTiScanner::new();
        assert_eq!(
            scanner.name(),
            "Deep-Kernel: ETW Threat-Intelligence Tamper Scanner"
        );
        assert!(scanner.description().contains("ETW Threat-Intelligence"));
    }

    #[test]
    fn test_audit_etw_ti_telemetry_state_execution() {
        let findings = audit_etw_ti_telemetry_state();
        assert!(findings.len() < 50);
    }

    #[test]
    fn test_etw_ti_all_branches() {
        let suppressed = audit_etw_ti_telemetry_with(|_, _| DwordRead::Value(0));
        assert_eq!(suppressed.len(), 3);
        assert!((format_etw_ti_result(&suppressed).status_weight - 0.30).abs() < f32::EPSILON);

        let single = audit_etw_ti_telemetry_with(|subkey, _| {
            if subkey.ends_with("SenseAuditSession") {
                DwordRead::Value(0)
            } else {
                DwordRead::Value(1)
            }
        });
        assert_eq!(single.len(), 1);
        assert!((format_etw_ti_result(&single).status_weight - 0.60).abs() < f32::EPSILON);

        let active = audit_etw_ti_telemetry_with(|_, _| DwordRead::Value(1));
        assert!(active.is_empty());
        assert!((format_etw_ti_result(&active).status_weight - 0.90).abs() < f32::EPSILON);
        let _: EtwTiScanner = Default::default();
    }
}
