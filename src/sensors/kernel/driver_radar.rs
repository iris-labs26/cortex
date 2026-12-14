//! # Kernel Driver & BYOVD Vulnerability Radar (WP-DK-1)
//!
//! Inspects loaded kernel drivers, Driver Signature Enforcement (DSE),
//! and Microsoft Recommended Driver Blocklist enforcement to identify
//! Bring Your Own Vulnerable Driver (BYOVD) attack vectors without installing a driver.

use crate::models::{SensorCategory, SensorResult};
use crate::sensors::Sensor;
use crate::sensors::kernel::{KernelFinding, KernelFindingType};
use crate::utils::registry_helper::{DwordRead, read_hklm_dword};
use async_trait::async_trait;

/// Known vulnerable or abused drivers frequently leveraged in BYOVD attacks.
pub const KNOWN_BYOVD_DRIVERS: &[(&str, &str, &str)] = &[
    (
        "RTCore64",
        "Micro-Star MSI Afterburner Driver",
        "CVE-2019-16098 (Arbitrary Kernel Read/Write)",
    ),
    (
        "gdrv",
        "GIGABYTE G-Tools Driver",
        "CVE-2018-19320 (Arbitrary Physical Memory Mapping)",
    ),
    (
        "procexp",
        "Process Explorer Legacy Driver",
        "CVE-2021-21551 Variant (Process Handle Escalation)",
    ),
    (
        "dbutil_2_3",
        "Dell Command Update Driver",
        "CVE-2021-21551 (Arbitrary Kernel Read/Write)",
    ),
    (
        "mhyprot2",
        "Genshin Impact Anti-Cheat Driver",
        "Abused for EDR process termination & token manipulation",
    ),
    (
        "aswarpot",
        "Avast Anti-Rootkit Driver (Older)",
        "Abused for kernel thread termination",
    ),
    (
        "echo_driver",
        "Echo Trail / Anti-Cheat Driver",
        "Arbitrary kernel memory read/write vector",
    ),
    (
        "virtdisk",
        "Vulnerable Virtual Disk Driver Stub",
        "Arbitrary physical memory read/write",
    ),
];

pub struct DriverRadar;

impl DriverRadar {
    pub fn new() -> Self {
        Self
    }
}

impl Default for DriverRadar {
    fn default() -> Self {
        Self::new()
    }
}

pub(crate) fn audit_kernel_driver_hardening() -> Vec<KernelFinding> {
    audit_kernel_driver_hardening_with(read_hklm_dword)
}

pub(crate) fn audit_kernel_driver_hardening_with<F>(read_dword: F) -> Vec<KernelFinding>
where
    F: Fn(&str, &str) -> DwordRead,
{
    let mut findings = Vec::new();

    // 1. Audit Microsoft Recommended Driver Blocklist (Vulnerable Driver Blocklist)
    // Key: HKLM\SYSTEM\CurrentControlSet\Control\CI\Config -> VulnerableDriverBlocklistEnable
    let blocklist_read = read_dword(
        r"SYSTEM\CurrentControlSet\Control\CI\Config",
        "VulnerableDriverBlocklistEnable",
    );
    match blocklist_read {
        DwordRead::Value(1) => {
            // Blocklist is active
        }
        DwordRead::Value(0) => {
            findings.push(KernelFinding::new(
                KernelFindingType::DriverBlocklistDisabled,
                "Microsoft Vulnerable Driver Blocklist",
                "Explicitly disabled (VulnerableDriverBlocklistEnable=0). System vulnerable to known BYOVD attacks.",
                "HIGH",
            ));
        }
        _ => {
            // Under Windows 11 22H2+, default is enabled if HVCI is on. Check HVCI status.
            let hvci_read = read_dword(
                r"SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity",
                "Enabled",
            );
            if let DwordRead::Value(0) | DwordRead::Missing = hvci_read {
                findings.push(KernelFinding::new(
                    KernelFindingType::DriverBlocklistDisabled,
                    "Microsoft Vulnerable Driver Blocklist",
                    "Blocklist configuration missing and HVCI disabled. BYOVD attack vector feasible.",
                    "MEDIUM",
                ));
            }
        }
    }

    // 2. Audit Registered Services for Known BYOVD Driver Signatures
    for &(driver_sys, description, cve) in KNOWN_BYOVD_DRIVERS {
        let subkey = format!(r"SYSTEM\CurrentControlSet\Services\{driver_sys}");
        let start_read = read_dword(&subkey, "Start");
        if let DwordRead::Value(start_val) = start_read {
            let start_desc = match start_val {
                1 => "System Start (Early Boot)",
                2 => "Automatic Start",
                3 => "Manual / Demand Start",
                _ => "Configured",
            };
            findings.push(KernelFinding::new(
                KernelFindingType::VulnerableDriver,
                format!("{driver_sys}.sys ({description})"),
                format!("Vulnerable driver service registered ({start_desc}). Known risk: {cve}"),
                "CRITICAL",
            ));
        }
    }

    findings
}

pub(crate) fn format_driver_radar_result(findings: &[KernelFinding]) -> SensorResult {
    let count = findings.len();
    let summary = if count == 0 {
        "✅ Kernel Driver Radar: Microsoft Vulnerable Driver Blocklist active; no known BYOVD drivers registered.".to_string()
    } else {
        let mut lines = vec![format!(
            "⚠️ Kernel Driver Radar: DETECTED {count} driver hardening finding(s):"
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
        0.95
    };

    let mut result = SensorResult::new(SensorCategory::Watchers, &summary);
    result.status_weight = status_weight;
    result
}

#[async_trait]
impl Sensor for DriverRadar {
    fn name(&self) -> &'static str {
        "Deep-Kernel: Driver & BYOVD Vulnerability Radar"
    }

    fn description(&self) -> &'static str {
        "Audits kernel driver blocklist enforcement and scans for vulnerable BYOVD driver registrations."
    }

    async fn scan(&self) -> SensorResult {
        tokio::task::spawn_blocking(move || {
            crate::utils::cortex_log(
                "@driver_radar",
                "SCAN_START",
                "Scanning kernel driver policies and vulnerable BYOVD drivers.",
            );

            let findings = audit_kernel_driver_hardening();
            let count = findings.len();

            crate::utils::cortex_log(
                "@driver_radar",
                "SCAN_COMPLETE",
                &format!("Kernel Driver scan finished. Findings: {count}"),
            );

            format_driver_radar_result(&findings)
        })
        .await
        .unwrap_or_else(|_| {
            let mut err = SensorResult::new(
                SensorCategory::Watchers,
                "Kernel Driver Radar thread panicked.",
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
    fn test_driver_radar_metadata() {
        let sensor = DriverRadar::new();
        assert_eq!(
            sensor.name(),
            "Deep-Kernel: Driver & BYOVD Vulnerability Radar"
        );
        assert!(sensor.description().contains("BYOVD"));
    }

    #[test]
    fn test_audit_kernel_driver_hardening_execution() {
        // Safe to run in test harness (pure read-only mock/registry query)
        let findings = audit_kernel_driver_hardening();
        assert!(findings.len() < 100);
    }

    #[test]
    fn test_driver_radar_blocklist_and_byovd_branches() {
        // Disabled blocklist + registered BYOVD drivers across all Start values
        let findings = audit_kernel_driver_hardening_with(|subkey, val| match (subkey, val) {
            (_, "VulnerableDriverBlocklistEnable") => DwordRead::Value(0),
            (k, "Start") if k.ends_with("RTCore64") => DwordRead::Value(1),
            (k, "Start") if k.ends_with("gdrv") => DwordRead::Value(2),
            (k, "Start") if k.ends_with("procexp") => DwordRead::Value(3),
            (k, "Start") if k.ends_with("dbutil_2_3") => DwordRead::Value(4),
            _ => DwordRead::Missing,
        });
        assert_eq!(findings.len(), 5);
        let res = format_driver_radar_result(&findings);
        assert!((res.status_weight - 0.35).abs() < f32::EPSILON);

        // Missing blocklist + HVCI disabled
        let single = audit_kernel_driver_hardening_with(|_, val| match val {
            "VulnerableDriverBlocklistEnable" => DwordRead::Missing,
            "Enabled" => DwordRead::Value(0),
            _ => DwordRead::Missing,
        });
        assert_eq!(single.len(), 1);
        assert!((format_driver_radar_result(&single).status_weight - 0.65).abs() < f32::EPSILON);

        // Active blocklist + no BYOVD drivers
        let clean = audit_kernel_driver_hardening_with(|_, val| match val {
            "VulnerableDriverBlocklistEnable" => DwordRead::Value(1),
            _ => DwordRead::Missing,
        });
        assert!(clean.is_empty());
        assert!((format_driver_radar_result(&clean).status_weight - 0.95).abs() < f32::EPSILON);
        let _: DriverRadar = Default::default();
    }
}
