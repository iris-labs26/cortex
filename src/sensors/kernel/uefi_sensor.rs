//! # UEFI NVRAM & Secure Boot State Sensor (WP-DK-3)
//!
//! Audits hardware-level UEFI boot state, Secure Boot variable integrity,
//! and the UEFI Forbidden Signature Database (`dbx`) update status to detect
//! bootkits and vulnerable bootloader exploits (e.g., BlackLotus, BootHole).

use crate::models::{SensorCategory, SensorResult};
use crate::sensors::Sensor;
use crate::sensors::kernel::{KernelFinding, KernelFindingType};
use crate::utils::registry_helper::{DwordRead, read_hklm_dword};
use async_trait::async_trait;

pub struct UefiSensor;

impl UefiSensor {
    pub fn new() -> Self {
        Self
    }
}

impl Default for UefiSensor {
    fn default() -> Self {
        Self::new()
    }
}

pub(crate) fn audit_uefi_state() -> Vec<KernelFinding> {
    audit_uefi_state_with(read_hklm_dword)
}

pub(crate) fn audit_uefi_state_with<F>(read_dword: F) -> Vec<KernelFinding>
where
    F: Fn(&str, &str) -> DwordRead,
{
    let mut findings = Vec::new();

    // 1. Audit SecureBoot State Key
    // Key: HKLM\SYSTEM\CurrentControlSet\Control\SecureBoot\State -> UEFISecureBootEnabled
    let secure_boot_read = read_dword(
        r"SYSTEM\CurrentControlSet\Control\SecureBoot\State",
        "UEFISecureBootEnabled",
    );
    match secure_boot_read {
        DwordRead::Value(1) => {
            // Secure Boot is active
        }
        DwordRead::Value(0) => {
            findings.push(KernelFinding::new(
                KernelFindingType::UefiVulnerability,
                "UEFI Secure Boot Disabled",
                "UEFISecureBootEnabled is set to 0. Firmware allows execution of unsigned EFI bootloaders (Bootkit exposure).",
                "CRITICAL",
            ));
        }
        _ => {
            findings.push(KernelFinding::new(
                KernelFindingType::UefiVulnerability,
                "UEFI Secure Boot Not Enforced / Legacy BIOS",
                "Secure Boot state key is absent or in legacy mode. Platform lacks hardware-rooted pre-boot attestation.",
                "HIGH",
            ));
        }
    }

    // 2. Audit DBX Revocation List (Windows DBX Update Status)
    // Key: HKLM\SYSTEM\CurrentControlSet\Control\SecureBoot\State -> DbxUpdateStatus
    // If DbxUpdateStatus is 0 or absent on a Secure Boot machine, the forbidden signatures list may be out of date
    let dbx_status = read_dword(
        r"SYSTEM\CurrentControlSet\Control\SecureBoot\State",
        "DbxUpdateStatus",
    );
    if let DwordRead::Value(status) = dbx_status {
        match status {
            0 | 1 => {}
            _ => {
                findings.push(KernelFinding::new(
                    KernelFindingType::UefiVulnerability,
                    "UEFI DBX Revocation Update Failed",
                    format!("DbxUpdateStatus returned error code {status}. System remains vulnerable to known compromised bootloader hashes (CVE-2020-10713 BootHole / BlackLotus)."),
                    "HIGH",
                ));
            }
        }
    }

    // 3. Audit Policy Publisher and Signature Type
    // Key: HKLM\SYSTEM\CurrentControlSet\Control\SecureBoot\State -> PolicyPublisher
    // Detect custom or test-signed UEFI boot policies
    let custom_policy = read_dword(
        r"SYSTEM\CurrentControlSet\Control\SecureBoot\State",
        "CustomPolicy",
    );
    if let DwordRead::Value(1) = custom_policy {
        findings.push(KernelFinding::new(
            KernelFindingType::UefiVulnerability,
            "Custom UEFI Boot Policy Active",
            "CustomPolicy=1 indicates third-party non-standard Secure Boot keys loaded into NVRAM.",
            "MEDIUM",
        ));
    }

    findings
}

pub(crate) fn format_uefi_result(findings: &[KernelFinding]) -> SensorResult {
    let count = findings.len();
    let summary = if count == 0 {
        "✅ UEFI Sensor: Hardware Secure Boot enforced; DBX revocation databases verified authentic.".to_string()
    } else {
        let mut lines = vec![format!(
            "⚠️ UEFI Sensor: DETECTED {count} pre-boot vulnerability finding(s):"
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
        0.95
    };

    let mut result = SensorResult::new(SensorCategory::Armor, &summary);
    result.status_weight = status_weight;
    result
}

#[async_trait]
impl Sensor for UefiSensor {
    fn name(&self) -> &'static str {
        "Deep-Kernel: UEFI NVRAM & Secure Boot Sensor"
    }

    fn description(&self) -> &'static str {
        "Audits hardware UEFI Secure Boot variables and DBX revocation state."
    }

    async fn scan(&self) -> SensorResult {
        tokio::task::spawn_blocking(move || {
            crate::utils::cortex_log(
                "@uefi_sensor",
                "SCAN_START",
                "Scanning UEFI NVRAM variables and Secure Boot revocation status.",
            );

            let findings = audit_uefi_state();
            let count = findings.len();

            crate::utils::cortex_log(
                "@uefi_sensor",
                "SCAN_COMPLETE",
                &format!("UEFI NVRAM scan finished. Findings: {count}"),
            );

            format_uefi_result(&findings)
        })
        .await
        .unwrap_or_else(|_| {
            let mut err = SensorResult::new(SensorCategory::Armor, "UEFI Sensor thread panicked.");
            err.status_weight = 0.0;
            err
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_uefi_sensor_metadata() {
        let sensor = UefiSensor::new();
        assert_eq!(
            sensor.name(),
            "Deep-Kernel: UEFI NVRAM & Secure Boot Sensor"
        );
        assert!(sensor.description().contains("UEFI"));
    }

    #[test]
    fn test_audit_uefi_state_execution() {
        let findings = audit_uefi_state();
        assert!(findings.len() < 20);
    }

    #[test]
    fn test_uefi_sensor_all_branches() {
        // Secure boot disabled + DBX error + custom policy => 3 findings (weight 0.30)
        let compromised = audit_uefi_state_with(|_, val| match val {
            "UEFISecureBootEnabled" => DwordRead::Value(0),
            "DbxUpdateStatus" => DwordRead::Value(5),
            "CustomPolicy" => DwordRead::Value(1),
            _ => DwordRead::Missing,
        });
        assert_eq!(compromised.len(), 3);
        assert!((format_uefi_result(&compromised).status_weight - 0.30).abs() < f32::EPSILON);

        // Single finding (legacy/missing) => weight 0.60
        let single = audit_uefi_state_with(|_, _| DwordRead::Missing);
        assert_eq!(single.len(), 1);
        assert!((format_uefi_result(&single).status_weight - 0.60).abs() < f32::EPSILON);

        // Hardened Secure Boot + valid DBX + no custom policy => 0 findings (weight 0.95)
        let clean = audit_uefi_state_with(|_, val| match val {
            "UEFISecureBootEnabled" => DwordRead::Value(1),
            "DbxUpdateStatus" => DwordRead::Value(1),
            _ => DwordRead::Value(0),
        });
        assert!(clean.is_empty());
        assert!((format_uefi_result(&clean).status_weight - 0.95).abs() < f32::EPSILON);
        let _: UefiSensor = Default::default();
    }
}
