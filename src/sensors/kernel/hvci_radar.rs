//! # Hypervisor-Enforced Code Integrity (HVCI) & VBS Isolation Radar (Sensor 18)
//!
//! Audits Virtualization-Based Security (VBS) architecture, Hypervisor-Enforced Code
//! Integrity (HVCI / Memory Access Table / Mode-Based Execution Control), UEFI NVRAM locking,
//! Kernel DMA Protection (IOMMU bus isolation), and System Guard Secure Launch (DRTM)
//! under strict zero-footprint design standards (zero-driver, read-only native NT).

use crate::models::{SensorCategory, SensorResult};
use crate::sensors::Sensor;
use crate::sensors::kernel::{KernelFinding, KernelFindingType};
use crate::utils::registry_helper::{DwordRead, read_hklm_dword};
use async_trait::async_trait;

pub struct HvciRadar;

impl HvciRadar {
    pub fn new() -> Self {
        Self
    }
}

impl Default for HvciRadar {
    fn default() -> Self {
        Self::new()
    }
}

pub(crate) fn audit_hvci_telemetry_state() -> Vec<KernelFinding> {
    audit_hvci_telemetry_with(read_hklm_dword)
}

pub(crate) fn audit_hvci_telemetry_with<F>(read_dword: F) -> Vec<KernelFinding>
where
    F: Fn(&str, &str) -> DwordRead,
{
    let mut findings = Vec::new();

    // 1. Audit Hypervisor-Enforced Code Integrity (HVCI) Scenarios
    // Path: HKLM\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity
    let hvci_enabled = read_dword(
        r"SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity",
        "Enabled",
    );
    match hvci_enabled {
        DwordRead::Value(0) => {
            findings.push(KernelFinding::new(
                KernelFindingType::HvciDisabled,
                "Hypervisor-Enforced Code Integrity (HVCI) Disabled",
                "Enabled=0 in DeviceGuard Scenarios. Kernel memory pages lack hypervisor-level W^X protection; vulnerable to ring-0 code modification.",
                "HIGH",
            ));
        }
        DwordRead::Value(1) => {
            // HVCI active - inspect UEFI variable lock status
            let hvci_locked = read_dword(
                r"SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity",
                "Locked",
            );
            if let DwordRead::Value(0) | DwordRead::Missing = hvci_locked {
                findings.push(KernelFinding::new(
                    KernelFindingType::HvciDisabled,
                    "HVCI Configuration Unlocked (No UEFI Lock)",
                    "Locked=0 in HVCI Scenario. HVCI can be cleared via administrative registry tampering without UEFI physical console access.",
                    "MEDIUM",
                ));
            }
        }
        _ => {}
    }

    // 2. Audit Virtualization-Based Security (VBS) Core Platform Posture
    // Path: HKLM\SYSTEM\CurrentControlSet\Control\DeviceGuard
    let vbs_enabled = read_dword(
        r"SYSTEM\CurrentControlSet\Control\DeviceGuard",
        "EnableVirtualizationBasedSecurity",
    );
    match vbs_enabled {
        DwordRead::Value(0) => {
            findings.push(KernelFinding::new(
                KernelFindingType::HvciDisabled,
                "Virtualization-Based Security (VBS) Disabled",
                "EnableVirtualizationBasedSecurity=0. Micro-virtualized security boundaries and Credential Guard trustlets unavailable.",
                "CRITICAL",
            ));
        }
        DwordRead::Value(1) => {
            // Check platform security feature requirement level
            let req_features = read_dword(
                r"SYSTEM\CurrentControlSet\Control\DeviceGuard",
                "RequirePlatformSecurityFeatures",
            );
            match req_features {
                DwordRead::Value(0) | DwordRead::Missing => {
                    findings.push(KernelFinding::new(
                        KernelFindingType::HvciDisabled,
                        "VBS Platform Security Features Unconstrained",
                        "RequirePlatformSecurityFeatures is 0 or unconfigured. VBS running without requiring hardware DMA isolation or Secure Boot.",
                        "MEDIUM",
                    ));
                }
                DwordRead::Value(1) => {
                    // Level 1: Secure Boot only (DMA protection not mandated)
                }
                DwordRead::Value(val) if val >= 2 => {
                    // Level 2+: Secure Boot + DMA Protection required
                }
                _ => {}
            }
        }
        _ => {}
    }

    // 3. Audit Kernel DMA Protection / External Device Bus Mastering
    // Path: HKLM\SYSTEM\CurrentControlSet\Control\DmaSecurity
    let dma_policy = read_dword(
        r"SYSTEM\CurrentControlSet\Control\DmaSecurity",
        "DeviceEnumerationPolicy",
    );
    match dma_policy {
        DwordRead::Value(2) | DwordRead::Missing => {
            findings.push(KernelFinding::new(
                KernelFindingType::DmaProtectionDisabled,
                "Kernel DMA Protection Permissive / Default",
                "DeviceEnumerationPolicy allows external DMA bus mastering. Target host may be vulnerable to physical PCIe/Thunderbolt DMA implants.",
                "MEDIUM",
            ));
        }
        DwordRead::Value(0) | DwordRead::Value(1) => {
            // Strict or locked DMA enumeration
        }
        _ => {}
    }

    // 4. Audit System Guard Secure Launch (DRTM)
    // Path: HKLM\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\SystemGuard
    let system_guard = read_dword(
        r"SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\SystemGuard",
        "Enabled",
    );
    if let DwordRead::Value(0) = system_guard {
        findings.push(KernelFinding::new(
            KernelFindingType::HvciDisabled,
            "System Guard Secure Launch (DRTM) Disabled",
            "SystemGuard\\Enabled=0. Dynamic Root of Trust for Measurement not active during kernel initialization.",
            "LOW",
        ));
    }

    // 5. Audit Kernel-Mode Control-Flow Enforcement Technology (CET Shadow Stacks)
    // Path: HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\kernel
    let kernel_cet = read_dword(
        r"SYSTEM\CurrentControlSet\Control\Session Manager\kernel",
        "KernelShadowStacks",
    );
    if let DwordRead::Value(0) = kernel_cet {
        findings.push(KernelFinding::new(
            KernelFindingType::HvciDisabled,
            "Kernel-Mode Shadow Stacks (CET) Disabled",
            "KernelShadowStacks=0. Kernel execution lacks CPU-enforced shadow stack validation against ROP/JOP call-stack corruption.",
            "MEDIUM",
        ));
    }

    findings
}

pub(crate) fn format_hvci_result(findings: &[KernelFinding]) -> SensorResult {
    let count = findings.len();
    let summary = if count == 0 {
        "✅ HVCI Radar: VBS, Hypervisor-Enforced Code Integrity, and Kernel DMA protections active and hardware-locked.".to_string()
    } else {
        let mut lines = vec![format!(
            "⚠️ HVCI Radar: DETECTED {count} hypervisor/hardware security degradation indicator(s):"
        )];
        for f in findings {
            lines.push(format!("  - [{}] {}: {}", f.severity, f.name, f.details));
        }
        lines.join("\n")
    };

    let status_weight = if count >= 3 || findings.iter().any(|f| f.severity == "CRITICAL") {
        0.25
    } else if count >= 1 {
        0.60
    } else {
        0.95
    };

    let mut result = SensorResult::new(SensorCategory::Armor, &summary);
    result.status_weight = status_weight;
    result
}

#[async_trait]
impl Sensor for HvciRadar {
    fn name(&self) -> &'static str {
        "Deep-Kernel: Hypervisor-Enforced Code Integrity & VBS Prober"
    }

    fn description(&self) -> &'static str {
        "Audits VBS, HVCI enforcement, UEFI variable locking, Kernel DMA protection, and System Guard Secure Launch."
    }

    async fn scan(&self) -> SensorResult {
        tokio::task::spawn_blocking(move || {
            crate::utils::cortex_log(
                "@hvci_radar",
                "SCAN_START",
                "Auditing VBS, HVCI enforcement, Kernel DMA protection, and System Guard.",
            );

            let findings = audit_hvci_telemetry_state();
            let count = findings.len();

            crate::utils::cortex_log(
                "@hvci_radar",
                "SCAN_COMPLETE",
                &format!("HVCI audit finished. Findings: {count}"),
            );

            format_hvci_result(&findings)
        })
        .await
        .unwrap_or_else(|_| {
            let mut err = SensorResult::new(SensorCategory::Armor, "HVCI Radar thread panicked.");
            err.status_weight = 0.0;
            err
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_hvci_radar_metadata() {
        let sensor = HvciRadar::new();
        assert_eq!(
            sensor.name(),
            "Deep-Kernel: Hypervisor-Enforced Code Integrity & VBS Prober"
        );
        assert!(sensor.description().contains("HVCI"));
    }

    #[test]
    fn test_audit_hvci_telemetry_state_execution() {
        let findings = audit_hvci_telemetry_state();
        // On non-Windows platforms (e.g. Linux test runner), registry reads return Absent/Failed
        // Verify execution completes without panic
        for finding in &findings {
            assert!(!finding.name.is_empty());
            assert!(!finding.details.is_empty());
            assert!(["CRITICAL", "HIGH", "MEDIUM", "LOW"].contains(&finding.severity));
        }
    }

    #[test]
    fn test_hvci_finding_construction() {
        let finding = KernelFinding::new(
            KernelFindingType::HvciDisabled,
            "HVCI Test",
            "Details here",
            "HIGH",
        );
        assert_eq!(finding.kind, KernelFindingType::HvciDisabled);
        assert_eq!(finding.severity, "HIGH");

        let dma_finding = KernelFinding::new(
            KernelFindingType::DmaProtectionDisabled,
            "DMA Test",
            "DMA details",
            "MEDIUM",
        );
        assert_eq!(dma_finding.kind, KernelFindingType::DmaProtectionDisabled);
    }

    #[test]
    fn test_hvci_radar_all_disabled_critical_posture() {
        let findings = audit_hvci_telemetry_with(|subkey, val| match (subkey, val) {
            (k, "Enabled") if k.ends_with("HypervisorEnforcedCodeIntegrity") => DwordRead::Value(0),
            (k, "EnableVirtualizationBasedSecurity") if k.ends_with("DeviceGuard") => {
                DwordRead::Value(0)
            }
            (_, "DeviceEnumerationPolicy") => DwordRead::Value(2),
            (k, "Enabled") if k.ends_with("SystemGuard") => DwordRead::Value(0),
            (_, "KernelShadowStacks") => DwordRead::Value(0),
            _ => DwordRead::Missing,
        });
        assert_eq!(findings.len(), 5);
        let res = format_hvci_result(&findings);
        assert!((res.status_weight - 0.25).abs() < f32::EPSILON);
        assert!(res.summary.contains("DETECTED 5"));
    }

    #[test]
    fn test_hvci_radar_unlocked_and_unconstrained_branches() {
        let findings = audit_hvci_telemetry_with(|subkey, val| match (subkey, val) {
            (k, "Enabled") if k.ends_with("HypervisorEnforcedCodeIntegrity") => DwordRead::Value(1),
            (k, "Locked") if k.ends_with("HypervisorEnforcedCodeIntegrity") => DwordRead::Value(0),
            (k, "EnableVirtualizationBasedSecurity") if k.ends_with("DeviceGuard") => {
                DwordRead::Value(1)
            }
            (_, "RequirePlatformSecurityFeatures") => DwordRead::Value(0),
            (_, "DeviceEnumerationPolicy") => DwordRead::Value(0),
            _ => DwordRead::Unsupported,
        });
        assert_eq!(findings.len(), 2);
        let res = format_hvci_result(&findings);
        assert!((res.status_weight - 0.60).abs() < f32::EPSILON);
    }

    #[test]
    fn test_hvci_radar_hardened_locked_posture() {
        let findings = audit_hvci_telemetry_with(|subkey, val| match (subkey, val) {
            (k, "Enabled") if k.ends_with("HypervisorEnforcedCodeIntegrity") => DwordRead::Value(1),
            (k, "Locked") if k.ends_with("HypervisorEnforcedCodeIntegrity") => DwordRead::Value(1),
            (k, "EnableVirtualizationBasedSecurity") if k.ends_with("DeviceGuard") => {
                DwordRead::Value(1)
            }
            (_, "RequirePlatformSecurityFeatures") => DwordRead::Value(3),
            (_, "DeviceEnumerationPolicy") => DwordRead::Value(1),
            (k, "Enabled") if k.ends_with("SystemGuard") => DwordRead::Value(1),
            (_, "KernelShadowStacks") => DwordRead::Value(1),
            _ => DwordRead::Missing,
        });
        assert!(findings.is_empty());
        let res = format_hvci_result(&findings);
        assert!((res.status_weight - 0.95).abs() < f32::EPSILON);
        assert!(res.summary.contains("active and hardware-locked"));

        // Exercise level-1 RequirePlatformSecurityFeatures branch
        let f_lvl1 = audit_hvci_telemetry_with(|subkey, val| match (subkey, val) {
            (k, "EnableVirtualizationBasedSecurity") if k.ends_with("DeviceGuard") => {
                DwordRead::Value(1)
            }
            (_, "RequirePlatformSecurityFeatures") => DwordRead::Value(1),
            (_, "DeviceEnumerationPolicy") => DwordRead::Value(0),
            _ => DwordRead::Unsupported,
        });
        assert!(f_lvl1.is_empty());
        let _: HvciRadar = Default::default();
    }
}
