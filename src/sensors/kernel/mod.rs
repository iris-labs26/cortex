//! # Deep-Kernel Sensory Radar
//!
//! Extends Cortex's forensic capabilities into kernel-mode telemetry,
//! driver dispatch validation, ETW Threat-Intelligence auditing, UEFI NVRAM verification,
//! and memory anomaly detection under strict zero-footprint design standards
//! (zero-driver, read-only native NT).

pub mod driver_radar;
pub mod etw_ti_scanner;
pub mod hvci_radar;
pub mod memory_anomaly;
pub mod net_radar;
pub mod pqc_radar;
pub mod uefi_sensor;

pub use driver_radar::{DriverRadar, KNOWN_BYOVD_DRIVERS};
pub use etw_ti_scanner::{ETW_TI_PROVIDER_GUID, EtwTiScanner};
pub use hvci_radar::HvciRadar;
pub use memory_anomaly::MemoryAnomalyRadar;
pub use net_radar::{DEFENSIVE_NETWORK_SESSIONS, NetRadar};
pub use pqc_radar::{PqcPosture, PqcRadar};
pub use uefi_sensor::UefiSensor;

/// Finding classification for kernel driver, UEFI, or memory anomalies.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KernelFindingType {
    /// Kernel driver with known vulnerable signature (BYOVD risk).
    VulnerableDriver,
    /// Unsigned or untrusted kernel driver loaded.
    UntrustedDriver,
    /// Microsoft Recommended Driver Blocklist violation / HVCI enforcement disabled.
    DriverBlocklistDisabled,
    /// ETW Threat-Intelligence telemetry suppressed or blinded.
    EtwTiSuppressed,
    /// Kernel security callback active.
    ActiveKernelCallback,
    /// UEFI Secure Boot or DBX revocation database vulnerability / outdated DBX.
    UefiVulnerability,
    /// Memory anomaly: unbacked executable code page (PAGE_EXECUTE_READWRITE) or modified stub.
    MemoryAnomaly,
    /// Hypervisor-Enforced Code Integrity (HVCI) or VBS degradation.
    HvciDisabled,
    /// Kernel DMA Protection / IOMMU bus mastering degradation.
    DmaProtectionDisabled,
    /// Post-Quantum Cryptography (PQC / CNSA 2.0) readiness gap or HNDL exposure.
    PqcExposure,
}

/// A structured finding representing a deep-kernel or driver telemetry signal.
#[derive(Debug, Clone, PartialEq)]
pub struct KernelFinding {
    pub kind: KernelFindingType,
    pub name: String,
    pub details: String,
    pub severity: &'static str,
}

impl KernelFinding {
    pub fn new(
        kind: KernelFindingType,
        name: impl Into<String>,
        details: impl Into<String>,
        severity: &'static str,
    ) -> Self {
        Self {
            kind,
            name: name.into(),
            details: details.into(),
            severity,
        }
    }
}
