//! # Defensive EDR Telemetry & Memory Radar
//!
//! Subsystem for detecting defensive agent presence, telemetry taps, and memory hooks:
//! - **HookScanner:** In-memory `ntdll.dll` stub inspection vs. disk image to identify inline JMP/CALL hooks.
//! - **MinifilterSensor:** Kernel filesystem driver altitude enumeration (Standard Filter Allocations 320000–329999).
//! - **EtwRadar:** Active ETW Threat Intelligence kernel logger detection.

pub mod etw_radar;
pub mod hook_scanner;
pub mod minifilter;

pub use etw_radar::EtwRadar;
pub use hook_scanner::HookScanner;
pub use minifilter::{
    KNOWN_EDR_ALTITUDES, KNOWN_EDR_DRIVERS, MinifilterClass, MinifilterSensor,
    classify_minifilter_altitude,
};

/// Classification of a detected countermeasure or surveillance tap.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CountermeasureType {
    /// Inline userland hook in system API (e.g., E9 JMP / FF 25 JMP).
    UserlandHook,
    /// Kernel filesystem minifilter driver monitoring file operations.
    KernelMinifilter,
    /// Active ETW kernel logger (e.g. Threat-Intelligence provider).
    EtwTelemetry,
}

/// A structured finding representing active surveillance or EDR interception.
#[derive(Debug, Clone, PartialEq)]
pub struct CountermeasureFinding {
    pub kind: CountermeasureType,
    pub name: String,
    pub details: String,
    pub attributed_product: Option<String>,
}

impl CountermeasureFinding {
    pub fn new(
        kind: CountermeasureType,
        name: impl Into<String>,
        details: impl Into<String>,
        attributed_product: Option<String>,
    ) -> Self {
        Self {
            kind,
            name: name.into(),
            details: details.into(),
            attributed_product,
        }
    }
}
