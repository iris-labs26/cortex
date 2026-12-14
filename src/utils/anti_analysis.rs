//! # Anti-Analysis & Stealth Core
//!
//! This module implements defensive mechanisms to detect if the Cortex engine is
//! executing within an analysis environment, such as a debugger, sandbox, or virtual machine.
//! These checks are fundamental to the portable design's requirement for stealth.
//!
//! ### Defensive Strategies:
//! 1. **Debugger Detection:** Utilizing Win32 APIs to detect attached debuggers.
//! 2. **Timing Anomalies:** Measuring execution speed to identify single-stepping or emulation.
//! 3. **Hardware Auditing:** Identifying resource-constrained or virtualized environments.

use std::time::Instant;
use sysinfo::System;
#[cfg(windows)]
use windows::Win32::System::Diagnostics::Debug::{CheckRemoteDebuggerPresent, IsDebuggerPresent};
#[cfg(windows)]
use windows::Win32::System::Threading::GetCurrentProcess;

/// Performs a suite of checks to detect if the engine is running in an analysis environment.
///
/// Returns `true` if any analysis indicators are detected. This function is called
/// during engine initialization to ensure stealth before core operations begin.
pub fn check_stealth_env() -> bool {
    // 0. Operator Override / HITL Bypass
    if std::env::var("CORTEX_IGNORE_STEALTH")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false)
    {
        crate::utils::cortex_log(
            "@stealth_core",
            "STEALTH_BYPASS",
            "Operator override active (CORTEX_IGNORE_STEALTH).",
        );
        return false;
    }

    // 1. Check for attached debugger
    // Direct and remote debugger checks cover various attachment methods.
    if is_debugger_present() {
        crate::utils::cortex_log(
            "@stealth_core",
            "ANTIANALYSIS_DETECTED",
            "Debugger presence detected.",
        );
        return true;
    }

    // 2. Timing check. One slow sample is scheduler noise. Single-stepping shows up
    // in the median of several samples, well above a quiet laptop.
    if timing_samples_indicate_stepping(&collect_timing_samples()) {
        crate::utils::cortex_log(
            "@stealth_core",
            "ANTIANALYSIS_DETECTED",
            "Execution timing anomaly detected.",
        );
        return true;
    }

    // 3. Check for Sandbox/VM indicators
    // Automated sandboxes often have specific hardware profiles that can be detected.
    if is_analysis_machine() {
        crate::utils::cortex_log(
            "@stealth_core",
            "ANTIANALYSIS_DETECTED",
            "Suspicious hardware profile (VM/Sandbox) detected.",
        );
        return true;
    }

    false
}

/// Median above 50ms means the 10k-iteration loop was consistently slow.
/// A single spike does not trip the check.
pub(crate) fn timing_samples_indicate_stepping(samples: &[u128]) -> bool {
    if samples.len() < 3 {
        return false;
    }
    let mut ordered = samples.to_vec();
    ordered.sort_unstable();
    ordered[ordered.len() / 2] > 50_000
}

fn collect_timing_samples() -> Vec<u128> {
    let mut samples = Vec::with_capacity(5);
    for _ in 0..5 {
        let start = Instant::now();
        let mut sum: u64 = 0;
        for i in 0..10_000u64 {
            sum = sum.wrapping_add(std::hint::black_box(i));
        }
        std::hint::black_box(sum);
        samples.push(start.elapsed().as_micros());
    }
    samples
}

/// Detects if a debugger is attached to the current process.
#[cfg(windows)]
fn is_debugger_present() -> bool {
    unsafe {
        let mut is_remote_present = windows::core::BOOL::from(false);
        // CheckRemoteDebuggerPresent detects debuggers attached to the process from another session.
        let _ = CheckRemoteDebuggerPresent(GetCurrentProcess(), &mut is_remote_present);
        // IsDebuggerPresent detects if the process is being run under a debugger.
        IsDebuggerPresent().as_bool() || is_remote_present.as_bool()
    }
}

/// Basic stub for non-Windows platforms.
#[cfg(not(windows))]
fn is_debugger_present() -> bool {
    false
}

/// Audits the host's hardware profile for indicators of a virtualized or sandbox environment.
fn is_analysis_machine() -> bool {
    let mut sys = System::new_all();
    sys.refresh_all();

    // Check for low resource count (common in automated sandboxes)
    let total_memory = sys.total_memory(); // Bytes
    let cpu_count = sys.cpus().len();

    // Most automated sandboxes (e.g., Cuckoo, Any.Run) use < 2GB RAM or 1 CPU core
    // to maximize density on the analysis host (4GB consumer laptops report ~3.8GB usable).
    if total_memory < 2 * 1024 * 1024 * 1024 || cpu_count < 2 {
        return true;
    }

    // Check for common VM vendor strings in CPU/System info.
    // Virtualization software often leaves traces in the CPU brand string.
    for cpu in sys.cpus() {
        let brand = cpu.brand().to_lowercase();
        if brand.contains("vmware") || brand.contains("virtualbox") || brand.contains("qemu") {
            return true;
        }
    }

    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_is_debugger_present_stub() {
        // Should not crash
        let _ = is_debugger_present();
    }

    #[test]
    fn test_is_analysis_machine() {
        // On this CI/VirtualBox env, this should likely be true
        let result = is_analysis_machine();
        println!("Is analysis machine: {}", result);
    }

    #[test]
    fn one_slow_timing_sample_does_not_abort() {
        assert!(!timing_samples_indicate_stepping(&[
            1_000_000, 8, 9, 11, 12,
        ]));
        assert!(timing_samples_indicate_stepping(&[
            60_000, 70_000, 80_000, 90_000, 100_000,
        ]));
        assert!(!timing_samples_indicate_stepping(&[2_000]));
    }

    #[test]
    fn test_check_stealth_env() {
        // Should not crash and should return a boolean
        let _ = check_stealth_env();
    }
}
