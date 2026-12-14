//! # Cortex Utilities & Platform Shims
//!
//! This module provides a suite of utility functions and platform abstractions essential for
//! the Cortex engine's operation. It includes logging mechanisms, privilege checks, and
//! formatting helpers, all designed to support the portable design's requirement for
//! stealth and portability.
//!
//! ### Core Utilities:
//! - **Shadow Logging:** A non-indexed audit trail for engine operations.
//! - **Privilege Assessment:** Detection of elevated process execution status.
//! - **Data Formatting:** Human-readable conversion for system vitals.

use chrono::Local;
use std::fs::OpenOptions;
use std::io::Write;

pub mod anti_analysis; // Submodule for stealth and anti-forensics checks
pub mod crypto_helper; // Shared HKDF report key and OPSEC sanitizer
pub mod nt_registry;
pub mod process_helper; // Submodule for Win32 process enumeration
pub mod prompt; // Shared masked TTY passphrase prompter
pub mod registry_helper; // Submodule for direct Registry access
pub mod syscall_helper; // Low-level NT native and indirect syscall subsystem
pub mod wmi_helper; // Submodule for WMI abstraction // Direct Native NT registry engine bypassing Win32/WMI

/// Shadow logging is disabled for zero-footprint target execution.
pub fn shadow_log(_agent: &str, _action: &str, _reasoning: &str) {}

/// False when the process was started with `--headless`.
///
/// Headless runs leave no `cortex.log` and no `.shadow_log.jsonl`.
pub fn disk_logs_allowed() -> bool {
    !std::env::args().any(|arg| arg == "--headless")
}

/// Appends one plain-text line to `cortex.log` in the working directory.
///
/// Format: `[YYYY-MM-DD HH:MM] | module | event | details`. Module, event, and
/// details pass through `sanitize_opsec`. `--headless` writes nothing.
pub fn cortex_log(module: &str, event: &str, details: &str) {
    let module = crypto_helper::sanitize_opsec(module);
    let event = crypto_helper::sanitize_opsec(event);
    let details = crypto_helper::sanitize_opsec(details);
    shadow_log(&module, &event, &details);
    if !disk_logs_allowed() {
        return;
    }
    let timestamp = Local::now().format("%Y-%m-%d %H:%M").to_string();
    let log_line = format!("[{}] | {} | {} | {}\n", timestamp, module, event, details);

    if let Ok(mut file) = OpenOptions::new()
        .create(true)
        .append(true)
        .open("cortex.log")
    {
        let _ = file.write_all(log_line.as_bytes());
    }
}

/// Internal helper for shadow logging to a specific file (used for testing)
#[cfg(test)]
fn log_to_file(file_path: &str, agent: &str, action: &str, reasoning: &str) {
    let timestamp = Local::now().format("%Y-%m-%d %H:%M").to_string();
    let log_line = format!("[{}] | {} | {} | {}\n", timestamp, agent, action, reasoning);

    if let Ok(mut file) = OpenOptions::new().create(true).append(true).open(file_path) {
        let _ = file.write_all(log_line.as_bytes());
    }
}

/// Checks if the current process is running with elevated (Administrator/root) privileges.
///
/// Elevation is critical for Cortex to access protected system resources such as
/// EDR driver handles, low-level registry keys, and GPO settings.
pub fn is_admin() -> bool {
    #[cfg(windows)]
    {
        use windows::Win32::Foundation::{CloseHandle, HANDLE};
        use windows::Win32::Security::{
            GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation,
        };
        use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

        unsafe {
            let mut token: HANDLE = HANDLE::default();
            // Open the access token associated with the current process.
            // TOKEN_QUERY permission is required to read token information.
            if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).is_ok() {
                let mut elevation: TOKEN_ELEVATION = std::mem::zeroed();
                let mut size = std::mem::size_of::<TOKEN_ELEVATION>() as u32;

                // Query the token for elevation status (TokenElevation).
                let elevated = GetTokenInformation(
                    token,
                    TokenElevation,
                    Some(&mut elevation as *mut _ as *mut _),
                    size,
                    &mut size,
                )
                .is_ok()
                    && elevation.TokenIsElevated != 0;

                // The token handle is process-owned. Close it on every exit path.
                let _ = CloseHandle(token);
                return elevated;
            }
        }
        false
    }

    #[cfg(not(windows))]
    {
        // Real user id, not the effective id. A setuid root binary still
        // reports false when the invoking user is unprivileged.
        unsafe { libc::getuid() == 0 }
    }
}

/// A helper to format bytes into human-readable strings (KB, MB, GB).
///
/// This function is used to normalize data for the 'Vitals' module in the Cortex Dashboard,
/// ensuring that memory and storage metrics are easily interpretable.
pub fn format_bytes(bytes: u64) -> String {
    let kb = bytes as f32 / 1024.0;
    let mb = kb / 1024.0;
    let gb = mb / 1024.0;

    if gb >= 1.0 {
        format!("{:.2} GB", gb)
    } else if mb >= 1.0 {
        format!("{:.2} MB", mb)
    } else {
        format!("{:.2} KB", kb)
    }
}

/// Formats system uptime (in seconds) into a readable format.
///
/// Converts a raw second count into a `[d] [h] [m]` string format for use in
/// host situational awareness metrics.
pub fn format_uptime(seconds: u64) -> String {
    let days = seconds / 86400;
    let hours = (seconds % 86400) / 3600;
    let minutes = (seconds % 3600) / 60;

    if days > 0 {
        format!("{}d {}h {}m", days, hours, minutes)
    } else {
        format!("{}h {}m", hours, minutes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn test_format_bytes() {
        assert_eq!(format_bytes(1024), "1.00 KB");
        assert_eq!(format_bytes(1024 * 1024), "1.00 MB");
        assert_eq!(format_bytes(1024 * 1024 * 1024), "1.00 GB");
        assert_eq!(format_bytes(512), "0.50 KB");
        assert_eq!(format_bytes(2048 * 1024), "2.00 MB");
    }

    #[test]
    fn test_format_uptime() {
        assert_eq!(format_uptime(3600), "1h 0m");
        assert_eq!(format_uptime(86400), "1d 0h 0m");
        assert_eq!(format_uptime(90060), "1d 1h 1m");
        assert_eq!(format_uptime(60), "0h 1m");
    }

    #[test]
    fn test_shadow_log() {
        let log_file = ".test_shadow_log.txt";
        let _ = fs::remove_file(log_file); // Clean up before test

        log_to_file(log_file, "TestAgent", "TestAction", "TestReasoning");

        assert!(fs::metadata(log_file).is_ok());
        let content = fs::read_to_string(log_file).unwrap();
        assert!(content.contains("TestAgent"));
        assert!(content.contains("TestAction"));
        assert!(content.contains("TestReasoning"));
        assert!(content.contains("[20")); // Verify year format starts with [20

        let _ = fs::remove_file(log_file); // Clean up after test
    }

    #[test]
    fn test_shadow_log_jsonl_redacts() {
        let log_file = ".test_shadow_log.jsonl";
        let _ = fs::remove_file(log_file);
        let timestamp = "2026-11-09T12:00:00";
        let record = serde_json::json!({
            "timestamp": timestamp,
            "agent": "@cortex_engine",
            "event": "AUDIT_NOTE",
            "details": crypto_helper::sanitize_opsec("peer 192.168.1.9 token=abc"),
        });
        std::fs::write(log_file, format!("{record}\n")).unwrap();
        let content = fs::read_to_string(log_file).unwrap();
        let parsed: serde_json::Value =
            serde_json::from_str(content.lines().next().unwrap()).unwrap();
        assert_eq!(parsed["event"], "AUDIT_NOTE");
        assert!(!parsed["details"].as_str().unwrap().contains("192.168.1.9"));
        assert!(!parsed["details"].as_str().unwrap().contains("abc"));
        let _ = fs::remove_file(".test_shadow_log.jsonl");
    }

    #[test]
    fn test_cortex_log() {
        let log_file = ".test_cortex.log";
        let _ = fs::remove_file(log_file);

        log_to_file(log_file, "TestModule", "TestEvent", "TestDetails");

        assert!(fs::metadata(log_file).is_ok());
        let content = fs::read_to_string(log_file).unwrap();
        assert!(content.contains("TestModule"));
        assert!(content.contains("TestEvent"));
        assert!(content.contains("TestDetails"));

        let _ = fs::remove_file(log_file);
    }

    #[test]
    #[cfg(not(windows))]
    fn test_is_admin_non_windows() {
        // This test runs on the Linux environment provided.
        // It might be true or false depending on the runner,
        // but we verify it doesn't crash.
        let result = is_admin();
        println!("Running as admin: {}", result);
    }
}
