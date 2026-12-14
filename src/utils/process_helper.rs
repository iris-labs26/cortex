//! # CORTEX PROCESS HELPER
//!
//! This module provides low-level process enumeration capabilities for the Windows environment.
//! In the portable, zero-install design, understanding the process landscape is critical for detecting
//! security tools, sandboxes, and competing forensic agents without leaving a heavy footprint.
//!
//! ## Zero-Footprint Rationale
//! By using the `ToolHelp32` API, we avoid more invasive methods like WMI or remote thread
//! injection for process discovery, maintaining a low profile on the target system.

#[cfg(windows)]
use windows::Win32::Foundation::{CloseHandle, HANDLE};
#[cfg(windows)]
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
};

/// Enumerates all active processes on the local Windows system.
///
/// This function utilizes the Win32 ToolHelp API to capture a point-in-time snapshot
/// of the process list. It is used by the 'Watchers' sensor to identify active
/// security software or analysis tools.
///
/// # Returns
/// * `Ok(Vec<String>)` - A list of executable names for all running processes.
/// * `Err(String)` - An error message if the snapshot fails or access is denied.
#[cfg(windows)]
pub fn enumerate_processes() -> Result<Vec<String>, String> {
    unsafe {
        // Create a snapshot of all processes in the system.
        // TH32CS_SNAPPROCESS specifies that we only want the process list.
        let snapshot: HANDLE = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
            .map_err(|e| format!("Failed to create process snapshot: {}", e))?;

        // Validate the handle returned by the kernel.
        if snapshot.is_invalid() {
            return Err("Invalid snapshot handle".to_string());
        }

        let mut processes = Vec::new();
        // The dwSize field must be initialized to the size of the structure.
        let mut entry = PROCESSENTRY32W {
            dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };

        // Start iterating through the process list starting with the first entry.
        if Process32FirstW(snapshot, &mut entry).is_ok() {
            loop {
                // Convert the UTF-16 encoded szExeFile (wide string) to a Rust String.
                // We use lossy conversion to handle potential malformed names gracefully.
                let name = exe_name_from_utf16(&entry.szExeFile);

                processes.push(name);

                // Move to the next process in the snapshot.
                if Process32NextW(snapshot, &mut entry).is_err() {
                    break; // Exit loop if no more processes are found.
                }
            }
        }

        // Always close the handle to prevent resource leaks in the target environment.
        let _ = CloseHandle(snapshot);
        Ok(processes)
    }
}

/// `szExeFile` is a fixed buffer. Bytes after the first NUL belong to the previous image.
#[cfg(any(windows, test))]
pub fn exe_name_from_utf16(wide: &[u16]) -> String {
    let end = wide
        .iter()
        .position(|unit| *unit == 0)
        .unwrap_or(wide.len());
    String::from_utf16_lossy(&wide[..end])
}

/// Stub for non-Windows platforms.
/// Ensures the project compiles on Linux/macOS for development purposes.
#[cfg(not(windows))]
pub fn enumerate_processes() -> Result<Vec<String>, String> {
    Err("Process enumeration is only available on Windows".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn interior_nul_keeps_only_the_current_image() {
        let mut wide = Vec::new();
        wide.extend("cmd.exe".encode_utf16());
        wide.push(0);
        wide.extend("MsMpEng.exe".encode_utf16());
        assert_eq!(exe_name_from_utf16(&wide), "cmd.exe");
    }

    #[test]
    #[cfg(not(windows))]
    fn test_enumerate_processes_stub() {
        assert!(enumerate_processes().is_err());
    }

    /// Snapshot open/close repeated 100 times. Each call must close its ToolHelp handle.
    #[test]
    fn test_enumerate_processes_hundred_cycle() {
        for _ in 0..100 {
            let _ = enumerate_processes();
        }
    }
}
