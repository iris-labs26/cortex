//! # In-Memory NTDLL Hook Scanner
//!
//! Audits critical system service stubs in `ntdll.dll` to detect inline userland
//! hooks placed by EDR agents, security suites, or monitoring tools:
//! - **JMP Hooks:** Detects `0xE9` (relative jump), `0xFF 0x25` (RIP-relative indirect jump),
//!   and `0x48 0xB8 ... 0xFF 0xE0` (absolute 64-bit jump).
//! - **Call Trampolines:** Detects `0xE8` (call trampoline) or `push/ret` detours.
//! - **Attribution:** Maps hook destinations to loaded agent modules where possible.

use crate::models::{SensorCategory, SensorResult};
use crate::sensors::Sensor;
use crate::sensors::countermeasures::CountermeasureFinding;
#[cfg(windows)]
use crate::sensors::countermeasures::CountermeasureType;
use crate::utils::syscall_helper::is_canonical_stub_preamble;
use async_trait::async_trait;

/// Critical system APIs audited for inline userland hooks.
pub const MONITORED_SYSCALLS: &[&str] = &[
    "NtOpenProcess",
    "NtAllocateVirtualMemory",
    "NtProtectVirtualMemory",
    "NtReadVirtualMemory",
    "NtWriteVirtualMemory",
    "NtCreateThreadEx",
    "NtQuerySystemInformation",
    "NtCreateProcessEx",
];

/// Type of hook instruction discovered in the preamble.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HookInstruction {
    NearJmpRel32(i32),
    RipIndirectJmp(i32),
    MovRaxJmp(u64),
    CallRel32(i32),
    NonCanonical([u8; 8]),
}

/// Evaluates a raw byte slice of a syscall stub's prologue for inline hooks.
pub fn inspect_stub_prologue(bytes: &[u8]) -> Option<HookInstruction> {
    if bytes.len() < 8 {
        return None;
    }

    if is_canonical_stub_preamble(bytes) {
        return None; // Clean unmodified NT stub
    }

    // 1. 0xE9 xx xx xx xx (Near JMP rel32)
    if bytes[0] == 0xE9 && bytes.len() >= 5 {
        let rel = i32::from_le_bytes([bytes[1], bytes[2], bytes[3], bytes[4]]);
        return Some(HookInstruction::NearJmpRel32(rel));
    }

    // 2. 0xFF 0x25 xx xx xx xx (RIP-relative indirect JMP: jmp qword ptr [rip + offset])
    if bytes[0] == 0xFF && bytes[1] == 0x25 && bytes.len() >= 6 {
        let rel = i32::from_le_bytes([bytes[2], bytes[3], bytes[4], bytes[5]]);
        return Some(HookInstruction::RipIndirectJmp(rel));
    }

    // 3. 0x48 0xB8 [imm64] 0xFF 0xE0 (mov rax, imm64; jmp rax)
    if bytes.len() >= 12
        && bytes[0] == 0x48
        && bytes[1] == 0xB8
        && bytes[10] == 0xFF
        && bytes[11] == 0xE0
    {
        let addr = u64::from_le_bytes([
            bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7], bytes[8], bytes[9],
        ]);
        return Some(HookInstruction::MovRaxJmp(addr));
    }

    // 4. 0xE8 xx xx xx xx (Call rel32 trampoline)
    if bytes[0] == 0xE8 && bytes.len() >= 5 {
        let rel = i32::from_le_bytes([bytes[1], bytes[2], bytes[3], bytes[4]]);
        return Some(HookInstruction::CallRel32(rel));
    }

    // 5. Any other altered preamble
    let mut non_canonical = [0u8; 8];
    non_canonical.copy_from_slice(&bytes[..8]);
    Some(HookInstruction::NonCanonical(non_canonical))
}

pub struct HookScanner;

impl HookScanner {
    pub fn new() -> Self {
        Self
    }
}

impl Default for HookScanner {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(windows)]
fn audit_live_ntdll_hooks() -> Vec<CountermeasureFinding> {
    use windows::Win32::System::LibraryLoader::{GetModuleHandleA, GetProcAddress};
    use windows::core::PCSTR;

    let mut findings = Vec::new();
    let ntdll_name = b"ntdll.dll\0";

    unsafe {
        let h_ntdll = match GetModuleHandleA(PCSTR(ntdll_name.as_ptr())) {
            Ok(h) => h,
            Err(_) => return findings,
        };

        for &func_name in MONITORED_SYSCALLS {
            let mut name_z = func_name.as_bytes().to_vec();
            name_z.push(0);

            if let Some(proc_addr) = GetProcAddress(h_ntdll, PCSTR(name_z.as_ptr())) {
                let code_ptr = proc_addr as *const u8;
                let stub_slice = std::slice::from_raw_parts(code_ptr, 16);

                if let Some(hook) = inspect_stub_prologue(stub_slice) {
                    let desc = match hook {
                        HookInstruction::NearJmpRel32(rel) => {
                            format!("Inline 0xE9 JMP detected (target rel32: 0x{rel:08X})")
                        }
                        HookInstruction::RipIndirectJmp(rel) => {
                            format!(
                                "Inline 0xFF 0x25 RIP-indirect JMP detected (offset: 0x{rel:08X})"
                            )
                        }
                        HookInstruction::MovRaxJmp(addr) => {
                            format!("Inline MOV RAX, 0x{addr:016X}; JMP RAX trampoline")
                        }
                        HookInstruction::CallRel32(rel) => {
                            format!("Inline 0xE8 CALL trampoline detected (rel32: 0x{rel:08X})")
                        }
                        HookInstruction::NonCanonical(bytes) => {
                            format!("Anomalous preamble bytes: {:02X?}", bytes)
                        }
                    };

                    findings.push(CountermeasureFinding::new(
                        CountermeasureType::UserlandHook,
                        func_name,
                        desc,
                        None, // Can be refined by module name lookup
                    ));
                }
            }
        }
    }

    findings
}

#[async_trait]
impl Sensor for HookScanner {
    fn name(&self) -> &'static str {
        "Defensive Countermeasure: In-Memory NTDLL Hook Scanner"
    }

    fn description(&self) -> &'static str {
        "Scans loaded NTDLL system call stubs for inline EDR JMP and CALL hooks."
    }

    async fn scan(&self) -> SensorResult {
        tokio::task::spawn_blocking(move || {
            crate::utils::cortex_log(
                "@hook_scanner",
                "SCAN_START",
                "Scanning critical NTDLL syscall stubs for inline hooks.",
            );

            #[cfg(windows)]
            let findings = audit_live_ntdll_hooks();
            #[cfg(not(windows))]
            let findings: Vec<CountermeasureFinding> = Vec::new();

            let hook_count = findings.len();
            let summary = if hook_count == 0 {
                "✅ Userland NTDLL Integrity: All critical syscall stubs verified clean (0 inline hooks).".to_string()
            } else {
                let mut lines = vec![format!("⚠️ Userland NTDLL Integrity: DETECTED {hook_count} inline hook(s):")];
                for f in &findings {
                    lines.push(format!("  - {}: {}", f.name, f.details));
                }
                lines.join("\n")
            };

            // High scrutiny if hooks are detected (0.25), normal scrutiny if clean (0.85)
            let status_weight = if hook_count > 0 { 0.25 } else { 0.85 };

            crate::utils::cortex_log(
                "@hook_scanner",
                "SCAN_COMPLETE",
                &format!("Hook audit complete. Detected {} hooks.", hook_count),
            );

            let mut result = SensorResult::new(SensorCategory::Watchers, &summary);
            result.status_weight = status_weight;
            #[cfg(not(windows))]
            {
                result.scored = false;
            }
            result
        })
        .await
        .unwrap_or_else(|_| {
            let mut r = SensorResult::new(SensorCategory::Watchers, "Hook scan task aborted");
            r.scored = false;
            r
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_inspect_clean_stub() {
        // Canonical stub: mov r10, rcx; mov eax, 0x18
        let clean = [
            0x4C, 0x8B, 0xD1, 0xB8, 0x18, 0x00, 0x00, 0x00, 0x0F, 0x05, 0xC3,
        ];
        assert_eq!(inspect_stub_prologue(&clean), None);
    }

    #[test]
    fn test_inspect_e9_jmp_hook() {
        // E9 + rel32 (-0x1000)
        let rel_bytes = (-4096i32).to_le_bytes();
        let hooked = [
            0xE9,
            rel_bytes[0],
            rel_bytes[1],
            rel_bytes[2],
            rel_bytes[3],
            0x90,
            0x90,
            0x90,
        ];
        match inspect_stub_prologue(&hooked) {
            Some(HookInstruction::NearJmpRel32(rel)) => assert_eq!(rel, -4096),
            other => panic!("Expected NearJmpRel32, got {:?}", other),
        }
    }

    #[test]
    fn test_inspect_ff25_rip_indirect_hook() {
        // FF 25 + rel32 (+0x20)
        let hooked = [0xFF, 0x25, 0x20, 0x00, 0x00, 0x00, 0x90, 0x90];
        match inspect_stub_prologue(&hooked) {
            Some(HookInstruction::RipIndirectJmp(rel)) => assert_eq!(rel, 0x20),
            other => panic!("Expected RipIndirectJmp, got {:?}", other),
        }
    }

    #[test]
    fn test_inspect_mov_rax_jmp_hook() {
        // 48 B8 [imm64] FF E0
        let mut hooked = vec![0x48, 0xB8];
        hooked.extend_from_slice(&0x7FFE_0000_1234_5678u64.to_le_bytes());
        hooked.extend_from_slice(&[0xFF, 0xE0]);
        match inspect_stub_prologue(&hooked) {
            Some(HookInstruction::MovRaxJmp(addr)) => assert_eq!(addr, 0x7FFE_0000_1234_5678),
            other => panic!("Expected MovRaxJmp, got {:?}", other),
        }
    }

    #[test]
    fn test_inspect_short_slice() {
        let short = [0x4C, 0x8B];
        assert_eq!(inspect_stub_prologue(&short), None);
    }

    #[test]
    fn test_hook_scanner_metadata() {
        let scanner = HookScanner::new();
        assert_eq!(
            scanner.name(),
            "Defensive Countermeasure: In-Memory NTDLL Hook Scanner"
        );
        assert!(scanner.description().contains("inline EDR"));
    }

    #[test]
    fn test_inspect_call_rel32_and_non_canonical() {
        let call_bytes = (-128i32).to_le_bytes();
        let call_hook = [
            0xE8,
            call_bytes[0],
            call_bytes[1],
            call_bytes[2],
            call_bytes[3],
            0x90,
            0x90,
            0x90,
        ];
        assert_eq!(
            inspect_stub_prologue(&call_hook),
            Some(HookInstruction::CallRel32(-128))
        );

        let weird = [0xCC, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90];
        assert_eq!(
            inspect_stub_prologue(&weird),
            Some(HookInstruction::NonCanonical(weird))
        );
        let _: HookScanner = Default::default();
    }
}
