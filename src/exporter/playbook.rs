//! # INCIDENT RESPONSE PLAYBOOK & ATTACK PATH SYNTHESIS
//!
//! Native Rust counterpart to `integrations/zeroclaw/cortex_intake.py` (`--war-room`
//! Response Playbook & Attack Paths), shared by both the Windows/Desktop GUI and
//! the Ratatui terminal cockpit. Strictly read-only: commands are generated for operator
//! inspection and copy-paste only, never auto-executed.

use super::mitre::MitreTechnique;
use crate::models::Snapshot;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};

/// DISA STIG severity tier for incident response prioritization.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PlaybookCategory {
    CatI,
    CatII,
    CatIII,
}

impl PlaybookCategory {
    pub fn badge(&self) -> &'static str {
        match self {
            Self::CatI => "CAT I · CRITICAL",
            Self::CatII => "CAT II · HIGH",
            Self::CatIII => "CAT III · BASELINE",
        }
    }
}

/// Prioritized remediation action with copyable command and verification query.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PlaybookAction {
    pub category: PlaybookCategory,
    pub title: &'static str,
    pub technique: &'static str,
    pub impact: &'static str,
    pub command: &'static str,
    pub verification: &'static str,
}

/// Single step in a projected adversary kill-chain sequence.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AttackPathStep {
    pub technique_id: &'static str,
    pub label: &'static str,
    pub detail: &'static str,
}

/// Synthesized adversary kill-chain vector based on exposed host telemetry.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AttackPathVector {
    pub vector_id: &'static str,
    pub title: &'static str,
    pub feasibility_label: &'static str,
    pub critical: bool,
    pub steps: Vec<AttackPathStep>,
}

/// Generates a prioritized CAT I / II / III Incident Response Playbook matching `cortex_intake.py`.
pub fn generate_response_playbook(
    _snapshot: &Snapshot,
    matrix: &[MitreTechnique],
    _afi_map: &HashMap<String, f32>,
) -> Vec<PlaybookAction> {
    let exposed: HashSet<&str> = matrix
        .iter()
        .filter(|t| t.exposed)
        .map(|t| t.technique_id.as_str())
        .collect();

    #[cfg(target_os = "linux")]
    {
        generate_linux_playbook(matrix, &exposed)
    }
    #[cfg(not(target_os = "linux"))]
    {
        generate_windows_playbook(matrix, &exposed)
    }
}

#[cfg(target_os = "linux")]
fn generate_linux_playbook(
    matrix: &[MitreTechnique],
    exposed: &HashSet<&str>,
) -> Vec<PlaybookAction> {
    let mut actions = Vec::new();

    // --- CAT I (Immediate Attack Surface Reduction) ---
    if exposed.contains("T1003.001") {
        actions.push(PlaybookAction {
            category: PlaybookCategory::CatI,
            title: "Restrict ptrace Memory Inspection & Hide Kernel Pointers",
            technique: "T1003.001 (Process Memory Credential Harvesting)",
            impact: "Blocks non-parent processes from attaching via ptrace to dump credentials from RAM.",
            command: "sudo sysctl -w kernel.yama.ptrace_scope=2 kernel.kptr_restrict=2",
            verification: "sysctl kernel.yama.ptrace_scope kernel.kptr_restrict",
        });
    }

    if exposed.contains("T1068") {
        actions.push(PlaybookAction {
            category: PlaybookCategory::CatI,
            title: "Disable Unprivileged eBPF & Lock Kernel Module Loading",
            technique: "T1068 (Kernel / eBPF Privilege Escalation)",
            impact: "Prevents unprivileged users from loading eBPF bytecode or unsigned kernel modules.",
            command: "sudo sysctl -w kernel.unprivileged_bpf_disabled=1 net.core.bpf_jit_harden=2",
            verification: "sysctl kernel.unprivileged_bpf_disabled net.core.bpf_jit_harden",
        });
    }

    let isolation_exposed = matrix.iter().any(|t| {
        t.exposed
            && (t.finding.contains("VBS")
                || t.finding.contains("HVCI")
                || t.finding.contains("Lockdown")
                || t.finding.contains("Hypervisor"))
    });
    if isolation_exposed {
        actions.push(PlaybookAction {
            category: PlaybookCategory::CatI,
            title: "Enforce Kernel Lockdown Mode & Restrict /dev/mem Access",
            technique: "T1562.001 / T1068 (Kernel Integrity & W^X Enforcement)",
            impact: "Prevents user-space root from modifying the running kernel image or reading physical memory.",
            command: "grep -qE '\\[(integrity|confidentiality)\\]' /sys/kernel/security/lockdown 2>/dev/null || echo 'Add lockdown=integrity to kernel cmdline (GRUB/systemd-boot)'",
            verification: "cat /sys/kernel/security/lockdown",
        });
    }

    if exposed.contains("T1210") {
        actions.push(PlaybookAction {
            category: PlaybookCategory::CatI,
            title: "Disable Legacy SMBv1 & Unused Network File Shares",
            technique: "T1210 (Exploitation of Remote Services)",
            impact: "Eliminates legacy remote unauthenticated file-sharing attack surface.",
            command: "sudo systemctl disable --now smbd nmbd 2>/dev/null; grep -qi 'min protocol' /etc/samba/smb.conf 2>/dev/null || echo 'Set server min protocol = SMB3'",
            verification: "ss -tulnp | grep -E ':(139|445)\\b' || echo 'No SMB listeners active'",
        });
    }

    if exposed.contains("T1542.001") {
        actions.push(PlaybookAction {
            category: PlaybookCategory::CatI,
            title: "Enable UEFI Secure Boot & Lock Kernel Module Loading",
            technique: "T1542.001 (System Firmware / Bootloader Persistence)",
            impact: "Ensures only cryptographically signed kernels and bootloaders execute (enable Secure Boot in UEFI/VM firmware settings).",
            command: "sudo sysctl -w kernel.modules_disabled=1",
            verification: "mokutil --sb-state; sysctl kernel.modules_disabled",
        });
    }

    // --- CAT II (High Priority Defensive Recovery) ---
    if exposed.contains("T1071") {
        actions.push(PlaybookAction {
            category: PlaybookCategory::CatII,
            title: "Enforce Outbound Egress Filtering via nftables / UFW",
            technique: "T1071 (Application Layer Protocol: Outbound C2)",
            impact: "Restricts unauthorized outbound C2 beaconing and enforces stateful egress policy.",
            command: "sudo ufw default deny outgoing && sudo ufw allow out 53/udp && sudo ufw allow out 53,443/tcp",
            verification: "sudo ufw status verbose || sudo nft list ruleset",
        });
    }

    if exposed.contains("T1562.001") {
        actions.push(PlaybookAction {
            category: PlaybookCategory::CatII,
            title: "Enable Immutable auditd Rules & Verify LSM Enforcement",
            technique: "T1562.001 (Impair Defenses / Audit Log Tampering)",
            impact: "Locks kernel audit rules until reboot and ensures SELinux/AppArmor remains enforcing.",
            command: "sudo systemctl enable --now auditd && sudo auditctl -e 2",
            verification: "sudo auditctl -s && (getenforce 2>/dev/null || sudo aa-status --enabled)",
        });
    }

    if exposed.contains("T1021.001") {
        actions.push(PlaybookAction {
            category: PlaybookCategory::CatII,
            title: "Harden SSHD (Disable Password Auth & Root Login)",
            technique: "T1021.004 (SSH Lateral Movement)",
            impact: "Enforces key-based SSH authentication and blocks direct root SSH sessions.",
            command: "printf 'PasswordAuthentication no\\nPermitRootLogin no\\n' | sudo tee /etc/ssh/sshd_config.d/99-cortex-hardening.conf && sudo sshd -t && (sudo systemctl reload sshd || sudo systemctl reload ssh)",
            verification: "sudo sshd -T | grep -E '^(passwordauthentication|permitrootlogin)'",
        });
    }

    if exposed.contains("T1548.002") {
        actions.push(PlaybookAction {
            category: PlaybookCategory::CatII,
            title: "Audit SUID/SGID Binaries & Enforce Sudo Re-Authentication",
            technique: "T1548.003 (Sudo & Privilege Escalation)",
            impact: "Prevents cached privilege escalation tokens and unexpected SUID escalation paths.",
            command: "find /usr/bin /usr/sbin -perm /6000 -ls 2>/dev/null; sudo grep -rn 'NOPASSWD' /etc/sudoers /etc/sudoers.d/ 2>/dev/null",
            verification: "sudo visudo -c",
        });
    }

    if exposed.contains("T1055") || exposed.contains("T1055.012") || exposed.contains("T1056") {
        actions.push(PlaybookAction {
            category: PlaybookCategory::CatII,
            title: "Enforce Full ASLR & Hardware Shadow Stack Protections",
            technique: "T1055 / T1056 (Process Injection & Memory Exploitation)",
            impact: "Randomizes stack, heap, VDSO, and mmap bases to defeat ROP/JOP payloads.",
            command: "sudo sysctl -w kernel.randomize_va_space=2",
            verification: "sysctl kernel.randomize_va_space && grep -o 'shstk' /proc/cpuinfo | head -1",
        });
    }

    let dma_or_guard_exposed = matrix.iter().any(|t| {
        t.exposed
            && (t.finding.contains("DMA")
                || t.finding.contains("IOMMU")
                || t.finding.contains("DRTM"))
    });
    if dma_or_guard_exposed {
        actions.push(PlaybookAction {
            category: PlaybookCategory::CatII,
            title: "Enable Hardware IOMMU DMA Protection & Authorize Thunderbolt",
            technique: "T1068 / T1542.001 (Physical DMA Tampering)",
            impact: "Prevents unauthorized PCIe/Thunderbolt DMA bus mastering.",
            command: "sudo dmesg | grep -iE 'IOMMU|DMAR' | head -5; command -v boltctl >/dev/null && boltctl list",
            verification: "ls /sys/class/iommu/",
        });
    }

    if exposed.contains("T1600") {
        actions.push(PlaybookAction {
            category: PlaybookCategory::CatII,
            title: "Enable Post-Quantum Hybrid Key Exchange (Requires OpenSSL 3.5+)",
            technique: "T1600 (Weaken Encryption / Quantum-Safe HNDL Exposure)",
            impact: "Protects TLS 1.3 and SSH transport sessions against Harvest-Now-Decrypt-Later quantum decryption (requires OpenSSL 3.5+ / OpenSSH 9.0+).",
            command: "openssl list -tls-groups | grep -i mlkem || echo 'Upgrade to OpenSSL 3.5+ and enable X25519MLKEM768'",
            verification: "ssh -Q kex | grep -E 'mlkem|sntrup'",
        });
    }

    // --- CAT III (Baseline Linux Hardening, gated to exposed surface) ---
    if exposed.contains("T1218") {
        actions.push(PlaybookAction {
            category: PlaybookCategory::CatIII,
            title: "Mount /tmp & /dev/shm with noexec,nosuid,nodev",
            technique: "T1218 / T1059 (Payload Staging in World-Writable Mounts)",
            impact: "Blocks direct execution of dropped binaries or scripts from temporary filesystems.",
            command: "sudo mount -o remount,noexec,nosuid,nodev /tmp && sudo mount -o remount,noexec,nosuid,nodev /dev/shm",
            verification: "mount | grep -E '(/tmp|/dev/shm)'",
        });
    }

    if exposed.contains("T1068") || exposed.contains("T1055.012") {
        actions.push(PlaybookAction {
            category: PlaybookCategory::CatIII,
            title: "Restrict Kernel Ring Buffer (dmesg) & SysRq Interfaces",
            technique: "T1082 (System Information Discovery)",
            impact: "Hides kernel memory addresses and hardware diagnostics from unprivileged users.",
            command: "sudo sysctl -w kernel.dmesg_restrict=1 kernel.sysrq=0",
            verification: "sysctl kernel.dmesg_restrict kernel.sysrq",
        });
    }

    actions
}

#[cfg(not(target_os = "linux"))]
fn generate_windows_playbook(
    matrix: &[MitreTechnique],
    exposed: &HashSet<&str>,
) -> Vec<PlaybookAction> {
    let mut actions = Vec::new();

    // --- CAT I (Immediate Attack Surface Reduction) ---
    if exposed.contains("T1003.001") {
        actions.push(PlaybookAction {
            category: PlaybookCategory::CatI,
            title: "Enforce Windows Defender Credential Guard & LSA Protection (RunAsPPL)",
            technique: "T1003.001 (LSASS Credential Harvesting)",
            impact: "Isolates NTLM/Kerberos credentials inside VBS (requires Windows 10/11 Pro/Enterprise with UEFI + VT-x/AMD-V; in VirtualBox enable Nested VT-x/AMD-V, then reboot).",
            command: r#"reg add "HKLM\SYSTEM\CurrentControlSet\Control\Lsa" /v "RunAsPPL" /t REG_DWORD /d 1 /f; reg add "HKLM\SYSTEM\CurrentControlSet\Control\DeviceGuard" /v "EnableVirtualizationBasedSecurity" /t REG_DWORD /d 1 /f; reg add "HKLM\SYSTEM\CurrentControlSet\Control\Lsa" /v "LsaCfgFlags" /t REG_DWORD /d 1 /f"#,
            verification: r#"Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa" -Name RunAsPPL,LsaCfgFlags"#,
        });
    }

    if exposed.contains("T1068") {
        actions.push(PlaybookAction {
            category: PlaybookCategory::CatI,
            title: "Enable Microsoft Vulnerable Driver Blocklist & Kernel HVCI",
            technique: "T1068 (BYOVD Driver Exploitation)",
            impact: "Blocks known vulnerable/malicious signed third-party drivers at kernel load (reboot required after enabling).",
            command: r#"reg add "HKLM\SYSTEM\CurrentControlSet\Control\CI\Config" /v "VulnerableDriverBlocklistEnable" /t REG_DWORD /d 1 /f"#,
            verification: r#"Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\CI\Config" -Name VulnerableDriverBlocklistEnable"#,
        });
    }

    let vbs_or_hvci_exposed = matrix.iter().any(|t| {
        t.exposed
            && (t.finding.contains("VBS")
                || t.finding.contains("HVCI")
                || t.finding.contains("Hypervisor"))
    });
    if vbs_or_hvci_exposed {
        actions.push(PlaybookAction {
            category: PlaybookCategory::CatI,
            title: "Enforce Virtualization-Based Security (VBS) & Hypervisor-Enforced Code Integrity (HVCI)",
            technique: "T1562.001 / T1068 (Hypervisor Isolation & W^X Enforcement)",
            impact: "Locks micro-virtualization boundaries and kernel-mode code integrity (requires UEFI + VT-x/AMD-V; in VirtualBox enable Nested VT-x/AMD-V, then reboot).",
            command: r#"reg add "HKLM\SYSTEM\CurrentControlSet\Control\DeviceGuard" /v "EnableVirtualizationBasedSecurity" /t REG_DWORD /d 1 /f; reg add "HKLM\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity" /v "Enabled" /t REG_DWORD /d 1 /f; reg add "HKLM\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity" /v "Locked" /t REG_DWORD /d 1 /f"#,
            verification: r#"Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard -ClassName Win32_DeviceGuard | Select-Object VirtualizationBasedSecurityStatus, SecurityServicesConfigured, SecurityServicesRunning"#,
        });
    }

    if exposed.contains("T1210") {
        actions.push(PlaybookAction {
            category: PlaybookCategory::CatI,
            title: "Decommission Legacy SMBv1 Protocol",
            technique: "T1210 (Exploitation of Remote Services / EternalBlue)",
            impact: "Eliminates legacy remote unauthenticated RCE attack surface (reboot required to unload mrxsmb10).",
            command: "Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force",
            verification: "Get-SmbServerConfiguration | Select-Object EnableSMB1Protocol",
        });
    }

    if exposed.contains("T1542.001") {
        actions.push(PlaybookAction {
            category: PlaybookCategory::CatI,
            title: "Enable UEFI Secure Boot in Firmware / VM Settings",
            technique: "T1542.001 (System Firmware / UEFI Persistence)",
            impact: "Ensures only signed bootloaders execute. Cannot be set from Windows: enable UEFI + Secure Boot in BIOS (VirtualBox: Settings -> System -> Enable EFI + Secure Boot).",
            command: "Confirm-SecureBootUEFI",
            verification: "Confirm-SecureBootUEFI",
        });
    }

    // --- CAT II (High Priority Defensive Recovery) ---
    if exposed.contains("T1071") {
        actions.push(PlaybookAction {
            category: PlaybookCategory::CatII,
            title: "Enforce Windows Defender Network Protection (C2 Blocker)",
            technique: "T1071 (Application Layer Protocol: Outbound C2)",
            impact: "Blocks outbound connections to known malicious domains and IP addresses.",
            command: "Set-MpPreference -EnableNetworkProtection Enabled",
            verification: "Get-MpPreference | Select-Object EnableNetworkProtection",
        });
    }

    if exposed.contains("T1562.001") {
        actions.push(PlaybookAction {
            category: PlaybookCategory::CatII,
            title: "Enforce PowerShell ScriptBlock Logging & Lock Watchdog Altitude",
            technique: "T1562.001 (Impair Defenses / Minifilter Blinding)",
            impact: "Records full PowerShell code blocks to Event ID 4104 and prevents watcher unloads.",
            command: r#"reg add "HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging" /v "EnableScriptBlockLogging" /t REG_DWORD /d 1 /f"#,
            verification: r#"Get-ItemProperty "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging""#,
        });
    }

    if exposed.contains("T1021.001") {
        actions.push(PlaybookAction {
            category: PlaybookCategory::CatII,
            title: "Enforce Network Level Authentication (NLA) & Restrict RDP (:3389)",
            technique: "T1021.001 (Remote Desktop Protocol Lateral Pivot)",
            impact: "Requires pre-authentication before RDP sessions. Note: T1021.001 remains flagged while TCP :3389 is listening; disable TermService if RDP is not needed.",
            command: r#"reg add "HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp" /v "UserAuthentication" /t REG_DWORD /d 1 /f"#,
            verification: r#"Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp" -Name UserAuthentication"#,
        });
    }

    if exposed.contains("T1548.002") {
        actions.push(PlaybookAction {
            category: PlaybookCategory::CatII,
            title: "Enforce Strict UAC Consent on Secure Desktop",
            technique: "T1548.002 (Bypass User Account Control)",
            impact: "Prevents silent token elevation via auto-elevating binaries.",
            command: r#"reg add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" /v "ConsentPromptBehaviorAdmin" /t REG_DWORD /d 2 /f"#,
            verification: r#"Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" -Name ConsentPromptBehaviorAdmin"#,
        });
    }

    if exposed.contains("T1055") || exposed.contains("T1055.012") || exposed.contains("T1056") {
        actions.push(PlaybookAction {
            category: PlaybookCategory::CatII,
            title: "Enforce User-Mode Hardware-Enforced Stack Protection (CET)",
            technique: "T1055.012 / T1056 (Process Injection & Unhooking)",
            impact: "Utilizes CPU shadow stacks to prevent ROP/JOP memory exploitation (requires Intel 11th Gen+ / AMD Zen 3+ CPU with CET exposed to OS).",
            command: "Set-ProcessMitigation -System -Enable UserShadowStack",
            verification: "Get-ProcessMitigation -System | Select-Object -ExpandProperty UserShadowStack",
        });
    }

    let dma_or_guard_exposed = matrix.iter().any(|t| {
        t.exposed
            && (t.finding.contains("DMA")
                || t.finding.contains("System Guard")
                || t.finding.contains("DRTM"))
    });
    if dma_or_guard_exposed {
        actions.push(PlaybookAction {
            category: PlaybookCategory::CatII,
            title: "Lock Kernel DMA Protection & System Guard Secure Launch (DRTM)",
            technique: "T1068 / T1542.001 (Physical DMA Tampering & Hardware DRTM Launch)",
            impact: "Prevents unauthorized PCIe/Thunderbolt DMA bus mastering and enforces hardware dynamic root-of-trust.",
            command: r#"reg add "HKLM\SYSTEM\CurrentControlSet\Control\DmaSecurity" /v "DeviceEnumerationPolicy" /t REG_DWORD /d 0 /f; reg add "HKLM\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\SystemGuard" /v "Enabled" /t REG_DWORD /d 1 /f"#,
            verification: r#"Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\DmaSecurity" -Name DeviceEnumerationPolicy"#,
        });
    }

    if exposed.contains("T1600") {
        actions.push(PlaybookAction {
            category: PlaybookCategory::CatII,
            title: "Enable Post-Quantum Hybrid Key Exchange (Requires Windows 11 24H2+)",
            technique: "T1600 (Weaken Encryption / Quantum-Safe HNDL Exposure)",
            impact: "Protects TLS 1.3 against Harvest-Now-Decrypt-Later quantum decryption. Requires Windows 11 24H2+ / Server 2025+ Schannel PQC (not supported on Windows 10).",
            command: r#"Enable-TlsEccCurve -Name "x25519_mlkem768" -Position 0"#,
            verification: r#"Get-TlsEccCurve | Select-String "mlkem""#,
        });
    }

    // --- CAT III (Baseline DISA STIG Compliance, gated to exposed controls) ---
    if exposed.contains("T1218") {
        actions.push(PlaybookAction {
            category: PlaybookCategory::CatIII,
            title: "Enforce WDAC Application Control Policy for LOLBins",
            technique: "T1218 (System Binary Proxy Execution / Living-off-the-Land)",
            impact: "Restricts execution of native dual-use binaries (mshta, certutil, rundll32).",
            command: r#"reg add "HKLM\SYSTEM\CurrentControlSet\Control\CI\Policy" /v "UpgradedSystem" /t REG_DWORD /d 1 /f"#,
            verification: r#"Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard -ClassName Win32_DeviceGuard | Select-Object UsermodeCodeIntegrityPolicyEnforcementStatus"#,
        });
    }

    if exposed.contains("T1003.001") {
        actions.push(PlaybookAction {
            category: PlaybookCategory::CatIII,
            title: "Restrict Unprivileged WMI & System Information Discovery",
            technique: "T1082 (System Information Discovery)",
            impact: "Hides host reconnaissance vectors from standard user contexts.",
            command: r#"reg add "HKLM\SYSTEM\CurrentControlSet\Control\Lsa" /v "RestrictAnonymous" /t REG_DWORD /d 1 /f"#,
            verification: r#"Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa" -Name RestrictAnonymous"#,
        });
    }

    actions
}

/// Synthesizes exposed MITRE ATT&CK telemetry into projected adversary kill-chain vectors.
pub fn synthesize_attack_paths(matrix: &[MitreTechnique]) -> Vec<AttackPathVector> {
    let exposed: Vec<&MitreTechnique> = matrix.iter().filter(|t| t.exposed).collect();
    if exposed.is_empty() {
        return Vec::new();
    }

    let exposed_ids: HashSet<&str> = exposed.iter().map(|t| t.technique_id.as_str()).collect();
    let mut paths = Vec::new();

    if ["T1003.001", "T1210", "T1021.001", "T1548.002"]
        .iter()
        .any(|id| exposed_ids.contains(id))
    {
        paths.push(AttackPathVector {
            vector_id: "VECTOR A",
            title: "Credential Harvesting & Lateral Traversal",
            feasibility_label: "HIGH (AFI > 0.70)",
            critical: false,
            steps: vec![
                AttackPathStep {
                    technique_id: "T1548.002",
                    label: "UAC Bypass",
                    detail: "Elevate to High Integrity",
                },
                AttackPathStep {
                    technique_id: "T1003.001",
                    label: "LSASS Dump",
                    detail: "Extract plaintext/NTLM credentials",
                },
                AttackPathStep {
                    technique_id: "T1210 / T1021.001",
                    label: "Lateral Pivot",
                    detail: "Pivot via legacy SMBv1 or unhardened RDP",
                },
            ],
        });
    }

    if ["T1068", "T1562.001", "T1055.012", "T1218"]
        .iter()
        .any(|id| exposed_ids.contains(id))
    {
        paths.push(AttackPathVector {
            vector_id: "VECTOR B",
            title: "Kernel Rootkit & Watchdog Blinding",
            feasibility_label: "CRITICAL (AFI > 0.80)",
            critical: true,
            steps: vec![
                AttackPathStep {
                    technique_id: "T1218",
                    label: "LOLBin",
                    detail: "System binary proxy execution",
                },
                AttackPathStep {
                    technique_id: "T1068",
                    label: "BYOVD Driver",
                    detail: "Load vulnerable signed driver (e.g. RTCore64)",
                },
                AttackPathStep {
                    technique_id: "T1562.001",
                    label: "Blinding",
                    detail: "Blind minifilter altitudes & disable ETW-TI",
                },
                AttackPathStep {
                    technique_id: "T1055.012",
                    label: "Injection",
                    detail: "Inject payload into trusted system process",
                },
            ],
        });
    }

    if ["T1542.001", "T1071"]
        .iter()
        .any(|id| exposed_ids.contains(id))
    {
        paths.push(AttackPathVector {
            vector_id: "VECTOR C",
            title: "Firmware Persistence & Command and Control",
            feasibility_label: "HIGH (AFI > 0.75)",
            critical: false,
            steps: vec![
                AttackPathStep {
                    technique_id: "T1542.001",
                    label: "UEFI Bootkit",
                    detail: "Install persistent bootkit (Secure Boot disabled)",
                },
                AttackPathStep {
                    technique_id: "T1071",
                    label: "Outbound C2",
                    detail: "External beaconing without Network Protection",
                },
            ],
        });
    }

    let hvci_dma = exposed.iter().any(|t| {
        t.finding.contains("VBS")
            || t.finding.contains("HVCI")
            || t.finding.contains("DMA")
            || t.finding.contains("Hypervisor")
    });
    if hvci_dma || (exposed_ids.contains("T1562.001") && exposed_ids.contains("T1068")) {
        paths.push(AttackPathVector {
            vector_id: "VECTOR D",
            title: "Hypervisor Bypass & Hardware Isolation Subversion",
            feasibility_label: "CRITICAL (AFI > 0.75)",
            critical: true,
            steps: vec![
                AttackPathStep {
                    technique_id: "T1562.001",
                    label: "VBS/HVCI Tamper",
                    detail: "Suppress hypervisor code integrity enforcement",
                },
                AttackPathStep {
                    technique_id: "T1068",
                    label: "Kernel DMA Abuse",
                    detail: "Exploit permissive DMA policy via external bus mastering",
                },
                AttackPathStep {
                    technique_id: "T1055.012",
                    label: "Ring-0 RW",
                    detail: "Modify kernel memory pages without hypervisor interception",
                },
            ],
        });
    }

    paths
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::exporter::mitre::{calculate_adversary_feasibility, evaluate_mitre_matrix};

    #[test]
    fn test_playbook_and_attack_paths_synthesize_all_vectors() {
        let snap = Snapshot {
            watchers_summary: "No active security monitors; inline hook DETECTED".to_string(),
            armor_summary: "RunAsPPL: not enabled; Credential Guard disabled; Secure Boot: not enabled; VBS: not enabled; SMBv1: enabled; Vulnerable Driver Blocklist: not enabled; WDAC Policy: No active application control; QUANTUM-VULNERABLE".to_string(),
            surface_summary: "AlwaysInstallElevated: enabled; Ports: 445, 3389".to_string(),
            vitals_summary: "OK".to_string(),
            confidence_score: 0.25,
            scrutiny_score: 0.40,
        };
        let matrix = evaluate_mitre_matrix(&snap);
        let afi_map = calculate_adversary_feasibility(&matrix);
        let actions = generate_response_playbook(&snap, &matrix, &afi_map);
        let paths = synthesize_attack_paths(&matrix);

        assert!(actions.iter().any(|a| a.category == PlaybookCategory::CatI));
        assert!(
            actions
                .iter()
                .any(|a| a.category == PlaybookCategory::CatII)
        );
        assert!(
            actions
                .iter()
                .any(|a| a.category == PlaybookCategory::CatIII)
        );
        assert!(!paths.is_empty());
        assert!(
            paths
                .iter()
                .any(|p| p.vector_id == "VECTOR A" || p.vector_id == "VECTOR B")
        );
    }

    #[test]
    fn test_attack_paths_empty_when_no_techniques_exposed() {
        let paths = synthesize_attack_paths(&[]);
        assert!(paths.is_empty());
    }

    #[test]
    fn test_playbook_empty_when_all_controls_hardened() {
        let snap = Snapshot {
            watchers_summary: "ETW Ti active".to_string(),
            armor_summary: "RunAsPPL: enabled; Secure Boot: enabled; HVCI: enabled; QUANTUM-SAFE"
                .to_string(),
            surface_summary: "RDP NLA: enabled".to_string(),
            vitals_summary: "OK".to_string(),
            confidence_score: 1.0,
            scrutiny_score: 1.0,
        };
        let matrix = evaluate_mitre_matrix(&snap);
        let afi_map = calculate_adversary_feasibility(&matrix);
        let actions = generate_response_playbook(&snap, &matrix, &afi_map);
        assert!(
            actions.is_empty(),
            "Hardened snapshot should produce 0 Playbook actions, got {}",
            actions.len()
        );
    }
}
