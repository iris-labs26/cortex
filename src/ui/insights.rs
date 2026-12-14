//! # PLAIN-ENGLISH TELEMETRY INSIGHTS & REMEDIATION ENGINE
//!
//! Translates raw Windows/Linux kernel, registry, STIG, and PQC sensor output into
//! structured findings, severity counts, service-annotated network ports, RAM/vitals
//! metrics, and copyable read-only remediation guidance for operators at any skill level.

use super::tabs::DashboardTab;
use crate::models::Snapshot;

/// Operational severity classification for plain-English findings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum FindingSeverity {
    Critical,
    Warning,
    Pass,
    Info,
}

/// Human-readable finding with impact context and optional read-only Windows remediation.
#[derive(Debug, Clone)]
pub struct PlainFinding {
    pub severity: FindingSeverity,
    pub pillar: &'static str,
    pub title: String,
    pub explanation: String,
    pub remediation: Option<&'static str>,
    pub remediation_command: Option<&'static str>,
    pub target_tab: DashboardTab,
}

/// Aggregated executive stats and structured telemetry derived from a `Snapshot`.
#[derive(Debug, Clone)]
pub struct SnapshotInsights {
    pub pass_count: usize,
    pub warn_count: usize,
    pub crit_count: usize,
    pub info_count: usize,
    pub monitoring_score: f32,
    pub hardening_score: f32,
    pub network_score: f32,
    pub pqc_score: f32,
    pub uptime: Option<String>,
    pub ram_used_gb: Option<f32>,
    pub ram_total_gb: Option<f32>,
    pub ram_pct: Option<f32>,
    pub heavy_process: Option<String>,
    pub listening_ports: Vec<(u16, &'static str)>,
    pub findings: Vec<PlainFinding>,
    pub verdict_title: &'static str,
    pub verdict_subtitle: String,
}

/// Maps common TCP listening ports to operator-friendly service labels.
pub fn port_service_label(port: u16) -> &'static str {
    match port {
        21 => "FTP",
        22 => "SSH",
        23 => "Telnet",
        25 => "SMTP",
        53 => "DNS",
        80 => "HTTP",
        110 => "POP3",
        135 => "RPC",
        137..=139 => "NetBIOS",
        143 => "IMAP",
        389 => "LDAP",
        443 => "HTTPS",
        445 => "SMB",
        631 => "IPP Print",
        636 => "LDAPS",
        1433 => "MSSQL",
        3306 => "MySQL",
        3389 => "RDP",
        5432 => "Postgres",
        5900 => "VNC",
        5985 => "WinRM",
        5986 => "WinRM-TLS",
        8080 | 8443 => "Web Proxy",
        _ => "Service",
    }
}

/// Parses a `Snapshot` into structured plain-English insights, scores, and remediation hints.
pub fn analyze_snapshot(snapshot: &Snapshot) -> SnapshotInsights {
    let mut findings = Vec::new();
    let mut pass_count = 0usize;
    let mut warn_count = 0usize;
    let mut crit_count = 0usize;
    let mut info_count = 0usize;

    let combined = format!(
        "{}\n{}\n{}\n{}",
        snapshot.watchers_summary,
        snapshot.armor_summary,
        snapshot.surface_summary,
        snapshot.vitals_summary
    );

    for line in combined.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.contains("✅") {
            pass_count += 1;
        } else if trimmed.contains("❌")
            || trimmed.contains("[HIGH]")
            || trimmed.contains("[CRITICAL]")
        {
            crit_count += 1;
        } else if trimmed.contains("⚠️") || trimmed.contains("[MEDIUM]") {
            warn_count += 1;
        } else if trimmed.contains("ℹ️") {
            info_count += 1;
        }
    }

    // --- Watchers / Monitoring ---
    if snapshot.watchers_summary.contains("inline hook")
        && snapshot.watchers_summary.contains("DETECTED")
    {
        findings.push(PlainFinding {
            severity: FindingSeverity::Warning,
            pillar: "Monitoring",
            title: "Active NTDLL Userland Hooks Detected".to_string(),
            explanation: "An EDR or monitoring tool is intercepting Windows API calls in memory."
                .to_string(),
            remediation: Some("Verify hooked module owner in Tab 2 (EDR Radar):"),
            #[cfg(not(target_os = "linux"))]
            remediation_command: Some("tasklist /m ntdll.dll"),
            #[cfg(target_os = "linux")]
            remediation_command: None,
            target_tab: DashboardTab::EdrRadar,
        });
    } else if snapshot.watchers_summary.contains("0 inline hooks") {
        findings.push(PlainFinding {
            severity: FindingSeverity::Pass,
            pillar: "Monitoring",
            title: "System API Calls Unmodified (0 Hooks)".to_string(),
            explanation: "Core Windows ntdll.dll syscall stubs match clean disk images."
                .to_string(),
            remediation: None,
            remediation_command: None,
            target_tab: DashboardTab::EdrRadar,
        });
    }

    if snapshot
        .watchers_summary
        .contains("No active security monitors")
    {
        findings.push(PlainFinding {
            severity: FindingSeverity::Warning,
            pillar: "Monitoring",
            title: "No Active Antivirus / EDR Agent Reported".to_string(),
            explanation: "SecurityCenter2 did not report a running AV/EDR product on this host."
                .to_string(),
            remediation: Some("Verify Windows Security / Defender status in PowerShell:"),
            #[cfg(not(target_os = "linux"))]
            remediation_command: Some("Get-MpComputerStatus"),
            #[cfg(target_os = "linux")]
            remediation_command: None,
            target_tab: DashboardTab::EdrRadar,
        });
    }

    // --- Armor / Hardware & OS Hardening ---
    if snapshot.armor_summary.contains("Secure Boot Not Enforced")
        || snapshot.armor_summary.contains("Secure Boot: Disabled")
    {
        findings.push(PlainFinding {
            severity: FindingSeverity::Critical,
            pillar: "Hardening",
            title: "UEFI Secure Boot Is Disabled".to_string(),
            explanation: "Without Secure Boot, tampered bootloaders or rootkits can load before Windows starts.".to_string(),
            remediation: Some("Enable Secure Boot in BIOS/UEFI firmware, then verify:"),
            #[cfg(not(target_os = "linux"))]
            remediation_command: Some("Confirm-SecureBootUEFI"),
            #[cfg(target_os = "linux")]
            remediation_command: Some("mokutil --sb-state"),
            target_tab: DashboardTab::KernelPqc,
        });
    }

    if snapshot.armor_summary.contains("HVCI Radar: VBS")
        || snapshot.armor_summary.contains("Memory Integrity: Enabled")
    {
        findings.push(PlainFinding {
            severity: FindingSeverity::Pass,
            pillar: "Hardening",
            title: "Core Isolation (HVCI / VBS) Active".to_string(),
            explanation:
                "Hypervisor locks kernel memory pages so unsigned drivers cannot inject code."
                    .to_string(),
            remediation: None,
            remediation_command: None,
            target_tab: DashboardTab::KernelPqc,
        });
    } else if snapshot.armor_summary.contains("HVCI")
        && (snapshot.armor_summary.contains("Disabled")
            || snapshot.armor_summary.contains("not read"))
    {
        findings.push(PlainFinding {
            severity: FindingSeverity::Warning,
            pillar: "Hardening",
            title: "Core Isolation / Memory Integrity Not Confirmed".to_string(),
            explanation: "HVCI prevents malicious drivers from modifying kernel code at runtime."
                .to_string(),
            remediation: Some("Enable HVCI Memory Integrity (elevated PowerShell):"),
            #[cfg(not(target_os = "linux"))]
            remediation_command: Some(
                r#"reg add "HKLM\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity" /v "Enabled" /t REG_DWORD /d 1 /f"#,
            ),
            #[cfg(target_os = "linux")]
            remediation_command: None,
            target_tab: DashboardTab::StigArmor,
        });
    }

    if snapshot.armor_summary.contains("SMBv1") && snapshot.armor_summary.contains("Enabled") {
        findings.push(PlainFinding {
            severity: FindingSeverity::Critical,
            pillar: "Hardening",
            title: "Legacy SMBv1 Protocol Enabled".to_string(),
            explanation: "SMBv1 is vulnerable to wormable network exploits such as EternalBlue."
                .to_string(),
            remediation: Some("Disable SMBv1 protocol (elevated PowerShell):"),
            #[cfg(not(target_os = "linux"))]
            remediation_command: Some(
                "Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force",
            ),
            #[cfg(target_os = "linux")]
            remediation_command: None,
            target_tab: DashboardTab::StigArmor,
        });
    }

    if snapshot.armor_summary.contains("WDigest") && snapshot.armor_summary.contains("Enabled") {
        findings.push(PlainFinding {
            severity: FindingSeverity::Critical,
            pillar: "Hardening",
            title: "WDigest Cleartext Password Caching Enabled".to_string(),
            explanation: "Plaintext credentials may remain extractable from LSASS process memory.".to_string(),
            remediation: Some("Disable WDigest cleartext credential caching (elevated PowerShell):"),
            #[cfg(not(target_os = "linux"))]
            remediation_command: Some(
                r#"reg add "HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest" /v "UseLogonCredential" /t REG_DWORD /d 0 /f"#,
            ),
            #[cfg(target_os = "linux")]
            remediation_command: None,
            target_tab: DashboardTab::StigArmor,
        });
    }

    if snapshot.armor_summary.contains("QUANTUM-VULNERABLE") {
        findings.push(PlainFinding {
            severity: FindingSeverity::Critical,
            pillar: "Kernel & PQC",
            title: "Host Cryptography Lacks Post-Quantum Support".to_string(),
            explanation: "Traffic and sealed data rely on classical algorithms vulnerable to future quantum decryption.".to_string(),
            remediation: Some("Enable ML-KEM hybrid TLS group (requires Windows 11 24H2+ / OpenSSL 3.5+):"),
            #[cfg(not(target_os = "linux"))]
            remediation_command: Some(r#"Enable-TlsEccCurve -Name "x25519_mlkem768" -Position 0"#),
            #[cfg(target_os = "linux")]
            remediation_command: Some("openssl list -tls-groups | grep -i mlkem"),
            target_tab: DashboardTab::KernelPqc,
        });
    } else if snapshot.armor_summary.contains("PQC-CAPABLE") {
        findings.push(PlainFinding {
            severity: FindingSeverity::Warning,
            pillar: "Kernel & PQC",
            title: "Post-Quantum TLS Groups Not Enabled".to_string(),
            explanation: "Host supports classical TLS, while native ML-KEM/ML-DSA runtime groups are inactive.".to_string(),
            remediation: Some("Enable post-quantum hybrid TLS curve (requires Windows 11 24H2+ / OpenSSL 3.5+):"),
            #[cfg(not(target_os = "linux"))]
            remediation_command: Some(r#"Enable-TlsEccCurve -Name "x25519_mlkem768" -Position 0"#),
            #[cfg(target_os = "linux")]
            remediation_command: Some("openssl list -tls-groups | grep -i mlkem"),
            target_tab: DashboardTab::KernelPqc,
        });
    } else if snapshot.armor_summary.contains("QUANTUM-SAFE") {
        findings.push(PlainFinding {
            severity: FindingSeverity::Pass,
            pillar: "Kernel & PQC",
            title: "Post-Quantum Hybrid Cryptography Ready".to_string(),
            explanation: "ML-KEM-1024 quantum-resistant key encapsulation is active.".to_string(),
            remediation: None,
            remediation_command: None,
            target_tab: DashboardTab::KernelPqc,
        });
    }

    if snapshot
        .armor_summary
        .contains("Ensure application is running as Administrator")
    {
        findings.push(PlainFinding {
            severity: FindingSeverity::Warning,
            pillar: "Hardening",
            title: "Limited Visibility (Not Elevated)".to_string(),
            explanation:
                "Some firmware, WMI, and registry hardening checks require Administrator rights."
                    .to_string(),
            remediation: Some("Right-click cortex.exe -> Run as administrator"),
            remediation_command: None,
            target_tab: DashboardTab::Overview,
        });
    }

    // --- Surface / Listening Ports ---
    let listening_ports = parse_listening_ports(&snapshot.surface_summary);
    let risky_ports: Vec<u16> = listening_ports
        .iter()
        .map(|(p, _)| *p)
        .filter(|p| matches!(p, 21 | 23 | 135 | 139 | 445 | 3389 | 5900 | 5985))
        .collect();
    if !risky_ports.is_empty() {
        let port_list: Vec<String> = risky_ports
            .iter()
            .map(|p| format!("{p} ({})", port_service_label(*p)))
            .collect();
        findings.push(PlainFinding {
            severity: FindingSeverity::Warning,
            pillar: "Network",
            title: format!("Sensitive Remote/File Ports Listening: {}", port_list.join(", ")),
            explanation: "Exposed administrative or file-sharing ports widen the lateral movement surface.".to_string(),
            remediation: Some("Inspect active listening sockets & owning PIDs:"),
            #[cfg(not(target_os = "linux"))]
            remediation_command: Some(
                "Get-NetTCPConnection -State Listen | Select-Object LocalAddress,LocalPort,OwningProcess",
            ),
            #[cfg(target_os = "linux")]
            remediation_command: Some("ss -tulnp"),
            target_tab: DashboardTab::Overview,
        });
    } else if !listening_ports.is_empty() {
        findings.push(PlainFinding {
            severity: FindingSeverity::Pass,
            pillar: "Network",
            title: format!("{} Local Listening Port(s) Audited", listening_ports.len()),
            explanation: "No high-risk legacy remote administration ports (Telnet/FTP/RDP/SMB) detected listening.".to_string(),
            remediation: None,
            remediation_command: None,
            target_tab: DashboardTab::Overview,
        });
    }

    findings.sort_by_key(|f| f.severity);

    // --- Vitals parsing ---
    let ParsedVitals {
        uptime,
        ram_used_gb,
        ram_total_gb,
        ram_pct,
        heavy_process,
    } = parse_vitals(&snapshot.vitals_summary);

    // --- 4-Pillar normalized scores ---
    let monitoring_score = snapshot.scrutiny_score.clamp(0.0, 1.0);
    let hardening_score = snapshot.confidence_score.clamp(0.0, 1.0);
    let network_score = if risky_ports.is_empty() {
        1.0
    } else {
        (1.0 - (risky_ports.len() as f32 * 0.2)).clamp(0.2, 0.9)
    };
    let pqc_score = if snapshot.armor_summary.contains("QUANTUM-SAFE") {
        1.0
    } else if snapshot.armor_summary.contains("PQC-CAPABLE") {
        0.65
    } else {
        0.30
    };

    let (verdict_title, verdict_subtitle) = if crit_count > 0 || hardening_score < 0.5 {
        (
            "ACTION NEEDED — PRIORITY RISKS DETECTED",
            format!(
                "{crit_count} critical finding(s) and {warn_count} warning(s) require operator review."
            ),
        )
    } else if warn_count > 0 || hardening_score < 0.8 {
        (
            "ATTENTION RECOMMENDED — MODERATE HARDENING GAPS",
            format!("{pass_count} checks passed; {warn_count} improvement(s) identified below."),
        )
    } else {
        (
            "PROTECTED — STRONG ENDPOINT POSTURE",
            format!("{pass_count} security checks verified healthy with zero critical exposures."),
        )
    };

    SnapshotInsights {
        pass_count,
        warn_count,
        crit_count,
        info_count,
        monitoring_score,
        hardening_score,
        network_score,
        pqc_score,
        uptime,
        ram_used_gb,
        ram_total_gb,
        ram_pct,
        heavy_process,
        listening_ports,
        findings,
        verdict_title,
        verdict_subtitle,
    }
}

fn parse_listening_ports(surface: &str) -> Vec<(u16, &'static str)> {
    let mut ports = Vec::new();
    for line in surface.lines() {
        if let Some(rest) = line.split("Ports:").nth(1) {
            for tok in rest.split(',') {
                if let Ok(port) = tok.trim().parse::<u16>()
                    && !ports.iter().any(|(p, _)| *p == port)
                {
                    ports.push((port, port_service_label(port)));
                }
            }
        }
    }
    ports
}

struct ParsedVitals {
    uptime: Option<String>,
    ram_used_gb: Option<f32>,
    ram_total_gb: Option<f32>,
    ram_pct: Option<f32>,
    heavy_process: Option<String>,
}

fn parse_vitals(vitals: &str) -> ParsedVitals {
    let mut uptime = None;
    let mut ram_used = None;
    let mut ram_total = None;
    let mut ram_pct = None;
    let mut heavy = None;

    for line in vitals.lines() {
        let trimmed = line.trim();
        if let Some(idx) = trimmed.find("Uptime:") {
            uptime = Some(trimmed[idx + 7..].trim().to_string());
        } else if let Some(idx) = trimmed.find("Memory:") {
            let body = trimmed[idx + 7..].trim();
            // Expected pattern: "1.16 GB / 2.90 GB (40.1%)"
            let nums: Vec<f32> = body
                .split(|c: char| !c.is_ascii_digit() && c != '.')
                .filter(|s| !s.is_empty() && *s != ".")
                .filter_map(|s| s.parse::<f32>().ok())
                .collect();
            if nums.len() >= 3 {
                ram_used = Some(nums[0]);
                ram_total = Some(nums[1]);
                ram_pct = Some((nums[2] / 100.0).clamp(0.0, 1.0));
            }
        } else if let Some(idx) = trimmed.find("Heavy process:") {
            heavy = Some(trimmed[idx + 14..].trim().to_string());
        }
    }
    ParsedVitals {
        uptime,
        ram_used_gb: ram_used,
        ram_total_gb: ram_total,
        ram_pct,
        heavy_process: heavy,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_analyze_snapshot_extracts_stats_ports_and_remediations() {
        let snap = Snapshot {
            watchers_summary: "✅ Userland NTDLL Integrity: All critical syscall stubs verified clean (0 inline hooks).".to_string(),
            armor_summary: "⚠️ UEFI Sensor: DETECTED 1 pre-boot vulnerability finding(s):\n  - [HIGH] UEFI Secure Boot Not Enforced\n✅ HVCI Radar: VBS, Hypervisor-Enforced Code Integrity active.\n⚠️ PQC Radar [PQC-CAPABLE (DISABLED)]".to_string(),
            surface_summary: "🌐 Network: 3 active listening ports detected.\n   ↳ Ports: 53, 445, 3389".to_string(),
            vitals_summary: "⏱️ Uptime: 9h 18m\n🧠 Memory: 1.16 GB / 2.90 GB (40.1%)\n🔥 Heavy process: 'agy' resident 482.78 MB (16.3% of RAM)".to_string(),
            confidence_score: 0.66,
            scrutiny_score: 0.90,
        };

        let insights = analyze_snapshot(&snap);
        assert!(insights.pass_count >= 2);
        assert!(insights.crit_count >= 1);
        assert!(insights.warn_count >= 2);
        assert_eq!(insights.uptime.as_deref(), Some("9h 18m"));
        assert!((insights.ram_pct.unwrap() - 0.401).abs() < 0.01);
        assert_eq!(insights.listening_ports.len(), 3);
        assert_eq!(insights.listening_ports[1], (445, "SMB"));
        assert!(insights.findings.iter().any(|f| f.remediation.is_some()));
        assert!(
            insights
                .findings
                .iter()
                .any(|f| f.remediation_command.is_some())
        );
    }
}
