//! The `registry` sensor audits critical security configurations within the Windows Registry.
//!
//! A point is awarded only for a value that was read, or for absence when that
//! absence is the secure default on a Windows release this scan identified.
//! Access denied and a non-DWORD type add nothing.

use crate::models::{SensorCategory, SensorResult};
use crate::sensors::Sensor;
#[cfg(any(windows, test))]
use crate::utils::registry_helper::DwordRead;
#[cfg(windows)]
use crate::utils::registry_helper::{
    SzRead, hklm_key_exists, read_hkcu_dword, read_hklm_dword, read_hklm_sz,
};
use async_trait::async_trait;

/// Audits critical security-related registry keys and values.
#[derive(Default)]
pub struct RegistrySensor;

impl RegistrySensor {
    /// Initializes a new `RegistrySensor` instance.
    pub fn new() -> Self {
        Self
    }
}

/// WDigest stores plaintext unless `UseLogonCredential` is 0. From Windows 8.1
/// and Server 2012 R2 onward, an absent value leaves caching off.
#[cfg(any(windows, test))]
pub(crate) fn os_allows_wdigest_default(major: Option<u32>, minor: Option<u32>) -> bool {
    match (major, minor) {
        (Some(major), _) if major >= 10 => true,
        (Some(6), Some(minor)) if minor >= 3 => true,
        _ => false,
    }
}

/// Server SMBv1 is off by default from Windows Server 2019 (build 17763).
/// Client releases are not given that credit here.
#[cfg(any(windows, test))]
pub(crate) fn os_allows_server_smb1_default(product: Option<&str>, build: Option<u32>) -> bool {
    let server = product
        .map(|name| name.to_ascii_lowercase().contains("server"))
        .unwrap_or(false);
    server && build.is_some_and(|build| build >= 17763)
}

#[cfg(any(windows, test))]
pub(crate) fn score_wdigest(read: DwordRead, modern: bool) -> (f32, &'static str) {
    match read {
        DwordRead::Value(0) => (1.0, "✅ WDigest: Plaintext caching disabled"),
        DwordRead::Value(_) => (0.0, "❌ WDigest: Plaintext caching ENABLED (Extreme Risk)"),
        DwordRead::Missing if modern => (
            1.0,
            "⚠️ WDigest: value not set; default is secure on this Windows release",
        ),
        DwordRead::Missing => (0.0, "⚠️ WDigest: value not set; not verified"),
        DwordRead::AccessDenied | DwordRead::WrongType | DwordRead::Unsupported => {
            (0.0, "⚠️ WDigest: not read")
        }
    }
}

#[cfg(any(windows, test))]
pub(crate) fn score_smb1(read: DwordRead, modern_server: bool) -> (f32, &'static str) {
    match read {
        DwordRead::Value(0) => (1.0, "✅ SMBv1: Protocol explicitly disabled"),
        DwordRead::Value(_) => (
            0.0,
            "🚨 SMBv1: Protocol ENABLED (High Risk - Legacy vector)",
        ),
        DwordRead::Missing if modern_server => (
            1.0,
            "⚠️ SMBv1: value not set; default is disabled on this Windows Server release",
        ),
        DwordRead::Missing => (0.0, "⚠️ SMBv1: value not set; not verified"),
        DwordRead::AccessDenied | DwordRead::WrongType | DwordRead::Unsupported => {
            (0.0, "⚠️ SMBv1: not read")
        }
    }
}

#[cfg(any(windows, test))]
pub(crate) fn score_rdp_nla(read: DwordRead) -> (f32, &'static str) {
    match read {
        DwordRead::Value(1) => (1.0, "✅ RDP NLA: Network Level Authentication enforced"),
        DwordRead::Value(_) => (0.0, "⚠️ RDP NLA: Network Level Authentication disabled"),
        DwordRead::Missing => (0.0, "⚠️ RDP NLA: value not set; not verified"),
        DwordRead::AccessDenied | DwordRead::WrongType | DwordRead::Unsupported => {
            (0.0, "⚠️ RDP NLA: not read")
        }
    }
}

/// Both hives set to 1 is the abusable case. HKLM alone is a misconfiguration.
/// A failed HKLM read is unverified.
#[cfg(any(windows, test))]
pub(crate) fn score_always_install_elevated(
    hklm: DwordRead,
    hkcu: DwordRead,
) -> (f32, &'static str) {
    match (hklm, hkcu) {
        (DwordRead::Value(1), DwordRead::Value(1)) => (
            0.0,
            "🚨 AlwaysInstallElevated: ENABLED in HKLM and HKCU (Critical PrivEsc Risk)",
        ),
        (DwordRead::Value(1), _) => (
            0.0,
            "⚠️ AlwaysInstallElevated: HKLM is set without a matching HKCU value (misconfiguration, not proof of token abuse)",
        ),
        (DwordRead::AccessDenied | DwordRead::WrongType | DwordRead::Unsupported, _) => {
            (0.0, "⚠️ AlwaysInstallElevated: HKLM not read")
        }
        (_, DwordRead::Value(1)) => (
            0.0,
            "⚠️ AlwaysInstallElevated: HKCU is set and HKLM is not (not the dual-hive case)",
        ),
        (
            DwordRead::Missing | DwordRead::Value(_),
            DwordRead::AccessDenied | DwordRead::WrongType | DwordRead::Unsupported,
        ) => (0.0, "⚠️ AlwaysInstallElevated: HKCU not read"),
        (DwordRead::Missing | DwordRead::Value(_), DwordRead::Missing | DwordRead::Value(_)) => {
            (1.0, "✅ AlwaysInstallElevated: Not enabled")
        }
    }
}

#[cfg(windows)]
fn not_read_line(label: &str) -> String {
    format!("⚠️ {label}: not read")
}

#[cfg(windows)]
fn version_parts(text: &str) -> Option<(u32, u32)> {
    let mut parts = text.split('.');
    let major = parts.next()?.trim().parse().ok()?;
    let minor = parts
        .next()
        .map(|part| part.trim().parse().unwrap_or(0))
        .unwrap_or(0);
    Some((major, minor))
}

#[cfg(windows)]
fn leading_build(text: &str) -> Option<u32> {
    let digits: String = text
        .trim()
        .chars()
        .take_while(|ch| ch.is_ascii_digit())
        .collect();
    if digits.is_empty() {
        None
    } else {
        digits.parse().ok()
    }
}

#[cfg(windows)]
struct HostRelease {
    wdigest_default_secure: bool,
    server_smb1_default_off: bool,
}

#[cfg(windows)]
fn identify_host_release() -> HostRelease {
    let current_version = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion";
    let major = match read_hklm_dword(current_version, "CurrentMajorVersionNumber") {
        DwordRead::Value(value) => Some(value),
        _ => None,
    };
    let minor = match read_hklm_dword(current_version, "CurrentMinorVersionNumber") {
        DwordRead::Value(value) => Some(value),
        _ => None,
    };
    let (major, minor) = if major.is_some() {
        (major, minor)
    } else if let SzRead::Value(text) = read_hklm_sz(current_version, "CurrentVersion") {
        match version_parts(&text) {
            Some((parsed_major, parsed_minor)) => (Some(parsed_major), Some(parsed_minor)),
            None => (None, None),
        }
    } else {
        (None, None)
    };

    let product = match read_hklm_sz(current_version, "ProductName") {
        SzRead::Value(text) => Some(text),
        _ => None,
    };
    let build = match read_hklm_sz(current_version, "CurrentBuildNumber") {
        SzRead::Value(text) => leading_build(&text),
        _ => match read_hklm_sz(current_version, "CurrentBuild") {
            SzRead::Value(text) => leading_build(&text),
            _ => None,
        },
    };

    HostRelease {
        wdigest_default_secure: os_allows_wdigest_default(major, minor),
        server_smb1_default_off: os_allows_server_smb1_default(product.as_deref(), build),
    }
}

#[async_trait]
impl Sensor for RegistrySensor {
    fn name(&self) -> &'static str {
        "Registry Hardening Audit"
    }

    fn description(&self) -> &'static str {
        "Audits LSA, WDigest, ASR, SMBv1, name resolution, installer policy, RDP NLA, and PowerShell logging."
    }

    /// Performs direct registry probes to audit security hardening state.
    async fn scan(&self) -> SensorResult {
        tokio::task::spawn_blocking(move || {
            #[cfg(not(windows))]
            {
                SensorResult {
                    category: SensorCategory::Registry,
                    summary: "Registry audit not applicable on this host.".to_string(),
                    status_weight: 0.0,
                    scored: false,
                }
            }

            #[cfg(windows)]
            {
                crate::utils::cortex_log(
                    "@registry_sensor",
                    "SCAN_START",
                    "Auditing enterprise registry hardening benchmarks.",
                );
                let release = identify_host_release();
                let mut findings = Vec::new();
                let mut score_points = 0.0;
                const TOTAL_CHECKS: f32 = 9.0;

                match read_hklm_dword(r"SYSTEM\CurrentControlSet\Control\Lsa", "RunAsPPL") {
                    DwordRead::Value(val) if val >= 1 => {
                        findings.push("✅ LSA Protection: Enabled (RunAsPPL active)".to_string());
                        score_points += 1.0;
                    }
                    DwordRead::Value(_) => {
                        findings.push("❌ LSA Protection: Disabled (Credential dumping risk)".to_string());
                    }
                    DwordRead::Missing => {
                        findings.push("⚠️ LSA Protection: not set; default is disabled".to_string());
                    }
                    _ => findings.push(not_read_line("LSA Protection")),
                }

                let (points, line) = score_wdigest(
                    read_hklm_dword(
                        r"SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest",
                        "UseLogonCredential",
                    ),
                    release.wdigest_default_secure,
                );
                findings.push(line.to_string());
                score_points += points;

                if hklm_key_exists(r"SOFTWARE\Microsoft\Windows Defender\Windows Defender Exploit Guard\ASR\Rules")
                    || hklm_key_exists(r"SOFTWARE\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\ASR\Rules")
                {
                    findings.push("🛡️ ASR: Attack Surface Reduction rules are configured".to_string());
                    score_points += 1.0;
                } else {
                    findings.push("🔓 ASR: No active Attack Surface Reduction rules detected".to_string());
                }

                let (points, line) = score_smb1(
                    read_hklm_dword(r"SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters", "SMB1"),
                    release.server_smb1_default_off,
                );
                findings.push(line.to_string());
                score_points += points;

                match read_hklm_dword(r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient", "EnableMulticast") {
                    DwordRead::Value(0) => {
                        findings.push("✅ LLMNR: Multicast name resolution disabled (Poisoning mitigated)".to_string());
                        score_points += 1.0;
                    }
                    DwordRead::Value(_) => {
                        findings.push("⚠️ LLMNR: Multicast name resolution active (Poisoning risk)".to_string());
                    }
                    DwordRead::Missing => {
                        findings.push("⚠️ LLMNR: not set; multicast name resolution stays active by default".to_string());
                    }
                    _ => findings.push(not_read_line("LLMNR")),
                }

                match read_hklm_dword(
                    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\WinHttp",
                    "DisableWpad",
                ) {
                    DwordRead::Value(val) if val >= 1 => {
                        findings.push("✅ WPAD: Web Proxy Auto-Discovery disabled".to_string());
                        score_points += 1.0;
                    }
                    DwordRead::Missing | DwordRead::Value(_) => {
                        findings.push("ℹ️ WPAD: Default auto-discovery enabled".to_string());
                    }
                    _ => findings.push(not_read_line("WPAD")),
                }

                let (points, line) = score_always_install_elevated(
                    read_hklm_dword(r"SOFTWARE\Policies\Microsoft\Windows\Installer", "AlwaysInstallElevated"),
                    read_hkcu_dword(r"SOFTWARE\Policies\Microsoft\Windows\Installer", "AlwaysInstallElevated"),
                );
                findings.push(line.to_string());
                score_points += points;

                let (points, line) = score_rdp_nla(read_hklm_dword(
                    r"SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp",
                    "UserAuthentication",
                ));
                findings.push(line.to_string());
                score_points += points;

                let scriptblock = read_hklm_dword(
                    r"SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging",
                    "EnableScriptBlockLogging",
                );
                let lockdown = read_hklm_dword(
                    r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment",
                    "__PSLockdownPolicy",
                );
                match (scriptblock, lockdown) {
                    (DwordRead::AccessDenied | DwordRead::WrongType | DwordRead::Unsupported, _)
                    | (_, DwordRead::AccessDenied | DwordRead::WrongType | DwordRead::Unsupported) => {
                        findings.push(not_read_line("PowerShell"));
                    }
                    _ => {
                        let scriptblock_on = matches!(scriptblock, DwordRead::Value(1));
                        let constrained = matches!(lockdown, DwordRead::Value(4 | 8));
                        if scriptblock_on && constrained {
                            findings.push("✅ PowerShell: ScriptBlock logging enabled and Constrained Language Mode active".to_string());
                            score_points += 1.0;
                        } else if scriptblock_on {
                            findings.push("✅ PowerShell: ScriptBlock logging enabled".to_string());
                            score_points += 1.0;
                        } else if constrained {
                            findings.push("✅ PowerShell: Constrained Language Mode active (__PSLockdownPolicy)".to_string());
                            score_points += 1.0;
                        } else {
                            findings.push("⚠️ PowerShell: ScriptBlock logging disabled and language mode is unrestricted".to_string());
                        }
                    }
                }

                crate::utils::cortex_log(
                    "@registry_sensor",
                    "SCAN_COMPLETE",
                    &format!("Evaluated {} registry benchmarks.", findings.len()),
                );

                SensorResult {
                    category: SensorCategory::Registry,
                    summary: findings.join("\n"),
                    status_weight: score_points / TOTAL_CHECKS,
                    scored: true,
                }
            }
        })
        .await
        .unwrap_or_else(|_| {
            SensorResult::new(
                SensorCategory::Registry,
                "Internal engine error: Task aborted during registry scan.",
            )
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(not(windows))]
    use crate::models::Snapshot;

    #[tokio::test]
    async fn test_registry_sensor_scan_no_registry() {
        let sensor = RegistrySensor::new();
        let result = sensor.scan().await;

        assert_eq!(result.category, SensorCategory::Registry);
        #[cfg(not(windows))]
        {
            assert!(result.summary.contains("not applicable"));
            assert!(!result.scored);
            assert!(!result.summary.contains("Plaintext caching disabled"));
            assert!(!result.summary.contains("Protocol explicitly disabled"));
            let snapshot = Snapshot::from_results(vec![result]);
            assert!(
                !snapshot
                    .armor_summary
                    .contains("Plaintext caching disabled")
            );
            assert!(
                !snapshot
                    .armor_summary
                    .contains("Protocol explicitly disabled")
            );
        }
    }

    #[test]
    fn failed_reads_add_no_point() {
        for read in [
            DwordRead::AccessDenied,
            DwordRead::WrongType,
            DwordRead::Unsupported,
        ] {
            let (points, line) = score_wdigest(read, true);
            assert_eq!(points, 0.0);
            assert!(line.contains("not read"));
            assert!(!line.contains("Plaintext caching disabled"));

            let (points, line) = score_smb1(read, true);
            assert_eq!(points, 0.0);
            assert!(line.contains("not read"));
            assert!(!line.contains("Protocol explicitly disabled"));

            let (points, line) = score_rdp_nla(read);
            assert_eq!(points, 0.0);
            assert!(line.contains("not read"));

            let (points, line) = score_always_install_elevated(read, DwordRead::Value(0));
            assert_eq!(points, 0.0);
            assert!(line.contains("not read"));
        }
    }

    #[test]
    fn absent_wdigest_and_smb1_need_a_confirmed_release() {
        assert_eq!(score_wdigest(DwordRead::Missing, false).0, 0.0);
        assert_eq!(score_wdigest(DwordRead::Missing, true).0, 1.0);
        assert_eq!(score_wdigest(DwordRead::Value(0), false).0, 1.0);
        assert!(
            score_smb1(DwordRead::Missing, false)
                .1
                .contains("not verified")
        );
        assert_eq!(score_smb1(DwordRead::Missing, true).0, 1.0);
        assert_eq!(score_smb1(DwordRead::Value(0), false).0, 1.0);
        assert_eq!(score_rdp_nla(DwordRead::Missing).0, 0.0);
        assert!(score_rdp_nla(DwordRead::Missing).1.contains("not verified"));
    }

    #[test]
    fn always_install_elevated_requires_both_hives() {
        assert_eq!(
            score_always_install_elevated(DwordRead::Value(1), DwordRead::Value(1)).0,
            0.0
        );
        assert_eq!(
            score_always_install_elevated(DwordRead::Value(1), DwordRead::Missing).0,
            0.0
        );
        assert_eq!(
            score_always_install_elevated(DwordRead::Missing, DwordRead::Missing).0,
            1.0
        );
        assert_eq!(
            score_always_install_elevated(DwordRead::Value(0), DwordRead::AccessDenied).0,
            0.0
        );
    }

    #[test]
    fn release_rules_follow_the_identified_os() {
        assert!(os_allows_wdigest_default(Some(10), Some(0)));
        assert!(os_allows_wdigest_default(Some(6), Some(3)));
        assert!(!os_allows_wdigest_default(Some(6), Some(1)));
        assert!(!os_allows_wdigest_default(None, None));
        assert!(os_allows_server_smb1_default(
            Some("Windows Server 2019 Datacenter"),
            Some(17763)
        ));
        assert!(!os_allows_server_smb1_default(
            Some("Windows Server 2016 Standard"),
            Some(14393)
        ));
        assert!(!os_allows_server_smb1_default(
            Some("Windows 10 Pro"),
            Some(19045)
        ));
        assert!(!os_allows_server_smb1_default(None, Some(26100)));
    }
}
