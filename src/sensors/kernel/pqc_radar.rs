//! # Quantum-Safe (Post-Quantum Cryptography) Readiness Radar (Sensor 19)
//!
//! Audits host cryptographic posture against NIST FIPS 203 (`ML-KEM`), FIPS 204 (`ML-DSA`),
//! FIPS 205 (`SLH-DSA`), and NSA CNSA 2.0 baselines under strict zero-footprint design rules
//! (zero-installation, zero drivers, zero network connections, read-only introspection).
//!
//! ### Inspected Surfaces:
//! - **Windows 11 24H2+ / Server 2025:** `CurrentBuildNumber >= 26100`, Schannel TLS 1.3,
//!   GPO/local `EccCurves` (`x25519_mlkem768`, `secp384r1_mlkem1024`, `mlkem*`), legacy TLS 1.0/1.1
//!   hygiene, and BitLocker `XTS-AES-256`.
//! - **Linux:** OpenSSL 3.5+ / `oqsprovider` (`X25519MLKEM768`), OpenSSH 9.9+/10.0+
//!   (`mlkem768x25519-sha256`, `sntrup761x25519-sha512`), and `/proc/crypto` AES-256 / SHA-384+.

use crate::models::{SensorCategory, SensorResult};
use crate::sensors::Sensor;
use crate::sensors::kernel::{KernelFinding, KernelFindingType};
use crate::utils::registry_helper::{
    DwordRead, MultiSzRead, SzRead, read_hklm_dword, read_hklm_multi_sz, read_hklm_sz,
};
use async_trait::async_trait;

/// Standardized NIST FIPS 203 / Schannel / OpenSSL PQC & Hybrid TLS 1.3 group names.
pub const PQC_TLS_GROUPS: &[&str] = &[
    "x25519_mlkem768",
    "secp256r1_mlkem768",
    "secp384r1_mlkem1024",
    "mlkem512",
    "mlkem768",
    "mlkem1024",
    "x25519mlkem768",
    "secp256r1mlkem768",
    "secp384r1mlkem1024",
];

/// Overall quantum-safe posture verdict for the inspected host.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PqcPosture {
    /// Hybrid PQC (ML-KEM) active on TLS 1.3 / SSH and no legacy TLS downgrade active.
    QuantumSafeHybrid,
    /// OS/runtime supports PQC, TLS 1.3 enabled, but PQC groups are disabled/unconfigured.
    PqcCapableDisabled,
    /// Classical-only cryptography or legacy TLS 1.0/1.1 active (HNDL exposed).
    QuantumVulnerableClassicalOnly,
}

impl PqcPosture {
    pub fn label(self) -> &'static str {
        match self {
            Self::QuantumSafeHybrid => "QUANTUM-SAFE (HYBRID PQC)",
            Self::PqcCapableDisabled => "PQC-CAPABLE (DISABLED)",
            Self::QuantumVulnerableClassicalOnly => "QUANTUM-VULNERABLE (CLASSICAL ONLY)",
        }
    }

    pub fn status_weight(self) -> f32 {
        match self {
            Self::QuantumSafeHybrid => 0.95,
            Self::PqcCapableDisabled => 0.55,
            Self::QuantumVulnerableClassicalOnly => 0.25,
        }
    }
}

/// Snapshot of host PQC readiness findings and final classification.
#[derive(Debug, Clone)]
pub struct PqcAuditReport {
    pub posture: PqcPosture,
    pub findings: Vec<KernelFinding>,
}

/// Checks if a curve/group name is a recognized NIST ML-KEM or hybrid PQC group.
pub fn is_pqc_group(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    PQC_TLS_GROUPS.iter().any(|g| lower == *g) || lower.contains("mlkem")
}

/// Parses `openssl version` output and returns `(major, minor)` if >= 3.5 (native FIPS 203/204/205).
#[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
pub(crate) fn openssl_supports_native_pqc(version_output: &str) -> bool {
    for token in version_output.split_whitespace() {
        let mut parts = token.split('.');
        if let (Some(maj), Some(min)) = (
            parts.next().and_then(|s| s.parse::<u32>().ok()),
            parts.next().and_then(|s| s.parse::<u32>().ok()),
        ) {
            return maj > 3 || (maj == 3 && min >= 5);
        }
    }
    false
}

/// Checks whether OpenSSH `ssh -Q kex` or config lists standardized PQC hybrid key exchange.
#[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
pub(crate) fn ssh_supports_pqc_kex(kex_output: &str) -> bool {
    let lower = kex_output.to_ascii_lowercase();
    lower.contains("mlkem768x25519") || lower.contains("sntrup761x25519")
}

#[cfg_attr(not(any(windows, test)), allow(dead_code))]
pub(crate) fn audit_windows_pqc_with<FD, FS, FM>(
    read_dword: FD,
    read_sz: FS,
    read_multi_sz: FM,
) -> PqcAuditReport
where
    FD: Fn(&str, &str) -> DwordRead,
    FS: Fn(&str, &str) -> SzRead,
    FM: Fn(&str, &str) -> MultiSzRead,
{
    let mut findings = Vec::new();
    let mut os_pqc_capable = false;
    let mut tls13_active = false;
    let mut pqc_group_active = false;
    let mut legacy_tls_enabled = false;

    // 1. Windows 11 24H2+ / Server 2025 Build Baseline (>= 26100)
    if let SzRead::Value(build_str) = read_sz(
        r"SOFTWARE\Microsoft\Windows NT\CurrentVersion",
        "CurrentBuildNumber",
    ) && let Ok(build) = build_str.trim().parse::<u32>()
    {
        if build >= 26100 {
            os_pqc_capable = true;
        } else {
            findings.push(KernelFinding::new(
                KernelFindingType::PqcExposure,
                "Legacy Windows Build Lacks Native CNG PQC",
                format!(
                    "CurrentBuildNumber={build} (< 26100). Windows 11 24H2+ / Server 2025 required for native SymCrypt ML-KEM/ML-DSA."
                ),
                "HIGH",
            ));
        }
    }

    // 2. Schannel TLS 1.3 Protocol Enablement
    let tls13_client = read_dword(
        r"SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.3\Client",
        "Enabled",
    );
    let tls13_client_def = read_dword(
        r"SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.3\Client",
        "DisabledByDefault",
    );
    let tls13_server = read_dword(
        r"SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.3\Server",
        "Enabled",
    );
    match (tls13_client, tls13_client_def, tls13_server) {
        (DwordRead::Value(0), _, _) | (_, DwordRead::Value(1), _) | (_, _, DwordRead::Value(0)) => {
            findings.push(KernelFinding::new(
                KernelFindingType::PqcExposure,
                "Schannel TLS 1.3 Disabled",
                "TLS 1.3 is disabled in Schannel. Post-quantum hybrid ML-KEM key exchange cannot be negotiated.",
                "HIGH",
            ));
        }
        (DwordRead::Value(1), _, _) => {
            tls13_active = true;
        }
        (DwordRead::Missing, DwordRead::Missing, _) if os_pqc_capable => {
            // Windows 11 / Server 2022+ enables TLS 1.3 by default when keys are absent
            tls13_active = true;
        }
        _ => {}
    }

    // 3. Schannel PQC ECC Curve Priority (GPO policy overrides local)
    let gpo_curves = read_multi_sz(
        r"SOFTWARE\Policies\Microsoft\Cryptography\Configuration\SSL\00010002",
        "EccCurves",
    );
    let active_curves = match gpo_curves {
        MultiSzRead::Values(v) if !v.is_empty() => MultiSzRead::Values(v),
        _ => read_multi_sz(
            r"SYSTEM\CurrentControlSet\Control\Cryptography\Configuration\Local\SSL\00010002",
            "EccCurves",
        ),
    };
    match active_curves {
        MultiSzRead::Values(curves) if curves.iter().any(|c| is_pqc_group(c)) => {
            pqc_group_active = true;
        }
        MultiSzRead::Values(_) | MultiSzRead::Missing => {
            findings.push(KernelFinding::new(
                KernelFindingType::PqcExposure,
                "Schannel PQC Hybrid Key Exchange Disabled",
                "No ML-KEM group (e.g., x25519_mlkem768) configured in SSL\\00010002\\EccCurves. Host is exposed to Harvest-Now-Decrypt-Later (HNDL).",
                "MEDIUM",
            ));
        }
        _ => {}
    }

    // 4. Legacy TLS 1.0 / 1.1 Downgrade Exposure
    for proto in ["TLS 1.0", "TLS 1.1"] {
        let subkey = format!(
            r"SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\{proto}\Server"
        );
        if let DwordRead::Value(1) = read_dword(&subkey, "Enabled") {
            legacy_tls_enabled = true;
            findings.push(KernelFinding::new(
                KernelFindingType::PqcExposure,
                format!("Legacy {proto} Protocol Enabled"),
                format!(
                    "{proto} server protocol enabled in Schannel; permits classical-only downgrade."
                ),
                "HIGH",
            ));
        }
    }

    // 5. CNSA 2.0 BitLocker XTS-AES-256 Check
    if let DwordRead::Value(method) = read_dword(
        r"SOFTWARE\Policies\Microsoft\FVE",
        "EncryptionMethodWithXtsOs",
    ) && method < 4
    {
        findings.push(KernelFinding::new(
            KernelFindingType::PqcExposure,
            "BitLocker Symmetric Strength Below CNSA 2.0 (AES-256)",
            format!(
                "EncryptionMethodWithXtsOs={method} (< 4). Grover's algorithm reduces 128-bit symmetric encryption below 128-bit PQ security."
            ),
            "MEDIUM",
        ));
    }

    let posture = if legacy_tls_enabled || !tls13_active || !os_pqc_capable {
        PqcPosture::QuantumVulnerableClassicalOnly
    } else if pqc_group_active {
        PqcPosture::QuantumSafeHybrid
    } else {
        PqcPosture::PqcCapableDisabled
    };

    PqcAuditReport { posture, findings }
}

#[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
pub(crate) fn evaluate_linux_pqc_telemetry(
    openssl_version_out: Option<&str>,
    openssl_groups_out: Option<&str>,
    ssh_kex_out: Option<&str>,
    proc_crypto: Option<&str>,
) -> PqcAuditReport {
    let mut findings = Vec::new();
    let openssl_native = openssl_version_out
        .map(openssl_supports_native_pqc)
        .unwrap_or(false);
    let openssl_pqc_groups = openssl_groups_out
        .map(|s| s.to_ascii_lowercase().contains("mlkem"))
        .unwrap_or(false);
    let ssh_pqc = ssh_kex_out.map(ssh_supports_pqc_kex).unwrap_or(false);

    if !openssl_native && !openssl_pqc_groups {
        findings.push(KernelFinding::new(
            KernelFindingType::PqcExposure,
            "OpenSSL Runtime Lacks Native PQC (ML-KEM / ML-DSA)",
            "OpenSSL < 3.5.0 and no active ML-KEM TLS groups detected. Transport sessions use classical ECDHE/RSA.",
            "MEDIUM",
        ));
    }

    if !ssh_pqc {
        findings.push(KernelFinding::new(
            KernelFindingType::PqcExposure,
            "OpenSSH Lacks Post-Quantum Hybrid Key Exchange",
            "Neither mlkem768x25519-sha256 nor sntrup761x25519-sha512 found in OpenSSH KEX.",
            "MEDIUM",
        ));
    }

    if let Some(crypto) = proc_crypto
        && !crypto.contains("sha512")
        && !crypto.contains("sha384")
    {
        findings.push(KernelFinding::new(
            KernelFindingType::PqcExposure,
            "Kernel Crypto Missing CNSA 2.0 SHA-384/512 Transforms",
            "/proc/crypto does not report sha384 or sha512 kernel transforms.",
            "LOW",
        ));
    }

    let posture = if (openssl_native || openssl_pqc_groups) && ssh_pqc {
        PqcPosture::QuantumSafeHybrid
    } else if openssl_native || openssl_pqc_groups || ssh_pqc {
        PqcPosture::PqcCapableDisabled
    } else {
        PqcPosture::QuantumVulnerableClassicalOnly
    };

    PqcAuditReport { posture, findings }
}

#[cfg(not(windows))]
fn run_probe_cmd(bin: &str, args: &[&str]) -> Option<String> {
    std::process::Command::new(bin)
        .args(args)
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
}

pub(crate) fn audit_pqc_readiness() -> PqcAuditReport {
    #[cfg(windows)]
    {
        audit_windows_pqc_with(read_hklm_dword, read_hklm_sz, read_hklm_multi_sz)
    }
    #[cfg(not(windows))]
    {
        // Keep compiler satisfied for unused imports on non-Windows without suppressing real checks
        let _ = (read_hklm_dword, read_hklm_sz, read_hklm_multi_sz);
        let openssl_ver = run_probe_cmd("openssl", &["version"]);
        let openssl_groups = run_probe_cmd("openssl", &["list", "-tls-groups"]);
        let ssh_kex = run_probe_cmd("ssh", &["-Q", "kex"]);
        let proc_crypto = std::fs::read_to_string("/proc/crypto").ok();
        evaluate_linux_pqc_telemetry(
            openssl_ver.as_deref(),
            openssl_groups.as_deref(),
            ssh_kex.as_deref(),
            proc_crypto.as_deref(),
        )
    }
}

pub(crate) fn format_pqc_result(report: &PqcAuditReport) -> SensorResult {
    let count = report.findings.len();
    let label = report.posture.label();
    let summary = if count == 0 {
        format!(
            "✅ PQC Radar [{label}]: NIST FIPS 203 (ML-KEM) hybrid key exchange and CNSA 2.0 crypto baselines active."
        )
    } else {
        let mut lines = vec![format!(
            "⚠️ PQC Radar [{label}]: DETECTED {count} quantum-readiness gap(s):"
        )];
        for f in &report.findings {
            lines.push(format!("  - [{}] {}: {}", f.severity, f.name, f.details));
        }
        lines.join("\n")
    };

    let mut result = SensorResult::new(SensorCategory::Armor, &summary);
    result.status_weight = report.posture.status_weight();
    result
}

pub struct PqcRadar;

impl PqcRadar {
    pub fn new() -> Self {
        Self
    }
}

impl Default for PqcRadar {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl Sensor for PqcRadar {
    fn name(&self) -> &'static str {
        "Armor: Quantum-Safe (PQC) Readiness Radar"
    }

    fn description(&self) -> &'static str {
        "Audits NIST FIPS 203/204/205, Schannel ML-KEM hybrid groups, OpenSSL 3.5+, and OpenSSH PQC posture."
    }

    async fn scan(&self) -> SensorResult {
        tokio::task::spawn_blocking(move || {
            crate::utils::cortex_log(
                "@pqc_radar",
                "SCAN_START",
                "Auditing host post-quantum cryptography (PQC / CNSA 2.0) readiness.",
            );

            let report = audit_pqc_readiness();
            let count = report.findings.len();

            crate::utils::cortex_log(
                "@pqc_radar",
                "SCAN_COMPLETE",
                &format!(
                    "PQC readiness audit finished. Verdict: {} (Findings: {count})",
                    report.posture.label()
                ),
            );

            format_pqc_result(&report)
        })
        .await
        .unwrap_or_else(|_| {
            let mut err = SensorResult::new(SensorCategory::Armor, "PQC Radar thread panicked.");
            err.status_weight = 0.0;
            err
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_pqc_radar_metadata_and_helpers() {
        let sensor = PqcRadar::new();
        assert_eq!(sensor.name(), "Armor: Quantum-Safe (PQC) Readiness Radar");
        assert!(sensor.description().contains("FIPS 203"));
        let _: PqcRadar = Default::default();

        assert!(is_pqc_group("x25519_mlkem768"));
        assert!(is_pqc_group("SecP384r1MLKEM1024"));
        assert!(!is_pqc_group("X25519"));
        assert!(openssl_supports_native_pqc("OpenSSL 3.5.0 8 Apr 2025"));
        assert!(!openssl_supports_native_pqc("OpenSSL 3.0.13 30 Jan 2024"));
        assert!(ssh_supports_pqc_kex(
            "mlkem768x25519-sha256\ncurve25519-sha256"
        ));
        assert!(!ssh_supports_pqc_kex("curve25519-sha256"));
    }

    #[test]
    fn test_windows_pqc_all_three_verdicts() {
        // 1. Quantum-Safe Hybrid (Build 26100, TLS 1.3 active, x25519_mlkem768 in GPO, BitLocker AES-256)
        let safe = audit_windows_pqc_with(
            |subkey, val| match (subkey, val) {
                (k, "Enabled") if k.contains("TLS 1.3") => DwordRead::Value(1),
                (_, "DisabledByDefault") => DwordRead::Value(0),
                (_, "EncryptionMethodWithXtsOs") => DwordRead::Value(7),
                _ => DwordRead::Missing,
            },
            |_, val| match val {
                "CurrentBuildNumber" => SzRead::Value("26100".to_string()),
                _ => SzRead::Missing,
            },
            |subkey, _| {
                if subkey.contains("Policies") {
                    MultiSzRead::Values(vec!["x25519_mlkem768".to_string(), "X25519".to_string()])
                } else {
                    MultiSzRead::Missing
                }
            },
        );
        assert_eq!(safe.posture, PqcPosture::QuantumSafeHybrid);
        assert!(safe.findings.is_empty());
        let res_safe = format_pqc_result(&safe);
        assert!((res_safe.status_weight - 0.95).abs() < f32::EPSILON);
        assert!(res_safe.summary.contains("QUANTUM-SAFE (HYBRID PQC)"));

        // 2. PQC-Capable but Disabled (Build 26100, TLS 1.3 active by default, EccCurves missing)
        let capable = audit_windows_pqc_with(
            |_, _| DwordRead::Missing,
            |_, val| match val {
                "CurrentBuildNumber" => SzRead::Value("26100".to_string()),
                _ => SzRead::Missing,
            },
            |_, _| MultiSzRead::Missing,
        );
        assert_eq!(capable.posture, PqcPosture::PqcCapableDisabled);
        assert_eq!(capable.findings.len(), 1);
        assert!((format_pqc_result(&capable).status_weight - 0.55).abs() < f32::EPSILON);

        // 3. Quantum-Vulnerable (Old build 22631, TLS 1.3 disabled, TLS 1.0 enabled, BitLocker 128-bit)
        let vuln = audit_windows_pqc_with(
            |subkey, val| match (subkey, val) {
                (k, "Enabled") if k.contains("TLS 1.3") => DwordRead::Value(0),
                (k, "Enabled") if k.contains("TLS 1.0") => DwordRead::Value(1),
                (_, "EncryptionMethodWithXtsOs") => DwordRead::Value(3),
                _ => DwordRead::Missing,
            },
            |_, val| match val {
                "CurrentBuildNumber" => SzRead::Value("22631".to_string()),
                _ => SzRead::Missing,
            },
            |_, _| MultiSzRead::Values(vec!["X25519".to_string()]),
        );
        assert_eq!(vuln.posture, PqcPosture::QuantumVulnerableClassicalOnly);
        assert!(vuln.findings.len() >= 4);
        let res_vuln = format_pqc_result(&vuln);
        assert!((res_vuln.status_weight - 0.25).abs() < f32::EPSILON);
        assert!(res_vuln.summary.contains("QUANTUM-VULNERABLE"));
    }

    #[test]
    fn test_linux_pqc_telemetry_evaluation() {
        let safe = evaluate_linux_pqc_telemetry(
            Some("OpenSSL 3.5.1"),
            Some("X25519MLKEM768"),
            Some("mlkem768x25519-sha256"),
            Some("name : sha512"),
        );
        assert_eq!(safe.posture, PqcPosture::QuantumSafeHybrid);
        assert!(safe.findings.is_empty());

        let partial = evaluate_linux_pqc_telemetry(
            Some("OpenSSL 3.0.13"),
            Some("X25519"),
            Some("sntrup761x25519-sha512"),
            Some("name : sha384"),
        );
        assert_eq!(partial.posture, PqcPosture::PqcCapableDisabled);

        let vuln = evaluate_linux_pqc_telemetry(
            Some("OpenSSL 3.0.13"),
            Some("X25519"),
            Some("curve25519-sha256"),
            Some("name : aes"),
        );
        assert_eq!(vuln.posture, PqcPosture::QuantumVulnerableClassicalOnly);
        assert_eq!(vuln.findings.len(), 3);

        // Live host probe smoke check
        let live = audit_pqc_readiness();
        assert!(!live.posture.label().is_empty());
    }
}
