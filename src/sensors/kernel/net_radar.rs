//! # Kernel Network Flight Recorder & Stealth Telemetry Radar (WP-NET-1)
//!
//! Audits kernel Event Tracing for Windows (ETW) network providers:
//! - `Microsoft-Windows-TCPIP` (`{2F07E2E4-1910-4E5B-BC4E-0744955B6358}`)
//! - `Microsoft-Windows-Kernel-Network` (`{7DD42A49-5329-4832-8DFD-43D979153A88}`)
//! - `Microsoft-Windows-DNS-Client` (`{1C950233-BECE-49A9-B816-B5E1E5E8413D}`)
//!
//! Detects active kernel network flight recording sessions, stealth telemetry taps,
//! and DNS exfiltration tunnel monitoring without attaching NDIS drivers or socket taps.

use crate::models::{SensorCategory, SensorResult};
use crate::sensors::Sensor;
use crate::utils::registry_helper::{DwordRead, read_hklm_dword};
use async_trait::async_trait;

/// Known kernel network telemetry sessions monitored under `Control\WMI\Autologger`.
pub const DEFENSIVE_NETWORK_SESSIONS: &[(&str, &str, &str)] = &[
    (
        "TCPIPNetworkTrace",
        "Microsoft-Windows-TCPIP Kernel Flight Recorder",
        "Kernel TCP/IP state and connection telemetry",
    ),
    (
        "DNSClientTrace",
        "Microsoft-Windows-DNS-Client Activity Trace",
        "DNS query logging & DGA/tunneling detection",
    ),
    (
        "PacketMon",
        "Windows Packet Monitor (PktMon) Session",
        "Kernel network diagnostic tap",
    ),
    (
        "NetCore",
        "Windows Core Network Telemetry Trace",
        "Kernel socket/interface binding flight recorder",
    ),
];

/// Finding representing a kernel network flight recording tap or suppression state.
#[derive(Debug, Clone, PartialEq)]
pub struct NetRadarFinding {
    pub session_name: String,
    pub description: String,
    pub details: String,
    pub active: bool,
    pub severity: &'static str,
}

impl NetRadarFinding {
    pub fn new(
        session_name: impl Into<String>,
        description: impl Into<String>,
        details: impl Into<String>,
        active: bool,
        severity: &'static str,
    ) -> Self {
        Self {
            session_name: session_name.into(),
            description: description.into(),
            details: details.into(),
            active,
            severity,
        }
    }
}

pub struct NetRadar;

impl NetRadar {
    pub fn new() -> Self {
        Self
    }
}

impl Default for NetRadar {
    fn default() -> Self {
        Self::new()
    }
}

pub(crate) fn audit_kernel_network_flight_recorders() -> Vec<NetRadarFinding> {
    audit_kernel_network_flight_recorders_with(read_hklm_dword)
}

pub(crate) fn audit_kernel_network_flight_recorders_with<F>(read_dword: F) -> Vec<NetRadarFinding>
where
    F: Fn(&str, &str) -> DwordRead,
{
    let mut findings = Vec::new();

    // 1. Audit Active Kernel Network Autologger Sessions
    for &(session_name, description, purpose) in DEFENSIVE_NETWORK_SESSIONS {
        let subkey = format!(r"SYSTEM\CurrentControlSet\Control\WMI\Autologger\{session_name}");
        let start_read = read_dword(&subkey, "Start");

        match start_read {
            DwordRead::Value(1) => {
                findings.push(NetRadarFinding::new(
                    session_name,
                    description,
                    format!("Active kernel network session logging ({purpose}).",),
                    true,
                    "INFORMATIONAL",
                ));
            }
            DwordRead::Value(0) => {
                findings.push(NetRadarFinding::new(
                    session_name,
                    description,
                    format!("Kernel network flight recorder explicitly disabled (Start=0). Telemetry blind spot for {purpose}."),
                    false,
                    "MEDIUM",
                ));
            }
            _ => {}
        }
    }

    // 2. Audit Windows Defender Network Protection State
    // Key: HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Policy Manager -> EnableNetworkProtection
    let net_protection = read_dword(
        r"SOFTWARE\Policies\Microsoft\Windows Defender\Policy Manager",
        "EnableNetworkProtection",
    );
    match net_protection {
        DwordRead::Value(1) => {
            findings.push(NetRadarFinding::new(
                "DefenderNetworkProtection",
                "Defender SmartScreen Network Protection",
                "Enabled (Blocks outbound C2 beacons and phishing domains at network layer)",
                true,
                "INFORMATIONAL",
            ));
        }
        DwordRead::Value(0) => {
            findings.push(NetRadarFinding::new(
                "DefenderNetworkProtection",
                "Defender SmartScreen Network Protection",
                "Explicitly disabled (EnableNetworkProtection=0). C2 beacon outbound filtering suppressed.",
                false,
                "HIGH",
            ));
        }
        _ => {}
    }

    findings
}

pub(crate) fn format_net_radar_result(findings: &[NetRadarFinding]) -> SensorResult {
    let count = findings.len();
    let summary = if count == 0 {
        "✅ ETW NetRadar: Standard network telemetry active; no suppressed flight recorders detected.".to_string()
    } else {
        let mut lines = vec![format!(
            "🛰️ ETW NetRadar: {count} network telemetry & flight recorder tap(s) audited:"
        )];
        for f in findings {
            lines.push(format!(
                "  - [{}] {}: {}",
                f.severity, f.session_name, f.details
            ));
        }
        lines.join("\n")
    };

    let disabled_count = findings
        .iter()
        .filter(|f| !f.active && f.severity == "HIGH")
        .count();
    let status_weight = if disabled_count > 0 { 0.60 } else { 0.95 };

    let mut result = SensorResult::new(SensorCategory::Surface, &summary);
    result.status_weight = status_weight;
    result
}

#[async_trait]
impl Sensor for NetRadar {
    fn name(&self) -> &'static str {
        "Attack Surface: ETW NetRadar & Kernel Flight Recorder"
    }

    fn description(&self) -> &'static str {
        "Audits kernel ETW network flight recorders and Defender Network Protection state."
    }

    async fn scan(&self) -> SensorResult {
        tokio::task::spawn_blocking(move || {
            crate::utils::cortex_log(
                "@net_radar",
                "SCAN_START",
                "Scanning kernel ETW network flight recorders and telemetry taps.",
            );

            let findings = audit_kernel_network_flight_recorders();
            let count = findings.len();

            crate::utils::cortex_log(
                "@net_radar",
                "SCAN_COMPLETE",
                &format!("NetRadar scan complete. Findings: {count}"),
            );

            format_net_radar_result(&findings)
        })
        .await
        .unwrap_or_else(|_| {
            let mut err =
                SensorResult::new(SensorCategory::Surface, "ETW NetRadar thread panicked.");
            err.status_weight = 0.0;
            err
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_net_radar_metadata() {
        let radar = NetRadar::new();
        assert_eq!(
            radar.name(),
            "Attack Surface: ETW NetRadar & Kernel Flight Recorder"
        );
        assert!(radar.description().contains("network"));
    }

    #[test]
    fn test_audit_kernel_network_flight_recorders_execution() {
        let findings = audit_kernel_network_flight_recorders();
        assert!(findings.len() < 20);
    }

    #[test]
    fn test_net_radar_active_and_disabled_branches() {
        let active = audit_kernel_network_flight_recorders_with(|_, _| DwordRead::Value(1));
        assert_eq!(active.len(), 5);
        assert!(active.iter().all(|f| f.active));
        let res_active = format_net_radar_result(&active);
        assert!((res_active.status_weight - 0.95).abs() < f32::EPSILON);

        let disabled = audit_kernel_network_flight_recorders_with(|_, _| DwordRead::Value(0));
        assert_eq!(disabled.len(), 5);
        assert!(disabled.iter().all(|f| !f.active));
        let res_disabled = format_net_radar_result(&disabled);
        assert!((res_disabled.status_weight - 0.60).abs() < f32::EPSILON);

        let empty_res = format_net_radar_result(&[]);
        assert!(empty_res.summary.contains("no suppressed flight recorders"));
        let _: NetRadar = Default::default();
    }
}
