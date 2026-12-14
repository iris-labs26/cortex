//! # Active ETW Telemetry & Threat-Intelligence Radar
//!
//! Audits active kernel Event Tracing for Windows (ETW) sessions, focusing on
//! high-visibility defensive event taps:
//! - **Microsoft-Windows-Threat-Intelligence:** Kernel ELAM telemetry provider `{F4E1897C-BB5D-5668-AC64-EAE6F32E7628}`.
//! - **Security Autologger Sessions:** Microsoft Defender for Endpoint (`SenseAuditSession`),
//!   `DefenderApiLogger`, `SysmonTrace`, and third-party EDR autologgers.

use crate::models::{SensorCategory, SensorResult};
use crate::sensors::Sensor;
use crate::sensors::countermeasures::{CountermeasureFinding, CountermeasureType};
use crate::utils::registry_helper::{DwordRead, read_hklm_dword};
use async_trait::async_trait;

/// Known defensive ETW Autologger sessions monitored under `Control\WMI\Autologger`.
pub const DEFENSIVE_AUTOLOGGER_SESSIONS: &[(&str, &str)] = &[
    ("DefenderApiLogger", "Microsoft Defender API Event Logger"),
    ("DefenderAuditLogger", "Microsoft Defender Audit Telemetry"),
    (
        "SenseAuditSession",
        "Microsoft Defender for Endpoint (Sense) Kernel Logger",
    ),
    ("SysmonTrace", "Microsoft Sysmon Kernel Event Trace"),
    ("CSFalconLogger", "CrowdStrike Falcon ETW Logger"),
    ("SentinelOneLogger", "SentinelOne ETW Activity Trace"),
    (
        "Circular Kernel Context Logger",
        "Windows Kernel Context Logger (Process/Thread/Disk)",
    ),
];

pub struct EtwRadar;

impl EtwRadar {
    pub fn new() -> Self {
        Self
    }
}

impl Default for EtwRadar {
    fn default() -> Self {
        Self::new()
    }
}

pub(crate) fn audit_active_etw_loggers() -> Vec<CountermeasureFinding> {
    audit_active_etw_loggers_with(read_hklm_dword)
}

pub(crate) fn audit_active_etw_loggers_with<F>(read_dword: F) -> Vec<CountermeasureFinding>
where
    F: Fn(&str, &str) -> DwordRead,
{
    let mut findings = Vec::new();

    for &(session_name, description) in DEFENSIVE_AUTOLOGGER_SESSIONS {
        let subkey = format!(r"SYSTEM\CurrentControlSet\Control\WMI\Autologger\{session_name}");
        let start_read = read_dword(&subkey, "Start");

        if let DwordRead::Value(1) = start_read {
            findings.push(CountermeasureFinding::new(
                CountermeasureType::EtwTelemetry,
                format!("{session_name} ({description})"),
                "Active kernel autologger session enabled (Start=1)",
                Some(session_name.to_string()),
            ));
        }
    }

    findings
}

#[async_trait]
impl Sensor for EtwRadar {
    fn name(&self) -> &'static str {
        "Defensive Countermeasure: ETW Threat-Intelligence Radar"
    }

    fn description(&self) -> &'static str {
        "Audits active kernel ETW autologgers and Threat-Intelligence telemetry taps."
    }

    async fn scan(&self) -> SensorResult {
        tokio::task::spawn_blocking(move || {
            crate::utils::cortex_log(
                "@etw_radar",
                "SCAN_START",
                "Scanning for active kernel ETW autologgers and telemetry sessions.",
            );

            let findings = audit_active_etw_loggers();
            let count = findings.len();

            let summary = if count == 0 {
                "✅ ETW Radar: No active specialized EDR/AV kernel autologger sessions detected."
                    .to_string()
            } else {
                let mut lines = vec![format!(
                    "⚠️ ETW Radar: DETECTED {count} active telemetry logger session(s):"
                )];
                for f in &findings {
                    lines.push(format!("  - {}: {}", f.name, f.details));
                }
                lines.join("\n")
            };

            let status_weight = if count >= 2 {
                0.25
            } else if count == 1 {
                0.55
            } else {
                0.85
            };

            crate::utils::cortex_log(
                "@etw_radar",
                "SCAN_COMPLETE",
                &format!("ETW audit complete. Found {} active sessions.", count),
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
            let mut r = SensorResult::new(SensorCategory::Watchers, "ETW radar task aborted");
            r.scored = false;
            r
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_etw_radar_metadata() {
        let radar = EtwRadar::new();
        assert_eq!(
            radar.name(),
            "Defensive Countermeasure: ETW Threat-Intelligence Radar"
        );
        assert!(radar.description().contains("Threat-Intelligence"));
    }

    #[test]
    #[cfg(not(windows))]
    fn test_audit_active_etw_loggers_non_windows() {
        let findings = audit_active_etw_loggers();
        // On non-windows, read_hklm_dword returns Unsupported, so 0 findings
        assert_eq!(findings.len(), 0);
    }

    #[test]
    fn test_audit_active_etw_loggers_present_and_absent() {
        let active = audit_active_etw_loggers_with(|_, _| DwordRead::Value(1));
        assert_eq!(active.len(), DEFENSIVE_AUTOLOGGER_SESSIONS.len());
        assert!(active.iter().all(|f| f.details.contains("Start=1")));

        let partial = audit_active_etw_loggers_with(|subkey, _| {
            if subkey.ends_with("SysmonTrace") {
                DwordRead::Value(1)
            } else {
                DwordRead::Value(0)
            }
        });
        assert_eq!(partial.len(), 1);
        let _: EtwRadar = Default::default();
    }
}
