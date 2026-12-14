//! # Security Watcher Detector
//!
//! This module implements the `WatcherSensor`, which identifies active security monitoring agents,
//! Endpoint Detection and Response (EDR) solutions, and Antivirus (AV) products on the host.
//!
//! ### Zero-Footprint Rationale
//! The sensor employs a dual-path detection strategy:
//! 1. **Passive WMI Queries:** Leveraging `ROOT\SecurityCenter2` to identify registered security products.
//! 2. **Process Enumeration:** Directly auditing the process list for known security agent binaries.
//!    This approach ensures high visibility while maintaining a low profile by using standard
//!    administrative interfaces.

use crate::models::{SensorCategory, SensorResult};
use crate::sensors::Sensor;
use crate::utils::process_helper::enumerate_processes;
use crate::utils::wmi_helper::WmiConnection;
use async_trait::async_trait;

/// A sensor for detecting active security monitors and EDR agents.
///
/// The `WatcherSensor` is critical for situational awareness, allowing Cortex to
/// adapt its behavior based on the presence of defensive tools that might interfere
/// with its operations or log its activity.
#[derive(Default)]
pub struct WatcherSensor;

/// Maps a rendered finding onto one product family.
pub(crate) fn watcher_family(line: &str) -> String {
    let lower = line.to_lowercase();
    const FAMILIES: &[(&[&str], &str)] = &[
        (
            &[
                "defender",
                "msmpeng",
                "sense.exe",
                "sensendr",
                "mpcmdrun",
                "nissrv",
            ],
            "microsoft-defender",
        ),
        (&["crowdstrike", "csfalcon"], "crowdstrike"),
        (
            &[
                "sentinelone",
                "sentinelagent",
                "sentinelservice",
                "sentinelstatic",
            ],
            "sentinelone",
        ),
        (
            &["cortex xdr", "cortexagent", "traps.exe", "cyvera", "cyvrfs"],
            "cortex-xdr",
        ),
        (&["carbon black", "cbdaemon", "repmgr"], "carbon-black"),
        (&["sophos", "savservice", "sedservice"], "sophos"),
        (&["tanium", "tanclient"], "tanium"),
        (&["elastic"], "elastic"),
        (&["wazuh", "ossec"], "wazuh"),
        (&["huntress"], "huntress"),
        (&["fortiedr", "fortinet"], "fortiedr"),
        (&["cylance"], "cylance"),
        (&["trend micro", "tmbmsrv", "ntrtsrn"], "trend-micro"),
        (&["trellix", "mcafee", "mcapexe", "mfevtps"], "trellix"),
        (&["sysmon"], "sysmon"),
    ];
    for (needles, family) in FAMILIES {
        if needles.iter().any(|needle| lower.contains(needle)) {
            return (*family).to_string();
        }
    }
    lower
}

pub(crate) fn dedupe_watcher_families(lines: Vec<String>) -> Vec<String> {
    let mut seen = std::collections::HashSet::new();
    let mut unique = Vec::new();
    for line in lines {
        if seen.insert(watcher_family(&line)) {
            unique.push(line);
        }
    }
    unique
}

/// Process image names that count as a watcher. `cb.exe` is too short to count alone.
fn watcher_lines_from_processes(processes: &[String]) -> Vec<String> {
    let mut findings = Vec::new();
    for proc in processes {
        for &suspicious in watcher_process_names() {
            if proc.to_lowercase() == suspicious.to_lowercase() {
                findings.push(format!("👁️ Watcher (Process): {}", suspicious));
            }
        }
    }
    findings
}

/// Scrutiny weight, not a hardening credit. Zero agents is 0.85, one is 0.55, two or more is 0.25.
fn scrutiny_report(findings: Vec<String>) -> (String, f32, usize) {
    let detected_count = findings.len();
    let weight = if detected_count >= 2 {
        0.25
    } else if detected_count == 1 {
        0.55
    } else {
        0.85
    };
    let summary = if findings.is_empty() {
        "No active security monitors or EDR agents detected. Monitoring scrutiny is low."
            .to_string()
    } else {
        let banner = if detected_count >= 2 {
            format!(
                "⚠️ Monitoring scrutiny: HIGH ({detected_count} agents). Presence is visibility, not a hardening credit."
            )
        } else {
            "⚠️ Monitoring scrutiny: MODERATE (1 agent). Presence is visibility, not a hardening credit.".to_string()
        };
        format!("{banner}\n{}", findings.join("\n"))
    };
    (summary, weight, detected_count)
}

pub(crate) fn watcher_process_names() -> &'static [&'static str] {
    &[
        "MsMpEng.exe",
        "Sense.exe",
        "SenseNdr.exe",
        "MpCmdRun.exe",
        "NisSrv.exe",
        "CSFalconService.exe",
        "CSFalconContainer.exe",
        "SentinelAgent.exe",
        "SentinelServiceHost.exe",
        "SentinelStaticEngine.exe",
        "cortexagent.exe",
        "traps.exe",
        "cyvera.exe",
        "CyvrFsP.exe",
        "cbdaemon.exe",
        "repmgr.exe",
        "SavService.exe",
        "SophosHealth.exe",
        "SophosFileScanner.exe",
        "SEDService.exe",
        "TanClient.exe",
        "elastic-agent.exe",
        "elastic-endpoint.exe",
        "wazuh-agent.exe",
        "ossec-agent.exe",
        "HuntressAgent.exe",
        "fortiedr.exe",
        "CylanceSvc.exe",
        "CylanceUI.exe",
        "TMBMSRV.exe",
        "NTRtsrn.exe",
        "McAPExe.exe",
        "mfevtps.exe",
        "Sysmon.exe",
        "Sysmon64.exe",
    ]
}

impl WatcherSensor {
    /// Creates a new instance of the `WatcherSensor`.
    pub fn new() -> Self {
        Self
    }
}

#[async_trait]
impl Sensor for WatcherSensor {
    /// Returns the human-readable name of the sensor.
    fn name(&self) -> &'static str {
        "Security Watcher Detector"
    }

    /// Returns a brief description of the sensor's detection methods.
    fn description(&self) -> &'static str {
        "Detects active EDR, Antivirus, and system monitoring agents via WMI and Process Enumeration."
    }

    /// Executes the watcher detection scan asynchronously.
    ///
    /// This method integrates data from WMI and direct process enumeration to provide
    /// a comprehensive view of the host's defensive landscape.
    async fn scan(&self) -> SensorResult {
        tokio::task::spawn_blocking(move || {
            crate::utils::cortex_log(
                "@watcher_sensor",
                "SCAN_START",
                "Detecting security agents via WMI and Win32 APIs.",
            );
            let mut findings = Vec::new();

            // 1. Check for Antivirus via SecurityCenter2 (WMI)
            // This is the standard Windows interface for discovering registered security providers.
            if let Ok(wmi) = WmiConnection::new("ROOT\\SecurityCenter2") {
                // AntivirusProduct class contains details about registered AV solutions.
                if let Ok(products) = wmi.query("SELECT displayName FROM AntivirusProduct") {
                    for product in products {
                        if let Some(name) = product.get("displayName") {
                            let clean_name = name.replace('\"', "");
                            findings.push(format!("🛡️ AV (WMI): {}", clean_name));
                        }
                    }
                }
            }

            // 2. Direct Process Enumeration for common EDR/Monitoring Agents (Win32 API)
            // Some advanced EDRs may not register themselves with SecurityCenter2.
            // Direct process enumeration provides a more reliable ground truth.
            if let Ok(processes) = enumerate_processes() {
                findings.extend(watcher_lines_from_processes(&processes));
            }

            let (summary, weight, detected_count) =
                scrutiny_report(dedupe_watcher_families(findings));

            crate::utils::cortex_log(
                "@watcher_sensor",
                "SCAN_COMPLETE",
                &format!("Detected {} watchers.", detected_count),
            );

            SensorResult {
                category: SensorCategory::Watchers,
                summary,
                status_weight: weight,
                scored: true,
            }
        })
        .await
        .unwrap_or_else(|_| {
            SensorResult::new(
                SensorCategory::Watchers,
                "Internal engine error: Task aborted during watcher scan.",
            )
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_watcher_sensor_scan_no_detect() {
        let sensor = WatcherSensor::new();
        let result = sensor.scan().await;

        assert_eq!(result.category, SensorCategory::Watchers);
        #[cfg(not(windows))]
        {
            assert!(result.summary.contains("No active security monitors"));
            assert_eq!(result.status_weight, 0.85);
        }
    }

    #[test]
    fn defender_from_wmi_and_process_is_one_agent() {
        let lines = dedupe_watcher_families(vec![
            "🛡️ AV (WMI): Windows Defender".to_string(),
            "👁️ Watcher (Process): MsMpEng.exe".to_string(),
        ]);
        assert_eq!(lines.len(), 1);
        assert!(!watcher_process_names().contains(&"cb.exe"));
    }

    #[test]
    fn process_names_and_scrutiny_bands() {
        let hits = watcher_lines_from_processes(&[
            "csfalconservice.exe".to_string(),
            "notepad.exe".to_string(),
            "Sysmon64.exe".to_string(),
        ]);
        assert_eq!(hits.len(), 2);
        let (high, high_weight, high_count) = scrutiny_report(hits);
        assert!(high.contains("HIGH"));
        assert_eq!(high_weight, 0.25);
        assert_eq!(high_count, 2);
        let (one, one_weight, _) =
            scrutiny_report(vec!["🛡️ AV (WMI): Windows Defender".to_string()]);
        assert!(one.contains("MODERATE"));
        assert_eq!(one_weight, 0.55);
        let (none, none_weight, _) = scrutiny_report(Vec::new());
        assert!(none.contains("No active security monitors"));
        assert_eq!(none_weight, 0.85);
    }
}
