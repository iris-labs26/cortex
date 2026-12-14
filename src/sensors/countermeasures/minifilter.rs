//! # Kernel Minifilter Driver Radar
//!
//! Identifies active filesystem and driver sensors via minifilter altitudes,
//! even when security process names or services are concealed or renamed.
//!
//! ### Microsoft Standard Filter Altitude Allocations:
//! - **320000–329999:** Anti-Virus / EDR Activity Monitors (CrowdStrike, Defender, SentinelOne).
//! - **260000–269999:** Continuous Data Protection / System Forensics.
//! - **140000–149999:** Encryption / DLP (Data Loss Prevention) Filters.

use crate::models::{SensorCategory, SensorResult};
use crate::sensors::Sensor;
use crate::sensors::countermeasures::{CountermeasureFinding, CountermeasureType};
use crate::utils::registry_helper::{SzRead, read_hklm_sz};
use async_trait::async_trait;

/// Classification of a minifilter driver by altitude band.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MinifilterClass {
    AntiVirusEdr(String),
    ContinuousDataProtection(String),
    EncryptionDlp(String),
    GeneralFilter(String),
    Unknown(u32),
}

/// Known standard EDR and AV minifilter altitude assignments.
pub const KNOWN_EDR_ALTITUDES: &[(&str, &str)] = &[
    ("328000", "CrowdStrike Falcon (CSAgent)"),
    ("328010", "CrowdStrike Falcon (CSDeviceControl)"),
    ("326000", "Microsoft Defender (WdFilter)"),
    ("325000", "SentinelOne (SentinelMonitor)"),
    ("324000", "Sophos Endpoint (SophosED)"),
    ("322000", "VMware Carbon Black (CbFLT)"),
    ("321000", "Fortinet FortiEDR"),
    ("320500", "BlackBerry CylanceProtect"),
    ("320100", "Elastic Endpoint Security"),
    ("320000", "Generic Anti-Virus / EDR Altitude Band"),
];

/// Known EDR and AV driver service names to audit under `CurrentControlSet\Services`.
pub const KNOWN_EDR_DRIVERS: &[(&str, &str)] = &[
    ("WdFilter", "Microsoft Defender Antivirus Minifilter"),
    ("CSAgent", "CrowdStrike Falcon Sensor Driver"),
    ("SentinelMonitor", "SentinelOne Endpoint Protection Filter"),
    ("CbFLT", "VMware Carbon Black File Filter"),
    ("SophosED", "Sophos Endpoint Defense Minifilter"),
    ("CyvrFsP", "Palo Alto Networks Cortex XDR Filter"),
    ("SysmonDrv", "Microsoft Sysmon Kernel Driver"),
    ("elastic-endpoint-driver", "Elastic Endpoint Kernel Driver"),
];

/// Classifies a numeric altitude string into its Microsoft Standard Allocation band.
pub fn classify_minifilter_altitude(alt_str: &str) -> MinifilterClass {
    let clean = alt_str.trim();
    for &(known_alt, vendor) in KNOWN_EDR_ALTITUDES {
        if clean == known_alt {
            return MinifilterClass::AntiVirusEdr(vendor.to_string());
        }
    }

    if let Ok(alt_num) = clean.parse::<u32>() {
        match alt_num {
            320000..=329999 => {
                MinifilterClass::AntiVirusEdr("FSFilter Anti-Virus / EDR".to_string())
            }
            260000..=269999 => MinifilterClass::ContinuousDataProtection(
                "FSFilter Continuous Backup / Forensics".to_string(),
            ),
            140000..=149999 => {
                MinifilterClass::EncryptionDlp("FSFilter Encryption / DLP".to_string())
            }
            _ => MinifilterClass::GeneralFilter(format!("Altitude {alt_num}")),
        }
    } else {
        MinifilterClass::Unknown(0)
    }
}

pub struct MinifilterSensor;

impl MinifilterSensor {
    pub fn new() -> Self {
        Self
    }
}

impl Default for MinifilterSensor {
    fn default() -> Self {
        Self::new()
    }
}

pub(crate) fn audit_registered_minifilters() -> Vec<CountermeasureFinding> {
    audit_registered_minifilters_with(read_hklm_sz)
}

pub(crate) fn audit_registered_minifilters_with<F>(read_sz: F) -> Vec<CountermeasureFinding>
where
    F: Fn(&str, &str) -> SzRead,
{
    let mut findings = Vec::new();

    for &(driver_name, description) in KNOWN_EDR_DRIVERS {
        let subkey = format!(r"SYSTEM\CurrentControlSet\Services\{driver_name}\Instances");
        let alt_read = read_sz(&subkey, "Altitude");

        if let SzRead::Value(alt) = alt_read {
            let class = classify_minifilter_altitude(&alt);
            let detail = match class {
                MinifilterClass::AntiVirusEdr(vendor) => {
                    format!("Active EDR Minifilter (Altitude: {alt}) -> {vendor}")
                }
                MinifilterClass::ContinuousDataProtection(desc)
                | MinifilterClass::EncryptionDlp(desc)
                | MinifilterClass::GeneralFilter(desc) => {
                    format!("Kernel Minifilter (Altitude: {alt}) -> {desc}")
                }
                MinifilterClass::Unknown(_) => {
                    format!("Registered Minifilter (Altitude: {alt})")
                }
            };

            findings.push(CountermeasureFinding::new(
                CountermeasureType::KernelMinifilter,
                format!("{driver_name} ({description})"),
                detail,
                Some(driver_name.to_string()),
            ));
        }
    }

    findings
}

#[async_trait]
impl Sensor for MinifilterSensor {
    fn name(&self) -> &'static str {
        "Defensive Countermeasure: Kernel Minifilter Radar"
    }

    fn description(&self) -> &'static str {
        "Identifies active filesystem interception sensors via standard minifilter altitudes (320000-329999)."
    }

    async fn scan(&self) -> SensorResult {
        tokio::task::spawn_blocking(move || {
            crate::utils::cortex_log(
                "@minifilter_sensor",
                "SCAN_START",
                "Auditing kernel filesystem minifilter driver altitudes.",
            );

            let findings = audit_registered_minifilters();
            let count = findings.len();

            let summary = if count == 0 {
                "✅ Kernel Minifilter Radar: No known EDR/AV filesystem filter drivers registered."
                    .to_string()
            } else {
                let mut lines = vec![format!(
                    "⚠️ Kernel Minifilter Radar: DETECTED {count} active security filter driver(s):"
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
                "@minifilter_sensor",
                "SCAN_COMPLETE",
                &format!(
                    "Minifilter audit complete. Identified {} active driver(s).",
                    count
                ),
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
            let mut r =
                SensorResult::new(SensorCategory::Watchers, "Minifilter radar task aborted");
            r.scored = false;
            r
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_classify_known_edr_altitudes() {
        assert_eq!(
            classify_minifilter_altitude("328000"),
            MinifilterClass::AntiVirusEdr("CrowdStrike Falcon (CSAgent)".to_string())
        );
        assert_eq!(
            classify_minifilter_altitude("326000"),
            MinifilterClass::AntiVirusEdr("Microsoft Defender (WdFilter)".to_string())
        );
        assert_eq!(
            classify_minifilter_altitude("325000"),
            MinifilterClass::AntiVirusEdr("SentinelOne (SentinelMonitor)".to_string())
        );
    }

    #[test]
    fn test_classify_altitude_bands() {
        // Generic in 320000 band
        match classify_minifilter_altitude("324500") {
            MinifilterClass::AntiVirusEdr(desc) => assert!(desc.contains("Anti-Virus / EDR")),
            other => panic!("Expected AntiVirusEdr, got {:?}", other),
        }

        // Continuous backup in 260000 band
        match classify_minifilter_altitude("265000") {
            MinifilterClass::ContinuousDataProtection(desc) => {
                assert!(desc.contains("Backup / Forensics"))
            }
            other => panic!("Expected ContinuousDataProtection, got {:?}", other),
        }

        // Encryption in 140000 band
        match classify_minifilter_altitude("145000") {
            MinifilterClass::EncryptionDlp(desc) => assert!(desc.contains("Encryption / DLP")),
            other => panic!("Expected EncryptionDlp, got {:?}", other),
        }
    }

    #[test]
    fn test_minifilter_sensor_metadata() {
        let sensor = MinifilterSensor::new();
        assert_eq!(
            sensor.name(),
            "Defensive Countermeasure: Kernel Minifilter Radar"
        );
        assert!(sensor.description().contains("minifilter altitudes"));
    }

    #[test]
    fn test_minifilter_audit_all_altitude_branches() {
        let findings = audit_registered_minifilters_with(|subkey, _| {
            if subkey.contains("WdFilter") {
                SzRead::Value("326000".to_string())
            } else if subkey.contains("CSAgent") {
                SzRead::Value("265000".to_string())
            } else if subkey.contains("SentinelMonitor") {
                SzRead::Value("145000".to_string())
            } else if subkey.contains("CbFLT") {
                SzRead::Value("50000".to_string())
            } else if subkey.contains("SophosED") {
                SzRead::Value("invalid".to_string())
            } else {
                SzRead::Missing
            }
        });
        assert_eq!(findings.len(), 5);
        assert!(findings[0].details.contains("Microsoft Defender"));
        assert!(findings[1].details.contains("Continuous Backup"));
        assert!(findings[2].details.contains("Encryption / DLP"));
        assert!(findings[3].details.contains("Altitude 50000"));
        assert!(findings[4].details.contains("Registered Minifilter"));
        let _: MinifilterSensor = Default::default();
    }
}
