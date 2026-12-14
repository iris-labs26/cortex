//! # Kernel & Driver Integrity Sensor
//!
//! This module audits low-level platform integrity controls designed to defeat
//! Bring Your Own Vulnerable Driver (BYOVD) attacks and unauthorized kernel-mode execution.
//!
//! An absent blocklist or HVCI value is not half-on. An OS caption is not a
//! code-integrity policy.

use crate::models::{SensorCategory, SensorResult};
use crate::sensors::Sensor;
use crate::utils::registry_helper::{DwordRead, read_hklm_dword};
use async_trait::async_trait;

/// Audits kernel integrity, driver blocklisting, and HVCI status.
pub struct IntegritySensor;

impl IntegritySensor {
    /// Initializes a new `IntegritySensor` instance.
    pub fn new() -> Self {
        Self
    }
}

impl Default for IntegritySensor {
    fn default() -> Self {
        Self::new()
    }
}

/// One registry integrity check.
///
/// `None` means the check did not run on this host and must leave the divisor.
pub(crate) fn score_integrity_dword(label: &str, read: DwordRead) -> (Option<f32>, String) {
    match read {
        DwordRead::Value(1) => (Some(1.0), format!("✅ {label}")),
        DwordRead::Value(_) => (Some(0.0), format!("❌ {label}: disabled")),
        DwordRead::Missing => (Some(0.0), format!("⚠️ {label}: not set; not verified")),
        DwordRead::AccessDenied | DwordRead::WrongType => {
            (Some(0.0), format!("⚠️ {label}: not read"))
        }
        DwordRead::Unsupported => (None, format!("⚠️ {label}: registry audit not applicable")),
    }
}

pub(crate) fn integrity_weight(checks: &[Option<f32>]) -> f32 {
    let scored: Vec<f32> = checks.iter().copied().flatten().collect();
    if scored.is_empty() {
        0.0
    } else {
        scored.iter().sum::<f32>() / scored.len() as f32
    }
}

#[async_trait]
impl Sensor for IntegritySensor {
    fn name(&self) -> &'static str {
        "Platform & Driver Integrity"
    }

    fn description(&self) -> &'static str {
        "Audits Microsoft Vulnerable Driver Blocklist, HVCI Memory Integrity, and kernel signing policies."
    }

    async fn scan(&self) -> SensorResult {
        tokio::task::spawn_blocking(move || {
            crate::utils::cortex_log("@integrity_sensor", "SCAN_START", "Auditing HVCI and Driver Blocklist integrity.");
            let mut findings = Vec::new();
            let mut checks = Vec::new();

            let (points, line) = score_integrity_dword(
                "Driver Blocklist: Microsoft Vulnerable Driver Blocklist",
                read_hklm_dword(
                    r"SYSTEM\CurrentControlSet\Control\CI\Config",
                    "VulnerableDriverBlocklistEnable",
                ),
            );
            findings.push(line);
            checks.push(points);

            let (points, line) = score_integrity_dword(
                "HVCI: Memory Integrity",
                read_hklm_dword(
                    r"SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity",
                    "Enabled",
                ),
            );
            findings.push(line);
            checks.push(points);

            // The caption only proves WMI answered. It is not a signing policy.
            #[cfg(windows)]
            {
                if let Ok(wmi) = crate::utils::wmi_helper::WmiConnection::new("ROOT\\CIMV2")
                    && let Ok(results) = wmi.query("SELECT Caption FROM Win32_OperatingSystem")
                {
                    let caption = results.iter().any(|row| {
                        row.get("Caption").map(|text| !text.is_empty()).unwrap_or(false)
                    });
                    if caption {
                        findings.push(
                            "ℹ️ OS identity: WMI returned an OS caption. No code-integrity policy was read."
                                .to_string(),
                        );
                    }
                }
            }

            let summary = if findings.is_empty() {
                "Unable to retrieve platform integrity metrics.".to_string()
            } else {
                findings.join("\n")
            };

            crate::utils::cortex_log(
                "@integrity_sensor",
                "SCAN_COMPLETE",
                &format!("Evaluated {} integrity benchmarks.", checks.len()),
            );

            SensorResult {
                category: SensorCategory::Integrity,
                summary,
                status_weight: integrity_weight(&checks),
                scored: true,
            }
        })
        .await
        .unwrap_or_else(|_| {
            SensorResult::new(
                SensorCategory::Integrity,
                "Internal engine error: Task aborted during integrity scan.",
            )
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_integrity_sensor_scan() {
        let sensor = IntegritySensor::new();
        let result = sensor.scan().await;

        assert_eq!(result.category, SensorCategory::Integrity);
        assert!(!result.summary.is_empty());
        assert!(result.status_weight >= 0.0);
        assert!(!result.summary.contains("kernel signature enforcement"));
        assert!(!result.summary.contains("Default policy applies"));
        #[cfg(not(windows))]
        {
            assert!(result.summary.contains("not applicable"));
            assert_eq!(result.status_weight, 0.0);
        }
    }

    #[test]
    fn absent_and_unreadable_integrity_keys_add_nothing() {
        let (points, line) = score_integrity_dword("Driver Blocklist", DwordRead::Missing);
        assert_eq!(points, Some(0.0));
        assert!(line.contains("not set; not verified"));

        let (points, line) = score_integrity_dword("HVCI", DwordRead::Missing);
        assert_eq!(points, Some(0.0));
        assert!(line.contains("not set; not verified"));

        assert_eq!(
            score_integrity_dword("HVCI", DwordRead::AccessDenied).0,
            Some(0.0)
        );
        assert_eq!(
            score_integrity_dword("HVCI", DwordRead::WrongType).0,
            Some(0.0)
        );
        assert_eq!(
            score_integrity_dword("HVCI", DwordRead::Value(1)).0,
            Some(1.0)
        );
        assert_eq!(
            score_integrity_dword("HVCI", DwordRead::Value(0)).0,
            Some(0.0)
        );
        assert_eq!(
            score_integrity_dword("HVCI", DwordRead::Unsupported).0,
            None
        );

        let weight = integrity_weight(&[
            score_integrity_dword("blocklist", DwordRead::Unsupported).0,
            score_integrity_dword("hvci", DwordRead::Unsupported).0,
        ]);
        assert_eq!(weight, 0.0);
        assert_eq!(integrity_weight(&[Some(1.0), Some(0.0)]), 0.5);
    }
}
