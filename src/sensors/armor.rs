//! The `armor` sensor audits host-level hardening and platform integrity.
//!
//! Secure Boot and Virtualization-Based Security are separate facts. A point
//! requires the secure value itself: VBS status 2, an enabled TPM, a firmware
//! Secure Boot indicator, or a non-empty in-bound third-party driver list.
//! A query that did not run is named and left out of the divisor.

use crate::models::{SensorCategory, SensorResult};
use crate::sensors::Sensor;
use crate::utils::registry_helper::{DwordRead, read_hklm_dword};
use crate::utils::wmi_helper::{WmiFail, host_wmi_query};
use async_trait::async_trait;
use std::collections::HashMap;

type WmiQueryFn<'a> = &'a dyn Fn(&str, &str) -> Result<Vec<HashMap<String, String>>, WmiFail>;

/// Audits host-level security configurations and hardening metrics.
#[derive(Default)]
pub struct ArmorSensor;

impl ArmorSensor {
    /// Initializes a new `ArmorSensor` instance.
    pub fn new() -> Self {
        Self
    }
}

/// `VirtualizationBasedSecurityStatus` is 2 only while VBS is running.
/// Any other text, including `"12"` or an unknown variant, is not running.
pub(crate) fn vbs_running(raw: &str) -> Option<bool> {
    let status: i64 = raw.trim().parse().ok()?;
    Some(status == 2)
}

/// TPM `IsEnabled_InitialValue`. Accepts a bool string or the integer forms WMI emits.
pub(crate) fn tpm_enabled(raw: &str) -> Option<bool> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "true" | "1" | "-1" => Some(true),
        "false" | "0" => Some(false),
        _ => None,
    }
}

/// Third-party drivers are rows whose path was read and is outside System32.
/// A missing path is kept, because `NOT LIKE` against NULL used to drop those rows.
pub(crate) fn third_party_driver_names(rows: &[(String, Option<String>)]) -> Vec<String> {
    let mut names = Vec::new();
    for (name, path) in rows {
        if name.is_empty() {
            continue;
        }
        if let Some(path) = path
            && !path.is_empty()
            && path.to_ascii_lowercase().contains("system32")
        {
            continue;
        }
        names.push(name.clone());
    }
    names.sort();
    names.dedup();
    names
}

/// `None` is a check that did not run. `Some` is an observation, including a zero.
pub(crate) fn armor_weight(checks: &[Option<f32>]) -> f32 {
    let scored: Vec<f32> = checks.iter().copied().flatten().collect();
    if scored.is_empty() {
        0.0
    } else {
        scored.iter().sum::<f32>() / scored.len() as f32
    }
}

fn secure_boot_check() -> (Option<f32>, String) {
    secure_boot_from(read_hklm_dword(
        r"SYSTEM\CurrentControlSet\Control\SecureBoot\State",
        "UEFISecureBootEnabled",
    ))
}

fn secure_boot_from(read: DwordRead) -> (Option<f32>, String) {
    match read {
        DwordRead::Value(1) => (
            Some(1.0),
            "✅ Secure Boot: UEFISecureBootEnabled is set".to_string(),
        ),
        DwordRead::Value(_) => (
            Some(0.0),
            "❌ Secure Boot: firmware indicator is off".to_string(),
        ),
        DwordRead::Missing => (
            Some(0.0),
            "⚠️ Secure Boot: firmware indicator not set; not verified".to_string(),
        ),
        DwordRead::AccessDenied | DwordRead::WrongType | DwordRead::Unsupported => {
            (None, "⚠️ Secure Boot: not read".to_string())
        }
    }
}

fn vbs_check(query: WmiQueryFn<'_>) -> (Option<f32>, String) {
    let results = match query(
        r"ROOT\Microsoft\Windows\DeviceGuard",
        "SELECT VirtualizationBasedSecurityStatus FROM Win32_DeviceGuard",
    ) {
        Ok(rows) => rows,
        Err(WmiFail::Unavailable) => return (None, "⚠️ VBS: not read".to_string()),
        Err(WmiFail::Query) => return (None, "⚠️ VBS: query failed; not verified".to_string()),
    };
    let Some(raw) = results
        .first()
        .and_then(|row| row.get("VirtualizationBasedSecurityStatus"))
    else {
        return (None, "⚠️ VBS: no status row; not verified".to_string());
    };
    match vbs_running(raw) {
        Some(true) => (
            Some(1.0),
            "✅ VBS: VirtualizationBasedSecurityStatus is running".to_string(),
        ),
        Some(false) => (Some(0.0), "❌ VBS: not running".to_string()),
        None => (
            Some(0.0),
            "⚠️ VBS: status was not an integer; not verified".to_string(),
        ),
    }
}

fn tpm_check(query: WmiQueryFn<'_>) -> (Option<f32>, String) {
    let results = match query(
        r"ROOT\CIMV2\Security\MicrosoftTpm",
        "SELECT IsEnabled_InitialValue FROM Win32_Tpm",
    ) {
        Ok(rows) => rows,
        Err(WmiFail::Unavailable) => return (None, "⚠️ TPM: not read".to_string()),
        Err(WmiFail::Query) => return (None, "⚠️ TPM: query failed; not verified".to_string()),
    };
    if results.is_empty() {
        return (Some(0.0), "⚠️ TPM: not found".to_string());
    }
    let Some(raw) = results
        .first()
        .and_then(|row| row.get("IsEnabled_InitialValue"))
    else {
        return (Some(0.0), "⚠️ TPM: enable flag was not read".to_string());
    };
    match tpm_enabled(raw) {
        Some(true) => (Some(1.0), "✅ TPM: enabled".to_string()),
        Some(false) => (Some(0.0), "⚠️ TPM: present and disabled".to_string()),
        None => (
            Some(0.0),
            "⚠️ TPM: enable flag was not a boolean; not verified".to_string(),
        ),
    }
}

fn gpo_check(query: WmiQueryFn<'_>) -> (Option<f32>, String) {
    const NAMESPACES: [&str; 2] = [r"ROOT\RSOP\Computer", r"ROOT\RSOP\User"];
    for namespace in NAMESPACES {
        let results = match query(namespace, "SELECT Name FROM RSOP_GPO") {
            Ok(rows) => rows,
            Err(_) => continue,
        };
        if results.is_empty() {
            return (
                Some(0.0),
                "🔓 Unmanaged: RSOP returned no Group Policy objects".to_string(),
            );
        }
        return (
            Some(1.0),
            format!(
                "🛡️ Managed: Found {} Group Policy objects via RSOP",
                results.len()
            ),
        );
    }
    (None, "⚠️ GPO: RSOP query failed; not verified".to_string())
}

fn driver_check(query: WmiQueryFn<'_>) -> (Option<f32>, String) {
    let results = match query(
        r"ROOT\CIMV2",
        "SELECT Name, PathName FROM Win32_SystemDriver",
    ) {
        Ok(rows) => rows,
        Err(WmiFail::Unavailable) => return (None, "⚠️ Drivers: not read".to_string()),
        Err(WmiFail::Query) => return (None, "⚠️ Drivers: query failed; not verified".to_string()),
    };
    let rows: Vec<(String, Option<String>)> = results
        .iter()
        .map(|row| {
            (
                row.get("Name").cloned().unwrap_or_default(),
                row.get("PathName").cloned(),
            )
        })
        .collect();
    let names = third_party_driver_names(&rows);
    if names.is_empty() {
        return (
            Some(0.0),
            "⚠️ Drivers: no third-party driver names verified".to_string(),
        );
    }
    let listed = names.join(", ");
    if names.len() > 20 {
        return (
            Some(0.0),
            format!(
                "⚠️ Drivers: {} third-party drivers detected\n   ↳ {listed}",
                names.len()
            ),
        );
    }
    (
        Some(1.0),
        format!(
            "✅ Drivers: {} third-party drivers (within normal limits)\n   ↳ {listed}",
            names.len()
        ),
    )
}

#[async_trait]
impl Sensor for ArmorSensor {
    fn name(&self) -> &'static str {
        "System Armor & Hardening"
    }

    fn description(&self) -> &'static str {
        "Audits Secure Boot, VBS, TPM, GPO policies, and driver integrity."
    }

    /// Executes platform hardening checks off the Tokio reactor.
    async fn scan(&self) -> SensorResult {
        tokio::task::spawn_blocking(move || {
            crate::utils::cortex_log(
                "@armor_sensor",
                "SCAN_START",
                "Auditing Secure Boot, VBS, TPM, GPO, and Drivers.",
            );
            let probes = [
                secure_boot_check(),
                vbs_check(&host_wmi_query),
                tpm_check(&host_wmi_query),
                gpo_check(&host_wmi_query),
                driver_check(&host_wmi_query),
            ];
            let checks: Vec<Option<f32>> = probes.iter().map(|(points, _)| *points).collect();
            let lines: Vec<String> = probes.into_iter().map(|(_, line)| line).collect();
            let weight = armor_weight(&checks);

            let body = lines.join("\n");
            let summary = if checks.iter().all(Option::is_none) {
                format!(
                    "Unable to retrieve hardening metrics. Ensure application is running as Administrator.\n{body}"
                )
            } else {
                body
            };

            crate::utils::cortex_log(
                "@armor_sensor",
                "SCAN_COMPLETE",
                &format!("Scored {} hardening checks.", checks.iter().flatten().count()),
            );

            SensorResult {
                category: SensorCategory::Armor,
                summary,
                status_weight: weight,
                scored: true,
            }
        })
        .await
        .unwrap_or_else(|_| {
            SensorResult::new(
                SensorCategory::Armor,
                "Internal engine error: Task aborted during WMI scan.",
            )
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_armor_sensor_scan_no_wmi() {
        let sensor = ArmorSensor::new();
        let result = sensor.scan().await;

        assert_eq!(result.category, SensorCategory::Armor);
        #[cfg(not(windows))]
        {
            assert!(
                result.summary.contains("Unable to retrieve")
                    || result.summary.contains("not read")
                    || result.summary.contains("not verified")
            );
            assert_eq!(result.status_weight, 0.0);
            assert!(!result.summary.contains("Enabled and Running"));
            assert!(!result.summary.contains("Within normal limits"));
        }
    }

    #[test]
    fn vbs_requires_integer_two() {
        assert_eq!(vbs_running("2"), Some(true));
        assert_eq!(vbs_running(" 2 "), Some(true));
        assert_eq!(vbs_running("0"), Some(false));
        assert_eq!(vbs_running("1"), Some(false));
        assert_eq!(vbs_running("12"), Some(false));
        assert_eq!(vbs_running("20"), Some(false));
        assert_eq!(vbs_running("Unknown Type (19)"), None);
    }

    #[test]
    fn tpm_scores_only_an_enabled_flag() {
        assert_eq!(tpm_enabled("true"), Some(true));
        assert_eq!(tpm_enabled("True"), Some(true));
        assert_eq!(tpm_enabled("-1"), Some(true));
        assert_eq!(tpm_enabled("false"), Some(false));
        assert_eq!(tpm_enabled("0"), Some(false));
        assert_eq!(tpm_enabled("Unknown Type (11)"), None);
    }

    #[test]
    fn empty_driver_list_and_system32_paths_do_not_score() {
        let names = third_party_driver_names(&[
            (
                "ntfs".to_string(),
                Some(r"C:\Windows\System32\drivers\ntfs.sys".to_string()),
            ),
            ("widget".to_string(), None),
            ("widget".to_string(), Some(String::new())),
        ]);
        assert_eq!(names, vec!["widget".to_string()]);
        assert!(third_party_driver_names(&[]).is_empty());
        assert_eq!(armor_weight(&[Some(0.0), None, None]), 0.0);
        assert_eq!(armor_weight(&[None, None]), 0.0);
        assert_eq!(armor_weight(&[Some(1.0), Some(0.0)]), 0.5);
    }

    fn row(pairs: &[(&str, &str)]) -> HashMap<String, String> {
        pairs
            .iter()
            .map(|(key, value)| ((*key).to_string(), (*value).to_string()))
            .collect()
    }

    #[test]
    fn secure_boot_scores_each_registry_result() {
        assert!(secure_boot_from(DwordRead::Value(1)).1.contains("is set"));
        assert!(secure_boot_from(DwordRead::Value(0)).1.contains("off"));
        assert!(secure_boot_from(DwordRead::Missing).1.contains("not set"));
        assert!(secure_boot_from(DwordRead::AccessDenied).0.is_none());
        assert!(secure_boot_from(DwordRead::WrongType).0.is_none());
        assert!(secure_boot_from(DwordRead::Unsupported).0.is_none());
    }

    #[test]
    fn vbs_tpm_gpo_and_driver_checks_score_scripted_rows() {
        let unavailable = |_ns: &str, _wql: &str| Err(WmiFail::Unavailable);
        let failed = |_ns: &str, _wql: &str| Err(WmiFail::Query);
        assert!(vbs_check(&unavailable).1.contains("not read"));
        assert!(vbs_check(&failed).1.contains("query failed"));
        let empty = |_ns: &str, _wql: &str| Ok(vec![]);
        assert!(vbs_check(&empty).1.contains("no status row"));
        let running =
            |_ns: &str, _wql: &str| Ok(vec![row(&[("VirtualizationBasedSecurityStatus", "2")])]);
        assert_eq!(vbs_check(&running).0, Some(1.0));
        let stopped =
            |_ns: &str, _wql: &str| Ok(vec![row(&[("VirtualizationBasedSecurityStatus", "0")])]);
        assert!(vbs_check(&stopped).1.contains("not running"));
        let garbage =
            |_ns: &str, _wql: &str| Ok(vec![row(&[("VirtualizationBasedSecurityStatus", "nope")])]);
        assert!(vbs_check(&garbage).1.contains("not an integer"));

        assert!(tpm_check(&unavailable).1.contains("not read"));
        assert!(tpm_check(&failed).1.contains("query failed"));
        assert!(tpm_check(&empty).1.contains("not found"));
        let blank = |_ns: &str, _wql: &str| Ok(vec![HashMap::new()]);
        assert!(tpm_check(&blank).1.contains("was not read"));
        let enabled = |_ns: &str, _wql: &str| Ok(vec![row(&[("IsEnabled_InitialValue", "true")])]);
        assert_eq!(tpm_check(&enabled).0, Some(1.0));
        let disabled =
            |_ns: &str, _wql: &str| Ok(vec![row(&[("IsEnabled_InitialValue", "false")])]);
        assert!(tpm_check(&disabled).1.contains("disabled"));
        let odd = |_ns: &str, _wql: &str| Ok(vec![row(&[("IsEnabled_InitialValue", "maybe")])]);
        assert!(tpm_check(&odd).1.contains("not a boolean"));

        assert!(gpo_check(&unavailable).0.is_none());
        assert!(gpo_check(&empty).1.contains("Unmanaged"));
        let managed = |_ns: &str, _wql: &str| Ok(vec![row(&[("Name", "Default Domain Policy")])]);
        assert!(gpo_check(&managed).1.contains("Found 1"));
        let user_only = |ns: &str, _wql: &str| {
            if ns.ends_with("User") {
                Ok(vec![
                    row(&[("Name", "User Policy")]),
                    row(&[("Name", "Second")]),
                ])
            } else {
                Err(WmiFail::Query)
            }
        };
        assert!(gpo_check(&user_only).1.contains("Found 2"));

        assert!(driver_check(&unavailable).1.contains("not read"));
        assert!(driver_check(&failed).1.contains("query failed"));
        assert!(driver_check(&empty).1.contains("no third-party"));
        let one = |_ns: &str, _wql: &str| {
            Ok(vec![row(&[
                ("Name", "widget"),
                ("PathName", r"D:\drivers\widget.sys"),
            ])])
        };
        assert!(driver_check(&one).1.contains("within normal limits"));
        let many = |_ns: &str, _wql: &str| {
            let rows = (0..21)
                .map(|index| {
                    let mut map = HashMap::new();
                    map.insert("Name".to_string(), format!("drv{index}"));
                    map.insert("PathName".to_string(), r"D:\drv.sys".to_string());
                    map
                })
                .collect();
            Ok(rows)
        };
        assert!(driver_check(&many).1.contains("21 third-party"));
    }
}
