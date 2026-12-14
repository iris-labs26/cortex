//! The `models` module defines the core data structures used for communication
//! between the concurrent `CortexEngine` and the frontend UI.
//!
//! These structures are designed to be lightweight, serializable, and strictly
//! typed to ensure the integrity of security audit data as it flows from
//! low-level sensors to high-level dashboards.

use serde::{Deserialize, Serialize};

/// Defines the specific security pillar a sensor belongs to.
///
/// This categorization allows the engine to route disparate results into
/// localized UI quadrants (Pillars) without relying on brittle string analysis.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum SensorCategory {
    /// Monitoring for unauthorized file changes, suspicious processes, or network artifacts.
    Watchers,
    /// Auditing host-level protections like Windows Defender, ASR rules, and firewall status.
    Armor,
    /// Auditing low-level registry hardening configurations (LSA PPL, WDigest, ASR, SMBv1).
    Registry,
    /// Analyzing kernel and driver integrity, BYOVD defense, and driver blocklists.
    Integrity,
    /// Analyzing the external attack surface, including exposed ports and sensitive registry keys.
    Surface,
    /// Gathering critical system telemetry such as CPU/RAM load, uptime, and basic hardware ID.
    Vitals,
}

/// Represents the raw output from a single Cortex sensor module.
///
/// Because sensors run concurrently in separate threads or tasks, these
/// results are collected asynchronously and may arrive at the engine out-of-order.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SensorResult {
    /// The category determines which dashboard quadrant this data populates.
    pub category: SensorCategory,

    /// The human-readable string of findings, formatted for immediate UI rendering.
    pub summary: String,

    /// A security health weight (0.0 = Compromised/High-Risk, 1.0 = Secure/Monitored).
    /// This is used to calculate the aggregate `confidence_score`.
    pub status_weight: f32,

    /// When false, the weight is kept on the result but left out of the mean.
    /// A sensor that did not run (for example the registry audit on Linux) uses this
    /// so an inapplicable pillar cannot raise posture.
    #[serde(default = "default_scored")]
    pub scored: bool,
}

fn default_scored() -> bool {
    true
}

impl SensorResult {
    /// Helper to quickly initialize a result with a default neutral weight.
    ///
    /// This is primarily used in stubs or initial sensor passes before
    /// specific risk weights have been calculated.
    #[allow(dead_code)]
    pub fn new(category: SensorCategory, summary: &str) -> Self {
        Self {
            category,
            summary: summary.to_string(),
            status_weight: 0.5, // Default neutral weight (50% health)
            scored: true,
        }
    }
}

/// The final aggregate payload sent to the UI to render the comprehensive Dashboard.
///
/// This structure represents a "point-in-time" snapshot of the system's security posture.
/// It is derived from the collection of all `SensorResult` objects received during an audit.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Snapshot {
    /// Formatted audit text for the 'Watchers' quadrant.
    pub watchers_summary: String,

    /// Formatted audit text for the 'Armor' quadrant.
    pub armor_summary: String,

    /// Formatted audit text for the 'Surface' quadrant.
    pub surface_summary: String,

    /// Formatted audit text for the 'Vitals' quadrant.
    pub vitals_summary: String,

    /// Mean of Armor, Registry, Integrity, Surface, and Vitals, clamped to 0.0–1.0.
    ///
    /// Watchers are not in this mean. A watched host must not lower the hardening figure.
    pub confidence_score: f32,

    /// Mean of Watcher weights, clamped to 0.0–1.0. Zero when that sensor did not score.
    ///
    /// More agents lower this number. It is scrutiny, not health.
    pub scrutiny_score: f32,
}

/// Granular update sent to the UI during the scanning phase to provide
/// better user feedback during long-running sensor operations.
#[allow(dead_code)]
#[derive(Debug, Clone)]
pub struct ProgressUpdate {
    /// Percentage complete (0.0 to 1.0).
    pub percentage: f32,
    /// Human-readable message describing the current engine activity.
    pub message: String,
}

impl Snapshot {
    /// Transforms a collection of raw `SensorResult` objects into a unified `Snapshot`.
    ///
    /// This function performs "Result Routing": it iterates through the results and
    /// maps them to the appropriate fields based on their `SensorCategory`. It also
    /// calculates the aggregate `confidence_score` while ensuring safety against
    /// division-by-zero errors.
    #[allow(dead_code)]
    pub fn from_results(results: Vec<SensorResult>) -> Self {
        // Initialize with default states in case a sensor fails to return data.
        let mut watchers = String::from("No data collected.");
        let mut armor = String::from("No data collected.");
        let mut surface = String::from("No data collected.");
        let mut vitals = String::from("No data collected.");

        let mut hardening_weight = 0.0;
        let mut hardening_count = 0.0;
        let mut scrutiny_weight = 0.0;
        let mut scrutiny_count = 0.0;

        let append_finding = |target: &mut String, new_finding: &str| {
            if target == "No data collected." || target.is_empty() {
                *target = new_finding.to_string();
            } else {
                target.push_str("\n\n");
                target.push_str(new_finding);
            }
        };

        for res in results {
            // Inapplicable sensors stay in the snapshot and stay out of both means.
            // Watchers are scrutiny. They do not enter the hardening mean.
            if res.scored {
                if res.category == SensorCategory::Watchers {
                    scrutiny_weight += res.status_weight;
                    scrutiny_count += 1.0;
                } else {
                    hardening_weight += res.status_weight;
                    hardening_count += 1.0;
                }
            }

            // Deterministic routing with non-destructive finding accumulation.
            match res.category {
                SensorCategory::Watchers => append_finding(&mut watchers, &res.summary),
                SensorCategory::Armor => append_finding(&mut armor, &res.summary),
                SensorCategory::Registry => {
                    let formatted = format!("[Registry Hardening]\n{}", res.summary);
                    append_finding(&mut armor, &formatted);
                }
                SensorCategory::Integrity => {
                    let formatted = format!("[Platform & Driver Integrity]\n{}", res.summary);
                    append_finding(&mut armor, &formatted);
                }
                SensorCategory::Surface => append_finding(&mut surface, &res.summary),
                SensorCategory::Vitals => append_finding(&mut vitals, &res.summary),
            }
        }

        let confidence = if hardening_count > 0.0 {
            hardening_weight / hardening_count
        } else {
            0.0
        };
        let scrutiny = if scrutiny_count > 0.0 {
            scrutiny_weight / scrutiny_count
        } else {
            0.0
        };

        Self {
            watchers_summary: watchers,
            armor_summary: armor,
            surface_summary: surface,
            vitals_summary: vitals,
            confidence_score: confidence.clamp(0.0, 1.0),
            scrutiny_score: scrutiny.clamp(0.0, 1.0),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sensor_result_new() {
        let res = SensorResult::new(SensorCategory::Armor, "Test Summary");
        assert_eq!(res.category, SensorCategory::Armor);
        assert_eq!(res.summary, "Test Summary");
        assert_eq!(res.status_weight, 0.5);
        assert!(res.scored);
    }

    #[test]
    fn test_snapshot_from_empty_results() {
        let snapshot = Snapshot::from_results(vec![]);
        assert_eq!(snapshot.watchers_summary, "No data collected.");
        assert_eq!(snapshot.armor_summary, "No data collected.");
        assert_eq!(snapshot.surface_summary, "No data collected.");
        assert_eq!(snapshot.vitals_summary, "No data collected.");
        assert_eq!(snapshot.confidence_score, 0.0);
        assert_eq!(snapshot.scrutiny_score, 0.0);
    }

    #[test]
    fn test_snapshot_from_mixed_results() {
        let results = vec![
            SensorResult {
                category: SensorCategory::Watchers,
                summary: "Watchers OK".to_string(),
                status_weight: 1.0,
                scored: true,
            },
            SensorResult {
                category: SensorCategory::Armor,
                summary: "Armor Compromised".to_string(),
                status_weight: 0.0,
                scored: true,
            },
            SensorResult {
                category: SensorCategory::Surface,
                summary: "Surface Clean".to_string(),
                status_weight: 0.8,
                scored: true,
            },
            SensorResult {
                category: SensorCategory::Vitals,
                summary: "Vitals Normal".to_string(),
                status_weight: 0.6,
                scored: true,
            },
        ];

        let snapshot = Snapshot::from_results(results);
        assert_eq!(snapshot.watchers_summary, "Watchers OK");
        assert_eq!(snapshot.armor_summary, "Armor Compromised");
        assert_eq!(snapshot.surface_summary, "Surface Clean");
        assert_eq!(snapshot.vitals_summary, "Vitals Normal");
        // Watchers stay out of the hardening mean: (0.0 + 0.8 + 0.6) / 3.
        assert!((snapshot.confidence_score - (1.4 / 3.0)).abs() < f32::EPSILON);
        assert!((snapshot.scrutiny_score - 1.0).abs() < f32::EPSILON);
    }

    #[test]
    fn test_snapshot_routing_and_clamping() {
        let results = vec![
            SensorResult {
                category: SensorCategory::Watchers,
                summary: "First".to_string(),
                status_weight: 1.5, // Over-weight input
                scored: true,
            },
            SensorResult {
                category: SensorCategory::Watchers,
                summary: "Second".to_string(),
                status_weight: -0.5, // Under-weight input
                scored: true,
            },
        ];

        let snapshot = Snapshot::from_results(results);
        assert!(snapshot.watchers_summary.contains("First"));
        assert!(snapshot.watchers_summary.contains("Second"));

        // Watchers do not create a hardening score.
        assert_eq!(snapshot.confidence_score, 0.0);
        // (1.5 - 0.5) / 2 = 0.5
        assert!((snapshot.scrutiny_score - 0.5).abs() < f32::EPSILON);

        // Test high weight clamping to ensure score never exceeds 100%.
        let high_results = vec![SensorResult {
            category: SensorCategory::Vitals,
            summary: "High".to_string(),
            status_weight: 2.0,
            scored: true,
        }];
        let high_snapshot = Snapshot::from_results(high_results);
        assert_eq!(high_snapshot.confidence_score, 1.0);
    }

    #[test]
    fn test_snapshot_preserves_armor_and_registry() {
        let results = vec![
            SensorResult {
                category: SensorCategory::Armor,
                summary: "Secure Boot: Active".to_string(),
                status_weight: 1.0,
                scored: true,
            },
            SensorResult {
                category: SensorCategory::Registry,
                summary: "RunAsPPL: Enabled".to_string(),
                status_weight: 1.0,
                scored: true,
            },
            SensorResult {
                category: SensorCategory::Integrity,
                summary: "Driver Blocklist: Enabled".to_string(),
                status_weight: 1.0,
                scored: true,
            },
        ];

        let snapshot = Snapshot::from_results(results);
        assert!(snapshot.armor_summary.contains("Secure Boot: Active"));
        assert!(snapshot.armor_summary.contains("[Registry Hardening]"));
        assert!(snapshot.armor_summary.contains("RunAsPPL: Enabled"));
        assert!(
            snapshot
                .armor_summary
                .contains("[Platform & Driver Integrity]")
        );
        assert!(snapshot.armor_summary.contains("Driver Blocklist: Enabled"));
        assert_eq!(snapshot.confidence_score, 1.0);
    }

    #[test]
    fn test_unscored_result_is_omitted_from_the_mean() {
        let snapshot = Snapshot::from_results(vec![
            SensorResult {
                category: SensorCategory::Watchers,
                summary: "One watcher".to_string(),
                status_weight: 1.0,
                scored: true,
            },
            SensorResult {
                category: SensorCategory::Registry,
                summary: "Registry audit not applicable on this host.".to_string(),
                status_weight: 0.0,
                scored: false,
            },
        ]);
        assert!(snapshot.armor_summary.contains("not applicable"));
        assert_eq!(snapshot.confidence_score, 0.0);
        assert!((snapshot.scrutiny_score - 1.0).abs() < f32::EPSILON);
    }
}
