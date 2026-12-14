//! The `vitals` sensor monitors the host system's environmental health and stability.
//!
//! In a portable audit, understanding system vitals is critical for
//! identifying resource-heavy forensic tools, detecting potential memory leaks
//! from security agents, and auditing system uptime to ensure critical security
//! patches have been applied. This sensor provides the baseline telemetry
//! necessary for situational awareness.

use crate::models::{SensorCategory, SensorResult};
use crate::sensors::Sensor;
use crate::utils::{format_bytes, format_uptime};
use async_trait::async_trait;
use sysinfo::{ProcessesToUpdate, System};

/// Audits core system telemetry including CPU, RAM, and Uptime.
#[derive(Default)]
pub struct VitalsSensor;

impl VitalsSensor {
    /// Initializes a new `VitalsSensor` instance.
    pub fn new() -> Self {
        Self
    }
}

/// Turns uptime, memory, and the largest resident process into the vitals paragraph.
fn score_vitals(
    uptime_secs: u64,
    total_mem: u64,
    used_mem: u64,
    top: Option<(&str, u64)>,
) -> (String, f32) {
    let mut findings = Vec::new();
    let mut health_score: f32 = 1.0;

    findings.push(format!("⏱️ Uptime: {}", format_uptime(uptime_secs)));
    if uptime_secs > 2_592_000 {
        findings.push(
            "⚠️ Recommendation: System has been running for over 30 days. Reboot for patches."
                .to_string(),
        );
        health_score -= 0.1;
    }

    let mem_pct = if total_mem == 0 {
        0.0
    } else {
        (used_mem as f32 / total_mem as f32) * 100.0
    };
    findings.push(format!(
        "🧠 Memory: {} / {} ({:.1}%)",
        format_bytes(used_mem),
        format_bytes(total_mem),
        mem_pct
    ));
    if mem_pct > 90.0 {
        findings.push(
            "🚨 Critical: Memory pressure is extremely high. Possible leak detected.".to_string(),
        );
        health_score -= 0.4;
    }

    if let Some((name, top_mem)) = top {
        let top_pct = if total_mem == 0 {
            0.0
        } else {
            (top_mem as f32 / total_mem as f32) * 100.0
        };
        if top_pct > 15.0 {
            findings.push(format!(
                "🔥 Heavy process: '{name}' resident {} ({top_pct:.1}% of RAM)",
                format_bytes(top_mem),
            ));
            if top_pct > 40.0 {
                health_score -= 0.2;
            }
        } else {
            findings
                .push("✅ Process memory: No single process dominates resident RAM.".to_string());
        }
    }

    (findings.join("\n"), health_score.max(0.0))
}

#[async_trait]
impl Sensor for VitalsSensor {
    fn name(&self) -> &'static str {
        "System Vitals & Resource Health"
    }

    fn description(&self) -> &'static str {
        "Monitors memory pressure, CPU load, and system uptime for stability."
    }

    /// Executes a resource audit to capture system health metrics.
    ///
    /// One blocking pass refreshes memory and the process list. CPU percentage in
    /// `sysinfo` is a delta and would require a second sample plus a wait. Process
    /// memory is an absolute reading, so the sensor reports the largest resident
    /// process without a sleep or a second full refresh (CRTX-09).
    async fn scan(&self) -> SensorResult {
        tokio::task::spawn_blocking(|| {
            let mut sys = System::new();
            sys.refresh_memory();
            sys.refresh_processes(ProcessesToUpdate::All, true);
            let mut processes: Vec<_> = sys.processes().values().collect();
            processes.sort_by_key(|process| std::cmp::Reverse(process.memory()));
            let top = processes.first().map(|process| {
                (
                    process.name().to_string_lossy().into_owned(),
                    process.memory(),
                )
            });
            let (summary, health_score) = score_vitals(
                System::uptime(),
                sys.total_memory(),
                sys.used_memory(),
                top.as_ref().map(|(name, memory)| (name.as_str(), *memory)),
            );
            SensorResult {
                category: SensorCategory::Vitals,
                summary,
                status_weight: health_score,
                scored: true,
            }
        })
        .await
        .unwrap_or_else(|_| {
            SensorResult::new(
                SensorCategory::Vitals,
                "Internal engine error: Task aborted during vitals scan.",
            )
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_vitals_sensor_scan() {
        let sensor = VitalsSensor::new();
        let result = sensor.scan().await;

        assert_eq!(result.category, SensorCategory::Vitals);
        assert!(!result.summary.is_empty());
    }

    #[test]
    fn test_vitals_metadata() {
        let sensor = VitalsSensor::new();
        assert!(sensor.name().contains("Vitals"));
        assert!(sensor.description().contains("Monitors"));
    }

    #[test]
    fn long_uptime_and_memory_pressure_lower_the_score() {
        let (quiet, quiet_score) = score_vitals(100, 1_000, 100, Some(("cortex", 10)));
        assert!(quiet.contains("No single process"));
        assert_eq!(quiet_score, 1.0);

        let (hot, hot_score) = score_vitals(3_000_000, 1_000, 950, Some(("leak", 500)));
        assert!(hot.contains("over 30 days"));
        assert!(hot.contains("Memory pressure"));
        assert!(hot.contains("Heavy process"));
        assert!((hot_score - 0.3).abs() < f32::EPSILON);

        let (empty, empty_score) = score_vitals(0, 0, 0, None);
        assert!(empty.contains("0.0%"));
        assert_eq!(empty_score, 1.0);
    }
}
