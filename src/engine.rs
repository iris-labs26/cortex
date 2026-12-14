//! The `engine` module serves as the central nervous system of the Cortex framework.
//!
//! It is responsible for orchestrating the concurrent execution of various security
//! sensors, managing asynchronous data flows, and aggregating raw sensor results
//! into a cohesive security snapshot. The engine is designed with a focus on
//! operational stability, low-latency execution, and non-blocking UI interactions,
//! adhering to the a portable, zero-install design's principles of stealth and portability.

use tokio::sync::mpsc::{Sender, channel};

// Assuming these are defined in your other modules
use crate::models::{ProgressUpdate, SensorResult, Snapshot};
use crate::sensors::{
    Sensor,
    armor::ArmorSensor,
    countermeasures::{EtwRadar, HookScanner, MinifilterSensor},
    integrity::IntegritySensor,
    kernel::{
        DriverRadar, EtwTiScanner, HvciRadar, MemoryAnomalyRadar, NetRadar, PqcRadar, UefiSensor,
    },
    registry::RegistrySensor,
    stigs::{CredentialGuardSensor, ExploitMitigationSensor, WdacSensor},
    surface::SurfaceSensor,
    vitals::VitalsSensor,
    watchers::WatcherSensor,
};

/// The main orchestrator for the Cortex security audit.
///
/// `CortexEngine` manages the lifecycle of a security scan, from sensor
/// initialization and concurrent execution to result aggregation and progress
/// reporting.
pub struct CortexEngine;

impl CortexEngine {
    /// Runs the complete security audit concurrently and streams progress back to the UI.
    ///
    /// This function initiates a comprehensive scan across all defined security pillars.
    /// Each sensor is spawned as a dedicated Tokio task to ensure maximum concurrency.
    ///
    /// # Arguments
    /// * `progress_tx` - A channel sender to push `ProgressUpdate` structs to the UI.
    ///
    /// # Returns
    /// * `Snapshot` - A compiled security posture report containing results from all sensors.
    pub async fn run_audit(progress_tx: Sender<ProgressUpdate>) -> Snapshot {
        // Log the start of the audit for forensic and debugging purposes.
        crate::utils::cortex_log(
            "@cortex_engine",
            "AUDIT_START",
            "Initiating concurrent security pillar scan.",
        );

        // 1. Initialize our main pillars and STIG sensors
        let sensors: Vec<Box<dyn Sensor + Send + Sync>> = vec![
            Box::new(WatcherSensor::new()),
            Box::new(ArmorSensor::new()),
            Box::new(RegistrySensor::new()),
            Box::new(IntegritySensor::new()),
            Box::new(SurfaceSensor::new()),
            Box::new(VitalsSensor::new()),
            Box::new(CredentialGuardSensor::new()),
            Box::new(ExploitMitigationSensor::new()),
            Box::new(WdacSensor::new()),
            Box::new(HookScanner::new()),
            Box::new(MinifilterSensor::new()),
            Box::new(EtwRadar::new()),
            Box::new(DriverRadar::new()),
            Box::new(EtwTiScanner::new()),
            Box::new(UefiSensor::new()),
            Box::new(MemoryAnomalyRadar::new()),
            Box::new(NetRadar::new()),
            Box::new(HvciRadar::new()),
            Box::new(PqcRadar::new()),
        ];

        let total_sensors = sensors.len() as f32;

        // Internal channel to collect results from concurrent tasks as they complete.
        let (result_tx, mut result_rx) = channel::<SensorResult>(sensors.len());

        // 1.5. Initial feedback to show engine is active.
        let _ = progress_tx
            .send(ProgressUpdate {
                percentage: 0.01,
                message: "Initializing core audit engine...".to_string(),
            })
            .await;

        // 2. Spawn concurrent tasks for each sensor
        for sensor in sensors {
            let tx_clone = result_tx.clone();
            let _ = progress_tx
                .send(ProgressUpdate {
                    percentage: 0.05,
                    message: format!("Deploying sensor: {}...", sensor.name()),
                })
                .await;

            tokio::spawn(async move {
                let result = sensor.scan().await;
                let _ = tx_clone.send(result).await;
            });
        }

        // Drop the original transmitter.
        drop(result_tx);

        let mut completed_sensors = 0.0;
        let mut collected_results = Vec::new();

        // 3. Await results and stream progress to the UI
        while let Some(result) = result_rx.recv().await {
            collected_results.push(result.clone());
            completed_sensors += 1.0;

            let progress_percentage = completed_sensors / total_sensors;

            // Stream progress updates with context.
            let _ = progress_tx
                .send(ProgressUpdate {
                    percentage: progress_percentage,
                    message: format!(
                        "Module complete: {}",
                        result.summary.lines().next().unwrap_or("Processing...")
                    ),
                })
                .await;
        }

        // Armor text is Watchers-independent and stable across runs.
        order_sensor_results(&mut collected_results);
        let snapshot = Snapshot::from_results(collected_results);

        crate::utils::cortex_log(
            "@cortex_engine",
            "AUDIT_COMPLETE",
            &format!(
                "Audit finished with confidence score: {:.2}",
                snapshot.confidence_score
            ),
        );

        snapshot
    }

    /// Resolves an individual sensor instance by its UI dispatch ID.
    pub fn sensor_by_id(id: &str) -> Option<Box<dyn Sensor + Send + Sync>> {
        match id {
            "WATCHERS" => Some(Box::new(WatcherSensor::new())),
            "ARMOR" => Some(Box::new(ArmorSensor::new())),
            "REGISTRY" => Some(Box::new(RegistrySensor::new())),
            "INTEGRITY" => Some(Box::new(IntegritySensor::new())),
            "SURFACE" => Some(Box::new(SurfaceSensor::new())),
            "VITALS" => Some(Box::new(VitalsSensor::new())),
            "STIG_CG" => Some(Box::new(CredentialGuardSensor::new())),
            "STIG_CET" => Some(Box::new(ExploitMitigationSensor::new())),
            "STIG_WDAC" => Some(Box::new(WdacSensor::new())),
            "EDR_HOOKS" => Some(Box::new(HookScanner::new())),
            "EDR_FLT" => Some(Box::new(MinifilterSensor::new())),
            "EDR_ETW" => Some(Box::new(EtwRadar::new())),
            "DRIVER_RADAR" => Some(Box::new(DriverRadar::new())),
            "ETW_TI" => Some(Box::new(EtwTiScanner::new())),
            "UEFI" => Some(Box::new(UefiSensor::new())),
            "MEM_ANOMALY" => Some(Box::new(MemoryAnomalyRadar::new())),
            "NET_RADAR" => Some(Box::new(NetRadar::new())),
            "HVCI" => Some(Box::new(HvciRadar::new())),
            "PQC_RADAR" => Some(Box::new(PqcRadar::new())),
            _ => None,
        }
    }

    /// Executes a single named sensor asynchronously and returns a `Snapshot` for that module.
    pub async fn run_single_sensor(
        sensor_id: &str,
        progress_tx: Sender<ProgressUpdate>,
    ) -> Option<Snapshot> {
        let sensor = Self::sensor_by_id(sensor_id)?;
        let name = sensor.name().to_string();
        let _ = progress_tx
            .send(ProgressUpdate {
                percentage: 0.20,
                message: format!("Deploying sensor: {name}..."),
            })
            .await;

        let result = sensor.scan().await;
        let _ = progress_tx
            .send(ProgressUpdate {
                percentage: 1.0,
                message: format!("Module complete: {}", result.summary),
            })
            .await;

        Some(Snapshot::from_results(vec![result]))
    }
}

/// Fixed pillar order: Armor, Registry, Integrity, then Surface, Vitals, and Watchers.
pub(crate) fn order_sensor_results(results: &mut [crate::models::SensorResult]) {
    results.sort_by_key(|result| match result.category {
        crate::models::SensorCategory::Armor => 0,
        crate::models::SensorCategory::Registry => 1,
        crate::models::SensorCategory::Integrity => 2,
        crate::models::SensorCategory::Surface => 3,
        crate::models::SensorCategory::Vitals => 4,
        crate::models::SensorCategory::Watchers => 5,
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::sync::mpsc;

    #[tokio::test]
    async fn test_run_audit() {
        let (tx, mut rx) = mpsc::channel::<ProgressUpdate>(100);

        // Handle progress updates in a separate task
        let progress_handle = tokio::spawn(async move {
            let mut last_progress = 0.0;
            while let Some(p) = rx.recv().await {
                assert!(p.percentage >= last_progress);
                last_progress = p.percentage;
            }
            last_progress
        });

        let snapshot = CortexEngine::run_audit(tx).await;
        let final_progress = progress_handle.await.unwrap();

        assert!(final_progress >= 1.0);
        assert!(!snapshot.vitals_summary.is_empty());
        assert!(snapshot.confidence_score >= 0.0);
        assert!(snapshot.scrutiny_score >= 0.0);
    }

    #[test]
    fn armor_section_order_is_stable() {
        use crate::models::{SensorCategory, SensorResult, Snapshot};
        let armor = SensorResult {
            category: SensorCategory::Armor,
            summary: "Secure Boot: Active".to_string(),
            status_weight: 1.0,
            scored: true,
        };
        let registry = SensorResult {
            category: SensorCategory::Registry,
            summary: "RunAsPPL: Enabled".to_string(),
            status_weight: 1.0,
            scored: true,
        };
        let integrity = SensorResult {
            category: SensorCategory::Integrity,
            summary: "Driver Blocklist: Enabled".to_string(),
            status_weight: 1.0,
            scored: true,
        };
        let mut forward = vec![armor.clone(), registry.clone(), integrity.clone()];
        let mut reverse = vec![integrity, registry, armor];
        order_sensor_results(&mut forward);
        order_sensor_results(&mut reverse);
        let first = Snapshot::from_results(forward);
        let second = Snapshot::from_results(reverse);
        assert_eq!(first.armor_summary, second.armor_summary);
        let boot = first.armor_summary.find("Secure Boot").unwrap();
        let reg = first.armor_summary.find("[Registry Hardening]").unwrap();
        let block = first
            .armor_summary
            .find("[Platform & Driver Integrity]")
            .unwrap();
        assert!(boot < reg && reg < block);
    }

    #[tokio::test]
    async fn test_run_single_sensor_executes_module() {
        let (tx, mut rx) = mpsc::channel::<ProgressUpdate>(16);
        let snap = CortexEngine::run_single_sensor("VITALS", tx).await.unwrap();
        assert!(!snap.vitals_summary.is_empty());
        assert!(rx.recv().await.is_some());
        assert!(CortexEngine::sensor_by_id("NONEXISTENT").is_none());
    }
}
