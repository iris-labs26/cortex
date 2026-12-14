//! The `sensors` module provides a unified abstraction for system security auditing.
//!
//! By defining a common `Sensor` trait, the framework can execute disparate
//! security checks (Registry, WMI, Process enumeration) through a single,
//! concurrent execution interface. This modularity is essential for the
//! a portable, zero-install design, enabling the engine to scale its audit capabilities
//! without increasing the complexity of the main orchestrator.

use crate::models::SensorResult;
use async_trait::async_trait;

pub mod armor;
pub mod countermeasures;
pub mod integrity;
pub mod kernel;
pub mod registry;
pub mod stigs;
pub mod surface;
pub mod vitals;
pub mod watchers;

/// The base trait for all Cortex security sensors.
///
/// Implementing this trait allows a module to be registered with the `CortexEngine`
/// and executed during the security audit lifecycle. Each sensor is responsible
/// for its own data collection and risk weighting.
#[async_trait]
pub trait Sensor {
    /// Returns the human-readable name of the sensor.
    /// This is primarily used for internal logging and engine debugging.
    #[allow(dead_code)]
    fn name(&self) -> &'static str;

    /// Returns a brief description of what the sensor audits.
    /// Used to provide context during the scanning phase.
    #[allow(dead_code)]
    fn description(&self) -> &'static str;

    /// Executes the audit logic and returns a standardized `SensorResult`.
    ///
    /// This method contains the core forensic logic for the sensor. It should
    /// handle its own error cases and return a `SensorResult` even if data
    /// collection is partially successful, ensuring the engine can always
    /// compile a snapshot.
    async fn scan(&self) -> SensorResult;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{SensorCategory, SensorResult};

    struct MockSensor;

    #[async_trait]
    impl Sensor for MockSensor {
        fn name(&self) -> &'static str {
            "Mock"
        }
        fn description(&self) -> &'static str {
            "Mock Desc"
        }
        async fn scan(&self) -> SensorResult {
            SensorResult::new(SensorCategory::Vitals, "Mock")
        }
    }

    #[tokio::test]
    async fn test_sensor_trait_metadata() {
        let sensor = MockSensor;
        assert_eq!(sensor.name(), "Mock");
        assert_eq!(sensor.description(), "Mock Desc");
        let res = sensor.scan().await;
        assert_eq!(res.summary, "Mock");
    }
}
