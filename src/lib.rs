//! Cortex situational-awareness library.
//!
//! The unified `cortex` binary (scanner, GUI/TUI, and `--decode`) and the
//! integration harness share this crate.

pub mod decoder;
pub mod engine;
pub mod exporter;
pub mod models;
pub mod sensors;
pub mod ui;
pub mod utils;
