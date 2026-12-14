//! Cortex situational-awareness library.
//!
//! The `cortex` binary and the integration harness share this crate.
//! `cortex-decode` stays a separate binary and links the crypto helper by path.

pub mod engine;
pub mod exporter;
pub mod models;
pub mod sensors;
pub mod ui;
pub mod utils;
