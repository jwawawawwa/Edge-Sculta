//! EdgeAgentsTools v1.1.4 zero-trust `cli-json` adapter for Sculta.
//!
//! Unified pure-Rust headless 3D modeling, CAD/STEP inspection, 3D print DFM,
//! CNC machinability DFM, and engineering reference engine.

pub mod actions;
pub mod budget;
pub mod part_cache;
pub mod progress;
pub mod request;
pub mod sandbox;
pub mod sha256;

pub const TOOL_ID: &str = "edgetools-sculta-rs";
pub const TOOL_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const SCHEMA_VERSION: &str = "1.0.0";

pub const STDOUT_BUDGET_BYTES: usize = 16_384;
pub const MAX_INPUT_BYTES: u64 = 32 * 1024 * 1024;
pub const MAX_TOTAL_ASSETS_BYTES: u64 = 64 * 1024 * 1024;
pub const MAX_OUTPUT_FILES: usize = 8;
pub const MAX_STATEMENTS: usize = 1_024;
pub const MIN_PNG_SIZE: usize = 128;
pub const MAX_PNG_SIZE: usize = 2_048;
pub const DEFAULT_PNG_SIZE: usize = 512;
