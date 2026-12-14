//! Real-time NDJSON progress streaming on stderr for EdgeAgentsTools v1.1.4 & MQP v1.
//!
//! Strictly emits `"percent"` and `"message"` fields to match `docker.go:ParseProgressNDJSON`.
//! Timing (`elapsedMs`) is ONLY written to stderr, NEVER to deterministic stdout.

use serde_json::json;
use std::io::{self, Write};
use std::time::Instant;

pub struct ProgressReporter {
    started: Instant,
    enabled: bool,
}

impl ProgressReporter {
    pub fn new(enabled: bool) -> Self {
        Self {
            started: Instant::now(),
            enabled,
        }
    }

    pub fn emit(&self, stage: &str, percent: u8, message: &str) {
        if !self.enabled {
            return;
        }
        let elapsed_ms = self.started.elapsed().as_millis() as u64;
        let line = json!({
            "type": "progress",
            "stage": stage,
            "percent": percent.min(100),
            "elapsedMs": elapsed_ms,
            "message": message,
        });
        let stderr = io::stderr();
        let mut handle = stderr.lock();
        let _ = writeln!(handle, "{line}");
        let _ = handle.flush();
    }
}
