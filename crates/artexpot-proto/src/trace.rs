//! Structured JSONL trace recorder compatible with `everystate conform`.
//!
//! When enabled, each state transition emits a single JSON line:
//! `{"ts": <epoch_ms>, "action": "<SpecAction>", "state": { ... }}`
//! so integration tests can verify live Rust executions against the TLA+ specs.

use serde_json::{Value, json};
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug)]
pub struct TraceRecorder {
    file: Mutex<File>,
}

impl TraceRecorder {
    pub fn create(path: &Path) -> std::io::Result<Self> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(path)?;
        Ok(Self {
            file: Mutex::new(file),
        })
    }

    /// Record an initial state observation (action omitted).
    pub fn record_init(&self, state: Value) {
        self.write_entry(json!({
            "ts": epoch_ms(),
            "state": state,
        }));
    }

    /// Record a named action transition with post-step state variables.
    pub fn record_action(&self, action: &str, state: Value) {
        self.write_entry(json!({
            "ts": epoch_ms(),
            "action": action,
            "state": state,
        }));
    }

    fn write_entry(&self, entry: Value) {
        if let Ok(mut guard) = self.file.lock()
            && let Ok(line) = serde_json::to_string(&entry)
        {
            let _ = writeln!(guard, "{line}");
            let _ = guard.flush();
        }
    }
}

fn epoch_ms() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0)
}
