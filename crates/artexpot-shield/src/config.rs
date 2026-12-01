//! Configuration schema, strict validation, and atomic LastKnownGoodConfig reload.
//!
//! Malformed, oversized, or semantically unsafe configurations are rejected
//! atomically while preserving the previous valid configuration with zero
//! hot-path panics (governed by `specs/ShieldPolicy.tla::LastKnownGoodConfig`).

use artexpot_proto::trace::TraceRecorder;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use thiserror::Error;

pub const MAX_CONFIG_BYTES: usize = 256 * 1024;
pub const MAX_PROBE_PATHS: usize = 512;
pub const MIN_RPM_BUDGET: u32 = 30;
pub const MAX_RPM_BUDGET: u32 = 600;
pub const MAX_BLOCK_TTL_SECS: u64 = 300;
pub const MAX_SESSIONS_CEILING: usize = 100_000;
pub const MAX_TARPIT_DELAY_MS: u64 = 2_000;

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("config exceeds maximum size of {MAX_CONFIG_BYTES} bytes (got {0})")]
    Oversized(usize),
    #[error("failed to read config: {0}")]
    Io(#[from] std::io::Error),
    #[error("invalid config json: {0}")]
    Json(#[from] serde_json::Error),
    #[error("invalid config: {0}")]
    Validation(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum ShieldMode {
    #[default]
    Observe,
    Enforce,
}

impl ShieldMode {
    pub fn as_str(self) -> &'static str {
        match self {
            ShieldMode::Observe => "observe",
            ShieldMode::Enforce => "enforce",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum ProbeMode {
    #[default]
    Exact,
    Path,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum SinkKind {
    Noop,
    #[default]
    Local,
    Webhook,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ShieldConfig {
    pub mode: ShieldMode,
    pub probe_mode: ProbeMode,
    pub probe_paths: Vec<String>,
    pub journey_prefix: String,
    pub sensor_path: String,
    pub sensor_map_path: String,
    pub beacon_path: String,
    pub verified_bot_header: Option<String>,
    pub verified_bot_value: String,
    pub rpm_budget: u32,
    pub max_sessions: usize,
    pub block_ttl_secs: u64,
    pub tarpit_delay_ms: u64,
    pub site_seed: String,
    pub static_corpus_dir: Option<PathBuf>,
    pub sink_kind: SinkKind,
    pub webhook_url: Option<String>,
    pub webhook_secret: Option<String>,
    pub webhook_timeout_ms: u64,
    pub webhook_max_writes_per_min: u32,
}

impl Default for ShieldConfig {
    fn default() -> Self {
        Self {
            mode: ShieldMode::Observe,
            probe_mode: ProbeMode::Exact,
            probe_paths: vec![
                "/.env".to_string(),
                "/.env.local".to_string(),
                "/.env.production".to_string(),
                "/.git/config".to_string(),
                "/.aws/credentials".to_string(),
                "/backup.sql".to_string(),
                "/wp-config.php".to_string(),
                "/phpinfo.php".to_string(),
            ],
            journey_prefix: "/__shield/j/".to_string(),
            sensor_path: "/__shield/watch.js".to_string(),
            sensor_map_path: "/__shield/watch.js.map".to_string(),
            beacon_path: "/__shield/beacon".to_string(),
            verified_bot_header: Some("x-shield-verified-bot".to_string()),
            verified_bot_value: "1".to_string(),
            rpm_budget: 120,
            max_sessions: 4096,
            block_ttl_secs: 60,
            tarpit_delay_ms: 0,
            site_seed: "artexpot-shield-default-seed".to_string(),
            static_corpus_dir: None,
            sink_kind: SinkKind::Local,
            webhook_url: None,
            webhook_secret: None,
            webhook_timeout_ms: 500,
            webhook_max_writes_per_min: 30,
        }
    }
}

impl ShieldConfig {
    /// Validate every safety invariant on a candidate configuration before
    /// installing it into the active runtime.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.probe_paths.is_empty() {
            return Err(ConfigError::Validation(
                "probe_paths must not be empty".into(),
            ));
        }
        if self.probe_paths.len() > MAX_PROBE_PATHS {
            return Err(ConfigError::Validation(format!(
                "probe_paths exceeds max {MAX_PROBE_PATHS}"
            )));
        }
        for p in &self.probe_paths {
            validate_route_path(p, "probe_paths")?;
            if p == "/" || p == "/.well-known" || p.starts_with("/.well-known/") {
                return Err(ConfigError::Validation(format!(
                    "probe_paths must not claim root or /.well-known: {p}"
                )));
            }
            if p == "/robots.txt" {
                return Err(ConfigError::Validation(
                    "probe_paths must not claim /robots.txt".into(),
                ));
            }
        }

        validate_route_path(&self.journey_prefix, "journey_prefix")?;
        if !self.journey_prefix.ends_with('/')
            || self.journey_prefix == "/"
            || self.journey_prefix.starts_with("/.well-known")
        {
            return Err(ConfigError::Validation(
                "journey_prefix must be a non-root prefix ending with '/' outside /.well-known"
                    .into(),
            ));
        }
        validate_route_path(&self.sensor_path, "sensor_path")?;
        validate_route_path(&self.sensor_map_path, "sensor_map_path")?;
        validate_route_path(&self.beacon_path, "beacon_path")?;

        if let Some(ref hdr) = self.verified_bot_header {
            let trimmed = hdr.trim();
            if trimmed.is_empty()
                || trimmed.eq_ignore_ascii_case("user-agent")
                || !trimmed
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            {
                return Err(ConfigError::Validation(
                    "verified_bot_header must be a safe ingress header name and never User-Agent"
                        .into(),
                ));
            }
        }

        if !(MIN_RPM_BUDGET..=MAX_RPM_BUDGET).contains(&self.rpm_budget) {
            return Err(ConfigError::Validation(format!(
                "rpm_budget must be within {MIN_RPM_BUDGET}..={MAX_RPM_BUDGET}, got {}",
                self.rpm_budget
            )));
        }
        if self.max_sessions == 0 || self.max_sessions > MAX_SESSIONS_CEILING {
            return Err(ConfigError::Validation(format!(
                "max_sessions must be within 1..={MAX_SESSIONS_CEILING}"
            )));
        }
        if self.block_ttl_secs == 0 || self.block_ttl_secs > MAX_BLOCK_TTL_SECS {
            return Err(ConfigError::Validation(format!(
                "block_ttl_secs must be within 1..={MAX_BLOCK_TTL_SECS}, got {}",
                self.block_ttl_secs
            )));
        }
        if self.tarpit_delay_ms > MAX_TARPIT_DELAY_MS {
            return Err(ConfigError::Validation(format!(
                "tarpit_delay_ms must be <= {MAX_TARPIT_DELAY_MS}"
            )));
        }
        if self.site_seed.trim().is_empty() {
            return Err(ConfigError::Validation("site_seed must not be empty".into()));
        }

        if self.sink_kind == SinkKind::Webhook {
            let url = self.webhook_url.as_deref().unwrap_or("");
            if !url.starts_with("http://") {
                return Err(ConfigError::Validation(
                    "webhook_url must start with http:// when sink_kind=webhook".into(),
                ));
            }
            if self
                .webhook_secret
                .as_deref()
                .map(|s| s.trim().is_empty())
                .unwrap_or(true)
            {
                return Err(ConfigError::Validation(
                    "webhook_secret must be non-empty when sink_kind=webhook".into(),
                ));
            }
            if !(100..=5_000).contains(&self.webhook_timeout_ms) {
                return Err(ConfigError::Validation(
                    "webhook_timeout_ms must be within 100..=5000".into(),
                ));
            }
            if !(1..=600).contains(&self.webhook_max_writes_per_min) {
                return Err(ConfigError::Validation(
                    "webhook_max_writes_per_min must be within 1..=600".into(),
                ));
            }
        }
        Ok(())
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ConfigError> {
        if bytes.len() > MAX_CONFIG_BYTES {
            return Err(ConfigError::Oversized(bytes.len()));
        }
        let cfg: Self = serde_json::from_slice(bytes)?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn from_file(path: &Path) -> Result<Self, ConfigError> {
        let meta = fs::metadata(path)?;
        if meta.len() as usize > MAX_CONFIG_BYTES {
            return Err(ConfigError::Oversized(meta.len() as usize));
        }
        let bytes = fs::read(path)?;
        Self::from_bytes(&bytes)
    }
}

fn validate_route_path(path: &str, field: &str) -> Result<(), ConfigError> {
    if !path.starts_with('/') {
        return Err(ConfigError::Validation(format!(
            "{field} entry must start with '/': {path}"
        )));
    }
    if path == "/internal" || path.starts_with("/internal/") {
        return Err(ConfigError::Validation(format!(
            "{field} entry must not shadow reserved /internal routes: {path}"
        )));
    }
    if path.contains("..")
        || path.contains('%')
        || path.contains('?')
        || path.contains('#')
        || path.contains('\\')
        || path.bytes().any(|b| b.is_ascii_control() || b == b' ')
    {
        return Err(ConfigError::Validation(format!(
            "{field} entry contains disallowed characters: {path}"
        )));
    }
    Ok(())
}

/// Atomic last-known-good configuration holder (`LastKnownGoodConfig`).
#[derive(Debug)]
pub struct ConfigManager {
    inner: RwLock<(ShieldConfig, u64)>,
    trace: Option<Arc<TraceRecorder>>,
}

impl ConfigManager {
    pub fn new(initial: ShieldConfig) -> Result<Self, ConfigError> {
        initial.validate()?;
        Ok(Self {
            inner: RwLock::new((initial, 1)),
            trace: None,
        })
    }

    pub fn with_trace(mut self, trace: Arc<TraceRecorder>) -> Self {
        self.trace = Some(trace);
        self
    }

    pub fn current(&self) -> (ShieldConfig, u64) {
        self.inner.read().expect("config lock poisoned").clone()
    }

    pub fn set_mode(&self, mode: ShieldMode) -> ShieldMode {
        let mut guard = self.inner.write().expect("config lock poisoned");
        let prev = guard.0.mode;
        guard.0.mode = mode;
        prev
    }

    /// Atomically validate and swap a new configuration. On any parse, size,
    /// or validation error, the previous valid config remains untouched.
    pub fn reload_from_bytes(&self, bytes: &[u8]) -> Result<u64, ConfigError> {
        match ShieldConfig::from_bytes(bytes) {
            Ok(valid) => {
                let mut guard = self.inner.write().expect("config lock poisoned");
                guard.0 = valid;
                guard.1 = guard.1.saturating_add(1);
                let cfg_gen = guard.1;
                if let Some(ref tr) = self.trace {
                    tr.record_action(
                        "ReloadValidConfig",
                        json!({
                            "configValid": true,
                            "configGen": cfg_gen,
                            "configPanicked": false,
                        }),
                    );
                }
                Ok(cfg_gen)
            }
            Err(err) => {
                let (_cfg, cfg_gen) = self.current();
                if let Some(ref tr) = self.trace {
                    tr.record_action(
                        "ReloadBadConfig",
                        json!({
                            "configValid": true,
                            "configGen": cfg_gen,
                            "configPanicked": false,
                        }),
                    );
                }
                Err(err)
            }
        }
    }

    pub fn reload_from_file(&self, path: &Path) -> Result<u64, ConfigError> {
        let meta = match fs::metadata(path) {
            Ok(m) => m,
            Err(e) => {
                let (_cfg, cfg_gen) = self.current();
                if let Some(ref tr) = self.trace {
                    tr.record_action(
                        "ReloadBadConfig",
                        json!({
                            "configValid": true,
                            "configGen": cfg_gen,
                            "configPanicked": false,
                        }),
                    );
                }
                return Err(ConfigError::Io(e));
            }
        };
        if meta.len() as usize > MAX_CONFIG_BYTES {
            let (_cfg, cfg_gen) = self.current();
            if let Some(ref tr) = self.trace {
                tr.record_action(
                    "ReloadBadConfig",
                    json!({
                        "configValid": true,
                        "configGen": cfg_gen,
                        "configPanicked": false,
                    }),
                );
            }
            return Err(ConfigError::Oversized(meta.len() as usize));
        }
        let bytes = fs::read(path)?;
        self.reload_from_bytes(&bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config_is_observe_and_valid() {
        let cfg = ShieldConfig::default();
        assert_eq!(cfg.mode, ShieldMode::Observe);
        assert!(cfg.validate().is_ok());
    }

    #[test]
    fn last_known_good_preserves_valid_config_on_bad_or_oversized_reload() {
        let mgr = ConfigManager::new(ShieldConfig::default()).unwrap();
        let (before, gen1) = mgr.current();
        assert_eq!(gen1, 1);

        // Malformed JSON rejected atomically
        assert!(mgr.reload_from_bytes(b"{broken json").is_err());
        // Oversized config rejected atomically
        let huge = vec![b' '; MAX_CONFIG_BYTES + 16];
        assert!(matches!(
            mgr.reload_from_bytes(&huge),
            Err(ConfigError::Oversized(_))
        ));
        // Unsafe User-Agent verified_bot_header rejected atomically
        let bad_ua = serde_json::to_vec(&ShieldConfig {
            verified_bot_header: Some("User-Agent".to_string()),
            ..ShieldConfig::default()
        })
        .unwrap();
        assert!(mgr.reload_from_bytes(&bad_ua).is_err());
        // Excessive TTL > 300s rejected atomically
        let bad_ttl = serde_json::to_vec(&ShieldConfig {
            block_ttl_secs: 301,
            ..ShieldConfig::default()
        })
        .unwrap();
        assert!(mgr.reload_from_bytes(&bad_ttl).is_err());

        let (after, gen_after) = mgr.current();
        assert_eq!(gen_after, 1);
        assert_eq!(after.mode, before.mode);
        assert_eq!(after.block_ttl_secs, before.block_ttl_secs);

        // Valid reload advances generation
        let good = serde_json::to_vec(&ShieldConfig {
            block_ttl_secs: 90,
            ..ShieldConfig::default()
        })
        .unwrap();
        let gen2 = mgr.reload_from_bytes(&good).unwrap();
        assert_eq!(gen2, 2);
        assert_eq!(mgr.current().0.block_ttl_secs, 90);
    }

    #[test]
    fn rejects_internal_route_shadowing() {
        for bad in ["/internal", "/internal/shield/check", "/internal/"] {
            let mut cfg = ShieldConfig::default();
            cfg.probe_paths.push(bad.to_string());
            assert!(cfg.validate().is_err(), "probe_paths accepted {bad}");

            let cfg = ShieldConfig {
                journey_prefix: format!("{}/", bad.trim_end_matches('/')),
                ..ShieldConfig::default()
            };
            assert!(cfg.validate().is_err(), "journey_prefix accepted {bad}");

            let cfg = ShieldConfig {
                sensor_path: bad.to_string(),
                ..ShieldConfig::default()
            };
            assert!(cfg.validate().is_err(), "sensor_path accepted {bad}");

            let cfg = ShieldConfig {
                sensor_map_path: bad.to_string(),
                ..ShieldConfig::default()
            };
            assert!(cfg.validate().is_err(), "sensor_map_path accepted {bad}");

            let cfg = ShieldConfig {
                beacon_path: bad.to_string(),
                ..ShieldConfig::default()
            };
            assert!(cfg.validate().is_err(), "beacon_path accepted {bad}");
        }
    }
}
