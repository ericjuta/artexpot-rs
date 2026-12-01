//! Core `ShieldEngine` combining `ConfigManager`, `RouteClassifier`,
//! `DecoySessionStore`, `SensorAssets`, `DecoyMaze`, and `BlockCoordinator`.
//!
//! Enforces every invariant in `specs/ShieldPolicy.tla` and emits production
//! trace transitions directly when `policy_trace` is attached.

use crate::canary::CANARY_KEY_BYTES;
use crate::classifier::{RealRouteReason, RouteClassifier, RouteDecision};
use crate::config::{ConfigError, ConfigManager, ShieldConfig, ShieldMode};
use crate::maze::DecoyMaze;
use crate::sensor::SensorAssets;
use crate::sink::{BlockCoordinator, SinkError};
use crate::store::{BudgetDecision, DecoySessionStore, ShieldEvent, SourceTrapState, now_secs};
use artexpot_proto::trace::TraceRecorder;
use chrono::Utc;
use http::{HeaderMap, Method, StatusCode};
use rand::RngCore;
use serde_json::json;
use std::path::Path;
use std::sync::Arc;

#[derive(Debug, Clone)]
pub struct ShieldReply {
    pub status: StatusCode,
    pub content_type: &'static str,
    pub body: String,
    pub request_id: String,
    pub decision: &'static str,
    pub retry_after_secs: Option<u64>,
    pub noindex: bool,
    pub pass_real: bool,
}

#[derive(Debug)]
pub struct ShieldEngine {
    config: Arc<ConfigManager>,
    store: Arc<DecoySessionStore>,
    blocks: Arc<BlockCoordinator>,
    canary_key: [u8; CANARY_KEY_BYTES],
    policy_trace: Option<Arc<TraceRecorder>>,
}

impl ShieldEngine {
    pub fn new(
        config: Arc<ConfigManager>,
        store: Arc<DecoySessionStore>,
        blocks: Arc<BlockCoordinator>,
        canary_key: [u8; CANARY_KEY_BYTES],
    ) -> Self {
        Self {
            config,
            store,
            blocks,
            canary_key,
            policy_trace: None,
        }
    }

    pub fn with_policy_trace(mut self, trace: Arc<TraceRecorder>) -> Self {
        self.policy_trace = Some(trace);
        self
    }

    pub fn config_manager(&self) -> &Arc<ConfigManager> {
        &self.config
    }

    pub fn store(&self) -> &Arc<DecoySessionStore> {
        &self.store
    }

    pub fn blocks(&self) -> &Arc<BlockCoordinator> {
        &self.blocks
    }

    pub fn canary_key(&self) -> &[u8; CANARY_KEY_BYTES] {
        &self.canary_key
    }

    /// Synchronize mode/pause from disk (`policy.json`) so CLI changes take
    /// effect immediately on live daemons.
    pub fn sync_from_disk(&self) {
        if let Ok(pol) = self.store.sync_policy_from_disk() {
            self.config.set_mode(pol.mode);
            self.blocks.set_paused_from_disk(pol.paused);
            if pol.paused {
                let _ = self.blocks.local().clear_all_local();
            } else {
                let _ = self.blocks.local().sync_from_disk(now_secs());
            }
        }
    }

    pub fn set_mode(&self, mode: ShieldMode) -> Result<(), crate::store::StoreError> {
        self.store.set_mode(mode)?;
        let prev = self.config.set_mode(mode);
        if prev != mode
            && let Some(ref tr) = self.policy_trace
        {
            tr.record_action(
                "SetMode",
                json!({
                    "mode": mode.as_str(),
                    "lastOutcome": "none",
                }),
            );
        }
        Ok(())
    }

    pub fn reload_config_bytes(&self, bytes: &[u8]) -> Result<u64, ConfigError> {
        self.config.reload_from_bytes(bytes)
    }

    pub fn reload_config_file(&self, path: &Path) -> Result<u64, ConfigError> {
        self.config.reload_from_file(path)
    }

    pub async fn unblock_source(&self, source: &str) -> Result<bool, SinkError> {
        let had_block = self.blocks.unblock_source(source).await?;
        let had_session = self.store.clear_session(source);
        if (had_block || had_session)
            && let Some(ref tr) = self.policy_trace
        {
            tr.record_action(
                "UnblockSource",
                json!({
                    "sourceState": "clean",
                    "decoyServed": false,
                    "leadFollowed": false,
                    "lastOutcome": "none",
                }),
            );
        }
        Ok(had_block || had_session)
    }

    /// Record a cross-protocol S3 canary key hit for a source. Only escalates
    /// to a bounded block in Enforce mode if the source was already trapped
    /// (`TrapRequiresDecoyLead`).
    pub async fn record_s3_canary_hit(&self, source: &str) -> Result<bool, SinkError> {
        let (cfg, _) = self.config.current();
        if cfg.mode != ShieldMode::Enforce || self.blocks.is_paused() {
            return Ok(false);
        }
        let Some(sess) = self.store.get_session(source) else {
            return Ok(false);
        };
        if !sess.decoy_served {
            return Ok(false);
        }
        self.store.mark_blocked(source);
        self.blocks.block_source(source, cfg.block_ttl_secs).await?;
        if let Some(ref tr) = self.policy_trace {
            tr.record_action(
                "FollowDecoyLead",
                json!({
                    "sourceState": "blocked",
                    "leadFollowed": true,
                    "lastOutcome": "blocked_403",
                }),
            );
        }
        let _ = self.store.append_event(&ShieldEvent {
            ts: Utc::now().to_rfc3339(),
            request_id: next_request_id(),
            source: source.to_string(),
            method: "S3".to_string(),
            path: "/s3-canary".to_string(),
            route: "s3_canary_lead".to_string(),
            action: "blocked_403".to_string(),
            mode: cfg.mode,
            status: 403,
            detail: Some("cross-protocol s3 canary key reuse".to_string()),
        });
        Ok(true)
    }

    /// Process an inbound HTTP request through classification, observe/enforce
    /// policy, per-source RPM budgets, two-step trap-to-block, and telemetry.
    pub async fn handle_request(
        &self,
        method: &Method,
        raw_path: &str,
        headers: &HeaderMap,
        source: &str,
        body: &[u8],
    ) -> ShieldReply {
        let (cfg, _) = self.config.current();
        let req_id = next_request_id();
        let decision = RouteClassifier::classify(&cfg, method, raw_path, headers);

        match decision {
            RouteDecision::PassReal(reason) => {
                if let Some(ref tr) = self.policy_trace {
                    tr.record_action(
                        "RequestRealRoute",
                        json!({
                            "lastOutcome": "pass_real",
                            "realRouteDiverted": false,
                        }),
                    );
                }
                let detail = match reason {
                    RealRouteReason::VerifiedBot => "verified_bot",
                    RealRouteReason::WellKnown => "well_known",
                    RealRouteReason::WriteOrNonRead => "write_or_non_read",
                    RealRouteReason::InvalidOrTraversalPath => "invalid_or_traversal",
                    RealRouteReason::PublicRoute => "public_route",
                };
                ShieldReply {
                    status: StatusCode::OK,
                    content_type: "application/json; charset=utf-8",
                    body: format!("{{\"decision\":\"pass-real\",\"reason\":\"{detail}\"}}\n"),
                    request_id: req_id,
                    decision: "pass-real",
                    retry_after_secs: None,
                    noindex: false,
                    pass_real: true,
                }
            }

            RouteDecision::WatchSensor => {
                let assets = SensorAssets::build(&cfg);
                ShieldReply {
                    status: StatusCode::OK,
                    content_type: "application/javascript; charset=utf-8",
                    body: assets.js_body,
                    request_id: req_id,
                    decision: "watch-sensor",
                    retry_after_secs: None,
                    noindex: true,
                    pass_real: false,
                }
            }

            RouteDecision::WatchBeacon => {
                // Passive telemetry beacon: never blocks on bare navigator.webdriver alone.
                let nonce = headers
                    .get("x-shield-nonce")
                    .and_then(|v| v.to_str().ok())
                    .map(|s| s.to_string());
                let nonce_ok = match nonce {
                    Some(ref n) => self.store.check_and_record_nonce(n).unwrap_or(false),
                    None => true,
                };
                let _ = self.store.append_event(&ShieldEvent {
                    ts: Utc::now().to_rfc3339(),
                    request_id: req_id.clone(),
                    source: source.to_string(),
                    method: method.as_str().to_string(),
                    path: raw_path.to_string(),
                    route: "watch_beacon".to_string(),
                    action: if nonce_ok {
                        "beacon_recorded".to_string()
                    } else {
                        "beacon_replay_ignored".to_string()
                    },
                    mode: cfg.mode,
                    status: 204,
                    detail: Some(format!("bytes={}", body.len())),
                });
                ShieldReply {
                    status: StatusCode::NO_CONTENT,
                    content_type: "text/plain; charset=utf-8",
                    body: String::new(),
                    request_id: req_id,
                    decision: "watch-beacon",
                    retry_after_secs: None,
                    noindex: true,
                    pass_real: false,
                }
            }

            RouteDecision::HoneySourceMap => {
                self.handle_lead_or_map(&cfg, method, raw_path, source, &req_id, true)
                    .await
            }

            RouteDecision::JourneyLead { subpath } => {
                self.handle_lead_or_map(&cfg, method, &subpath, source, &req_id, false)
                    .await
            }

            RouteDecision::DecoyProbe { canonical_path } => {
                self.handle_decoy_probe(&cfg, method, &canonical_path, source, &req_id)
                    .await
            }
        }
    }

    async fn handle_decoy_probe(
        &self,
        cfg: &ShieldConfig,
        method: &Method,
        canonical_path: &str,
        source: &str,
        req_id: &str,
    ) -> ShieldReply {
        // Observe mode (mandatory default): plain 404 + noindex, zero trapping/throttling/blocking!
        if cfg.mode == ShieldMode::Observe || self.blocks.is_paused() {
            if let Some(ref tr) = self.policy_trace {
                tr.record_action(
                    "ProbeDecoyPath",
                    json!({
                        "lastOutcome": "observe_404",
                        "observeActed": false,
                    }),
                );
            }
            let _ = self.store.append_event(&ShieldEvent {
                ts: Utc::now().to_rfc3339(),
                request_id: req_id.to_string(),
                source: source.to_string(),
                method: method.as_str().to_string(),
                path: canonical_path.to_string(),
                route: "decoy_probe".to_string(),
                action: "observe_404".to_string(),
                mode: cfg.mode,
                status: 404,
                detail: None,
            });
            return ShieldReply {
                status: StatusCode::NOT_FOUND,
                content_type: "text/plain; charset=utf-8",
                body: "Not Found\n".to_string(),
                request_id: req_id.to_string(),
                decision: "observe-404",
                retry_after_secs: None,
                noindex: true,
                pass_real: false,
            };
        }

        // Enforce mode: check active bounded block first
        if self.blocks.check_source_fail_open(source) {
            if let Some(ref tr) = self.policy_trace {
                tr.record_action(
                    "ProbeDecoyPath",
                    json!({
                        "sourceState": "blocked",
                        "lastOutcome": "blocked_403",
                    }),
                );
            }
            return self
                .blocked_reply(cfg, method, canonical_path, source, req_id, "active_block")
                .await;
        }

        // Enforce per-source RPM budget
        if let BudgetDecision::Throttled { retry_after_secs } =
            self.store.consume_budget(source, now_secs())
        {
            let _ = self.store.append_event(&ShieldEvent {
                ts: Utc::now().to_rfc3339(),
                request_id: req_id.to_string(),
                source: source.to_string(),
                method: method.as_str().to_string(),
                path: canonical_path.to_string(),
                route: "decoy_probe".to_string(),
                action: "throttled_429".to_string(),
                mode: cfg.mode,
                status: 429,
                detail: Some(format!("retry_after={retry_after_secs}")),
            });
            return ShieldReply {
                status: StatusCode::TOO_MANY_REQUESTS,
                content_type: "text/plain; charset=utf-8",
                body: "Too Many Requests\n".to_string(),
                request_id: req_id.to_string(),
                decision: "throttled-429",
                retry_after_secs: Some(retry_after_secs),
                noindex: true,
                pass_real: false,
            };
        }

        // Step 1 of two-step TrapRequiresDecoyLead: NEVER block on first probe;
        // serve deterministic 200 OK synthetic decoy and transition source -> Trapped.
        let sess = self.store.admit_trapped_session(source);
        let decoy = DecoyMaze::render_probe(cfg, &self.canary_key, source, canonical_path);

        if let Some(ref tr) = self.policy_trace {
            tr.record_action(
                "ProbeDecoyPath",
                json!({
                    "sourceState": sess.state.as_str(),
                    "decoyServed": true,
                    "lastOutcome": "decoy_200",
                    "originSecretLeaked": false,
                }),
            );
        }

        let _ = self.store.append_event(&ShieldEvent {
            ts: Utc::now().to_rfc3339(),
            request_id: req_id.to_string(),
            source: source.to_string(),
            method: method.as_str().to_string(),
            path: canonical_path.to_string(),
            route: "decoy_probe".to_string(),
            action: "decoy_200".to_string(),
            mode: cfg.mode,
            status: 200,
            detail: Some(format!(
                "lead={} s3_canary={}",
                decoy.journey_lead,
                decoy.minted_s3_key.is_some()
            )),
        });

        ShieldReply {
            status: StatusCode::OK,
            content_type: decoy.content_type,
            body: decoy.body,
            request_id: req_id.to_string(),
            decision: "decoy-200",
            retry_after_secs: None,
            noindex: true,
            pass_real: false,
        }
    }

    async fn handle_lead_or_map(
        &self,
        cfg: &ShieldConfig,
        method: &Method,
        path_or_subpath: &str,
        source: &str,
        req_id: &str,
        is_honey_map: bool,
    ) -> ShieldReply {
        let route_label = if is_honey_map {
            "honey_source_map"
        } else {
            "journey_lead"
        };

        // Observe mode: plain 404 + noindex, zero trapping/blocking
        if cfg.mode == ShieldMode::Observe || self.blocks.is_paused() {
            if let Some(ref tr) = self.policy_trace {
                tr.record_action(
                    "FollowDecoyLead",
                    json!({
                        "lastOutcome": "observe_404",
                        "observeActed": false,
                    }),
                );
            }
            let _ = self.store.append_event(&ShieldEvent {
                ts: Utc::now().to_rfc3339(),
                request_id: req_id.to_string(),
                source: source.to_string(),
                method: method.as_str().to_string(),
                path: path_or_subpath.to_string(),
                route: route_label.to_string(),
                action: "observe_404".to_string(),
                mode: cfg.mode,
                status: 404,
                detail: None,
            });
            return ShieldReply {
                status: StatusCode::NOT_FOUND,
                content_type: "text/plain; charset=utf-8",
                body: "Not Found\n".to_string(),
                request_id: req_id.to_string(),
                decision: "observe-404",
                retry_after_secs: None,
                noindex: true,
                pass_real: false,
            };
        }

        // Enforce per-source RPM budget
        if let BudgetDecision::Throttled { retry_after_secs } =
            self.store.consume_budget(source, now_secs())
        {
            return ShieldReply {
                status: StatusCode::TOO_MANY_REQUESTS,
                content_type: "text/plain; charset=utf-8",
                body: "Too Many Requests\n".to_string(),
                request_id: req_id.to_string(),
                decision: "throttled-429",
                retry_after_secs: Some(retry_after_secs),
                noindex: true,
                pass_real: false,
            };
        }

        // Two-step TrapRequiresDecoyLead:
        // - If the source is ALREADY trapped (`decoy_served == true`), following
        //   either the honey source map OR a journeyPrefix lead escalates to a
        //   bounded short-TTL block (<= 300s).
        // - If the source is NOT yet trapped (e.g. first fetch of watch.js.map
        //   or direct hit on journeyPrefix), serve the synthetic map/journey and
        //   transition source -> Trapped (NEVER block on first touch!).
        let already_trapped = self
            .store
            .get_session(source)
            .is_some_and(|s| s.decoy_served && s.state != SourceTrapState::Clean);

        if already_trapped {
            self.store.mark_blocked(source);
            let _ = self.blocks.block_source(source, cfg.block_ttl_secs).await;
            if let Some(ref tr) = self.policy_trace {
                tr.record_action(
                    "FollowDecoyLead",
                    json!({
                        "sourceState": "blocked",
                        "leadFollowed": true,
                        "lastOutcome": "blocked_403",
                    }),
                );
            }
            return self
                .blocked_reply(cfg, method, path_or_subpath, source, req_id, route_label)
                .await;
        }

        // First touch on honey .js.map or journey path: trap first, serve synthetic decoy lead
        let sess = self.store.admit_trapped_session(source);
        let (content_type, body) = if is_honey_map {
            let assets = SensorAssets::build(cfg);
            ("application/json; charset=utf-8", assets.map_body)
        } else {
            let decoy = DecoyMaze::render_journey(cfg, source, path_or_subpath);
            (decoy.content_type, decoy.body)
        };

        if let Some(ref tr) = self.policy_trace {
            tr.record_action(
                "ProbeDecoyPath",
                json!({
                    "sourceState": sess.state.as_str(),
                    "decoyServed": true,
                    "lastOutcome": "decoy_200",
                    "originSecretLeaked": false,
                }),
            );
        }

        let _ = self.store.append_event(&ShieldEvent {
            ts: Utc::now().to_rfc3339(),
            request_id: req_id.to_string(),
            source: source.to_string(),
            method: method.as_str().to_string(),
            path: path_or_subpath.to_string(),
            route: route_label.to_string(),
            action: "decoy_200".to_string(),
            mode: cfg.mode,
            status: 200,
            detail: Some("initial trap lead served".to_string()),
        });

        ShieldReply {
            status: StatusCode::OK,
            content_type,
            body,
            request_id: req_id.to_string(),
            decision: "decoy-200",
            retry_after_secs: None,
            noindex: true,
            pass_real: false,
        }
    }

    async fn blocked_reply(
        &self,
        cfg: &ShieldConfig,
        method: &Method,
        path: &str,
        source: &str,
        req_id: &str,
        reason: &str,
    ) -> ShieldReply {
        let delay = self.blocks.local().tarpit_delay_ms();
        if delay > 0 {
            tokio::time::sleep(std::time::Duration::from_millis(delay)).await;
        }
        let _ = self.store.append_event(&ShieldEvent {
            ts: Utc::now().to_rfc3339(),
            request_id: req_id.to_string(),
            source: source.to_string(),
            method: method.as_str().to_string(),
            path: path.to_string(),
            route: reason.to_string(),
            action: "blocked_403".to_string(),
            mode: cfg.mode,
            status: 403,
            detail: Some(format!("ttl_secs={}", cfg.block_ttl_secs)),
        });
        ShieldReply {
            status: StatusCode::FORBIDDEN,
            content_type: "text/plain; charset=utf-8",
            body: format!("Forbidden (request_id={req_id})\n"),
            request_id: req_id.to_string(),
            decision: "blocked-403",
            retry_after_secs: None,
            noindex: true,
            pass_real: false,
        }
    }
}

pub fn next_request_id() -> String {
    let mut b = [0u8; 8];
    rand::thread_rng().fill_bytes(&mut b);
    format!("shd-{}", hex::encode(b))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::canary::generate_canary_key;
    use crate::sink::LocalBlockSink;
    use tempfile::tempdir;

    #[tokio::test]
    async fn observe_never_acts_and_enforce_requires_two_step_decoy_lead() {
        let dir = tempdir().unwrap();
        let cfg = ShieldConfig::default();
        let cm = Arc::new(ConfigManager::new(cfg.clone()).unwrap());
        let store =
            Arc::new(DecoySessionStore::load(dir.path(), cfg.max_sessions, cfg.rpm_budget).unwrap());
        let local = Arc::new(LocalBlockSink::load(dir.path(), 0).unwrap());
        let coord = Arc::new(BlockCoordinator::new(dir.path(), local, None, 30));
        let engine = ShieldEngine::new(cm, store, coord, generate_canary_key());
        let hdrs = HeaderMap::new();

        // 1. Observe mode: /.env returns plain 404 + noindex, zero trapping
        let r1 = engine
            .handle_request(&Method::GET, "/.env", &hdrs, "203.0.113.9", b"")
            .await;
        assert_eq!(r1.status, StatusCode::NOT_FOUND);
        assert!(r1.noindex);
        assert!(engine.store().get_session("203.0.113.9").is_none());

        // 2. Switch to Enforce: first probe serves 200 synthetic decoy (NOT blocked!)
        engine.set_mode(ShieldMode::Enforce).unwrap();
        let r2 = engine
            .handle_request(&Method::GET, "/.env", &hdrs, "203.0.113.9", b"")
            .await;
        assert_eq!(r2.status, StatusCode::OK);
        assert!(r2.request_id.starts_with("shd-"));
        assert!(r2.body.contains("AWS_ACCESS_KEY_ID="));
        assert!(r2.body.contains("/__shield/j/"));
        assert!(!engine.blocks().check_source_fail_open("203.0.113.9"));

        // 3. Follow the embedded journeyPrefix lead -> transitions to bounded 403 block
        let lead_line = r2
            .body
            .lines()
            .find(|l| l.starts_with("INTERNAL_SNAPSHOT_URL="))
            .unwrap();
        let lead_path = lead_line.trim_start_matches("INTERNAL_SNAPSHOT_URL=");
        let r3 = engine
            .handle_request(&Method::GET, lead_path, &hdrs, "203.0.113.9", b"")
            .await;
        assert_eq!(r3.status, StatusCode::FORBIDDEN);
        assert!(r3.noindex);
        assert!(r3.request_id.starts_with("shd-"));
        assert!(engine.blocks().check_source_fail_open("203.0.113.9"));

        // 4. Operator unblock clears block and session
        assert!(engine.unblock_source("203.0.113.9").await.unwrap());
        assert!(!engine.blocks().check_source_fail_open("203.0.113.9"));
    }
}
