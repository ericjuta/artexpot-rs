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
use artexpot_proto::state::format_utc_rfc3339_now;
use artexpot_proto::trace::TraceRecorder;
use http::{HeaderMap, Method, StatusCode};
use rand::RngCore;
use serde_json::json;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime};
use subtle::ConstantTimeEq;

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

#[derive(Debug, Default)]
pub struct ShieldMetrics {
    pub req_pass_real: AtomicU64,
    pub req_watch_sensor: AtomicU64,
    pub req_watch_beacon: AtomicU64,
    pub req_observe_404: AtomicU64,
    pub req_decoy_200: AtomicU64,
    pub req_throttled_429: AtomicU64,
    pub req_blocked_403: AtomicU64,
    pub req_ext_authz_allow: AtomicU64,
    pub req_ext_authz_block: AtomicU64,
    pub config_reloads_ok: AtomicU64,
    pub config_reloads_rejected: AtomicU64,
    pub s3_canary_escalations: AtomicU64,
    pub edge_auth_rejected: AtomicU64,
}

impl ShieldMetrics {
    pub fn record_decision(&self, decision: &str) {
        match decision {
            "pass-real" => {
                self.req_pass_real.fetch_add(1, Ordering::Relaxed);
            }
            "watch-sensor" => {
                self.req_watch_sensor.fetch_add(1, Ordering::Relaxed);
            }
            "watch-beacon" => {
                self.req_watch_beacon.fetch_add(1, Ordering::Relaxed);
            }
            "observe-404" => {
                self.req_observe_404.fetch_add(1, Ordering::Relaxed);
            }
            "decoy-200" => {
                self.req_decoy_200.fetch_add(1, Ordering::Relaxed);
            }
            "throttled-429" => {
                self.req_throttled_429.fetch_add(1, Ordering::Relaxed);
            }
            "blocked-403" => {
                self.req_blocked_403.fetch_add(1, Ordering::Relaxed);
            }
            "allow" => {
                self.req_ext_authz_allow.fetch_add(1, Ordering::Relaxed);
            }
            "block" => {
                self.req_ext_authz_block.fetch_add(1, Ordering::Relaxed);
            }
            _ => {}
        }
    }

    pub fn render_prometheus(
        &self,
        active_sessions: usize,
        active_blocks: usize,
        waf_healthy: bool,
    ) -> String {
        let mut out = String::with_capacity(1024);
        out.push_str("# HELP artexpot_shield_requests_total Total shield HTTP requests by decision.\n");
        out.push_str("# TYPE artexpot_shield_requests_total counter\n");
        for (label, counter) in [
            ("pass-real", &self.req_pass_real),
            ("watch-sensor", &self.req_watch_sensor),
            ("watch-beacon", &self.req_watch_beacon),
            ("observe-404", &self.req_observe_404),
            ("decoy-200", &self.req_decoy_200),
            ("throttled-429", &self.req_throttled_429),
            ("blocked-403", &self.req_blocked_403),
            ("allow", &self.req_ext_authz_allow),
            ("block", &self.req_ext_authz_block),
        ] {
            out.push_str(&format!(
                "artexpot_shield_requests_total{{decision=\"{label}\"}} {}\n",
                counter.load(Ordering::Relaxed)
            ));
        }

        out.push_str("# HELP artexpot_shield_active_sessions Current active decoy session count.\n");
        out.push_str("# TYPE artexpot_shield_active_sessions gauge\n");
        out.push_str(&format!("artexpot_shield_active_sessions {active_sessions}\n"));

        out.push_str("# HELP artexpot_shield_active_blocks Current active bounded block count.\n");
        out.push_str("# TYPE artexpot_shield_active_blocks gauge\n");
        out.push_str(&format!("artexpot_shield_active_blocks {active_blocks}\n"));

        out.push_str("# HELP artexpot_shield_config_reloads_total Total shield.json reload attempts by result.\n");
        out.push_str("# TYPE artexpot_shield_config_reloads_total counter\n");
        out.push_str(&format!(
            "artexpot_shield_config_reloads_total{{result=\"ok\"}} {}\n",
            self.config_reloads_ok.load(Ordering::Relaxed)
        ));
        out.push_str(&format!(
            "artexpot_shield_config_reloads_total{{result=\"rejected\"}} {}\n",
            self.config_reloads_rejected.load(Ordering::Relaxed)
        ));

        out.push_str("# HELP artexpot_shield_s3_canary_escalations_total Cross-protocol S3 canary escalations.\n");
        out.push_str("# TYPE artexpot_shield_s3_canary_escalations_total counter\n");
        out.push_str(&format!(
            "artexpot_shield_s3_canary_escalations_total {}\n",
            self.s3_canary_escalations.load(Ordering::Relaxed)
        ));

        out.push_str("# HELP artexpot_shield_waf_healthy Whether remote WAF sink is healthy (1=healthy, 0=degraded).\n");
        out.push_str("# TYPE artexpot_shield_waf_healthy gauge\n");
        out.push_str(&format!(
            "artexpot_shield_waf_healthy {}\n",
            if waf_healthy { 1 } else { 0 }
        ));

        out.push_str("# HELP artexpot_shield_edge_auth_rejected_total Requests rejected by edge HMAC authentication.\n");
        out.push_str("# TYPE artexpot_shield_edge_auth_rejected_total counter\n");
        out.push_str(&format!(
            "artexpot_shield_edge_auth_rejected_total {}\n",
            self.edge_auth_rejected.load(Ordering::Relaxed)
        ));

        out
    }
}

pub struct ShieldEngine {
    config: Arc<ConfigManager>,
    store: Arc<DecoySessionStore>,
    blocks: Arc<BlockCoordinator>,
    canary_key: [u8; CANARY_KEY_BYTES],
    internal_token: Option<String>,
    metrics: Arc<ShieldMetrics>,
    policy_trace: Option<Arc<TraceRecorder>>,
}

impl fmt::Debug for ShieldEngine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ShieldEngine")
            .field("config", &self.config)
            .field("store", &self.store)
            .field("blocks", &self.blocks)
            .field("canary_key", &"[REDACTED]")
            .field(
                "internal_token",
                &self.internal_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("metrics", &self.metrics)
            .finish()
    }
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
            internal_token: None,
            metrics: Arc::new(ShieldMetrics::default()),
            policy_trace: None,
        }
    }

    pub fn with_internal_token(mut self, token: Option<String>) -> Self {
        self.internal_token = token.filter(|t| !t.trim().is_empty());
        self
    }

    pub fn with_policy_trace(mut self, trace: Arc<TraceRecorder>) -> Self {
        self.policy_trace = Some(trace);
        self
    }

    pub fn metrics(&self) -> &Arc<ShieldMetrics> {
        &self.metrics
    }

    pub fn has_internal_token(&self) -> bool {
        self.internal_token.is_some()
    }

    /// Constant-time verification of an internal bearer token (`Authorization: Bearer <tok>`).
    pub fn verify_internal_token(&self, bearer_token: Option<&str>) -> bool {
        let Some(expected) = self.internal_token.as_deref() else {
            return false;
        };
        let Some(given) = bearer_token else {
            return false;
        };
        if given.len() != expected.len() {
            return false;
        }
        bool::from(given.as_bytes().ct_eq(expected.as_bytes()))
    }

    pub fn render_prometheus_metrics(&self) -> String {
        let active_sessions = self.store.session_count();
        let active_blocks = self.blocks.local().active_blocks(now_secs()).len();
        let waf_healthy = self.blocks.waf_healthy();
        self.metrics
            .render_prometheus(active_sessions, active_blocks, waf_healthy)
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
        match self.config.reload_from_bytes(bytes) {
            Ok(cfg_gen) => {
                self.metrics
                    .config_reloads_ok
                    .fetch_add(1, Ordering::Relaxed);
                Ok(cfg_gen)
            }
            Err(e) => {
                self.metrics
                    .config_reloads_rejected
                    .fetch_add(1, Ordering::Relaxed);
                Err(e)
            }
        }
    }

    /// Hot-reload `shield.json` from disk while preserving persisted `policy.json`
    /// `mode` and `paused` state and re-applying environment overrides.
    pub fn reload_config_file(&self, path: &Path) -> Result<u64, ConfigError> {
        let persisted_pol = self
            .store
            .sync_policy_from_disk()
            .unwrap_or_else(|_| self.store.policy_state());
        let res = self.config.reload_from_file_with(path, |cfg| {
            cfg.apply_env_overrides()?;
            cfg.mode = persisted_pol.mode;
            Ok(())
        });
        match res {
            Ok(cfg_gen) => {
                self.blocks.set_paused_from_disk(persisted_pol.paused);
                self.metrics
                    .config_reloads_ok
                    .fetch_add(1, Ordering::Relaxed);
                Ok(cfg_gen)
            }
            Err(e) => {
                self.metrics
                    .config_reloads_rejected
                    .fetch_add(1, Ordering::Relaxed);
                Err(e)
            }
        }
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
        self.metrics
            .s3_canary_escalations
            .fetch_add(1, Ordering::Relaxed);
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
            ts: format_utc_rfc3339_now(),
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
        let reply = self
            .handle_request_inner(method, raw_path, headers, source, body)
            .await;
        self.metrics.record_decision(reply.decision);
        reply
    }

    async fn handle_request_inner(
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
                    ts: format_utc_rfc3339_now(),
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
                ts: format_utc_rfc3339_now(),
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
                ts: format_utc_rfc3339_now(),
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
            ts: format_utc_rfc3339_now(),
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
                ts: format_utc_rfc3339_now(),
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
            ts: format_utc_rfc3339_now(),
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
            ts: format_utc_rfc3339_now(),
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

fn file_stamp(path: &Path) -> Option<(SystemTime, u64)> {
    let meta = std::fs::metadata(path).ok()?;
    let mtime = meta.modified().ok()?;
    Some((mtime, meta.len()))
}

/// Spawn a background mtime/size watcher that hot-reloads `shield.json` on change,
/// preserving persisted `policy.json` mode/paused state and `LastKnownGoodConfig`.
pub fn spawn_config_watcher(
    engine: Arc<ShieldEngine>,
    config_path: PathBuf,
    poll_interval: Duration,
) -> tokio::task::JoinHandle<()> {
    let mut last_stamp = file_stamp(&config_path);
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(poll_interval);
        interval.tick().await;
        loop {
            interval.tick().await;
            let current = file_stamp(&config_path);
            if let Some(stamp) = current
                && Some(stamp) != last_stamp
            {
                last_stamp = Some(stamp);
                match engine.reload_config_file(&config_path) {
                    Ok(cfg_gen) => {
                        eprintln!(
                            "artexpot-shield hot-reloaded {} (config_gen={cfg_gen})",
                            config_path.display()
                        );
                    }
                    Err(err) => {
                        eprintln!(
                            "artexpot-shield rejected config reload {}: {err}",
                            config_path.display()
                        );
                    }
                }
            }
        }
    })
}

/// Spawn a Unix `SIGHUP` handler that immediately triggers `engine.reload_config_file`.
#[cfg(unix)]
pub fn spawn_sighup_reloader(
    engine: Arc<ShieldEngine>,
    config_path: PathBuf,
) -> Option<tokio::task::JoinHandle<()>> {
    use tokio::signal::unix::{SignalKind, signal};
    let mut sig = signal(SignalKind::hangup()).ok()?;
    Some(tokio::spawn(async move {
        while sig.recv().await.is_some() {
            match engine.reload_config_file(&config_path) {
                Ok(cfg_gen) => {
                    eprintln!(
                        "artexpot-shield SIGHUP reloaded {} (config_gen={cfg_gen})",
                        config_path.display()
                    );
                }
                Err(err) => {
                    eprintln!(
                        "artexpot-shield SIGHUP rejected {}: {err}",
                        config_path.display()
                    );
                }
            }
        }
    }))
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

    #[tokio::test]
    async fn live_config_watcher_reloads_valid_preserves_policy_mode_and_rejects_invalid() {
        let dir = tempdir().unwrap();
        let cfg_path = dir.path().join("shield.json");
        let initial = ShieldConfig::default();
        std::fs::write(&cfg_path, serde_json::to_vec_pretty(&initial).unwrap()).unwrap();

        let cm = Arc::new(ConfigManager::new(initial.clone()).unwrap());
        let store = Arc::new(
            DecoySessionStore::load(dir.path(), initial.max_sessions, initial.rpm_budget).unwrap(),
        );
        let local = Arc::new(LocalBlockSink::load(dir.path(), 0).unwrap());
        let coord = Arc::new(BlockCoordinator::new(dir.path(), local, None, 30));
        let engine = Arc::new(ShieldEngine::new(cm, store, coord, generate_canary_key()));

        // Persist Observe + paused (mode off) in policy.json
        engine.store().set_mode_off().unwrap();
        engine.sync_from_disk();
        assert_eq!(engine.config_manager().current().0.mode, ShieldMode::Observe);
        assert!(engine.blocks().is_paused());

        let watcher = spawn_config_watcher(
            Arc::clone(&engine),
            cfg_path.clone(),
            Duration::from_millis(50),
        );

        // 1. Write valid shield.json attempting to add a new probe path AND mode="enforce".
        // Hot-reload MUST pick up the new probe_path while preserving policy.json Observe + paused!
        let mut updated = ShieldConfig {
            mode: ShieldMode::Enforce,
            ..Default::default()
        };
        updated.probe_paths.push("/admin-canary-v2".to_string());
        std::fs::write(&cfg_path, serde_json::to_vec_pretty(&updated).unwrap()).unwrap();

        tokio::time::sleep(Duration::from_millis(180)).await;
        let (cur_cfg, cur_gen) = engine.config_manager().current();
        assert!(cur_gen >= 2, "expected config_gen >= 2, got {cur_gen}");
        assert!(cur_cfg.probe_paths.contains(&"/admin-canary-v2".to_string()));
        assert_eq!(
            cur_cfg.mode,
            ShieldMode::Observe,
            "hot-reload must preserve persisted policy.json mode"
        );
        assert!(
            engine.blocks().is_paused(),
            "hot-reload must preserve persisted policy.json paused state"
        );
        assert_eq!(engine.metrics().config_reloads_ok.load(Ordering::Relaxed), 1);

        // 2. Write malformed shield.json -> LastKnownGoodConfig preserved & rejected counter incremented!
        std::fs::write(&cfg_path, b"{ invalid json !!!").unwrap();
        tokio::time::sleep(Duration::from_millis(180)).await;
        let (after_bad, after_bad_gen) = engine.config_manager().current();
        assert_eq!(after_bad_gen, cur_gen);
        assert!(after_bad.probe_paths.contains(&"/admin-canary-v2".to_string()));
        assert_eq!(
            engine.metrics().config_reloads_rejected.load(Ordering::Relaxed),
            1
        );

        watcher.abort();
    }
}
