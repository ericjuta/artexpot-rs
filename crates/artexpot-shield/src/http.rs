//! Axum HTTP routers for `artexpot-shield`.
//!
//! Supports two deployment topologies:
//! - Dual-listener (recommended for production): `edge_router` on the edge-facing
//!   bind (`--listen`) exposing only `/internal/shield/check` and the decoy/sensor/beacon
//!   fallback, paired with `internal_router` on `--internal-listen` exposing
//!   `/internal/shield/status`, `/internal/shield/s3-canary-hit`, and `/metrics`.
//! - Single-listener (dev/embedded default when `--internal-listen` is omitted):
//!   `router` combines both surfaces while gating `/internal/shield/status` and
//!   `/metrics` to loopback or a constant-time internal bearer token, and always
//!   requiring domain-separated HMAC-SHA256 authentication on
//!   `/internal/shield/s3-canary-hit`.

use crate::canary::{verify_edge_signature, verify_s3_bridge_request};
use crate::engine::{ShieldEngine, ShieldReply, next_request_id};
use crate::store::now_secs;
use axum::Router;
use axum::body::{Body, Bytes};
use axum::extract::{ConnectInfo, State};
use axum::http::{HeaderMap, HeaderValue, Method, Request, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get, post};
use serde::Deserialize;
use serde_json::json;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::Ordering;

#[derive(Clone)]
struct RouterState {
    engine: Arc<ShieldEngine>,
    dedicated_internal: bool,
}

/// Combined single-listener router (used when `--internal-listen` is not configured).
pub fn router(engine: Arc<ShieldEngine>) -> Router {
    let state = RouterState {
        engine,
        dedicated_internal: false,
    };
    Router::new()
        .route("/internal/shield/check", get(handle_ext_authz_check))
        .route("/internal/shield/status", get(handle_status))
        .route("/internal/shield/s3-canary-hit", post(handle_s3_canary_hit))
        .route("/metrics", get(handle_metrics))
        .fallback(handle_shield_request)
        .with_state(state)
}

async fn handle_edge_internal_not_found() -> Response {
    (
        StatusCode::NOT_FOUND,
        [("x-robots-tag", "noindex, nofollow")],
        "Not Found\n",
    )
        .into_response()
}

/// Edge/decoy-only router (used on `--listen` when `--internal-listen` is configured).
/// Never exposes `/internal/shield/status`, `/internal/shield/s3-canary-hit`, or `/metrics`.
pub fn edge_router(engine: Arc<ShieldEngine>) -> Router {
    let state = RouterState {
        engine,
        dedicated_internal: false,
    };
    Router::new()
        .route("/internal/shield/check", get(handle_ext_authz_check))
        .route("/internal/shield/status", any(handle_edge_internal_not_found))
        .route(
            "/internal/shield/s3-canary-hit",
            any(handle_edge_internal_not_found),
        )
        .route("/metrics", any(handle_edge_internal_not_found))
        .fallback(handle_shield_request)
        .with_state(state)
}

/// Internal/admin-only router (used on `--internal-listen`).
pub fn internal_router(engine: Arc<ShieldEngine>) -> Router {
    let state = RouterState {
        engine,
        dedicated_internal: true,
    };
    Router::new()
        .route("/internal/shield/status", get(handle_status))
        .route("/internal/shield/s3-canary-hit", post(handle_s3_canary_hit))
        .route("/metrics", get(handle_metrics))
        .with_state(state)
}

fn peer_ip_from_req(req: &Request<Body>) -> Option<IpAddr> {
    req.extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ci| ci.0.ip())
}

fn bearer_token_from_headers(headers: &HeaderMap) -> Option<&str> {
    let val = headers.get("authorization")?.to_str().ok()?.trim();
    let (scheme, token) = val.split_once(' ')?;
    if scheme.eq_ignore_ascii_case("bearer") && !token.trim().is_empty() {
        Some(token.trim())
    } else {
        None
    }
}

fn authorize_internal_admin(
    state: &RouterState,
    headers: &HeaderMap,
    peer_ip: Option<IpAddr>,
) -> bool {
    if state.engine.has_internal_token() {
        return state
            .engine
            .verify_internal_token(bearer_token_from_headers(headers));
    }
    if state.dedicated_internal {
        return true;
    }
    peer_ip.is_some_and(|ip| ip.is_loopback())
}

fn header_client_ip(headers: &HeaderMap) -> Option<String> {
    if let Some(xff) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok())
        && let Some(first) = xff.split(',').next().map(str::trim)
        && !first.is_empty()
    {
        return Some(first.to_string());
    }
    if let Some(xri) = headers.get("x-real-ip").and_then(|v| v.to_str().ok())
        && !xri.trim().is_empty()
    {
        return Some(xri.trim().to_string());
    }
    None
}

enum EdgeContext {
    Resolved {
        source: String,
        raw_path: String,
        headers: HeaderMap,
    },
    Rejected,
}

fn resolve_edge_context(
    engine: &ShieldEngine,
    method: &Method,
    uri_path: &str,
    headers: &HeaderMap,
    peer_ip: Option<IpAddr>,
    is_ext_authz: bool,
) -> EdgeContext {
    let (cfg, _) = engine.config_manager().current();
    let peer_str = peer_ip
        .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED))
        .to_string();

    let candidate_ip = header_client_ip(headers).unwrap_or_else(|| peer_str.clone());
    let candidate_path = if is_ext_authz {
        uri_path.to_string()
    } else {
        headers
            .get("x-shield-original-uri")
            .and_then(|v| v.to_str().ok())
            .filter(|s| !s.trim().is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| uri_path.to_string())
    };
    let candidate_verified_bot = cfg
        .verified_bot_header
        .as_deref()
        .and_then(|h| headers.get(h))
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.eq_ignore_ascii_case(&cfg.verified_bot_value));

    let has_sig_headers = headers.contains_key("x-shield-edge-sig")
        || headers.contains_key("x-shield-edge-ts");

    // (a) Check HMAC-SHA256 edge signature + replay-protected nonce
    if let Some(secret) = cfg.edge_secret.as_deref().filter(|s| !s.is_empty())
        && has_sig_headers
    {
        let ts_hdr = headers.get("x-shield-edge-ts").and_then(|v| v.to_str().ok());
        let nonce_hdr = headers.get("x-shield-nonce").and_then(|v| v.to_str().ok());
        let sig_hdr = headers
            .get("x-shield-edge-sig")
            .and_then(|v| v.to_str().ok());
        if let Some(nonce) = verify_edge_signature(
            secret.as_bytes(),
            ts_hdr,
            nonce_hdr,
            sig_hdr,
            method.as_str(),
            &candidate_path,
            &candidate_ip,
            candidate_verified_bot,
            now_secs() as i64,
        ) {
            let nonce_key = format!("edge:{nonce}");
            if engine
                .store()
                .check_and_record_nonce(&nonce_key)
                .unwrap_or(false)
            {
                let mut clean = headers.clone();
                // Remove edge auth nonce so passive WatchBeacon does not treat it as a beacon replay.
                clean.remove("x-shield-nonce");
                return EdgeContext::Resolved {
                    source: candidate_ip,
                    raw_path: candidate_path,
                    headers: clean,
                };
            }
        }
        // Signature was presented but invalid, expired, or replayed.
        engine
            .metrics()
            .edge_auth_rejected
            .fetch_add(1, Ordering::Relaxed);
        if cfg.require_edge_auth {
            return EdgeContext::Rejected;
        }
        return EdgeContext::Resolved {
            source: peer_str,
            raw_path: uri_path.to_string(),
            headers: strip_untrusted_edge_headers(headers, cfg.verified_bot_header.as_deref()),
        };
    }

    // If edge auth is strictly required and no valid signature was presented, reject!
    if cfg.require_edge_auth {
        engine
            .metrics()
            .edge_auth_rejected
            .fetch_add(1, Ordering::Relaxed);
        return EdgeContext::Rejected;
    }

    // (b) require_edge_auth == false AND TCP peer IP matches trusted_proxies
    if peer_ip.is_some_and(|ip| cfg.is_trusted_proxy(ip)) {
        return EdgeContext::Resolved {
            source: candidate_ip,
            raw_path: candidate_path,
            headers: headers.clone(),
        };
    }

    // Untrusted peer with require_edge_auth == false: ignore spoofable proxy headers.
    EdgeContext::Resolved {
        source: peer_str,
        raw_path: uri_path.to_string(),
        headers: strip_untrusted_edge_headers(headers, cfg.verified_bot_header.as_deref()),
    }
}

fn strip_untrusted_edge_headers(
    headers: &HeaderMap,
    verified_bot_header: Option<&str>,
) -> HeaderMap {
    let mut clean = headers.clone();
    clean.remove("x-forwarded-for");
    clean.remove("x-real-ip");
    clean.remove("x-shield-original-uri");
    clean.remove("x-shield-verified-bot");
    if let Some(h) = verified_bot_header {
        clean.remove(h);
    }
    clean
}

async fn handle_ext_authz_check(
    State(state): State<RouterState>,
    req: Request<Body>,
) -> Response {
    let engine = &state.engine;
    engine.sync_from_disk();
    let peer = peer_ip_from_req(&req);
    let source = match resolve_edge_context(
        engine,
        req.method(),
        req.uri().path(),
        req.headers(),
        peer,
        true,
    ) {
        EdgeContext::Resolved { source, .. } => source,
        EdgeContext::Rejected => {
            let mut resp = (StatusCode::UNAUTHORIZED, "Unauthorized\n").into_response();
            resp.headers_mut().insert(
                "x-shield-decision",
                HeaderValue::from_static("edge-auth-rejected"),
            );
            return resp;
        }
    };

    let req_id = next_request_id();
    let blocked = engine.blocks().check_source_fail_open(&source);

    let (status, decision, body) = if blocked {
        (
            StatusCode::FORBIDDEN,
            "block",
            format!("Forbidden (request_id={req_id})\n"),
        )
    } else {
        (StatusCode::OK, "allow", "ok\n".to_string())
    };
    engine.metrics().record_decision(decision);

    let mut resp = (status, body).into_response();
    let h = resp.headers_mut();
    h.insert("x-shield-decision", HeaderValue::from_static(decision));
    if let Ok(v) = HeaderValue::from_str(&req_id) {
        h.insert("x-request-id", v);
    }
    if blocked {
        h.insert("x-robots-tag", HeaderValue::from_static("noindex, nofollow"));
    }
    resp
}

async fn handle_status(State(state): State<RouterState>, req: Request<Body>) -> Response {
    let peer = peer_ip_from_req(&req);
    if !authorize_internal_admin(&state, req.headers(), peer) {
        return (
            StatusCode::UNAUTHORIZED,
            [("www-authenticate", "Bearer")],
            "Unauthorized\n",
        )
            .into_response();
    }
    let engine = &state.engine;
    engine.sync_from_disk();
    let (cfg, cfg_gen) = engine.config_manager().current();
    let pol = engine.store().policy_state();
    let active_blocks = engine.blocks().local().active_blocks(now_secs());
    let payload = json!({
        "mode": pol.mode,
        "policy_gen": pol.policy_gen,
        "config_gen": cfg_gen,
        "paused": pol.paused,
        "sink": engine.blocks().sink_name(),
        "waf_healthy": engine.blocks().waf_healthy(),
        "active_sessions": engine.store().session_count(),
        "active_blocks": active_blocks.len(),
        "probe_mode": cfg.probe_mode,
        "probe_paths": cfg.probe_paths.len(),
        "journey_prefix": cfg.journey_prefix,
        "block_ttl_secs": cfg.block_ttl_secs,
        "rpm_budget": cfg.rpm_budget,
        "require_edge_auth": cfg.require_edge_auth,
        "trusted_proxies": cfg.trusted_proxies,
    });
    (
        StatusCode::OK,
        [("content-type", "application/json; charset=utf-8")],
        serde_json::to_string_pretty(&payload).unwrap_or_else(|_| "{}".to_string()),
    )
        .into_response()
}

async fn handle_metrics(State(state): State<RouterState>, req: Request<Body>) -> Response {
    let peer = peer_ip_from_req(&req);
    if !authorize_internal_admin(&state, req.headers(), peer) {
        return (
            StatusCode::UNAUTHORIZED,
            [("www-authenticate", "Bearer")],
            "Unauthorized\n",
        )
            .into_response();
    }
    let engine = &state.engine;
    engine.sync_from_disk();
    (
        StatusCode::OK,
        [("content-type", "text/plain; version=0.0.4; charset=utf-8")],
        engine.render_prometheus_metrics(),
    )
        .into_response()
}

#[derive(Deserialize)]
struct S3CanaryHitReq {
    source: String,
    #[serde(default)]
    #[allow(dead_code)]
    cred_src: Option<String>,
}

async fn handle_s3_canary_hit(
    State(state): State<RouterState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let engine = &state.engine;
    let ts_hdr = headers
        .get("x-shield-s3-timestamp")
        .and_then(|v| v.to_str().ok());
    let sig_hdr = headers
        .get("x-shield-s3-signature")
        .and_then(|v| v.to_str().ok());
    if !verify_s3_bridge_request(
        engine.canary_key(),
        ts_hdr,
        sig_hdr,
        &body,
        now_secs() as i64,
    ) {
        return (StatusCode::UNAUTHORIZED, "Unauthorized\n").into_response();
    }

    engine.sync_from_disk();
    let Ok(req) = serde_json::from_slice::<S3CanaryHitReq>(&body) else {
        return (StatusCode::BAD_REQUEST, "invalid json\n").into_response();
    };
    let escalated = engine
        .record_s3_canary_hit(&req.source)
        .await
        .unwrap_or(false);
    (
        StatusCode::OK,
        [("content-type", "application/json; charset=utf-8")],
        format!("{{\"escalated\":{escalated}}}\n"),
    )
        .into_response()
}

async fn handle_shield_request(
    State(state): State<RouterState>,
    req: Request<Body>,
) -> Response {
    let engine = &state.engine;
    engine.sync_from_disk();
    let method = req.method().clone();
    let uri = req.uri().clone();
    let peer = peer_ip_from_req(&req);

    let (source, raw_path, headers) = match resolve_edge_context(
        engine,
        &method,
        uri.path(),
        req.headers(),
        peer,
        false,
    ) {
        EdgeContext::Resolved {
            source,
            raw_path,
            headers,
        } => (source, raw_path, headers),
        EdgeContext::Rejected => {
            let mut resp = (StatusCode::NOT_FOUND, "Not Found\n").into_response();
            let h = resp.headers_mut();
            h.insert("content-type", HeaderValue::from_static("text/plain; charset=utf-8"));
            h.insert("x-robots-tag", HeaderValue::from_static("noindex, nofollow"));
            h.insert(
                "x-shield-decision",
                HeaderValue::from_static("edge-auth-rejected"),
            );
            return resp;
        }
    };

    let body = axum::body::to_bytes(req.into_body(), 16 * 1024)
        .await
        .unwrap_or_default();

    let reply = engine
        .handle_request(&method, &raw_path, &headers, &source, &body)
        .await;
    into_http_response(reply)
}

fn into_http_response(reply: ShieldReply) -> Response {
    let mut resp = (reply.status, reply.body).into_response();
    let h = resp.headers_mut();
    h.insert("content-type", HeaderValue::from_static(reply.content_type));
    h.insert(
        "x-shield-decision",
        HeaderValue::from_static(reply.decision),
    );
    if let Ok(v) = HeaderValue::from_str(&reply.request_id) {
        h.insert("x-request-id", v);
    }
    if reply.noindex {
        h.insert("x-robots-tag", HeaderValue::from_static("noindex, nofollow"));
    }
    if let Some(secs) = reply.retry_after_secs
        && let Ok(v) = HeaderValue::from_str(&secs.to_string())
    {
        h.insert("retry-after", v);
    }
    resp
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::canary::{generate_canary_key, sign_edge_request, sign_s3_bridge_request};
    use crate::config::{ConfigManager, ShieldConfig, ShieldMode};
    use crate::sink::{BlockCoordinator, LocalBlockSink};
    use crate::store::DecoySessionStore;
    use tempfile::tempdir;
    use tower::ServiceExt;

    fn test_engine(
        cfg: ShieldConfig,
        internal_token: Option<String>,
    ) -> (tempfile::TempDir, Arc<ShieldEngine>) {
        let dir = tempdir().unwrap();
        let cm = Arc::new(ConfigManager::new(cfg.clone()).unwrap());
        let store = Arc::new(
            DecoySessionStore::load(dir.path(), cfg.max_sessions, cfg.rpm_budget).unwrap(),
        );
        let local = Arc::new(LocalBlockSink::load(dir.path(), 0).unwrap());
        let blocks = Arc::new(BlockCoordinator::new(dir.path(), local, None, 30));
        let engine = Arc::new(
            ShieldEngine::new(cm, store, blocks, generate_canary_key())
                .with_internal_token(internal_token),
        );
        (dir, engine)
    }

    fn req_with_peer(
        method: Method,
        uri: &str,
        peer: &str,
        headers: &[(&str, &str)],
        body: &'static [u8],
    ) -> Request<Body> {
        let mut builder = Request::builder().method(method).uri(uri);
        for (k, v) in headers {
            builder = builder.header(*k, *v);
        }
        let mut req = builder.body(Body::from(body)).unwrap();
        let addr: SocketAddr = peer.parse().unwrap();
        req.extensions_mut().insert(ConnectInfo(addr));
        req
    }

    #[tokio::test]
    async fn internal_status_and_metrics_enforce_loopback_and_bearer_token() {
        let (_d1, eng_no_tok) = test_engine(ShieldConfig::default(), None);
        let app = router(Arc::clone(&eng_no_tok));

        // Non-loopback without token -> 401 on /internal/shield/status and /metrics
        let r_ext = app
            .clone()
            .oneshot(req_with_peer(
                Method::GET,
                "/internal/shield/status",
                "198.51.100.10:4444",
                &[],
                b"",
            ))
            .await
            .unwrap();
        assert_eq!(r_ext.status(), StatusCode::UNAUTHORIZED);

        let m_ext = app
            .clone()
            .oneshot(req_with_peer(
                Method::GET,
                "/metrics",
                "198.51.100.10:4444",
                &[],
                b"",
            ))
            .await
            .unwrap();
        assert_eq!(m_ext.status(), StatusCode::UNAUTHORIZED);

        // Loopback without token -> 200 on both
        let r_lo = app
            .clone()
            .oneshot(req_with_peer(
                Method::GET,
                "/internal/shield/status",
                "127.0.0.1:4444",
                &[],
                b"",
            ))
            .await
            .unwrap();
        assert_eq!(r_lo.status(), StatusCode::OK);

        let m_lo = app
            .oneshot(req_with_peer(
                Method::GET,
                "/metrics",
                "127.0.0.1:4444",
                &[],
                b"",
            ))
            .await
            .unwrap();
        assert_eq!(m_lo.status(), StatusCode::OK);
        let metrics_body = axum::body::to_bytes(m_lo.into_body(), 64 * 1024)
            .await
            .unwrap();
        let metrics_text = String::from_utf8(metrics_body.to_vec()).unwrap();
        for expected in [
            "artexpot_shield_requests_total",
            "artexpot_shield_active_sessions",
            "artexpot_shield_active_blocks",
            "artexpot_shield_config_reloads_total",
            "artexpot_shield_s3_canary_escalations_total",
            "artexpot_shield_waf_healthy",
            "artexpot_shield_edge_auth_rejected_total",
        ] {
            assert!(
                metrics_text.contains(expected),
                "missing metric {expected} in:\n{metrics_text}"
            );
        }

        // With internal_token set: even loopback requires valid bearer token!
        let (_d2, eng_tok) = test_engine(ShieldConfig::default(), Some("super-secret-tok".into()));
        let app_tok = router(eng_tok);
        let r_missing = app_tok
            .clone()
            .oneshot(req_with_peer(
                Method::GET,
                "/metrics",
                "127.0.0.1:4444",
                &[],
                b"",
            ))
            .await
            .unwrap();
        assert_eq!(r_missing.status(), StatusCode::UNAUTHORIZED);

        let r_wrong = app_tok
            .clone()
            .oneshot(req_with_peer(
                Method::GET,
                "/metrics",
                "127.0.0.1:4444",
                &[("authorization", "Bearer wrong-tok")],
                b"",
            ))
            .await
            .unwrap();
        assert_eq!(r_wrong.status(), StatusCode::UNAUTHORIZED);

        let r_ok = app_tok
            .oneshot(req_with_peer(
                Method::GET,
                "/metrics",
                "198.51.100.10:4444",
                &[("authorization", "Bearer super-secret-tok")],
                b"",
            ))
            .await
            .unwrap();
        assert_eq!(r_ok.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn edge_router_never_exposes_internal_admin_or_s3_bridge() {
        let (_dir, eng) = test_engine(ShieldConfig::default(), None);
        let edge = edge_router(Arc::clone(&eng));
        let internal = internal_router(Arc::clone(&eng));

        for (method, path) in [
            (Method::GET, "/internal/shield/status"),
            (Method::GET, "/metrics"),
            (Method::POST, "/internal/shield/s3-canary-hit"),
        ] {
            let resp = edge
                .clone()
                .oneshot(req_with_peer(method, path, "127.0.0.1:4444", &[], b""))
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::NOT_FOUND, "edge path {path}");
            let body = axum::body::to_bytes(resp.into_body(), 4096).await.unwrap();
            let text = String::from_utf8(body.to_vec()).unwrap();
            assert!(!text.contains("artexpot_shield_active_sessions"));
        }

        let internal_metrics = internal
            .oneshot(req_with_peer(
                Method::GET,
                "/metrics",
                "10.0.0.5:4444",
                &[],
                b"",
            ))
            .await
            .unwrap();
        assert_eq!(internal_metrics.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn s3_canary_hit_requires_domain_separated_hmac_and_escalates() {
        let (_dir, eng) = test_engine(ShieldConfig::default(), None);
        eng.set_mode(ShieldMode::Enforce).unwrap();
        let app = router(Arc::clone(&eng));

        // Trap 203.0.113.8 first via loopback trusted proxy
        let probe = app
            .clone()
            .oneshot(req_with_peer(
                Method::GET,
                "/.env",
                "127.0.0.1:5000",
                &[("x-forwarded-for", "203.0.113.8")],
                b"",
            ))
            .await
            .unwrap();
        assert_eq!(probe.status(), StatusCode::OK);

        // Unsigned POST -> 401
        let body: &'static [u8] = br#"{"source":"203.0.113.8","cred_src":"shield_hmac:abcd1234"}"#;
        let unsigned = app
            .clone()
            .oneshot(req_with_peer(
                Method::POST,
                "/internal/shield/s3-canary-hit",
                "127.0.0.1:5000",
                &[("content-type", "application/json")],
                body,
            ))
            .await
            .unwrap();
        assert_eq!(unsigned.status(), StatusCode::UNAUTHORIZED);

        // Expired timestamp (>60s) -> 401
        let old_ts = now_secs() as i64 - 120;
        let old_sig = sign_s3_bridge_request(eng.canary_key(), old_ts, body);
        let old_ts_s = old_ts.to_string();
        let expired = app
            .clone()
            .oneshot(req_with_peer(
                Method::POST,
                "/internal/shield/s3-canary-hit",
                "127.0.0.1:5000",
                &[
                    ("content-type", "application/json"),
                    ("x-shield-s3-timestamp", &old_ts_s),
                    ("x-shield-s3-signature", &old_sig),
                ],
                body,
            ))
            .await
            .unwrap();
        assert_eq!(expired.status(), StatusCode::UNAUTHORIZED);

        // Valid signed POST -> 200 + escalated:true + metric incremented + source blocked
        let ts = now_secs() as i64;
        let sig = sign_s3_bridge_request(eng.canary_key(), ts, body);
        let ts_s = ts.to_string();
        let ok = app
            .oneshot(req_with_peer(
                Method::POST,
                "/internal/shield/s3-canary-hit",
                "127.0.0.1:5000",
                &[
                    ("content-type", "application/json"),
                    ("x-shield-s3-timestamp", &ts_s),
                    ("x-shield-s3-signature", &sig),
                ],
                body,
            ))
            .await
            .unwrap();
        assert_eq!(ok.status(), StatusCode::OK);
        let text = String::from_utf8(
            axum::body::to_bytes(ok.into_body(), 1024)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        assert!(text.contains("\"escalated\":true"), "got: {text}");
        assert!(eng.blocks().check_source_fail_open("203.0.113.8"));
        assert_eq!(
            eng.metrics().s3_canary_escalations.load(Ordering::Relaxed),
            1
        );
    }

    #[tokio::test]
    async fn untrusted_peer_cannot_spoof_forwarded_or_verified_bot_headers() {
        let (_dir, eng) = test_engine(ShieldConfig::default(), None);
        eng.set_mode(ShieldMode::Enforce).unwrap();
        let app = router(Arc::clone(&eng));

        // Direct untrusted peer tries to spoof X-Forwarded-For + X-Shield-Verified-Bot: 1
        let resp = app
            .oneshot(req_with_peer(
                Method::GET,
                "/.env",
                "198.51.100.77:6000",
                &[
                    ("x-forwarded-for", "203.0.113.1"),
                    ("x-shield-verified-bot", "1"),
                    ("x-shield-original-uri", "/"),
                ],
                b"",
            ))
            .await
            .unwrap();
        // Spoofed verified-bot and original-uri MUST be ignored -> served decoy to TCP peer!
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers()
                .get("x-shield-decision")
                .and_then(|v| v.to_str().ok()),
            Some("decoy-200")
        );
        // Session MUST be attributed to TCP peer IP, NEVER to spoofed X-Forwarded-For!
        assert!(eng.store().get_session("198.51.100.77").is_some());
        assert!(eng.store().get_session("203.0.113.1").is_none());
    }

    #[tokio::test]
    async fn require_edge_auth_enforces_hmac_and_rejects_nonce_replay() {
        let cfg = ShieldConfig {
            edge_secret: Some("edge-parity-secret-v2".to_string()),
            require_edge_auth: true,
            ..Default::default()
        };
        let (_dir, eng) = test_engine(cfg, None);
        eng.set_mode(ShieldMode::Enforce).unwrap();
        let app = router(Arc::clone(&eng));

        // 1. Unsigned /internal/shield/check -> 401 (never 403!)
        let chk_unauth = app
            .clone()
            .oneshot(req_with_peer(
                Method::GET,
                "/internal/shield/check",
                "127.0.0.1:5000",
                &[("x-forwarded-for", "203.0.113.42")],
                b"",
            ))
            .await
            .unwrap();
        assert_eq!(chk_unauth.status(), StatusCode::UNAUTHORIZED);

        // 2. Unsigned /.env -> 404 + noindex, nofollow
        let decoy_unauth = app
            .clone()
            .oneshot(req_with_peer(
                Method::GET,
                "/.env",
                "127.0.0.1:5000",
                &[("x-forwarded-for", "203.0.113.42")],
                b"",
            ))
            .await
            .unwrap();
        assert_eq!(decoy_unauth.status(), StatusCode::NOT_FOUND);
        assert_eq!(
            decoy_unauth
                .headers()
                .get("x-robots-tag")
                .and_then(|v| v.to_str().ok()),
            Some("noindex, nofollow")
        );
        assert_eq!(eng.metrics().edge_auth_rejected.load(Ordering::Relaxed), 2);

        // 3. Properly signed /.env from non-trusted_proxies peer -> 200 decoy attributed to client_ip!
        let ts = now_secs() as i64;
        let ts_s = ts.to_string();
        let nonce = "unique-nonce-0001";
        let sig = sign_edge_request(
            b"edge-parity-secret-v2",
            ts,
            nonce,
            "GET",
            "/.env",
            "203.0.113.42",
            false,
        );
        let signed = app
            .clone()
            .oneshot(req_with_peer(
                Method::GET,
                "/.env",
                "198.51.100.99:5000",
                &[
                    ("x-forwarded-for", "203.0.113.42"),
                    ("x-shield-edge-ts", &ts_s),
                    ("x-shield-nonce", nonce),
                    ("x-shield-edge-sig", &sig),
                ],
                b"",
            ))
            .await
            .unwrap();
        assert_eq!(signed.status(), StatusCode::OK);
        assert!(eng.store().get_session("203.0.113.42").is_some());

        // 4. Exact replay of same signed request + nonce -> rejected (404)!
        let replayed = app
            .oneshot(req_with_peer(
                Method::GET,
                "/.env",
                "198.51.100.99:5000",
                &[
                    ("x-forwarded-for", "203.0.113.42"),
                    ("x-shield-edge-ts", &ts_s),
                    ("x-shield-nonce", nonce),
                    ("x-shield-edge-sig", &sig),
                ],
                b"",
            ))
            .await
            .unwrap();
        assert_eq!(replayed.status(), StatusCode::NOT_FOUND);
        assert_eq!(eng.metrics().edge_auth_rejected.load(Ordering::Relaxed), 3);
    }
}
