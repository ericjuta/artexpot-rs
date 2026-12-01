//! Axum HTTP router for `artexpot-shield`.
//!
//! Exposes:
//! - `GET /internal/shield/check` (`ext_authz`-style fail-open check)
//! - `GET /internal/shield/status` (JSON operational status)
//! - `POST /internal/shield/s3-canary-hit` (cross-protocol S3 canary escalation hook)
//! - Fallback Shield handler for `watch.js`, `watch.js.map`, `beacon`,
//!   `journeyPrefix/*`, `probePaths`, and real-route pass-through.

use crate::engine::{ShieldEngine, ShieldReply, next_request_id};
use crate::store::now_secs;
use axum::Router;
use axum::body::{Body, Bytes};
use axum::extract::{ConnectInfo, State};
use axum::http::{HeaderMap, HeaderValue, Request, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use serde::Deserialize;
use serde_json::json;
use std::net::SocketAddr;
use std::sync::Arc;

pub fn router(engine: Arc<ShieldEngine>) -> Router {
    Router::new()
        .route("/internal/shield/check", get(handle_ext_authz_check))
        .route("/internal/shield/status", get(handle_status))
        .route("/internal/shield/s3-canary-hit", post(handle_s3_canary_hit))
        .fallback(handle_shield_request)
        .with_state(engine)
}

fn extract_source_ip(headers: &HeaderMap, peer: Option<&ConnectInfo<SocketAddr>>) -> String {
    if let Some(xff) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok())
        && let Some(first) = xff.split(',').next().map(str::trim)
        && !first.is_empty()
    {
        return first.to_string();
    }
    if let Some(xri) = headers.get("x-real-ip").and_then(|v| v.to_str().ok())
        && !xri.trim().is_empty()
    {
        return xri.trim().to_string();
    }
    peer.map(|ci| ci.0.ip().to_string())
        .unwrap_or_else(|| "127.0.0.1".to_string())
}

async fn handle_ext_authz_check(
    State(engine): State<Arc<ShieldEngine>>,
    req: Request<Body>,
) -> Response {
    engine.sync_from_disk();
    let peer = req.extensions().get::<ConnectInfo<SocketAddr>>();
    let source = extract_source_ip(req.headers(), peer);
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

    let mut resp = (status, body).into_response();
    let h = resp.headers_mut();
    h.insert(
        "x-shield-decision",
        HeaderValue::from_static(decision),
    );
    if let Ok(v) = HeaderValue::from_str(&req_id) {
        h.insert("x-request-id", v);
    }
    if blocked {
        h.insert("x-robots-tag", HeaderValue::from_static("noindex, nofollow"));
    }
    resp
}

async fn handle_status(State(engine): State<Arc<ShieldEngine>>) -> Response {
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
    });
    (
        StatusCode::OK,
        [("content-type", "application/json; charset=utf-8")],
        serde_json::to_string_pretty(&payload).unwrap_or_else(|_| "{}".to_string()),
    )
        .into_response()
}

#[derive(Deserialize)]
struct S3CanaryHitReq {
    source: String,
}

async fn handle_s3_canary_hit(
    State(engine): State<Arc<ShieldEngine>>,
    body: Bytes,
) -> Response {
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
    State(engine): State<Arc<ShieldEngine>>,
    req: Request<Body>,
) -> Response {
    engine.sync_from_disk();
    let method = req.method().clone();
    let uri = req.uri().clone();
    let headers = req.headers().clone();
    let peer = req.extensions().get::<ConnectInfo<SocketAddr>>().cloned();
    let source = extract_source_ip(&headers, peer.as_ref());

    // Prefer original URI header when called via reverse proxy, else request URI
    let raw_path = headers
        .get("x-shield-original-uri")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_else(|| uri.path());

    let body = axum::body::to_bytes(req.into_body(), 16 * 1024)
        .await
        .unwrap_or_default();

    let reply = engine
        .handle_request(&method, raw_path, &headers, &source, &body)
        .await;
    into_http_response(reply)
}

fn into_http_response(reply: ShieldReply) -> Response {
    let mut resp = (reply.status, reply.body).into_response();
    let h = resp.headers_mut();
    h.insert(
        "content-type",
        HeaderValue::from_static(reply.content_type),
    );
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
