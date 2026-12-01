//! Defensive HTTP callback sink and authenticated ArtexPot v2 session server.
//!
//! Ported from `c2/server.py` with the formally verified fixes from `specs/SessionServer.tla`
//! and `specs/CanaryHandshake.tla`:
//! - Logs every incoming HTTP request as one JSON line to `callbacks.jsonl`.
//! - Answers `200 text/plain "ok\n"` for every unauthenticated/invalid request (zero oracle).
//! - Routes authenticated `0x01` handshakes and `0x02` session messages on the configured
//!   protocol path through `artexpot_proto::session::SessionEngine`.

use artexpot_proto::session::SessionEngine;
use axum::Router;
use axum::body::{Body, to_bytes};
use axum::extract::{ConnectInfo, State};
use axum::http::{HeaderValue, Request, StatusCode};
use axum::response::Response;
use base64::Engine as _;
use chrono::Utc;
use serde_json::{Map, Value, json};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

const MAX_LOG_BODY: usize = 65_536;
const MAX_PROTO_BODY: usize = 1 << 20;

pub struct ServerState {
    pub log_path: PathBuf,
    pub log_lock: Mutex<()>,
    pub engine: Option<Arc<SessionEngine>>,
}

impl ServerState {
    pub fn new(log_path: PathBuf, engine: Option<Arc<SessionEngine>>) -> Self {
        Self {
            log_path,
            log_lock: Mutex::new(()),
            engine,
        }
    }

    fn append_callback(&self, rec: &Value) {
        if let Ok(_g) = self.log_lock.lock() {
            if let Some(parent) = self.log_path.parent() {
                let _ = fs::create_dir_all(parent);
            }
            if let Ok(mut f) = OpenOptions::new()
                .create(true)
                .append(true)
                .open(&self.log_path)
                && let Ok(line) = serde_json::to_string(rec)
            {
                let _ = writeln!(f, "{line}");
            }
        }
    }
}

pub fn router(state: Arc<ServerState>) -> Router {
    Router::new().fallback(handle_any).with_state(state)
}

async fn handle_any(State(state): State<Arc<ServerState>>, req: Request<Body>) -> Response {
    let method = req.method().as_str().to_string();
    let uri = req.uri().clone();
    let path_only = uri.path().to_string();
    let full_path = uri
        .path_and_query()
        .map(|pq| pq.as_str().to_string())
        .unwrap_or_else(|| path_only.clone());
    let src = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ci| ci.0.ip().to_string())
        .unwrap_or_else(|| "unknown".to_string());

    let mut hdr_map = Map::new();
    let mut ua = String::new();
    for (k, v) in req.headers() {
        let val = v.to_str().unwrap_or("").to_string();
        if k.as_str().eq_ignore_ascii_case("user-agent") {
            ua = val.clone();
        }
        hdr_map.insert(k.as_str().to_string(), json!(val));
    }

    let is_proto = state
        .engine
        .as_ref()
        .is_some_and(|e| e.conf().path == path_only);
    let limit = if is_proto {
        MAX_PROTO_BODY
    } else {
        MAX_LOG_BODY
    };
    let body = to_bytes(req.into_body(), limit)
        .await
        .map(|b| b.to_vec())
        .unwrap_or_default();

    let mut rec = json!({
        "ts": Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string(),
        "src": src,
        "method": method,
        "path": full_path,
        "headers": hdr_map,
    });
    if is_proto {
        let b64 = base64::engine::general_purpose::STANDARD.encode(&body[..body.len().min(4096)]);
        if let Value::Object(ref mut m) = rec {
            m.insert("body".into(), json!(b64));
            m.insert("body_b64".into(), json!(true));
            m.insert("blen".into(), json!(body.len()));
        }
    } else if let Value::Object(ref mut m) = rec {
        let txt = String::from_utf8_lossy(&body[..body.len().min(MAX_LOG_BODY)]).into_owned();
        m.insert("body".into(), json!(txt));
    }
    state.append_callback(&rec);

    if is_proto
        && let Some(ref engine) = state.engine
        && let Some(reply) = engine.handle_frame(&method, &body, &src, &ua)
    {
        return Response::builder()
            .status(StatusCode::OK)
            .header(
                "Content-Type",
                HeaderValue::from_static("application/octet-stream"),
            )
            .body(Body::from(reply))
            .unwrap_or_else(|_| Response::new(Body::empty()));
    }

    Response::builder()
        .status(StatusCode::OK)
        .header("Content-Type", HeaderValue::from_static("text/plain"))
        .body(Body::from("ok\n"))
        .unwrap_or_else(|_| Response::new(Body::empty()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use artexpot_proto::session::LoopbackClient;
    use artexpot_proto::state::StateStore;
    use tempfile::tempdir;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn http_sink_decoy_and_authenticated_session_flow() {
        let tmp = tempdir().unwrap();
        let store = StateStore::new(tmp.path().join("v2"));
        let s_pub = store.init("/v2/telemetry", 600).unwrap();
        store.register("selftest-http-1", 3600, 1, false).unwrap();
        let engine = Arc::new(
            SessionEngine::load(store.clone(), b"{\"mode\":\"defensive\"}".to_vec()).unwrap(),
        );
        let log_path = tmp.path().join("callbacks.jsonl");
        let state = Arc::new(ServerState::new(log_path.clone(), Some(engine)));
        let app = router(state);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await;
        });

        // Raw HTTP client via tokio::net::TcpStream for zero extra test deps
        let (status_get, body_get) = raw_http_request(addr, "GET", "/probe", b"").await;
        assert_eq!(status_get, 200);
        assert_eq!(body_get, b"ok\n");

        // Invalid binary on proto path also returns decoy "ok\n"
        let (status_bad, body_bad) =
            raw_http_request(addr, "POST", "/v2/telemetry", b"garbage").await;
        assert_eq!(status_bad, 200);
        assert_eq!(body_bad, b"ok\n");

        // Authenticated MODP-2048 handshake over HTTP
        let (hs, x, a, z) = LoopbackClient::build_handshake("selftest-http-1", &s_pub).unwrap();
        let (status_hs, body_hs) = raw_http_request(addr, "POST", "/v2/telemetry", &hs).await;
        assert_eq!(status_hs, 200);
        assert_ne!(body_hs, b"ok\n");

        let mut cli =
            LoopbackClient::complete_handshake("selftest-http-1", &x, &a, &z, &body_hs).unwrap();
        assert_eq!(cli.descriptor, b"{\"mode\":\"defensive\"}");

        let (q, poll) = cli.build_message(json!({ "m": "p" })).unwrap();
        let (status_p, body_p) = raw_http_request(addr, "POST", "/v2/telemetry", &poll).await;
        assert_eq!(status_p, 200);
        let reply = cli.open_reply(q, &body_p).unwrap();
        assert_eq!(reply["q"].as_u64(), Some(q));

        // Verify all 4 requests were logged in callbacks.jsonl
        let logged = fs::read_to_string(&log_path).unwrap();
        assert_eq!(logged.lines().count(), 4);
    }

    async fn raw_http_request(
        addr: SocketAddr,
        method: &str,
        path: &str,
        body: &[u8],
    ) -> (u16, Vec<u8>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
        let req = format!(
            "{method} {path} HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        s.write_all(req.as_bytes()).await.unwrap();
        s.write_all(body).await.unwrap();
        let mut resp = Vec::new();
        s.read_to_end(&mut resp).await.unwrap();
        let sep = resp.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        let head = String::from_utf8_lossy(&resp[..sep]);
        let status: u16 = head
            .lines()
            .next()
            .unwrap()
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse()
            .unwrap();
        (status, resp[sep + 4..].to_vec())
    }
}
