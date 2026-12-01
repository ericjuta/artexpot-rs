//! Formally verified `WafBlockSink` trait and three complete implementations:
//! 1. `NoopSink` (Observe / log-only)
//! 2. `LocalBlockSink` (flock-backed bounded TTL blocklist + optional bounded tarpit)
//! 3. `WebhookBlockSink` (HMAC-SHA256 signed HTTP upsert/delete with bounded API
//!    rate budget, batching, fail-open resilience, and durable TTL reconciliation)
//!
//! Governed by `specs/WafBlockSink.tla`:
//! - `FailOpenOnAdapterOrWafFailure`
//! - `WafBlockBoundedTTL`
//! - `PauseClearsAllBlocks`
//! - `BoundedWafApiWrites`
//! - `NoUnmanagedWafMutation`

use crate::config::MAX_BLOCK_TTL_SECS;
use crate::store::{FlockGuard, now_secs, write_json_atomic};
use artexpot_proto::trace::TraceRecorder;
use hmac::{Hmac, KeyInit, Mac};
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::Sha256;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;
use std::fs;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

type HmacSha256 = Hmac<Sha256>;
pub type SinkFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

#[derive(Debug, Error)]
pub enum SinkError {
    #[error("sink i/o error: {0}")]
    Io(#[from] std::io::Error),
    #[error("webhook rate budget exhausted")]
    RateBudgetExhausted,
    #[error("webhook unreachable or failed: {0}")]
    RemoteUnavailable(String),
    #[error("invalid webhook url: {0}")]
    InvalidUrl(String),
}

/// Abstract WAF/block sink governed by `specs/WafBlockSink.tla`.
pub trait WafBlockSink: Send + Sync + std::fmt::Debug {
    fn name(&self) -> &'static str;
    fn upsert_block<'a>(&'a self, source: &'a str, expires_at: u64)
    -> SinkFuture<'a, Result<(), SinkError>>;
    fn delete_blocks<'a>(&'a self, sources: &'a [String]) -> SinkFuture<'a, Result<(), SinkError>>;
}

/// Implementation 1: Observe / log-only sink that never mutates any firewall.
#[derive(Debug, Default)]
pub struct NoopSink;

impl WafBlockSink for NoopSink {
    fn name(&self) -> &'static str {
        "noop"
    }

    fn upsert_block<'a>(
        &'a self,
        _source: &'a str,
        _expires_at: u64,
    ) -> SinkFuture<'a, Result<(), SinkError>> {
        Box::pin(async { Ok(()) })
    }

    fn delete_blocks<'a>(
        &'a self,
        _sources: &'a [String],
    ) -> SinkFuture<'a, Result<(), SinkError>> {
        Box::pin(async { Ok(()) })
    }
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct PersistedBlocks {
    pub blocks: BTreeMap<String, u64>,
    #[serde(default)]
    pub pending_deletes: BTreeSet<String>,
}

/// Implementation 2: In-process bounded TTL blocklist persisted under POSIX
/// flock (`blocks.json`) so `/internal/shield/check` and `artexpot-ctl shield unblock`
/// stay strictly synchronized across processes.
#[derive(Debug)]
pub struct LocalBlockSink {
    state_dir: PathBuf,
    tarpit_delay_ms: u64,
    blocks: Mutex<HashMap<String, u64>>,
}

impl LocalBlockSink {
    pub fn load(state_dir: impl Into<PathBuf>, tarpit_delay_ms: u64) -> Result<Self, SinkError> {
        let state_dir = state_dir.into();
        fs::create_dir_all(&state_dir)?;
        let sink = Self {
            state_dir,
            tarpit_delay_ms,
            blocks: Mutex::new(HashMap::new()),
        };
        sink.sync_from_disk(now_secs())?;
        Ok(sink)
    }

    pub fn blocks_path(&self) -> PathBuf {
        self.state_dir.join("blocks.json")
    }

    pub fn tarpit_delay_ms(&self) -> u64 {
        self.tarpit_delay_ms
    }

    /// Reload persisted blocks under flock and prune any expired entries.
    pub fn sync_from_disk(&self, now: u64) -> Result<(), SinkError> {
        let _lock = FlockGuard::acquire(&self.state_dir)?;
        let path = self.blocks_path();
        let disk = read_persisted_blocks(&path);
        let mut guard = self.blocks.lock().expect("local blocks lock poisoned");
        guard.clear();
        for (src, exp) in disk.blocks {
            if exp > now {
                guard.insert(src, exp);
            }
        }
        Ok(())
    }

    pub fn block_local(&self, source: &str, expires_at: u64) -> Result<(), SinkError> {
        let _lock = FlockGuard::acquire(&self.state_dir)?;
        let path = self.blocks_path();
        let mut disk = read_persisted_blocks(&path);
        disk.blocks.insert(source.to_string(), expires_at);
        disk.pending_deletes.remove(source);
        write_json_atomic(&path, &disk, 0o644)?;

        let mut guard = self.blocks.lock().expect("local blocks lock poisoned");
        guard.insert(source.to_string(), expires_at);
        Ok(())
    }

    pub fn unblock_local(&self, sources: &[String]) -> Result<usize, SinkError> {
        let _lock = FlockGuard::acquire(&self.state_dir)?;
        let path = self.blocks_path();
        let mut disk = read_persisted_blocks(&path);
        let mut removed = 0;
        let mut guard = self.blocks.lock().expect("local blocks lock poisoned");
        for s in sources {
            if disk.blocks.remove(s).is_some() {
                removed += 1;
            }
            guard.remove(s);
        }
        write_json_atomic(&path, &disk, 0o644)?;
        Ok(removed)
    }

    pub fn clear_all_local(&self) -> Result<Vec<String>, SinkError> {
        let _lock = FlockGuard::acquire(&self.state_dir)?;
        let path = self.blocks_path();
        let mut disk = read_persisted_blocks(&path);
        let removed: Vec<String> = disk.blocks.keys().cloned().collect();
        disk.blocks.clear();
        write_json_atomic(&path, &disk, 0o644)?;
        self.blocks
            .lock()
            .expect("local blocks lock poisoned")
            .clear();
        Ok(removed)
    }

    pub fn expire_local(&self, now: u64) -> Result<Vec<String>, SinkError> {
        let _lock = FlockGuard::acquire(&self.state_dir)?;
        let path = self.blocks_path();
        let mut disk = read_persisted_blocks(&path);
        let mut expired = Vec::new();
        disk.blocks.retain(|k, exp| {
            if *exp <= now {
                expired.push(k.clone());
                false
            } else {
                true
            }
        });
        if !expired.is_empty() {
            write_json_atomic(&path, &disk, 0o644)?;
        }
        let mut guard = self.blocks.lock().expect("local blocks lock poisoned");
        guard.retain(|_, exp| *exp > now);
        Ok(expired)
    }

    pub fn is_blocked(&self, source: &str, now: u64) -> bool {
        let guard = self.blocks.lock().expect("local blocks lock poisoned");
        guard.get(source).is_some_and(|&exp| exp > now)
    }

    pub fn active_blocks(&self, now: u64) -> Vec<(String, u64)> {
        let guard = self.blocks.lock().expect("local blocks lock poisoned");
        let mut out: Vec<(String, u64)> = guard
            .iter()
            .filter(|(_, exp)| **exp > now)
            .map(|(k, exp)| (k.clone(), *exp))
            .collect();
        out.sort_by(|a, b| a.0.cmp(&b.0));
        out
    }
}

impl WafBlockSink for LocalBlockSink {
    fn name(&self) -> &'static str {
        "local"
    }

    fn upsert_block<'a>(
        &'a self,
        source: &'a str,
        expires_at: u64,
    ) -> SinkFuture<'a, Result<(), SinkError>> {
        Box::pin(async move { self.block_local(source, expires_at) })
    }

    fn delete_blocks<'a>(
        &'a self,
        sources: &'a [String],
    ) -> SinkFuture<'a, Result<(), SinkError>> {
        Box::pin(async move {
            self.unblock_local(sources)?;
            Ok(())
        })
    }
}

fn read_persisted_blocks(path: &Path) -> PersistedBlocks {
    if !path.exists() {
        return PersistedBlocks::default();
    }
    fs::read(path)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

/// Sign a webhook JSON payload with HMAC-SHA256 (`sha256=<hex>`).
pub fn sign_webhook_payload(secret: &str, timestamp: u64, body: &[u8]) -> String {
    let mut mac = HmacSha256::new_from_slice(secret.as_bytes()).expect("HMAC accepts any key");
    mac.update(timestamp.to_string().as_bytes());
    mac.update(b".");
    mac.update(body);
    format!("sha256={}", hex::encode(mac.finalize().into_bytes()))
}

#[derive(Debug, Clone)]
struct ParsedHttpUrl {
    use_tls: bool,
    host_port: String,
    host_header: String,
    server_name: String,
    path: String,
}

fn parse_http_url(url: &str) -> Result<ParsedHttpUrl, SinkError> {
    let (use_tls, default_port, rest) = if let Some(r) = url.strip_prefix("https://") {
        (true, 443u16, r)
    } else if let Some(r) = url.strip_prefix("http://") {
        (false, 80u16, r)
    } else {
        return Err(SinkError::InvalidUrl(url.to_string()));
    };
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    if authority.is_empty() {
        return Err(SinkError::InvalidUrl(url.to_string()));
    }
    let (server_name, host_port) = if let Some(bracket_rest) = authority.strip_prefix('[') {
        let Some(end) = bracket_rest.find(']') else {
            return Err(SinkError::InvalidUrl(url.to_string()));
        };
        let host = &bracket_rest[..end];
        let after = &bracket_rest[end + 1..];
        let hp = if after.is_empty() {
            format!("[{host}]:{default_port}")
        } else if after.starts_with(':') {
            authority.to_string()
        } else {
            return Err(SinkError::InvalidUrl(url.to_string()));
        };
        (host.to_string(), hp)
    } else if let Some((host, _port)) = authority.rsplit_once(':') {
        if host.is_empty() {
            return Err(SinkError::InvalidUrl(url.to_string()));
        }
        (host.to_string(), authority.to_string())
    } else {
        (authority.to_string(), format!("{authority}:{default_port}"))
    };

    Ok(ParsedHttpUrl {
        use_tls,
        host_port,
        host_header: authority.to_string(),
        server_name,
        path: path.to_string(),
    })
}

fn default_root_store() -> RootCertStore {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    roots
}

fn build_tls_connector(roots: RootCertStore) -> Result<TlsConnector, SinkError> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| SinkError::InvalidUrl(format!("tls config error: {e}")))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(TlsConnector::from(Arc::new(cfg)))
}

#[derive(Debug)]
struct WebhookBudgetState {
    window_start_secs: u64,
    writes_in_window: u32,
}

/// Implementation 3: HMAC-SHA256 signed HTTP/HTTPS webhook sink with bounded API
/// write rate budget, batched deletes, and strict connect/read timeouts.
pub struct WebhookBlockSink {
    url: ParsedHttpUrl,
    secret: String,
    timeout: Duration,
    max_writes_per_min: u32,
    tls_connector: TlsConnector,
    budget: Mutex<WebhookBudgetState>,
}

impl fmt::Debug for WebhookBlockSink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WebhookBlockSink")
            .field("url", &self.url)
            .field("secret", &"[REDACTED]")
            .field("timeout", &self.timeout)
            .field("max_writes_per_min", &self.max_writes_per_min)
            .finish()
    }
}

impl WebhookBlockSink {
    pub fn new(
        url: &str,
        secret: String,
        timeout_ms: u64,
        max_writes_per_min: u32,
    ) -> Result<Self, SinkError> {
        Self::new_with_roots(
            url,
            secret,
            timeout_ms,
            max_writes_per_min,
            default_root_store(),
        )
    }

    /// Construct a `WebhookBlockSink` with an explicit TLS `RootCertStore`
    /// (for private enterprise CAs or self-signed integration tests).
    pub fn new_with_roots(
        url: &str,
        secret: String,
        timeout_ms: u64,
        max_writes_per_min: u32,
        roots: RootCertStore,
    ) -> Result<Self, SinkError> {
        let parsed = parse_http_url(url)?;
        if secret.trim().is_empty() {
            return Err(SinkError::InvalidUrl("empty webhook secret".into()));
        }
        let tls_connector = build_tls_connector(roots)?;
        Ok(Self {
            url: parsed,
            secret,
            timeout: Duration::from_millis(timeout_ms.clamp(100, 5_000)),
            max_writes_per_min: max_writes_per_min.max(1),
            tls_connector,
            budget: Mutex::new(WebhookBudgetState {
                window_start_secs: now_secs(),
                writes_in_window: 0,
            }),
        })
    }

    fn reserve_write(&self) -> Result<(), SinkError> {
        let now = now_secs();
        let mut guard = self.budget.lock().expect("webhook budget lock poisoned");
        if now.saturating_sub(guard.window_start_secs) >= 60 {
            guard.window_start_secs = now;
            guard.writes_in_window = 0;
        }
        if guard.writes_in_window >= self.max_writes_per_min {
            return Err(SinkError::RateBudgetExhausted);
        }
        guard.writes_in_window += 1;
        Ok(())
    }

    pub fn reset_rate_window(&self) {
        let mut guard = self.budget.lock().expect("webhook budget lock poisoned");
        guard.window_start_secs = now_secs();
        guard.writes_in_window = 0;
    }

    async fn post_signed(&self, payload: &serde_json::Value) -> Result<(), SinkError> {
        self.reserve_write()?;
        let body = serde_json::to_vec(payload)
            .map_err(|e| SinkError::RemoteUnavailable(e.to_string()))?;
        let ts = now_secs();
        let sig = sign_webhook_payload(&self.secret, ts, &body);

        let req = format!(
            concat!(
                "POST {path} HTTP/1.1\r\n",
                "Host: {host}\r\n",
                "Content-Type: application/json\r\n",
                "Content-Length: {len}\r\n",
                "X-Shield-Managed-By: artexpot-shield\r\n",
                "X-Shield-Timestamp: {ts}\r\n",
                "X-Shield-Signature: {sig}\r\n",
                "Connection: close\r\n\r\n"
            ),
            path = self.url.path,
            host = self.url.host_header,
            len = body.len(),
            ts = ts,
            sig = sig,
        );

        let fut = async {
            let tcp = TcpStream::connect(&self.url.host_port).await?;
            let mut resp = Vec::with_capacity(512);
            if self.url.use_tls {
                let server_name = ServerName::try_from(self.url.server_name.clone())
                    .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
                let mut tls = self.tls_connector.connect(server_name, tcp).await?;
                tls.write_all(req.as_bytes()).await?;
                tls.write_all(&body).await?;
                tls.flush().await?;
                tls.take(4096).read_to_end(&mut resp).await?;
            } else {
                let mut stream = tcp;
                stream.write_all(req.as_bytes()).await?;
                stream.write_all(&body).await?;
                stream.flush().await?;
                stream.take(4096).read_to_end(&mut resp).await?;
            }
            Ok::<Vec<u8>, std::io::Error>(resp)
        };

        let resp = tokio::time::timeout(self.timeout, fut)
            .await
            .map_err(|_| SinkError::RemoteUnavailable("webhook timeout".into()))?
            .map_err(|e| SinkError::RemoteUnavailable(e.to_string()))?;

        let status_line = String::from_utf8_lossy(&resp)
            .lines()
            .next()
            .unwrap_or("")
            .to_string();
        let code: u16 = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        if (200..300).contains(&code) {
            Ok(())
        } else {
            Err(SinkError::RemoteUnavailable(format!(
                "non-2xx webhook response: {status_line}"
            )))
        }
    }
}

impl WafBlockSink for WebhookBlockSink {
    fn name(&self) -> &'static str {
        "webhook"
    }

    fn upsert_block<'a>(
        &'a self,
        source: &'a str,
        expires_at: u64,
    ) -> SinkFuture<'a, Result<(), SinkError>> {
        let payload = json!({
            "action": "upsert",
            "managed_by": "artexpot-shield",
            "entries": [{ "source": source, "expires_at": expires_at }],
        });
        Box::pin(async move { self.post_signed(&payload).await })
    }

    fn delete_blocks<'a>(
        &'a self,
        sources: &'a [String],
    ) -> SinkFuture<'a, Result<(), SinkError>> {
        let payload = json!({
            "action": "delete",
            "managed_by": "artexpot-shield",
            "sources": sources,
        });
        Box::pin(async move {
            if sources.is_empty() {
                return Ok(());
            }
            self.post_signed(&payload).await
        })
    }
}

#[derive(Debug)]
struct CoordinatorState {
    logical_now: u64,
    waf_healthy: bool,
    paused: bool,
    remote_blocks: HashMap<String, u64>,
    pending_deletes: BTreeSet<String>,
    api_writes: u32,
    max_api_writes: u32,
}

/// Production coordinator combining `LocalBlockSink` with an optional remote
/// `WafBlockSink` (`NoopSink` or `WebhookBlockSink`), durable `pending_deletes`
/// reconciliation, pause-clears-all, bounded API writes, and fail-open checks.
///
/// Emits `WafBlockSink.tla` transitions directly when `trace` is attached.
#[derive(Debug)]
pub struct BlockCoordinator {
    state_dir: PathBuf,
    local: Arc<LocalBlockSink>,
    remote: Option<Arc<dyn WafBlockSink>>,
    coord: Mutex<CoordinatorState>,
    trace: Option<Arc<TraceRecorder>>,
}

impl BlockCoordinator {
    pub fn new(
        state_dir: impl Into<PathBuf>,
        local: Arc<LocalBlockSink>,
        remote: Option<Arc<dyn WafBlockSink>>,
        max_api_writes: u32,
    ) -> Self {
        let state_dir = state_dir.into();
        let disk = read_persisted_blocks(&local.blocks_path());
        Self {
            state_dir,
            local,
            remote,
            coord: Mutex::new(CoordinatorState {
                logical_now: 0,
                waf_healthy: true,
                paused: false,
                remote_blocks: HashMap::new(),
                pending_deletes: disk.pending_deletes,
                api_writes: 0,
                max_api_writes: max_api_writes.max(1),
            }),
            trace: None,
        }
    }

    pub fn with_trace(mut self, trace: Arc<TraceRecorder>) -> Self {
        self.trace = Some(trace);
        self
    }

    pub fn local(&self) -> &Arc<LocalBlockSink> {
        &self.local
    }

    pub fn sink_name(&self) -> &'static str {
        self.remote
            .as_ref()
            .map(|r| r.name())
            .unwrap_or_else(|| self.local.name())
    }

    pub fn is_paused(&self) -> bool {
        self.coord.lock().expect("coord lock poisoned").paused
    }

    pub fn waf_healthy(&self) -> bool {
        self.coord.lock().expect("coord lock poisoned").waf_healthy
    }

    pub fn pending_deletes(&self) -> Vec<String> {
        self.coord
            .lock()
            .expect("coord lock poisoned")
            .pending_deletes
            .iter()
            .cloned()
            .collect()
    }

    /// Block `source` for bounded `ttl_secs` (clamped `1..=300`).
    /// Fails open if the remote sink errors or times out.
    pub async fn block_source(&self, source: &str, ttl_secs: u64) -> Result<u64, SinkError> {
        let clamped_ttl = ttl_secs.clamp(1, MAX_BLOCK_TTL_SECS);
        let now = now_secs();
        let expires_at = now.saturating_add(clamped_ttl);
        self.block_source_at(source, expires_at, 1).await
    }

    /// Deterministic logical-clock variant used both by `block_source` and
    /// live `everystate conform` verification against `WafBlockSink.tla`.
    pub async fn block_source_at(
        &self,
        source: &str,
        expires_at: u64,
        logical_ttl: u64,
    ) -> Result<u64, SinkError> {
        {
            let guard = self.coord.lock().expect("coord lock poisoned");
            if guard.paused {
                return Ok(0);
            }
        }

        // Always record bounded local block first
        self.local.block_local(source, expires_at)?;

        let mut push_remote = false;
        {
            let guard = self.coord.lock().expect("coord lock poisoned");
            if guard.waf_healthy && guard.api_writes < guard.max_api_writes {
                push_remote = true;
            }
        }

        if push_remote {
            let remote_ok = if let Some(ref remote) = self.remote {
                remote.upsert_block(source, expires_at).await.is_ok()
            } else {
                true
            };

            let mut guard = self.coord.lock().expect("coord lock poisoned");
            if remote_ok {
                let logical_exp = guard.logical_now.saturating_add(logical_ttl);
                guard.remote_blocks.insert(source.to_string(), logical_exp);
                guard.pending_deletes.remove(source);
                guard.api_writes += 1;
            } else {
                // Fail-open on remote WAF error: mark unhealthy, do not fail caller
                guard.waf_healthy = false;
            }
        }

        if let Some(ref tr) = self.trace {
            let guard = self.coord.lock().expect("coord lock poisoned");
            let pending: Vec<&String> = guard.pending_deletes.iter().collect();
            tr.record_action(
                "BlockSource",
                json!({
                    "apiWrites": guard.api_writes,
                    "pendingDeletes": pending,
                    "failClosedOccurred": false,
                    "unmanagedMutated": false,
                }),
            );
        }

        Ok(expires_at)
    }

    /// Ingress/ext_authz check: ALWAYS fails open if remote WAF is unhealthy
    /// (`FailOpenOnAdapterOrWafFailure`).
    pub fn check_source_fail_open(&self, source: &str) -> bool {
        let now = now_secs();
        let _ = self.local.sync_from_disk(now);
        let guard = self.coord.lock().expect("coord lock poisoned");
        if guard.paused {
            return false;
        }
        if !guard.waf_healthy {
            if let Some(ref tr) = self.trace {
                tr.record_action(
                    "AdapterCheck",
                    json!({
                        "failClosedOccurred": false,
                    }),
                );
            }
            return false;
        }
        self.local.is_blocked(source, now)
    }

    /// Record a remote WAF outage (fail-open).
    pub fn mark_waf_outage(&self) {
        let mut guard = self.coord.lock().expect("coord lock poisoned");
        if guard.waf_healthy {
            guard.waf_healthy = false;
            if let Some(ref tr) = self.trace {
                tr.record_action(
                    "WafOutage",
                    json!({
                        "wafHealthy": false,
                        "failClosedOccurred": false,
                    }),
                );
            }
        }
    }

    /// Synchronize emergency pause flag from disk (`policy.json`) so live
    /// daemons immediately honor `artexpot-ctl shield mode off` without restart.
    pub fn set_paused_from_disk(&self, paused: bool) {
        let mut guard = self.coord.lock().expect("coord lock poisoned");
        guard.paused = paused;
    }

    /// Recover from a WAF outage and reconcile all durably journaled deletes
    /// in a single batched API write (`WafBlockBoundedTTL`, `BoundedWafApiWrites`).
    pub async fn recover_and_reconcile(&self) -> Result<usize, SinkError> {
        let (to_delete, has_budget) = {
            let guard = self.coord.lock().expect("coord lock poisoned");
            (
                guard.pending_deletes.iter().cloned().collect::<Vec<_>>(),
                guard.api_writes < guard.max_api_writes,
            )
        };

        if !to_delete.is_empty() && !has_budget {
            // Respect BoundedWafApiWrites: keep pending_deletes queued until the
            // next reconcile_tick resets the write window.
            return Ok(0);
        }

        if !to_delete.is_empty()
            && let Some(ref remote) = self.remote
            && remote.delete_blocks(&to_delete).await.is_err()
        {
            // Remain in outage state, fail open, keep pending_deletes durable
            return Ok(0);
        }

        self.persist_pending_deletes(&BTreeSet::new())?;
        let reconciled = to_delete.len();
        let mut guard = self.coord.lock().expect("coord lock poisoned");
        guard.waf_healthy = true;
        if !to_delete.is_empty() {
            for s in &to_delete {
                guard.remote_blocks.remove(s);
            }
            guard.pending_deletes.clear();
            guard.api_writes = guard.api_writes.saturating_add(1);
        }
        if let Some(ref tr) = self.trace {
            tr.record_action(
                "WafRecover",
                json!({
                    "wafHealthy": true,
                    "pendingDeletes": [],
                    "apiWrites": guard.api_writes,
                }),
            );
        }
        Ok(reconciled)
    }

    /// Advance TTL reconciliation tick: expire local blocks and batch-delete or
    /// durably journal expired remote blocks (`WafBlockBoundedTTL`).
    pub async fn reconcile_tick(&self, wall_now: u64) -> Result<usize, SinkError> {
        let _ = self.local.expire_local(wall_now)?;

        let (expired_remote, healthy) = {
            let mut guard = self.coord.lock().expect("coord lock poisoned");
            guard.logical_now = guard.logical_now.saturating_add(1);
            let next_now = guard.logical_now;
            let expired: Vec<String> = guard
                .remote_blocks
                .iter()
                .filter(|(_, exp)| **exp <= next_now)
                .map(|(k, _)| k.clone())
                .collect();
            (expired, guard.waf_healthy)
        };

        let mut deleted_now = false;
        if !expired_remote.is_empty() && healthy {
            if let Some(ref remote) = self.remote {
                deleted_now = remote.delete_blocks(&expired_remote).await.is_ok();
            } else {
                deleted_now = true;
            }
        }

        let mut guard = self.coord.lock().expect("coord lock poisoned");
        if deleted_now {
            for s in &expired_remote {
                guard.remote_blocks.remove(s);
                guard.pending_deletes.remove(s);
            }
            guard.api_writes = 1;
        } else if !expired_remote.is_empty() {
            guard.waf_healthy = false;
            for s in &expired_remote {
                guard.pending_deletes.insert(s.clone());
            }
            guard.api_writes = 0;
        } else {
            guard.api_writes = 0;
        }
        let pending_copy = guard.pending_deletes.clone();
        let next_now = guard.logical_now;
        let api_writes = guard.api_writes;
        drop(guard);

        self.persist_pending_deletes(&pending_copy)?;

        if let Some(ref tr) = self.trace {
            let pending: Vec<&String> = pending_copy.iter().collect();
            tr.record_action(
                "Tick",
                json!({
                    "now": next_now,
                    "pendingDeletes": pending,
                    "apiWrites": api_writes,
                }),
            );
        }

        Ok(expired_remote.len())
    }

    /// Operator pause: immediately clears all local blocks and batched-deletes
    /// (or journals) all remote blocks (`PauseClearsAllBlocks`).
    pub async fn pause_shield(&self) -> Result<usize, SinkError> {
        let local_removed = self.local.clear_all_local()?;
        let (remote_keys, can_write_remote) = {
            let guard = self.coord.lock().expect("coord lock poisoned");
            let mut keys: Vec<String> = guard.remote_blocks.keys().cloned().collect();
            for s in &local_removed {
                if !keys.contains(s) {
                    keys.push(s.clone());
                }
            }
            (
                keys,
                guard.waf_healthy && guard.api_writes < guard.max_api_writes,
            )
        };

        let mut remote_cleared = false;
        if !remote_keys.is_empty() && can_write_remote {
            if let Some(ref remote) = self.remote {
                remote_cleared = remote.delete_blocks(&remote_keys).await.is_ok();
            } else {
                remote_cleared = true;
            }
        }

        let mut guard = self.coord.lock().expect("coord lock poisoned");
        guard.paused = true;
        if remote_cleared {
            guard.remote_blocks.clear();
            guard.pending_deletes.clear();
            if !remote_keys.is_empty() {
                guard.api_writes = guard.api_writes.saturating_add(1);
            }
        } else if !remote_keys.is_empty() {
            guard.waf_healthy = false;
            for k in &remote_keys {
                guard.pending_deletes.insert(k.clone());
            }
        }
        let pending_copy = guard.pending_deletes.clone();
        let api_writes = guard.api_writes;
        drop(guard);

        self.persist_pending_deletes(&pending_copy)?;

        if let Some(ref tr) = self.trace {
            let pending: Vec<&String> = pending_copy.iter().collect();
            tr.record_action(
                "PauseShield",
                json!({
                    "paused": true,
                    "pendingDeletes": pending,
                    "apiWrites": api_writes,
                }),
            );
        }
        Ok(remote_keys.len())
    }

    pub fn resume_shield(&self) {
        let mut guard = self.coord.lock().expect("coord lock poisoned");
        if guard.paused {
            guard.paused = false;
            if let Some(ref tr) = self.trace {
                tr.record_action("ResumeShield", json!({ "paused": false }));
            }
        }
    }

    pub async fn unblock_source(&self, source: &str) -> Result<bool, SinkError> {
        let sources = vec![source.to_string()];
        let removed = self.local.unblock_local(&sources)?;
        if let Some(ref remote) = self.remote
            && remote.delete_blocks(&sources).await.is_err()
        {
            let mut guard = self.coord.lock().expect("coord lock poisoned");
            guard.waf_healthy = false;
            guard.pending_deletes.insert(source.to_string());
            let pending = guard.pending_deletes.clone();
            drop(guard);
            self.persist_pending_deletes(&pending)?;
            return Ok(removed > 0);
        }
        let mut guard = self.coord.lock().expect("coord lock poisoned");
        guard.remote_blocks.remove(source);
        guard.pending_deletes.remove(source);
        Ok(removed > 0)
    }

    fn persist_pending_deletes(&self, pending: &BTreeSet<String>) -> Result<(), SinkError> {
        let _lock = FlockGuard::acquire(&self.state_dir)?;
        let path = self.local.blocks_path();
        let mut disk = read_persisted_blocks(&path);
        disk.pending_deletes = pending.clone();
        write_json_atomic(&path, &disk, 0o644)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::Router;
    use axum::body::Bytes;
    use axum::http::{HeaderMap, StatusCode};
    use axum::routing::post;
    use tempfile::tempdir;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn webhook_sink_signs_upserts_and_reconciles_deletes_after_outage() {
        let dir = tempdir().unwrap();
        let secret = "test-webhook-hmac-secret".to_string();
        let received = Arc::new(Mutex::new(Vec::<serde_json::Value>::new()));
        let fail_mode = Arc::new(std::sync::atomic::AtomicBool::new(false));

        let rec_clone = Arc::clone(&received);
        let fail_clone = Arc::clone(&fail_mode);
        let sec_clone = secret.clone();

        let app = Router::new().route(
            "/waf-hook",
            post(move |headers: HeaderMap, body: Bytes| {
                let rec = Arc::clone(&rec_clone);
                let fail = Arc::clone(&fail_clone);
                let sec = sec_clone.clone();
                async move {
                    if fail.load(std::sync::atomic::Ordering::SeqCst) {
                        return StatusCode::SERVICE_UNAVAILABLE;
                    }
                    let ts: u64 = headers
                        .get("x-shield-timestamp")
                        .and_then(|v| v.to_str().ok())
                        .and_then(|s| s.parse().ok())
                        .unwrap_or(0);
                    let sig = headers
                        .get("x-shield-signature")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("");
                    let expected = sign_webhook_payload(&sec, ts, &body);
                    assert_eq!(sig, expected, "HMAC signature mismatch");
                    assert_eq!(
                        headers
                            .get("x-shield-managed-by")
                            .and_then(|v| v.to_str().ok()),
                        Some("artexpot-shield")
                    );
                    let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
                    rec.lock().unwrap().push(v);
                    StatusCode::OK
                }
            }),
        );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let local = Arc::new(LocalBlockSink::load(dir.path(), 0).unwrap());
        let webhook = Arc::new(
            WebhookBlockSink::new(&format!("http://{addr}/waf-hook"), secret, 500, 10).unwrap(),
        );
        let coord = BlockCoordinator::new(dir.path(), Arc::clone(&local), Some(webhook), 10);

        // 1. Healthy block sends signed upsert
        coord.block_source("203.0.113.5", 60).await.unwrap();
        assert!(coord.check_source_fail_open("203.0.113.5"));
        assert_eq!(received.lock().unwrap().len(), 1);
        assert_eq!(received.lock().unwrap()[0]["action"], "upsert");

        // 2. Simulate WAF outage during TTL tick: fails open & journals durable pending delete
        fail_mode.store(true, std::sync::atomic::Ordering::SeqCst);
        coord.reconcile_tick(now_secs() + 120).await.unwrap();
        assert!(!coord.waf_healthy());
        assert_eq!(coord.pending_deletes(), vec!["203.0.113.5".to_string()]);
        assert!(!coord.check_source_fail_open("203.0.113.5"));

        // 3. Recover WAF: batched delete reconciles expired remote block
        fail_mode.store(false, std::sync::atomic::Ordering::SeqCst);
        let reconciled = coord.recover_and_reconcile().await.unwrap();
        assert_eq!(reconciled, 1);
        assert!(coord.waf_healthy());
        assert!(coord.pending_deletes().is_empty());
        assert_eq!(received.lock().unwrap().len(), 2);
        assert_eq!(received.lock().unwrap()[1]["action"], "delete");

        srv.abort();
    }

    #[tokio::test]
    async fn recover_and_reconcile_respects_max_api_writes_budget() {
        let dir = tempfile::tempdir().unwrap();
        let local = Arc::new(LocalBlockSink::load(dir.path(), 0).unwrap());
        // Strict write budget of 1 write per window
        let coord = BlockCoordinator::new(
            dir.path(),
            Arc::clone(&local),
            Some(Arc::new(NoopSink)),
            1,
        );

        // Consume the single write slot with a block upsert (api_writes = 1 == max_api_writes)
        coord.block_source("203.0.113.44", 60).await.unwrap();
        // Simulate WAF outage + pause while budget is exhausted -> queues pending delete
        coord.mark_waf_outage();
        coord.pause_shield().await.unwrap();
        assert_eq!(coord.pending_deletes(), vec!["203.0.113.44".to_string()]);

        // Recovery MUST NOT exceed max_api_writes; pending_deletes stays queued
        let deferred = coord.recover_and_reconcile().await.unwrap();
        assert_eq!(deferred, 0);
        assert_eq!(coord.pending_deletes(), vec!["203.0.113.44".to_string()]);
        assert!(!coord.waf_healthy());

        // Next reconcile_tick resets api_writes window; recovery now reconciles cleanly
        coord.reconcile_tick(now_secs() + 120).await.unwrap();
        let reconciled = coord.recover_and_reconcile().await.unwrap();
        assert_eq!(reconciled, 1);
        assert!(coord.pending_deletes().is_empty());
        assert!(coord.waf_healthy());
    }

    #[tokio::test]
    async fn webhook_sink_delivers_signed_upsert_and_delete_over_real_tls() {
        use rustls::ServerConfig;
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
        use tokio_rustls::TlsAcceptor;

        // Generate ephemeral self-signed cert for localhost / 127.0.0.1
        let certified = rcgen::generate_simple_self_signed(vec![
            "localhost".to_string(),
            "127.0.0.1".to_string(),
        ])
        .unwrap();
        let cert_der = CertificateDer::from(certified.cert.der().to_vec());
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            certified.signing_key.serialize_der(),
        ));

        let mut roots = RootCertStore::empty();
        roots.add(cert_der.clone()).unwrap();

        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let server_cfg = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der)
            .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(server_cfg));

        let secret = "https-webhook-secret-v2".to_string();
        let received = Arc::new(Mutex::new(Vec::<serde_json::Value>::new()));
        let rec_clone = Arc::clone(&received);
        let sec_clone = secret.clone();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    break;
                };
                let acc = acceptor.clone();
                let rec = Arc::clone(&rec_clone);
                let sec = sec_clone.clone();
                tokio::spawn(async move {
                    let mut tls = acc.accept(tcp).await.unwrap();
                    let mut buf = Vec::new();
                    let mut chunk = [0u8; 4096];
                    loop {
                        let n = tls.read(&mut chunk).await.unwrap();
                        if n == 0 {
                            break;
                        }
                        buf.extend_from_slice(&chunk[..n]);
                        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            let hdr_str = String::from_utf8_lossy(&buf[..pos]);
                            let content_len: usize = hdr_str
                                .lines()
                                .find_map(|l| {
                                    let (k, v) = l.split_once(':')?;
                                    if k.eq_ignore_ascii_case("content-length") {
                                        v.trim().parse().ok()
                                    } else {
                                        None
                                    }
                                })
                                .unwrap_or(0);
                            if buf.len() >= pos + 4 + content_len {
                                let body = &buf[pos + 4..pos + 4 + content_len];
                                let ts: u64 = hdr_str
                                    .lines()
                                    .find_map(|l| {
                                        let (k, v) = l.split_once(':')?;
                                        if k.eq_ignore_ascii_case("x-shield-timestamp") {
                                            v.trim().parse().ok()
                                        } else {
                                            None
                                        }
                                    })
                                    .unwrap_or(0);
                                let sig = hdr_str
                                    .lines()
                                    .find_map(|l| {
                                        let (k, v) = l.split_once(':')?;
                                        if k.eq_ignore_ascii_case("x-shield-signature") {
                                            Some(v.trim().to_string())
                                        } else {
                                            None
                                        }
                                    })
                                    .unwrap_or_default();
                                let expected = sign_webhook_payload(&sec, ts, body);
                                assert_eq!(sig, expected, "TLS webhook HMAC mismatch");
                                let v: serde_json::Value = serde_json::from_slice(body).unwrap();
                                rec.lock().unwrap().push(v);
                                tls.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                                    .await
                                    .unwrap();
                                tls.shutdown().await.unwrap();
                                break;
                            }
                        }
                    }
                });
            }
        });

        let sink = WebhookBlockSink::new_with_roots(
            &format!("https://localhost:{}/waf-hook", addr.port()),
            secret,
            2_000,
            10,
            roots,
        )
        .unwrap();
        // Verify Debug never leaks the secret
        let dbg = format!("{sink:?}");
        assert!(!dbg.contains("https-webhook-secret-v2"));

        sink.upsert_block("203.0.113.77", now_secs() + 60)
            .await
            .unwrap();
        sink.delete_blocks(&["203.0.113.77".to_string()])
            .await
            .unwrap();

        let events = received.lock().unwrap().clone();
        assert_eq!(events.len(), 2);
        assert_eq!(events[0]["action"], "upsert");
        assert_eq!(events[0]["entries"][0]["source"], "203.0.113.77");
        assert_eq!(events[1]["action"], "delete");
        assert_eq!(events[1]["sources"][0], "203.0.113.77");

        srv.abort();
    }
}
