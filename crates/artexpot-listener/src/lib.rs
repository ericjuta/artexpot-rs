//! Passive TLS 1.2+ probe-capture tarpit and authenticated beacon listener.
//!
//! Ported defensively from `listener/hp-shelld.py` with the formally verified fixes
//! from `specs/TlsListener.tla`:
//! - `PersistSeenHellos = TRUE`: replays are tracked in a durable append-only file
//!   (`seen_hellos.log`) reloaded across daemon restarts, keyed on all 25 signed bytes
//!   (`timestamp || nonce || origin`).
//! - `GuardedTeardown = TRUE`: session transcript state transitions (`lingering -> closed`)
//!   and sink closure happen atomically under the session mutex so concurrent control/status
//!   readers can never write after close.
//! - Strictly passive: no shell commands are ever transmitted to connecting peers.

use artexpot_proto::crypto::{ct_eq, hmac_sha256, sha256};
use artexpot_proto::state::{
    FileLock, append_jsonl_default, format_utc_compact_now, format_utc_rfc3339_now,
};
use artexpot_proto::trace::TraceRecorder;
use ipnet::IpNet;
use rand::RngCore;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, Write};
use std::net::{IpAddr, SocketAddr};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;
use tokio_rustls::TlsAcceptor;

static REPLAY_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

pub const HELLO_LEN: usize = 57;
pub const HELLO_HEADER_LEN: usize = 25; // 8-byte ts + 16-byte nonce + 1-byte origin
pub const HELLO_WINDOW_SECS: i64 = 120;
pub const DEFAULT_PROBE_HOLD_SECS: u64 = 20;
pub const MAX_TRANSCRIPT_BYTES: usize = 4 << 20;
pub const DEFAULT_REPLAY_COMPACT_THRESHOLD: usize = 4096;

#[derive(Debug, Error)]
pub enum ListenerError {
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("TLS error: {0}")]
    Tls(String),
    #[error("certificate error: {0}")]
    Cert(String),
}

pub fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn now_iso() -> String {
    format_utc_rfc3339_now()
}

/// Build a valid 57-byte authenticated hello packet (`ts(8) || nonce(16) || origin(1) || hmac(32)`).
pub fn build_hello(link_key: &[u8], ts: i64, nonce: [u8; 16], origin: u8) -> [u8; HELLO_LEN] {
    let mut out = [0u8; HELLO_LEN];
    out[..8].copy_from_slice(&(ts as u64).to_be_bytes());
    out[8..24].copy_from_slice(&nonce);
    out[24] = origin;
    let tag = hmac_sha256(link_key, &[&out[..HELLO_HEADER_LEN]]);
    out[25..].copy_from_slice(&tag);
    out
}

struct ReplayState {
    seen: HashMap<String, i64>,
    disk_lines: usize,
}

/// Durable replay cache for 57-byte hellos (`PersistSeenHellos = TRUE`) with
/// flock-guarded compaction of expired entries.
pub struct ReplayCache {
    path: PathBuf,
    window_secs: i64,
    compact_threshold: usize,
    state: Mutex<ReplayState>,
    trace: Option<Arc<TraceRecorder>>,
}

impl ReplayCache {
    pub fn load(path: PathBuf, window_secs: i64) -> io::Result<Self> {
        Self::load_inner(path, window_secs, None)
    }

    /// Load replay cache with a trace recorder attached. When reloading an existing
    /// persisted replay file (daemon restart), emits the `Restart` transition.
    pub fn load_with_trace(
        path: PathBuf,
        window_secs: i64,
        trace: Arc<TraceRecorder>,
    ) -> io::Result<Self> {
        Self::load_inner(path, window_secs, Some(trace))
    }

    fn lock_path_for(path: &Path) -> PathBuf {
        let fname = path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("seen_hellos.log");
        path.with_file_name(format!(".{fname}.lock"))
    }

    fn rewrite_compacted(path: &Path, seen: &HashMap<String, i64>) -> io::Result<()> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        let seq = REPLAY_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let fname = path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("seen_hellos.log");
        let tmp = path.with_file_name(format!(".{fname}.{}.{seq}.tmp", std::process::id()));
        {
            let mut f = OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .open(&tmp)?;
            let mut entries: Vec<(&String, &i64)> = seen.iter().collect();
            entries.sort_by(|a, b| a.1.cmp(b.1).then_with(|| a.0.cmp(b.0)));
            for (k, exp) in entries {
                writeln!(f, "{k} {exp}")?;
            }
            f.sync_all()?;
        }
        fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600))?;
        fs::rename(&tmp, path)?;
        Ok(())
    }

    fn load_inner(
        path: PathBuf,
        window_secs: i64,
        trace: Option<Arc<TraceRecorder>>,
    ) -> io::Result<Self> {
        let mut seen = HashMap::new();
        let mut disk_lines = 0usize;
        let now = now_secs();
        let _flock = FileLock::acquire(&Self::lock_path_for(&path))?;
        let existed = path.exists();
        if existed {
            let f = File::open(&path)?;
            for line in BufReader::new(f).lines() {
                let line = line?;
                if line.trim().is_empty() {
                    continue;
                }
                disk_lines += 1;
                let mut parts = line.split_whitespace();
                if let (Some(key), Some(exp_str)) = (parts.next(), parts.next())
                    && let Ok(exp) = exp_str.parse::<i64>()
                    && exp >= now
                {
                    seen.insert(key.to_string(), exp);
                }
            }
            if disk_lines > seen.len() {
                let _ = Self::rewrite_compacted(&path, &seen);
                disk_lines = seen.len();
            }
            if let Some(ref tr) = trace {
                tr.record_action(
                    "Restart",
                    json!({
                        "sessState": "closed",
                        "logOpen": false,
                    }),
                );
            }
        }
        Ok(Self {
            path,
            window_secs,
            compact_threshold: DEFAULT_REPLAY_COMPACT_THRESHOLD,
            state: Mutex::new(ReplayState { seen, disk_lines }),
            trace,
        })
    }

    pub fn with_trace(mut self, trace: Arc<TraceRecorder>) -> Self {
        self.trace = Some(trace);
        self
    }

    /// Override the disk line threshold that triggers automatic flock-guarded compaction.
    pub fn with_compact_threshold(mut self, threshold: usize) -> Self {
        self.compact_threshold = threshold.max(1);
        self
    }

    /// Explicitly prune expired entries (`exp < now`) and rewrite `seen_hellos.log`
    /// atomically under `FileLock`. Returns the number of active entries retained.
    pub fn compact(&self, now: i64) -> io::Result<usize> {
        let _flock = FileLock::acquire(&Self::lock_path_for(&self.path))?;
        let mut guard = self
            .state
            .lock()
            .map_err(|_| io::Error::other("replay cache lock poisoned"))?;
        guard.seen.retain(|_, exp| *exp >= now);
        Self::rewrite_compacted(&self.path, &guard.seen)?;
        guard.disk_lines = guard.seen.len();
        Ok(guard.seen.len())
    }

    /// Validate a 57-byte hello at timestamp `now`. On success, durably persists the
    /// 25-byte header hash before returning `Ok(origin_byte)`.
    pub fn verify_and_record(
        &self,
        link_key: &[u8],
        hello: &[u8],
        now: i64,
    ) -> Result<u8, &'static str> {
        if link_key.is_empty() {
            return Err("listener has no link key");
        }
        if hello.len() != HELLO_LEN {
            return Err("short or no hello");
        }
        let expected = hmac_sha256(link_key, &[&hello[..HELLO_HEADER_LEN]]);
        if !ct_eq(&expected, &hello[HELLO_HEADER_LEN..]) {
            return Err("bad hello");
        }
        let ts = u64::from_be_bytes(hello[..8].try_into().unwrap()) as i64;
        if now.abs_diff(ts) > u64::try_from(self.window_secs).unwrap_or(0) {
            return Err("expired hello");
        }

        // Key on ALL 25 signed header bytes (timestamp || nonce || origin)
        let key_hex = hex::encode(sha256(&[&hello[..HELLO_HEADER_LEN]]));
        let expiry = now + 2 * self.window_secs + 5;

        let _flock = FileLock::acquire(&Self::lock_path_for(&self.path))
            .map_err(|_| "replay lock failed")?;
        let mut guard = self.state.lock().map_err(|_| "lock poisoned")?;
        guard.seen.retain(|_, exp| *exp >= now);
        if guard.seen.contains_key(&key_hex) {
            return Err("replayed hello");
        }
        guard.seen.insert(key_hex.clone(), expiry);

        if let Some(parent) = self.path.parent()
            && !parent.as_os_str().is_empty()
        {
            let _ = fs::create_dir_all(parent);
        }
        if let Ok(mut f) = OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .open(&self.path)
        {
            let _ = writeln!(f, "{key_hex} {expiry}");
            let _ = f.sync_all();
            guard.disk_lines += 1;
        }
        if guard.disk_lines >= self.compact_threshold
            && Self::rewrite_compacted(&self.path, &guard.seen).is_ok()
        {
            guard.disk_lines = guard.seen.len();
        }
        if let Some(ref tr) = self.trace {
            tr.record_action(
                "AcceptHello",
                json!({
                    "sessState": "lingering",
                    "logOpen": true,
                }),
            );
        }
        Ok(hello[24])
    }
}

/// Guarded transcript session fixing upstream `NoWriteAfterClose` (`GuardedTeardown = TRUE`).
struct TranscriptInner {
    file: Option<File>,
    size: usize,
    closed: bool,
}

pub struct GuardedTranscript {
    inner: Mutex<TranscriptInner>,
    trace: Option<Arc<TraceRecorder>>,
}

impl GuardedTranscript {
    pub fn open(path: &Path) -> io::Result<Self> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let file = OpenOptions::new().create(true).append(true).open(path)?;
        Ok(Self {
            inner: Mutex::new(TranscriptInner {
                file: Some(file),
                size: 0,
                closed: false,
            }),
            trace: None,
        })
    }

    pub fn with_trace(mut self, trace: Arc<TraceRecorder>) -> Self {
        self.trace = Some(trace);
        self
    }

    /// Acquire a shared control-path reference while the session is open.
    pub fn acquire_ctl_ref(self: &Arc<Self>) -> Arc<Self> {
        if !self.is_closed()
            && let Some(ref tr) = self.trace
        {
            tr.record_action("CtlGrabRef", json!({ "ctlState": "has_ref" }));
        }
        Arc::clone(self)
    }

    /// Write a note if and only if the session is still open. Never writes after close.
    pub fn write_note(&self, text: &str) -> bool {
        let Ok(mut g) = self.inner.lock() else {
            return false;
        };
        if g.closed {
            if let Some(ref tr) = self.trace {
                tr.record_action(
                    "CtlAcquireAndWrite",
                    json!({ "ctlState": "idle", "writeAfterClose": false }),
                );
            }
            return false;
        }
        if let Some(ref mut f) = g.file {
            let line = format!("\n[{}] {text}\n", now_iso());
            let _ = f.write_all(line.as_bytes());
            return true;
        }
        false
    }

    /// Append bounded peer telemetry bytes (capped at `MAX_TRANSCRIPT_BYTES`).
    pub fn write_peer_bytes(&self, data: &[u8]) -> usize {
        let Ok(mut g) = self.inner.lock() else {
            return 0;
        };
        if g.closed {
            if let Some(ref tr) = self.trace {
                tr.record_action(
                    "CtlAcquireAndWrite",
                    json!({ "ctlState": "idle", "writeAfterClose": false }),
                );
            }
            return 0;
        }
        let allowed = MAX_TRANSCRIPT_BYTES.saturating_sub(g.size);
        let to_write = allowed.min(data.len());
        if to_write > 0
            && let Some(ref mut f) = g.file
        {
            let _ = f.write_all(&data[..to_write]);
        }
        g.size += data.len();
        to_write
    }

    /// Atomically transition to `closed` and drop the underlying file handle under mutex.
    pub fn close(&self) -> usize {
        let Ok(mut g) = self.inner.lock() else {
            return 0;
        };
        if !g.closed {
            if let Some(ref tr) = self.trace {
                tr.record_action(
                    "ServeBeginClose",
                    json!({ "sessState": "closing", "sessLock": "serve" }),
                );
            }
            if let Some(ref mut f) = g.file {
                let _ = f.flush();
            }
            g.file = None;
            g.closed = true;
            if let Some(ref tr) = self.trace {
                tr.record_action(
                    "ServeFinishClose",
                    json!({
                        "sessState": "closed",
                        "logOpen": false,
                        "sessLock": "free",
                    }),
                );
            }
        }
        g.size
    }

    pub fn is_closed(&self) -> bool {
        self.inner.lock().map(|g| g.closed).unwrap_or(true)
    }
}

pub fn parse_allowlist(text: &str) -> Vec<IpNet> {
    text.lines()
        .filter_map(|line| {
            let clean = line.split('#').next().unwrap_or("").trim();
            if clean.is_empty() {
                return None;
            }
            clean
                .parse::<IpNet>()
                .ok()
                .or_else(|| clean.parse::<IpAddr>().ok().map(IpNet::from))
        })
        .collect()
}

pub fn ip_in_allowlist(ip: IpAddr, nets: &[IpNet]) -> bool {
    let normalized = match ip {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(v6)),
        v4 => v4,
    };
    nets.iter().any(|n| n.contains(&normalized))
}

/// Write sensitive key/token material with mode `0o600` (no world/group readable window).
pub fn write_secret_file(path: &Path, content: &[u8]) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut f = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .mode(0o600)
        .open(path)?;
    f.write_all(content)?;
    f.sync_all()?;
    drop(f);
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    Ok(())
}

/// Generate a self-signed P-256 certificate, private key PEM (`0o600`), and SHA-256 pin hex.
/// Sets `0o700` permissions on `dir`.
pub fn generate_self_signed_tls(dir: &Path) -> Result<(PathBuf, PathBuf, String), ListenerError> {
    fs::create_dir_all(dir)?;
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    let cert_path = dir.join("fullchain.pem");
    let key_path = dir.join("privkey.pem");
    let pin_path = dir.join("pin.hex");

    let key_pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
        .map_err(|e| ListenerError::Cert(e.to_string()))?;
    let mut params = rcgen::CertificateParams::new(vec!["localhost".to_string()])
        .map_err(|e| ListenerError::Cert(e.to_string()))?;
    params.distinguished_name = rcgen::DistinguishedName::new();
    let cert = params
        .self_signed(&key_pair)
        .map_err(|e| ListenerError::Cert(e.to_string()))?;
    let pin_hex = hex::encode(sha256(&[cert.der().as_ref()]));

    fs::write(&cert_path, cert.pem())?;
    write_secret_file(&key_path, key_pair.serialize_pem().as_bytes())?;
    fs::write(&pin_path, format!("{pin_hex}\n"))?;
    Ok((cert_path, key_path, pin_hex))
}

pub fn build_tls_acceptor(cert_path: &Path, key_path: &Path) -> Result<TlsAcceptor, ListenerError> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(cert_path)
        .map_err(|e| ListenerError::Tls(e.to_string()))?
        .collect::<Result<_, _>>()
        .map_err(|e| ListenerError::Tls(e.to_string()))?;
    let key: PrivateKeyDer<'static> = PrivateKeyDer::from_pem_file(key_path)
        .map_err(|e| ListenerError::Tls(e.to_string()))?;
    let cfg = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| ListenerError::Tls(e.to_string()))?;
    Ok(TlsAcceptor::from(Arc::new(cfg)))
}

pub struct ListenerConfig {
    pub link_key: Vec<u8>,
    pub log_dir: PathBuf,
    pub allowlist: Vec<IpNet>,
    pub probe_hold: Duration,
    pub passive_linger: Duration,
    pub replay_cache: Arc<ReplayCache>,
}

impl ListenerConfig {
    pub fn append_index(&self, rec: Value) {
        let p = self.log_dir.join("sessions.jsonl");
        let mut obj = serde_json::Map::new();
        obj.insert("ts".into(), json!(now_iso()));
        if let Value::Object(map) = rec {
            for (k, v) in map {
                obj.insert(k, v);
            }
        }
        if let Ok(line) = serde_json::to_string(&Value::Object(obj)) {
            let _ = append_jsonl_default(&p, &line);
        }
    }

    /// Mark any `open` sessions from a previous run as `expired` on daemon startup.
    pub fn close_stale(&self) {
        let p = self.log_dir.join("sessions.jsonl");
        let Ok(f) = File::open(&p) else {
            return;
        };
        let mut last: HashMap<String, Value> = HashMap::new();
        for line in BufReader::new(f).lines().map_while(Result::ok) {
            if let Ok(v) = serde_json::from_str::<Value>(&line)
                && let Some(id) = v.get("id").and_then(Value::as_str)
            {
                last.insert(id.to_string(), v);
            }
        }
        for (_, mut rec) in last {
            if rec.get("state").and_then(Value::as_str) == Some("open") {
                if let Value::Object(ref mut m) = rec {
                    m.remove("ts");
                    m.insert("state".into(), json!("expired"));
                    m.insert("note".into(), json!("listener restarted"));
                }
                self.append_index(rec);
            }
        }
    }
}

fn origin_name(b: u8) -> &'static str {
    match b {
        b'b' => "build-backend",
        b'i' => "import",
        _ => "unknown",
    }
}

fn new_session_id() -> String {
    let mut rnd = [0u8; 2];
    rand::thread_rng().fill_bytes(&mut rnd);
    format!(
        "{}-{}",
        format_utc_compact_now(),
        hex::encode(rnd)
    )
}

/// Handle one accepted TLS connection passively:
/// - Invalid/replayed/expired hello -> send ZERO bytes, hold silently for `probe_hold`, log `probe`.
/// - Valid hello outside allowlist -> send ZERO bytes, log `seen`, close.
/// - Valid hello inside allowlist -> send 1-byte ack `0x01`, passively record incoming peer telemetry
///   for up to `passive_linger`, atomically close transcript under lock, log `recorded`.
pub async fn handle_tls_connection(
    cfg: Arc<ListenerConfig>,
    acceptor: TlsAcceptor,
    stream: TcpStream,
    peer: SocketAddr,
) {
    let Ok(mut tls) = timeout(Duration::from_secs(20), acceptor.accept(stream))
        .await
        .ok()
        .and_then(Result::ok)
        .ok_or(())
    else {
        return;
    };
    let sid = new_session_id();
    let start = now_iso();
    let ip = peer.ip();

    let mut hello = [0u8; HELLO_LEN];
    let read_res = timeout(Duration::from_secs(8), tls.read_exact(&mut hello)).await;
    let hello_slice: &[u8] = match read_res {
        Ok(Ok(_)) => &hello[..],
        _ => &[],
    };

    match cfg
        .replay_cache
        .verify_and_record(&cfg.link_key, hello_slice, now_secs())
    {
        Err(reason) => {
            cfg.append_index(json!({
                "id": sid,
                "peer": ip.to_string(),
                "port": peer.port(),
                "start": start,
                "state": "probe",
                "reason": reason,
            }));
            // Silent tarpit: never send a single byte; drain input until probe_hold expires.
            let mut sink = [0u8; 4096];
            let _ = timeout(cfg.probe_hold, async {
                while let Ok(n) = tls.read(&mut sink).await {
                    if n == 0 {
                        break;
                    }
                }
            })
            .await;
            let _ = tls.shutdown().await;
        }
        Ok(origin_byte) => {
            let origin = origin_name(origin_byte);
            if !ip_in_allowlist(ip, &cfg.allowlist) {
                cfg.append_index(json!({
                    "id": sid,
                    "peer": ip.to_string(),
                    "port": peer.port(),
                    "start": start,
                    "origin": origin,
                    "state": "seen",
                }));
                let _ = tls.shutdown().await;
                return;
            }
            let transcript_path = cfg.log_dir.join(format!("{sid}.log"));
            cfg.append_index(json!({
                "id": sid,
                "peer": ip.to_string(),
                "port": peer.port(),
                "start": start,
                "origin": origin,
                "transcript": transcript_path.to_string_lossy(),
                "state": "open",
            }));
            let Ok(transcript) = GuardedTranscript::open(&transcript_path) else {
                let _ = tls.shutdown().await;
                return;
            };
            transcript.write_note(&format!(
                "session {sid} peer {ip}:{} origin={origin} mode=passive",
                peer.port()
            ));
            // Acknowledge authenticated beacon with single 0x01 byte (no commands ever sent)
            if tls.write_all(&[0x01]).await.is_ok() {
                let _ = tls.flush().await;
                let mut buf = [0u8; 4096];
                let _ = timeout(cfg.passive_linger, async {
                    while let Ok(n) = tls.read(&mut buf).await {
                        if n == 0 {
                            break;
                        }
                        transcript.write_peer_bytes(&buf[..n]);
                    }
                })
                .await;
            }
            let total = transcript.close();
            cfg.append_index(json!({
                "id": sid,
                "peer": ip.to_string(),
                "port": peer.port(),
                "start": start,
                "origin": origin,
                "bytes_received": total,
                "state": "recorded",
            }));
            let _ = tls.shutdown().await;
        }
    }
}

pub async fn serve(
    listener: TcpListener,
    acceptor: TlsAcceptor,
    cfg: Arc<ListenerConfig>,
) -> io::Result<()> {
    cfg.close_stale();
    loop {
        let (stream, peer) = listener.accept().await?;
        let c = Arc::clone(&cfg);
        let a = acceptor.clone();
        tokio::spawn(async move {
            handle_tls_connection(c, a, stream, peer).await;
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn replay_cache_survives_daemon_restart() {
        let tmp = tempdir().unwrap();
        let replay_path = tmp.path().join("seen_hellos.log");
        let link_key = [0xABu8; 32];
        let now = now_secs();
        let hello = build_hello(&link_key, now, [0x11u8; 16], b'i');

        // Run 1: accepts hello once, rejects immediate replay
        {
            let cache = ReplayCache::load(replay_path.clone(), HELLO_WINDOW_SECS).unwrap();
            assert_eq!(cache.verify_and_record(&link_key, &hello, now), Ok(b'i'));
            assert_eq!(
                cache.verify_and_record(&link_key, &hello, now),
                Err("replayed hello")
            );
        }

        // Run 2 (simulated daemon restart): MUST still reject replayed hello!
        {
            let cache_restarted = ReplayCache::load(replay_path, HELLO_WINDOW_SECS).unwrap();
            assert_eq!(
                cache_restarted.verify_and_record(&link_key, &hello, now + 1),
                Err("replayed hello")
            );
        }
    }

    #[test]
    fn guarded_transcript_prevents_write_after_close() {
        let tmp = tempdir().unwrap();
        let t = GuardedTranscript::open(&tmp.path().join("s1.log")).unwrap();
        assert!(t.write_note("hello"));
        assert_eq!(t.write_peer_bytes(b"telemetry"), 9);
        assert_eq!(t.close(), 9);
        assert!(t.is_closed());
        // Any concurrent writer arriving after close gets false / 0 instead of I/O panic
        assert!(!t.write_note("late-write"));
        assert_eq!(t.write_peer_bytes(b"late-bytes"), 0);
    }

    #[test]
    fn allowlist_and_tls_cert_generation() {
        let nets = parse_allowlist("127.0.0.0/8 # loopback\n10.0.0.1\n::1/128\n");
        assert!(ip_in_allowlist("127.0.0.1".parse().unwrap(), &nets));
        assert!(ip_in_allowlist("::ffff:127.0.0.1".parse().unwrap(), &nets));
        assert!(!ip_in_allowlist("192.0.2.1".parse().unwrap(), &nets));

        let tmp = tempdir().unwrap();
        let tls_dir = tmp.path().join("tls");
        let (cert, key, pin) = generate_self_signed_tls(&tls_dir).unwrap();
        assert_eq!(pin.len(), 64);
        assert_eq!(
            fs::metadata(&tls_dir).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(
            fs::metadata(&key).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let tok = tmp.path().join("link.token");
        write_secret_file(&tok, b"secret-token\n").unwrap();
        assert_eq!(
            fs::metadata(&tok).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert!(build_tls_acceptor(&cert, &key).is_ok());
    }

    #[tokio::test]
    async fn live_tls_loopback_probe_seen_and_recorded() {
        let tmp = tempdir().unwrap();
        let tls_dir = tmp.path().join("tls");
        let (cert_path, key_path, _) = generate_self_signed_tls(&tls_dir).unwrap();
        let acceptor = build_tls_acceptor(&cert_path, &key_path).unwrap();

        // Build TLS client trusting the generated self-signed certificate for "localhost"
        let mut roots = rustls::RootCertStore::empty();
        let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(&cert_path)
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        for c in certs {
            roots.add(c).unwrap();
        }
        let client_cfg = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let connector = tokio_rustls::TlsConnector::from(Arc::new(client_cfg));

        let link_key = [0x5Au8; 32];

        // Server 1: allowlist includes loopback 127.0.0.0/8 (tests probe, recorded, and replay probe)
        let log_dir_1 = tmp.path().join("logs1");
        let replay_1 = Arc::new(
            ReplayCache::load(log_dir_1.join("seen_hellos.log"), HELLO_WINDOW_SECS).unwrap(),
        );
        let cfg_1 = Arc::new(ListenerConfig {
            link_key: link_key.to_vec(),
            log_dir: log_dir_1.clone(),
            allowlist: parse_allowlist("127.0.0.0/8\n"),
            probe_hold: Duration::from_millis(40),
            passive_linger: Duration::from_millis(150),
            replay_cache: replay_1,
        });
        let listener_1 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr_1 = listener_1.local_addr().unwrap();
        let srv_1 = tokio::spawn(serve(listener_1, acceptor.clone(), cfg_1));

        // (a) Invalid hello -> 0 bytes returned, logged as state="probe"
        {
            let tcp = TcpStream::connect(addr_1).await.unwrap();
            let sni = rustls::pki_types::ServerName::try_from("localhost").unwrap();
            let mut tls = connector.connect(sni, tcp).await.unwrap();
            tls.write_all(&[0u8; HELLO_LEN]).await.unwrap();
            tls.flush().await.unwrap();
            let mut resp = Vec::new();
            let _ = tls.read_to_end(&mut resp).await;
            assert!(resp.is_empty(), "invalid hello must receive 0 bytes");
        }

        // (c) Valid allowlisted hello -> receives 0x01 ack, records telemetry transcript, state="recorded"
        let valid_hello = build_hello(&link_key, now_secs(), [0x22u8; 16], b'i');
        {
            let tcp = TcpStream::connect(addr_1).await.unwrap();
            let sni = rustls::pki_types::ServerName::try_from("localhost").unwrap();
            let mut tls = connector.connect(sni, tcp).await.unwrap();
            tls.write_all(&valid_hello).await.unwrap();
            tls.flush().await.unwrap();
            let mut ack = [0u8; 1];
            tls.read_exact(&mut ack).await.unwrap();
            assert_eq!(ack, [0x01], "allowlisted valid hello must receive 0x01 ack");
            tls.write_all(b"defensive-telemetry-banner\n")
                .await
                .unwrap();
            tls.flush().await.unwrap();
            let _ = tls.shutdown().await;
        }

        // (a2) Replayed valid hello -> 0 bytes returned, logged as state="probe"
        {
            let tcp = TcpStream::connect(addr_1).await.unwrap();
            let sni = rustls::pki_types::ServerName::try_from("localhost").unwrap();
            let mut tls = connector.connect(sni, tcp).await.unwrap();
            tls.write_all(&valid_hello).await.unwrap();
            tls.flush().await.unwrap();
            let mut resp = Vec::new();
            let _ = tls.read_to_end(&mut resp).await;
            assert!(resp.is_empty(), "replayed hello must receive 0 bytes");
        }

        // Wait briefly for handlers to finish flushing sessions.jsonl
        tokio::time::sleep(Duration::from_millis(80)).await;
        srv_1.abort();

        let lines_1: Vec<Value> = fs::read_to_string(log_dir_1.join("sessions.jsonl"))
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        let probe_count = lines_1
            .iter()
            .filter(|v| v["state"].as_str() == Some("probe"))
            .count();
        assert_eq!(
            probe_count, 2,
            "both invalid and replayed hellos must log state=probe"
        );
        let recorded = lines_1
            .iter()
            .find(|v| v["state"].as_str() == Some("recorded"))
            .expect("allowlisted valid hello must log state=recorded");
        let rec_sid = recorded["id"].as_str().unwrap();
        assert_eq!(
            recorded["bytes_received"].as_u64(),
            Some(b"defensive-telemetry-banner\n".len() as u64)
        );
        let opened = lines_1
            .iter()
            .find(|v| v["state"].as_str() == Some("open") && v["id"].as_str() == Some(rec_sid))
            .expect("allowlisted valid hello must log state=open with transcript path");
        let transcript_path = PathBuf::from(opened["transcript"].as_str().unwrap());
        let transcript_data = fs::read_to_string(&transcript_path).unwrap();
        assert!(
            transcript_data.contains("defensive-telemetry-banner"),
            "transcript must record peer telemetry bytes"
        );

        // Server 2: allowlist excludes loopback (198.51.100.0/24) -> valid hello logs state="seen" and sends 0 bytes
        let log_dir_2 = tmp.path().join("logs2");
        let replay_2 = Arc::new(
            ReplayCache::load(log_dir_2.join("seen_hellos.log"), HELLO_WINDOW_SECS).unwrap(),
        );
        let cfg_2 = Arc::new(ListenerConfig {
            link_key: link_key.to_vec(),
            log_dir: log_dir_2.clone(),
            allowlist: parse_allowlist("198.51.100.0/24\n"),
            probe_hold: Duration::from_millis(40),
            passive_linger: Duration::from_millis(150),
            replay_cache: replay_2,
        });
        let listener_2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr_2 = listener_2.local_addr().unwrap();
        let srv_2 = tokio::spawn(serve(listener_2, acceptor, cfg_2));

        let seen_hello = build_hello(&link_key, now_secs(), [0x33u8; 16], b'b');
        {
            let tcp = TcpStream::connect(addr_2).await.unwrap();
            let sni = rustls::pki_types::ServerName::try_from("localhost").unwrap();
            let mut tls = connector.connect(sni, tcp).await.unwrap();
            tls.write_all(&seen_hello).await.unwrap();
            tls.flush().await.unwrap();
            let mut resp = Vec::new();
            let _ = tls.read_to_end(&mut resp).await;
            assert!(
                resp.is_empty(),
                "non-allowlisted valid hello must receive 0 bytes"
            );
        }

        tokio::time::sleep(Duration::from_millis(80)).await;
        srv_2.abort();

        let lines_2: Vec<Value> = fs::read_to_string(log_dir_2.join("sessions.jsonl"))
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert!(
            lines_2.iter().any(|v| v["state"].as_str() == Some("seen")
                && v["origin"].as_str() == Some("build-backend")),
            "valid hello outside allowlist must log state=seen"
        );
    }

    #[test]
    fn replay_cache_compaction_prunes_expired_and_preserves_active_defense() {
        let tmp = tempfile::tempdir().unwrap();
        let replay_path = tmp.path().join("seen_hellos.log");
        let key = [0x33u8; 32];
        let now = now_secs();

        // Seed stale expired lines directly on disk alongside a live hello
        fs::write(
            &replay_path,
            format!(
                "deadbeef01 {}\ndeadbeef02 {}\n",
                now - 500,
                now - 10
            ),
        )
        .unwrap();

        let cache = ReplayCache::load(replay_path.clone(), HELLO_WINDOW_SECS)
            .unwrap()
            .with_compact_threshold(2);

        // Load should have compacted the expired entries away
        assert_eq!(fs::read_to_string(&replay_path).unwrap().lines().count(), 0);

        let h_old = build_hello(&key, now - 60, [1u8; 16], 1);
        let h_live = build_hello(&key, now, [2u8; 16], 1);
        assert_eq!(cache.verify_and_record(&key, &h_old, now - 60).unwrap(), 1);
        // At `now`, h_old's expiry is `(now - 60) + 2*120 + 5 = now + 185` (still live!)
        assert_eq!(cache.verify_and_record(&key, &h_live, now).unwrap(), 1);

        // Both must be rejected on replay even after threshold compaction
        assert_eq!(
            cache.verify_and_record(&key, &h_old, now).unwrap_err(),
            "replayed hello"
        );
        assert_eq!(
            cache.verify_and_record(&key, &h_live, now).unwrap_err(),
            "replayed hello"
        );

        // Advance time past h_old's expiry (`now + 200`), keeping h_live active (`now + 245`)
        let retained = cache.compact(now + 200).unwrap();
        assert_eq!(retained, 1);
        assert_eq!(fs::read_to_string(&replay_path).unwrap().lines().count(), 1);

        // Reload after restart and verify h_live is still rejected on replay
        let reloaded = ReplayCache::load(replay_path, HELLO_WINDOW_SECS).unwrap();
        assert_eq!(
            reloaded.verify_and_record(&key, &h_live, now + 50).unwrap_err(),
            "replayed hello"
        );
    }

    #[test]
    fn replay_cache_rejects_extreme_i64_timestamps_without_overflow() {
        let tmp = tempfile::tempdir().unwrap();
        let replay_path = tmp.path().join("seen_hellos_extreme.log");
        let cache = ReplayCache::load(replay_path, HELLO_WINDOW_SECS).unwrap();
        let key = [0x44u8; 32];
        let now = 1_764_547_200i64;

        for (i, extreme) in [i64::MIN, i64::MAX, i64::MIN + 1, i64::MAX - 1]
            .into_iter()
            .enumerate()
        {
            let hello = build_hello(&key, extreme, [i as u8 + 1; 16], 1);
            assert_eq!(
                cache.verify_and_record(&key, &hello, now).unwrap_err(),
                "expired hello",
                "listener replay cache must reject extreme timestamp {extreme} without overflow"
            );
        }
    }
}
