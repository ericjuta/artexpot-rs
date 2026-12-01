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
use artexpot_proto::trace::TraceRecorder;
use chrono::Utc;
use ipnet::IpNet;
use rand::RngCore;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, Write};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;
use tokio_rustls::TlsAcceptor;

pub const HELLO_LEN: usize = 57;
pub const HELLO_HEADER_LEN: usize = 25; // 8-byte ts + 16-byte nonce + 1-byte origin
pub const HELLO_WINDOW_SECS: i64 = 120;
pub const DEFAULT_PROBE_HOLD_SECS: u64 = 20;
pub const MAX_TRANSCRIPT_BYTES: usize = 4 << 20;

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
    Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string()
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

/// Durable replay cache for 57-byte hellos (`PersistSeenHellos = TRUE`).
pub struct ReplayCache {
    path: PathBuf,
    window_secs: i64,
    seen: Mutex<HashMap<String, i64>>,
    trace: Option<Arc<TraceRecorder>>,
}

impl ReplayCache {
    pub fn load(path: PathBuf, window_secs: i64) -> io::Result<Self> {
        let mut seen = HashMap::new();
        let now = now_secs();
        if path.exists() {
            let f = File::open(&path)?;
            for line in BufReader::new(f).lines() {
                let line = line?;
                let mut parts = line.split_whitespace();
                if let (Some(key), Some(exp_str)) = (parts.next(), parts.next())
                    && let Ok(exp) = exp_str.parse::<i64>()
                    && exp >= now
                {
                    seen.insert(key.to_string(), exp);
                }
            }
        }
        Ok(Self {
            path,
            window_secs,
            seen: Mutex::new(seen),
            trace: None,
        })
    }

    pub fn with_trace(mut self, trace: Arc<TraceRecorder>) -> Self {
        self.trace = Some(trace);
        self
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
        if (now - ts).abs() > self.window_secs {
            return Err("expired hello");
        }

        // Key on ALL 25 signed header bytes (timestamp || nonce || origin)
        let key_hex = hex::encode(sha256(&[&hello[..HELLO_HEADER_LEN]]));
        let expiry = now + 2 * self.window_secs + 5;

        let mut guard = self.seen.lock().map_err(|_| "lock poisoned")?;
        guard.retain(|_, exp| *exp >= now);
        if guard.contains_key(&key_hex) {
            return Err("replayed hello");
        }
        guard.insert(key_hex.clone(), expiry);

        if let Some(parent) = self.path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        if let Ok(mut f) = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
        {
            let _ = writeln!(f, "{key_hex} {expiry}");
            let _ = f.sync_all();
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
        })
    }

    /// Write a note if and only if the session is still open. Never writes after close.
    pub fn write_note(&self, text: &str) -> bool {
        let Ok(mut g) = self.inner.lock() else {
            return false;
        };
        if g.closed {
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
            if let Some(ref mut f) = g.file {
                let _ = f.flush();
            }
            g.file = None;
            g.closed = true;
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

/// Generate a self-signed P-256 certificate, private key PEM, and SHA-256 certificate pin hex.
pub fn generate_self_signed_tls(dir: &Path) -> Result<(PathBuf, PathBuf, String), ListenerError> {
    fs::create_dir_all(dir)?;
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
    fs::write(&key_path, key_pair.serialize_pem())?;
    fs::write(&pin_path, format!("{pin_hex}\n"))?;
    Ok((cert_path, key_path, pin_hex))
}

pub fn build_tls_acceptor(cert_path: &Path, key_path: &Path) -> Result<TlsAcceptor, ListenerError> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let cert_file = File::open(cert_path)?;
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut BufReader::new(cert_file))
        .collect::<Result<_, _>>()
        .map_err(|e| ListenerError::Tls(e.to_string()))?;
    let key_file = File::open(key_path)?;
    let key: PrivateKeyDer<'static> = rustls_pemfile::private_key(&mut BufReader::new(key_file))
        .map_err(|e| ListenerError::Tls(e.to_string()))?
        .ok_or_else(|| ListenerError::Tls("no private key in PEM".into()))?;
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
        let _ = fs::create_dir_all(&self.log_dir);
        let p = self.log_dir.join("sessions.jsonl");
        let mut obj = serde_json::Map::new();
        obj.insert("ts".into(), json!(now_iso()));
        if let Value::Object(map) = rec {
            for (k, v) in map {
                obj.insert(k, v);
            }
        }
        if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(p)
            && let Ok(line) = serde_json::to_string(&Value::Object(obj))
        {
            let _ = writeln!(f, "{line}");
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
        Utc::now().format("%Y%m%d-%H%M%S"),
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
        let (cert, key, pin) = generate_self_signed_tls(tmp.path()).unwrap();
        assert_eq!(pin.len(), 64);
        assert!(build_tls_acceptor(&cert, &key).is_ok());
    }
}
