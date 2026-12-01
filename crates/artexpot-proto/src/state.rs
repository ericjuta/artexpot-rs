//! Cross-process `flock`-coordinated persistent state store for ArtexPot v2.
//!
//! Fixes the three persistence/concurrency bugs proved by `everystate`:
//! 1. `NoZombieRegistration` & `NoLostForceRegister`: all registration reads and
//!    writes acquire an exclusive advisory `flock` on `<v2>/.state.lock`.
//! 2. `NoTempFileCollision`: temp files use PID + monotonic atomic counter, never
//!    PID alone, so concurrent threads never clobber each other's temp files.
//! 3. `ResultWriteOnce`: write-once result files use `OpenOptions::create_new(true)`
//!    (`O_CREAT | O_EXCL`) rather than a racy `exists()` check followed by `replace()`.

use crate::crypto::{generate_dh_keypair, modp2048_generator, modp2048_prime, to_fixed_256};
use crate::gate::{GATE_PATTERN, is_valid_canary, is_valid_id, is_valid_sid};
use crate::trace::TraceRecorder;
use num_bigint::BigUint;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::HashSet;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;

static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

/// Default per-file byte limit before rotating `<file>` -> `<file>.1` (10 MiB).
pub const DEFAULT_MAX_LOG_BYTES: u64 = 10 * 1024 * 1024;

/// Resolve the configured maximum JSONL log size from `ARTEXPOT_MAX_LOG_BYTES`
/// (falling back to `DEFAULT_MAX_LOG_BYTES` when unset or invalid).
pub fn configured_max_log_bytes() -> u64 {
    std::env::var("ARTEXPOT_MAX_LOG_BYTES")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .filter(|&v| v > 0)
        .unwrap_or(DEFAULT_MAX_LOG_BYTES)
}

/// Compute the rotated sibling path (`<file>` -> `<file>.1`).
pub fn rotated_log_path(path: &Path) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(".1");
    PathBuf::from(os)
}

/// Append a single JSONL line to `path` under a dedicated sibling `flock`,
/// atomically rotating `<file>` -> `<file>.1` when the current file size reaches
/// or exceeds `max_bytes`.
pub fn append_jsonl_bounded(path: &Path, line: &str, max_bytes: u64) -> io::Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let fname = path.file_name().and_then(|s| s.to_str()).unwrap_or("log");
    let lock_path = path.with_file_name(format!(".{fname}.rot.lock"));
    let _guard = FileLock::acquire(&lock_path)?;

    let limit = max_bytes.max(1);
    if let Ok(meta) = fs::metadata(path)
        && meta.len() >= limit
    {
        let backup = rotated_log_path(path);
        fs::rename(path, &backup)?;
    }

    let mut f = OpenOptions::new().create(true).append(true).open(path)?;
    writeln!(f, "{line}")?;
    Ok(())
}

/// Append a single JSONL line using the `ARTEXPOT_MAX_LOG_BYTES` limit (default 10 MiB).
pub fn append_jsonl_default(path: &Path, line: &str) -> io::Result<()> {
    append_jsonl_bounded(path, line, configured_max_log_bytes())
}

/// Read a secret from a regular, non-symlink file with owner-only permissions
/// (`mode & 0o077 == 0`, e.g. `0600` or `0400`). Trims surrounding whitespace
/// and rejects empty secrets.
pub fn read_secret_file(path: &Path) -> io::Result<String> {
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "secret file {} must be a regular non-symlink file",
                path.display()
            ),
        ));
    }
    let mode = meta.permissions().mode() & 0o777;
    if mode & 0o077 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "secret file {} has insecure permissions {:04o}; expected owner-only (0600)",
                path.display(),
                mode
            ),
        ));
    }
    let raw = fs::read_to_string(path)?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("secret file {} is empty", path.display()),
        ));
    }
    Ok(trimmed.to_string())
}

#[derive(Debug, Error)]
pub enum StateError {
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("invalid canary: {0}")]
    InvalidCanary(String),
    #[error("invalid identifier: {0}")]
    InvalidId(String),
    #[error("registration already exists for canary {0}")]
    AlreadyRegistered(String),
    #[error("invalid hex in state file: {0}")]
    InvalidHex(String),
}

/// RAII exclusive POSIX `flock` guard.
pub struct FileLock {
    file: File,
}

impl FileLock {
    pub fn acquire(path: &Path) -> io::Result<Self> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(path)?;
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self { file })
    }
}

impl Drop for FileLock {
    fn drop(&mut self) {
        unsafe {
            libc::flock(self.file.as_raw_fd(), libc::LOCK_UN);
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerConf {
    pub path: String,
    pub gate: String,
    pub life: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DhFile {
    pub s: String,
    pub created: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Registration {
    pub canary: String,
    pub kc: String,
    pub created: f64,
    pub na: f64,
    pub max: u32,
    pub used: u32,
    pub sids: Vec<String>,
    #[serde(default = "default_gen")]
    pub generation: u64,
}

fn default_gen() -> u64 {
    1
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QueuedDirective {
    pub id: String,
    pub sha: String,
    pub p: String,
    pub s: String,
}

pub fn now_epoch_f64() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

/// Current Unix timestamp in whole seconds (UTC).
pub fn utc_now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Convert Unix epoch days (1970-01-01 = 0) into Gregorian `(year, month, day)`.
/// Uses Howard Hinnant's exact civil-from-days algorithm.
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64; // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = doy - (153 * mp + 2) / 5 + 1; // [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 }; // [1, 12]
    let y = y + if m <= 2 { 1 } else { 0 };
    (y, m as u32, d as u32)
}

fn utc_parts(ts: i64) -> (i64, u32, u32, u32, u32, u32, usize) {
    let days = ts.div_euclid(86_400);
    let secs_of_day = ts.rem_euclid(86_400) as u32;
    let (year, month, day) = civil_from_days(days);
    let hour = secs_of_day / 3600;
    let min = (secs_of_day % 3600) / 60;
    let sec = secs_of_day % 60;
    // 1970-01-01 was Thursday (4 with Sun=0)
    let wday = (days + 4).rem_euclid(7) as usize;
    (year, month, day, hour, min, sec, wday)
}

/// Format a Unix timestamp in seconds as UTC RFC 3339 (`YYYY-MM-DDTHH:MM:SSZ`).
pub fn format_utc_rfc3339_secs(ts: i64) -> String {
    let (y, m, d, hh, mm, ss, _) = utc_parts(ts);
    format!("{y:04}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}Z")
}

/// Format a Unix timestamp in seconds with `.000Z` fractional seconds (`YYYY-MM-DDTHH:MM:SS.000Z`).
pub fn format_utc_iso_millis(ts: i64, millis: u32) -> String {
    let (y, m, d, hh, mm, ss, _) = utc_parts(ts);
    format!("{y:04}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}.{millis:03}Z")
}

/// Format a Unix timestamp as an IMF-fixdate / RFC 2822 GMT HTTP date (`Thu, 01 Jan 1970 00:00:00 GMT`).
pub fn format_utc_http_date(ts: i64) -> String {
    const WDAYS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let (y, m, d, hh, mm, ss, wday) = utc_parts(ts);
    let w = WDAYS[wday];
    let mon = MONTHS[(m as usize).saturating_sub(1).min(11)];
    format!("{w}, {d:02} {mon} {y:04} {hh:02}:{mm:02}:{ss:02} GMT")
}

/// Current UTC timestamp formatted as RFC 3339 (`YYYY-MM-DDTHH:MM:SSZ`).
pub fn format_utc_rfc3339_now() -> String {
    format_utc_rfc3339_secs(utc_now_unix())
}

/// Current UTC timestamp formatted compactly for filenames (`YYYYMMDD-HHMMSS`).
pub fn format_utc_compact_now() -> String {
    let (y, m, d, hh, mm, ss, _) = utc_parts(utc_now_unix());
    format!("{y:04}{m:02}{d:02}-{hh:02}{mm:02}{ss:02}")
}

pub fn now_iso() -> (f64, String) {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let t = dur.as_secs_f64();
    let iso = format_utc_iso_millis(dur.as_secs() as i64, dur.subsec_millis());
    (t, iso)
}

/// Atomically write JSON via a thread-unique temporary file + fsync + rename.
pub fn write_json_atomic<T: Serialize>(path: &Path, val: &T, mode: u32) -> Result<(), StateError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let fname = path.file_name().and_then(|s| s.to_str()).unwrap_or("file");
    let tmp = path.with_file_name(format!(".{fname}.{}.{seq}.tmp", std::process::id()));
    let bytes = serde_json::to_vec(val)?;
    {
        let mut f = OpenOptions::new().write(true).create_new(true).open(&tmp)?;
        f.set_permissions(fs::Permissions::from_mode(mode))?;
        f.write_all(&bytes)?;
        f.sync_all()?;
    }
    fs::rename(&tmp, path)?;
    Ok(())
}

/// Strict write-once JSON creation using kernel `O_CREAT | O_EXCL` (`create_new(true)`).
/// Returns `Ok(true)` if written, `Ok(false)` if the target already existed.
pub fn write_json_once<T: Serialize>(path: &Path, val: &T, mode: u32) -> Result<bool, StateError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let bytes = serde_json::to_vec(val)?;
    match OpenOptions::new().write(true).create_new(true).open(path) {
        Ok(mut f) => {
            f.set_permissions(fs::Permissions::from_mode(mode))?;
            f.write_all(&bytes)?;
            f.sync_all()?;
            Ok(true)
        }
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Ok(false),
        Err(e) => Err(StateError::Io(e)),
    }
}

#[derive(Debug, Clone)]
pub struct StateStore {
    v2_dir: PathBuf,
    trace: Option<Arc<TraceRecorder>>,
}

impl StateStore {
    pub fn new(v2_dir: impl Into<PathBuf>) -> Self {
        Self {
            v2_dir: v2_dir.into(),
            trace: None,
        }
    }

    pub fn with_trace(mut self, trace: Arc<TraceRecorder>) -> Self {
        self.trace = Some(trace);
        self
    }

    pub fn trace(&self) -> Option<&Arc<TraceRecorder>> {
        self.trace.as_ref()
    }

    pub fn v2_dir(&self) -> &Path {
        &self.v2_dir
    }

    pub fn lock_path(&self) -> PathBuf {
        self.v2_dir.join(".state.lock")
    }

    pub fn lock(&self) -> Result<FileLock, StateError> {
        Ok(FileLock::acquire(&self.lock_path())?)
    }

    /// Initialize state directories, DH static server secret (if absent), and server config.
    /// Returns the 256-byte server static DH public value `S = 2^s mod P` as lowercase hex.
    pub fn init(&self, path: &str, life: u64) -> Result<String, StateError> {
        fs::create_dir_all(&self.v2_dir)?;
        let _guard = self.lock()?;
        for sub in ["reg", "sessions", "queue", "delivered", "results"] {
            fs::create_dir_all(self.v2_dir.join(sub))?;
        }
        let dh_path = self.v2_dir.join("dh.json");
        let s_priv = if dh_path.exists() {
            let dh: DhFile = serde_json::from_slice(&fs::read(&dh_path)?)?;
            BigUint::parse_bytes(dh.s.as_bytes(), 16)
                .ok_or_else(|| StateError::InvalidHex("dh.json s".into()))?
        } else {
            let (s_exp, _) = generate_dh_keypair();
            let dh = DhFile {
                s: format!("{s_exp:x}"),
                created: now_epoch_f64(),
            };
            write_json_atomic(&dh_path, &dh, 0o600)?;
            self.append_event("dh_key_created", false, json!({}))?;
            s_exp
        };
        let conf = ServerConf {
            path: path.to_string(),
            gate: GATE_PATTERN.to_string(),
            life,
        };
        write_json_atomic(&self.v2_dir.join("conf.json"), &conf, 0o644)?;
        let s_pub = modp2048_generator().modpow(&s_priv, modp2048_prime());
        Ok(hex::encode(to_fixed_256(&s_pub)))
    }

    pub fn load_conf(&self) -> Result<ServerConf, StateError> {
        Ok(serde_json::from_slice(&fs::read(
            self.v2_dir.join("conf.json"),
        )?)?)
    }

    pub fn load_dh_secret(&self) -> Result<BigUint, StateError> {
        let dh: DhFile = serde_json::from_slice(&fs::read(self.v2_dir.join("dh.json"))?)?;
        BigUint::parse_bytes(dh.s.as_bytes(), 16)
            .ok_or_else(|| StateError::InvalidHex("dh.json s".into()))
    }

    pub fn load_seen_a(&self) -> Result<HashSet<String>, StateError> {
        let p = self.v2_dir.join("hsA.txt");
        if !p.exists() {
            return Ok(HashSet::new());
        }
        let f = File::open(p)?;
        let mut set = HashSet::new();
        for line in BufReader::new(f).lines() {
            let line = line?;
            let trimmed = line.trim();
            if !trimmed.is_empty() {
                set.insert(trimmed.to_string());
            }
        }
        Ok(set)
    }

    pub fn append_seen_a(&self, hash_hex: &str) -> Result<(), StateError> {
        let mut f = OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.v2_dir.join("hsA.txt"))?;
        writeln!(f, "{hash_hex}")?;
        f.sync_all()?;
        Ok(())
    }

    pub fn reg_path(&self, canary: &str) -> PathBuf {
        self.v2_dir.join("reg").join(format!("{canary}.json"))
    }

    fn gen_path(&self, canary: &str) -> PathBuf {
        self.v2_dir.join("reg").join(format!(".gen-{canary}"))
    }

    fn read_generation(&self, canary: &str) -> u64 {
        fs::read_to_string(self.gen_path(canary))
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok())
            .unwrap_or(0)
    }

    fn write_generation(&self, canary: &str, gen_num: u64) -> io::Result<()> {
        let gp = self.gen_path(canary);
        if let Some(parent) = gp.parent() {
            fs::create_dir_all(parent)?;
        }
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp = gp.with_extension(format!("{}.{}.tmp", std::process::id(), seq));
        let mut f = OpenOptions::new().create_new(true).write(true).open(&tmp)?;
        writeln!(f, "{gen_num}")?;
        f.sync_all()?;
        drop(f);
        fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600))?;
        fs::rename(&tmp, &gp)?;
        Ok(())
    }

    /// Register a canary under exclusive `flock`.
    pub fn register(
        &self,
        canary: &str,
        ttl_secs: u64,
        max_sessions: u32,
        force: bool,
    ) -> Result<Registration, StateError> {
        if !is_valid_canary(canary) {
            return Err(StateError::InvalidCanary(canary.to_string()));
        }
        let _guard = self.lock()?;
        let p = self.reg_path(canary);
        let file_gen = if p.exists() {
            let existing: Registration = serde_json::from_slice(&fs::read(&p)?)?;
            if !force {
                return Err(StateError::AlreadyRegistered(canary.to_string()));
            }
            existing.generation
        } else {
            0
        };
        let prev_gen = file_gen.max(self.read_generation(canary));
        let next_gen = prev_gen + 1;
        let mut kc = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut kc);
        let now = now_epoch_f64();
        let reg = Registration {
            canary: canary.to_string(),
            kc: hex::encode(kc),
            created: (now * 1000.0).round() / 1000.0,
            na: ((now + ttl_secs as f64) * 1000.0).round() / 1000.0,
            max: max_sessions,
            used: 0,
            sids: Vec::new(),
            generation: next_gen,
        };
        write_json_atomic(&p, &reg, 0o600)?;
        self.write_generation(canary, next_gen)?;
        if force && let Some(ref tr) = self.trace {
            tr.record_action(
                "ForceRegister",
                json!({
                    "regState": "active",
                    "regGen": reg.generation,
                    "regUsed": reg.used,
                    "lostForceReg": false,
                }),
            );
        }
        self.append_event(
            "registered",
            false,
            json!({
                "canary": canary,
                "na": reg.na,
                "max": reg.max,
                "generation": reg.generation,
                "by": "artexpot-ctl"
            }),
        )?;
        Ok(reg)
    }

    /// Unregister a canary under exclusive `flock`. Returns `true` if removed.
    pub fn unregister(&self, canary: &str) -> Result<bool, StateError> {
        if !is_valid_canary(canary) {
            return Err(StateError::InvalidCanary(canary.to_string()));
        }
        let _guard = self.lock()?;
        let p = self.reg_path(canary);
        if !p.exists() {
            return Ok(false);
        }
        if let Ok(raw) = fs::read(&p)
            && let Ok(existing) = serde_json::from_slice::<Registration>(&raw)
        {
            let cur = self.read_generation(canary).max(existing.generation);
            let _ = self.write_generation(canary, cur);
        }
        fs::remove_file(&p)?;
        if let Some(ref tr) = self.trace {
            tr.record_action(
                "Unregister",
                json!({
                    "regState": "absent",
                    "zombieResurrection": false,
                }),
            );
        }
        self.append_event("unregistered", false, json!({ "canary": canary }))?;
        Ok(true)
    }

    pub fn list_registrations(&self) -> Result<Vec<Registration>, StateError> {
        let _guard = self.lock()?;
        let dir = self.v2_dir.join("reg");
        if !dir.exists() {
            return Ok(Vec::new());
        }
        let mut out = Vec::new();
        for entry in fs::read_dir(dir)? {
            let p = entry?.path();
            if p.extension().and_then(|s| s.to_str()) == Some("json")
                && let Ok(raw) = fs::read(&p)
                && let Ok(mut reg) = serde_json::from_slice::<Registration>(&raw)
            {
                // Never leak secret K_c in listings
                reg.kc.clear();
                out.push(reg);
            }
        }
        out.sort_by(|a, b| a.canary.cmp(&b.canary));
        Ok(out)
    }

    pub fn list_sessions(&self) -> Result<Vec<Value>, StateError> {
        let dir = self.v2_dir.join("sessions");
        if !dir.exists() {
            return Ok(Vec::new());
        }
        let mut out = Vec::new();
        for entry in fs::read_dir(dir)? {
            let p = entry?.path();
            if p.extension().and_then(|s| s.to_str()) == Some("json")
                && let Ok(raw) = fs::read(&p)
                && let Ok(val) = serde_json::from_slice::<Value>(&raw)
            {
                out.push(val);
            }
        }
        Ok(out)
    }

    /// Enqueue a signed directive for a live session (atomic write under flock).
    pub fn enqueue_directive(
        &self,
        canary: &str,
        sid_hex: &str,
        item: &QueuedDirective,
    ) -> Result<(), StateError> {
        if !is_valid_canary(canary) {
            return Err(StateError::InvalidCanary(canary.to_string()));
        }
        if !is_valid_sid(sid_hex) {
            return Err(StateError::InvalidId(sid_hex.to_string()));
        }
        if !is_valid_id(&item.id) {
            return Err(StateError::InvalidId(item.id.clone()));
        }
        let _guard = self.lock()?;
        let qd = self.v2_dir.join("queue").join(sid_hex);
        fs::create_dir_all(&qd)?;
        let fp = qd.join(format!("{}.json", item.id));
        write_json_atomic(&fp, item, 0o600)?;
        self.append_event(
            "queued",
            false,
            json!({
                "authed": true,
                "sid": sid_hex,
                "canary": canary,
                "id": item.id,
                "file": format!("{}.json", item.id),
                "payload_sha256": item.sha,
            }),
        )?;
        Ok(())
    }

    pub fn append_event(&self, kind: &str, alert: bool, extra: Value) -> Result<(), StateError> {
        fs::create_dir_all(&self.v2_dir)?;
        let (t, iso) = now_iso();
        let mut obj = serde_json::Map::new();
        obj.insert("t".into(), json!((t * 1000.0).round() / 1000.0));
        obj.insert("iso".into(), json!(iso));
        obj.insert("ev".into(), json!(kind));
        if let Value::Object(map) = extra {
            for (k, v) in map {
                obj.insert(k, v);
            }
        }
        let line = serde_json::to_string(&Value::Object(obj))?;
        append_jsonl_default(&self.v2_dir.join("timeline.jsonl"), &line)?;
        if alert {
            append_jsonl_default(&self.v2_dir.join("alerts.jsonl"), &line)?;
        }
        Ok(())
    }

    pub fn read_jsonl_tail(
        &self,
        filename: &str,
        max_lines: usize,
    ) -> Result<Vec<Value>, StateError> {
        let p = self.v2_dir.join(filename);
        if !p.exists() {
            return Ok(Vec::new());
        }
        let f = File::open(p)?;
        let mut rows = Vec::new();
        for line in BufReader::new(f).lines() {
            let line = line?;
            if let Ok(v) = serde_json::from_str::<Value>(&line) {
                rows.push(v);
            }
        }
        if rows.len() > max_lines {
            rows.drain(..rows.len() - max_lines);
        }
        Ok(rows)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;
    use tempfile::tempdir;

    #[test]
    fn bounded_jsonl_rotates_atomically_at_max_bytes() {
        let dir = tempdir().unwrap();
        let log_path = dir.path().join("events.jsonl");
        let backup = rotated_log_path(&log_path);

        let line1 = r#"{"seq":1,"payload":"aaaaaaaaaaaaaaaaaaaa"}"#;
        let line2 = r#"{"seq":2,"payload":"bbbbbbbbbbbbbbbbbbbb"}"#;
        let line3 = r#"{"seq":3,"payload":"cccccccccccccccccccc"}"#;

        append_jsonl_bounded(&log_path, line1, 60).unwrap();
        assert!(!backup.exists());

        // File is now ~44 bytes (< 60), so line2 appends to the active file (bringing it to ~88 bytes).
        append_jsonl_bounded(&log_path, line2, 60).unwrap();
        assert!(!backup.exists());

        // File is now >= 60 bytes, so line3 atomically rotates active -> .1 before writing line3.
        append_jsonl_bounded(&log_path, line3, 60).unwrap();
        assert!(backup.exists());

        let active = fs::read_to_string(&log_path).unwrap();
        let rotated = fs::read_to_string(&backup).unwrap();
        assert_eq!(active.trim(), line3);
        assert!(rotated.contains(line1));
        assert!(rotated.contains(line2));
    }

    #[test]
    fn read_secret_file_enforces_mode_and_rejects_symlinks() {
        let dir = tempdir().unwrap();
        let secret = dir.path().join("secret.key");
        fs::write(&secret, "super-secret-value\n").unwrap();

        // 0644 must be rejected
        fs::set_permissions(&secret, fs::Permissions::from_mode(0o644)).unwrap();
        let err = read_secret_file(&secret).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);

        // 0600 must succeed and trim trailing newline
        fs::set_permissions(&secret, fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(read_secret_file(&secret).unwrap(), "super-secret-value");

        // Symlink must be rejected even if target is 0600
        let link = dir.path().join("secret.link");
        symlink(&secret, &link).unwrap();
        let err = read_secret_file(&link).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    }

    #[test]
    fn utc_formatters_match_known_rfc3339_and_http_date_vectors() {
        assert_eq!(format_utc_rfc3339_secs(0), "1970-01-01T00:00:00Z");
        assert_eq!(
            format_utc_http_date(0),
            "Thu, 01 Jan 1970 00:00:00 GMT"
        );
        // 2000-02-29T12:34:56Z (century leap year)
        assert_eq!(
            format_utc_rfc3339_secs(951_827_696),
            "2000-02-29T12:34:56Z"
        );
        assert_eq!(
            format_utc_http_date(951_827_696),
            "Tue, 29 Feb 2000 12:34:56 GMT"
        );
        // 2026-12-01T00:00:00Z (Tuesday)
        assert_eq!(
            format_utc_rfc3339_secs(1_796_083_200),
            "2026-12-01T00:00:00Z"
        );
        assert_eq!(
            format_utc_http_date(1_796_083_200),
            "Tue, 01 Dec 2026 00:00:00 GMT"
        );
        assert_eq!(
            format_utc_iso_millis(1_796_083_200, 42),
            "2026-12-01T00:00:00.042Z"
        );
    }
}
