//! Flock-backed decoy session store, disk-persisted nonce cache, per-source RPM
//! budget limiter, bounded session cardinality, and JSONL telemetry.
//!
//! Governed by `specs/ShieldBudgetAndSession.tla`:
//! - `PerSourceBudgetEnforced`
//! - `BoundedSessionCardinality`
//! - `EdgeNonceAcceptedAtMostOnce`
//! - `NoStalePolicyClobber`

use crate::config::ShieldMode;
use artexpot_proto::trace::TraceRecorder;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Error)]
pub enum StoreError {
    #[error("i/o error: {0}")]
    Io(#[from] io::Error),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
}

/// Exclusive POSIX flock guard over `<state_dir>/.shield.lock`.
pub struct FlockGuard {
    file: File,
}

impl FlockGuard {
    pub fn acquire(state_dir: &Path) -> io::Result<Self> {
        fs::create_dir_all(state_dir)?;
        let lock_path = state_dir.join(".shield.lock");
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&lock_path)?;
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self { file })
    }
}

impl Drop for FlockGuard {
    fn drop(&mut self) {
        unsafe {
            libc::flock(self.file.as_raw_fd(), libc::LOCK_UN);
        }
    }
}

pub fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

pub fn write_json_atomic<T: Serialize>(path: &Path, val: &T, mode: u32) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp = path.with_extension(format!("tmp.{}.{seq}", std::process::id()));
    let data = serde_json::to_vec_pretty(val)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    let mut f = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .mode(mode)
        .open(&tmp)?;
    f.write_all(&data)?;
    f.sync_all()?;
    drop(f);
    fs::set_permissions(&tmp, fs::Permissions::from_mode(mode))?;
    fs::rename(&tmp, path)?;
    Ok(())
}

/// Persisted cross-process policy state synchronized via POSIX flock.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyState {
    pub mode: ShieldMode,
    pub policy_gen: u64,
    pub paused: bool,
    pub updated_at: String,
}

impl Default for PolicyState {
    fn default() -> Self {
        Self {
            mode: ShieldMode::Observe,
            policy_gen: 1,
            paused: false,
            updated_at: Utc::now().to_rfc3339(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SourceTrapState {
    Clean,
    Trapped,
    Blocked,
}

impl SourceTrapState {
    pub fn as_str(self) -> &'static str {
        match self {
            SourceTrapState::Clean => "clean",
            SourceTrapState::Trapped => "trapped",
            SourceTrapState::Blocked => "blocked",
        }
    }
}

#[derive(Debug, Clone)]
pub struct SourceSession {
    pub state: SourceTrapState,
    pub decoy_served: bool,
    pub lead_followed: bool,
    pub created_order: u64,
    pub last_seen_secs: u64,
}

#[derive(Debug, Clone)]
struct BudgetWindow {
    window_start_secs: u64,
    count: u32,
    throttled: bool,
}

#[derive(Debug)]
struct StoreInner {
    mode: ShieldMode,
    max_sessions: usize,
    rpm_budget: u32,
    order_seq: u64,
    sessions: HashMap<String, SourceSession>,
    budgets: HashMap<String, BudgetWindow>,
    seen_nonces_mem: HashSet<String>,
    seen_nonces_disk: HashSet<String>,
    nonce_accepts: HashMap<String, u32>,
    policy_gen: u64,
    paused: bool,
}

/// Budget decision returned by `consume_budget`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BudgetDecision {
    Allowed,
    Throttled { retry_after_secs: u64 },
}

/// Structured event appended to `shield_events.jsonl`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShieldEvent {
    pub ts: String,
    pub request_id: String,
    pub source: String,
    pub method: String,
    pub path: String,
    pub route: String,
    pub action: String,
    pub mode: ShieldMode,
    pub status: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Flock-backed state store, bounded decoy session table, RPM budget tracker,
/// and disk-persisted nonce replay cache.
#[derive(Debug)]
pub struct DecoySessionStore {
    state_dir: PathBuf,
    inner: Mutex<StoreInner>,
    trace: Option<Arc<TraceRecorder>>,
    trace_sources: Vec<String>,
}

impl DecoySessionStore {
    pub fn load(
        state_dir: impl Into<PathBuf>,
        max_sessions: usize,
        rpm_budget: u32,
    ) -> Result<Self, StoreError> {
        Self::load_inner(state_dir.into(), max_sessions, rpm_budget, None)
    }

    /// Load store with a production `TraceRecorder` for `ShieldBudgetAndSession.tla`.
    /// When reloading over an existing `seen_nonces.log`, emits `DaemonRestart`.
    pub fn load_with_trace(
        state_dir: impl Into<PathBuf>,
        max_sessions: usize,
        rpm_budget: u32,
        trace: Arc<TraceRecorder>,
    ) -> Result<Self, StoreError> {
        Self::load_inner(state_dir.into(), max_sessions, rpm_budget, Some(trace))
    }

    /// Declare the fixed source domain for TLA+ total-function trace snapshots
    /// (`rpmCount`, `throttled`) when live tracing is enabled.
    pub fn with_trace_sources(mut self, sources: &[&str]) -> Self {
        self.trace_sources = sources.iter().map(|s| (*s).to_string()).collect();
        self
    }

    fn load_inner(
        state_dir: PathBuf,
        max_sessions: usize,
        rpm_budget: u32,
        trace: Option<Arc<TraceRecorder>>,
    ) -> Result<Self, StoreError> {
        fs::create_dir_all(&state_dir)?;
        let _lock = FlockGuard::acquire(&state_dir)?;

        let policy_path = state_dir.join("policy.json");
        let policy = if policy_path.exists() {
            serde_json::from_slice::<PolicyState>(&fs::read(&policy_path)?)?
        } else {
            let default_policy = PolicyState::default();
            write_json_atomic(&policy_path, &default_policy, 0o644)?;
            default_policy
        };

        let nonce_path = state_dir.join("seen_nonces.log");
        let existed = nonce_path.exists();
        let mut seen = HashSet::new();
        let mut accepts = HashMap::new();
        if existed && let Ok(f) = File::open(&nonce_path) {
            for line in BufReader::new(f).lines().map_while(Result::ok) {
                let n = line.trim();
                if !n.is_empty() {
                    seen.insert(n.to_string());
                    accepts.insert(n.to_string(), 1);
                }
            }
        }

        if existed && let Some(ref tr) = trace {
            let mut nonces_sorted: Vec<&String> = seen.iter().collect();
            nonces_sorted.sort();
            tr.record_action(
                "DaemonRestart",
                json!({
                    "seenNoncesMem": nonces_sorted,
                    "writerLoadedGen": 0,
                }),
            );
        }

        Ok(Self {
            state_dir,
            inner: Mutex::new(StoreInner {
                mode: policy.mode,
                max_sessions: max_sessions.max(1),
                rpm_budget: rpm_budget.max(1),
                order_seq: 0,
                sessions: HashMap::new(),
                budgets: HashMap::new(),
                seen_nonces_mem: seen.clone(),
                seen_nonces_disk: seen,
                nonce_accepts: accepts,
                policy_gen: policy.policy_gen,
                paused: policy.paused,
            }),
            trace,
            trace_sources: Vec::new(),
        })
    }

    pub fn state_dir(&self) -> &Path {
        &self.state_dir
    }

    pub fn policy_path(&self) -> PathBuf {
        self.state_dir.join("policy.json")
    }

    pub fn events_path(&self) -> PathBuf {
        self.state_dir.join("shield_events.jsonl")
    }

    pub fn nonces_path(&self) -> PathBuf {
        self.state_dir.join("seen_nonces.log")
    }

    /// Reload persisted `policy.json` under flock so CLI mode/pause changes
    /// propagate live into running daemons without restarts.
    pub fn sync_policy_from_disk(&self) -> Result<PolicyState, StoreError> {
        let _lock = FlockGuard::acquire(&self.state_dir)?;
        let path = self.policy_path();
        let policy = if path.exists() {
            serde_json::from_slice::<PolicyState>(&fs::read(&path)?)?
        } else {
            PolicyState::default()
        };
        let mut inner = self.inner.lock().expect("store lock poisoned");
        let prev_mode = inner.mode;
        inner.mode = policy.mode;
        inner.policy_gen = policy.policy_gen;
        inner.paused = policy.paused;
        if policy.mode == ShieldMode::Observe && prev_mode != ShieldMode::Observe {
            for b in inner.budgets.values_mut() {
                b.throttled = false;
            }
        }
        Ok(policy)
    }

    pub fn policy_state(&self) -> PolicyState {
        let inner = self.inner.lock().expect("store lock poisoned");
        PolicyState {
            mode: inner.mode,
            policy_gen: inner.policy_gen,
            paused: inner.paused,
            updated_at: Utc::now().to_rfc3339(),
        }
    }

    /// Update policy mode under exclusive POSIX flock, advancing `policy_gen`
    /// monotonically (`NoStalePolicyClobber`).
    pub fn set_mode(&self, new_mode: ShieldMode) -> Result<PolicyState, StoreError> {
        let _lock = FlockGuard::acquire(&self.state_dir)?;
        let path = self.policy_path();
        let mut disk = if path.exists() {
            serde_json::from_slice::<PolicyState>(&fs::read(&path)?)?
        } else {
            PolicyState::default()
        };

        let mut inner = self.inner.lock().expect("store lock poisoned");
        let mode_changed = disk.mode != new_mode;
        let loaded_gen = disk.policy_gen;

        if let Some(ref tr) = self.trace {
            if mode_changed {
                if new_mode == ShieldMode::Observe {
                    for b in inner.budgets.values_mut() {
                        b.throttled = false;
                    }
                }
                tr.record_action(
                    "SwitchMode",
                    json!({
                        "mode": new_mode.as_str(),
                    }),
                );
            }
            tr.record_action(
                "PolicyBeginWrite",
                json!({
                    "writerLoadedGen": loaded_gen,
                }),
            );
        }

        disk.mode = new_mode;
        disk.paused = false;
        disk.policy_gen = disk.policy_gen.saturating_add(1);
        disk.updated_at = Utc::now().to_rfc3339();
        write_json_atomic(&path, &disk, 0o644)?;

        inner.mode = disk.mode;
        inner.policy_gen = disk.policy_gen;
        inner.paused = disk.paused;
        if new_mode == ShieldMode::Observe {
            for b in inner.budgets.values_mut() {
                b.throttled = false;
            }
        }

        if let Some(ref tr) = self.trace {
            tr.record_action(
                "PolicyFinishWrite",
                json!({
                    "policyGen": disk.policy_gen,
                    "writerLoadedGen": 0,
                    "staleClobber": false,
                }),
            );
        }

        Ok(disk)
    }

    /// Persist emergency pause (`mode = Observe`, `paused = true`) atomically
    /// under exclusive POSIX flock (`artexpot-ctl shield mode off`).
    pub fn set_mode_off(&self) -> Result<PolicyState, StoreError> {
        let _lock = FlockGuard::acquire(&self.state_dir)?;
        let path = self.policy_path();
        let mut disk = if path.exists() {
            serde_json::from_slice::<PolicyState>(&fs::read(&path)?)?
        } else {
            PolicyState::default()
        };
        disk.mode = ShieldMode::Observe;
        disk.paused = true;
        disk.policy_gen = disk.policy_gen.saturating_add(1);
        disk.updated_at = Utc::now().to_rfc3339();
        write_json_atomic(&path, &disk, 0o644)?;

        let mut inner = self.inner.lock().expect("store lock poisoned");
        inner.mode = disk.mode;
        inner.paused = disk.paused;
        inner.policy_gen = disk.policy_gen;
        for b in inner.budgets.values_mut() {
            b.throttled = false;
        }
        Ok(disk)
    }

    /// Atomically bump policy_gen from an operator CLI action under flock.
    pub fn set_paused(&self, paused: bool) -> Result<PolicyState, StoreError> {
        let _lock = FlockGuard::acquire(&self.state_dir)?;
        let path = self.policy_path();
        let mut disk = if path.exists() {
            serde_json::from_slice::<PolicyState>(&fs::read(&path)?)?
        } else {
            PolicyState::default()
        };
        disk.paused = paused;
        disk.policy_gen = disk.policy_gen.saturating_add(1);
        disk.updated_at = Utc::now().to_rfc3339();
        write_json_atomic(&path, &disk, 0o644)?;

        let mut inner = self.inner.lock().expect("store lock poisoned");
        inner.paused = disk.paused;
        inner.policy_gen = disk.policy_gen;

        if let Some(ref tr) = self.trace {
            tr.record_action(
                "PolicyCliBump",
                json!({
                    "policyGen": disk.policy_gen,
                }),
            );
        }
        Ok(disk)
    }

    /// Admit or look up a decoy session in Enforce mode with strict bounded
    /// cardinality (`BoundedSessionCardinality`): evicts the oldest session
    /// atomically when `sessions.len() >= max_sessions`.
    pub fn admit_trapped_session(&self, source: &str) -> SourceSession {
        let now = now_secs();
        let mut inner = self.inner.lock().expect("store lock poisoned");
        let already_present = inner.sessions.contains_key(source);
        if !already_present
            && inner.sessions.len() >= inner.max_sessions
            && let Some(victim) = inner
                .sessions
                .iter()
                .min_by_key(|(_, s)| s.created_order)
                .map(|(k, _)| k.clone())
        {
            inner.sessions.remove(&victim);
        }
        inner.order_seq = inner.order_seq.saturating_add(1);
        let order = inner.order_seq;
        let entry = inner
            .sessions
            .entry(source.to_string())
            .or_insert_with(|| SourceSession {
                state: SourceTrapState::Trapped,
                decoy_served: true,
                lead_followed: false,
                created_order: order,
                last_seen_secs: now,
            });
        if entry.state == SourceTrapState::Clean {
            entry.state = SourceTrapState::Trapped;
        }
        entry.decoy_served = true;
        entry.last_seen_secs = now;
        let result = entry.clone();

        if !already_present && let Some(ref tr) = self.trace {
            let mut active: Vec<&String> = inner.sessions.keys().collect();
            active.sort();
            tr.record_action(
                "AdmitSession",
                json!({
                    "sessions": active,
                }),
            );
        }
        result
    }

    pub fn get_session(&self, source: &str) -> Option<SourceSession> {
        let inner = self.inner.lock().expect("store lock poisoned");
        inner.sessions.get(source).cloned()
    }

    pub fn mark_blocked(&self, source: &str) -> Option<SourceSession> {
        let mut inner = self.inner.lock().expect("store lock poisoned");
        let s = inner.sessions.get_mut(source)?;
        if !s.decoy_served {
            return None;
        }
        s.lead_followed = true;
        s.state = SourceTrapState::Blocked;
        s.last_seen_secs = now_secs();
        Some(s.clone())
    }

    pub fn clear_session(&self, source: &str) -> bool {
        let mut inner = self.inner.lock().expect("store lock poisoned");
        inner.sessions.remove(source).is_some()
    }

    pub fn clear_all_sessions(&self) {
        let mut inner = self.inner.lock().expect("store lock poisoned");
        inner.sessions.clear();
    }

    pub fn session_count(&self) -> usize {
        self.inner.lock().expect("store lock poisoned").sessions.len()
    }

    /// Enforce per-source RPM budget (`PerSourceBudgetEnforced`).
    /// Bypassed completely in `Observe` mode; returns `Throttled` (`429 + Retry-After`)
    /// once `rpm_budget` requests are consumed within the 60-second window in `Enforce`.
    pub fn consume_budget(&self, source: &str, now: u64) -> BudgetDecision {
        let mut inner = self.inner.lock().expect("store lock poisoned");
        let mode = inner.mode;
        let max_rpm = inner.rpm_budget;

        if mode == ShieldMode::Observe {
            if let Some(w) = inner.budgets.get_mut(source) {
                w.throttled = false;
            }
            if let Some(ref tr) = self.trace {
                tr.record_action("ConsumeBudget", json!({}));
            }
            return BudgetDecision::Allowed;
        }

        let entry = inner
            .budgets
            .entry(source.to_string())
            .or_insert(BudgetWindow {
                window_start_secs: now,
                count: 0,
                throttled: false,
            });
        if now.saturating_sub(entry.window_start_secs) >= 60 {
            entry.window_start_secs = now;
            entry.count = 0;
            entry.throttled = false;
        }

        let decision = if entry.count < max_rpm {
            entry.count += 1;
            BudgetDecision::Allowed
        } else {
            entry.throttled = true;
            let elapsed = now.saturating_sub(entry.window_start_secs);
            let retry_after = 60u64.saturating_sub(elapsed).max(1);
            BudgetDecision::Throttled {
                retry_after_secs: retry_after,
            }
        };

        if let Some(ref tr) = self.trace {
            let mut rpm_map: BTreeMap<String, u32> = self
                .trace_sources
                .iter()
                .map(|s| (s.clone(), 0))
                .collect();
            let mut thr_map: BTreeMap<String, bool> = self
                .trace_sources
                .iter()
                .map(|s| (s.clone(), false))
                .collect();
            for (k, v) in &inner.budgets {
                rpm_map.insert(k.clone(), v.count);
                thr_map.insert(k.clone(), v.throttled);
            }
            tr.record_action(
                "ConsumeBudget",
                json!({
                    "rpmCount": rpm_map,
                    "throttled": thr_map,
                }),
            );
        }

        decision
    }

    /// Explicitly reset all RPM budget windows (used on window expiry / tests).
    pub fn reset_budget_windows(&self) {
        let mut inner = self.inner.lock().expect("store lock poisoned");
        let now = now_secs();
        for w in inner.budgets.values_mut() {
            w.window_start_secs = now;
            w.count = 0;
            w.throttled = false;
        }
        if let Some(ref tr) = self.trace {
            tr.record_action("ResetWindow", json!({}));
        }
    }

    /// Accept an edge/sensor nonce at most once (`EdgeNonceAcceptedAtMostOnce`).
    /// Persists immediately to `seen_nonces.log` with `sync_all()` under flock
    /// so restarts and concurrent instances reject replays.
    pub fn check_and_record_nonce(&self, nonce: &str) -> Result<bool, StoreError> {
        let trimmed = nonce.trim();
        if trimmed.is_empty() || trimmed.len() > 128 || trimmed.contains('\n') {
            return Ok(false);
        }
        let _lock = FlockGuard::acquire(&self.state_dir)?;
        let nonce_path = self.nonces_path();
        let mut inner = self.inner.lock().expect("store lock poisoned");

        // Reload any nonces written by another process under flock
        if nonce_path.exists()
            && let Ok(f) = File::open(&nonce_path)
        {
            for line in BufReader::new(f).lines().map_while(Result::ok) {
                let n = line.trim();
                if !n.is_empty() {
                    inner.seen_nonces_mem.insert(n.to_string());
                    inner.seen_nonces_disk.insert(n.to_string());
                }
            }
        }

        if inner.seen_nonces_mem.contains(trimmed) {
            return Ok(false);
        }

        let mut f = OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .open(&nonce_path)?;
        writeln!(f, "{trimmed}")?;
        f.sync_all()?;

        inner.seen_nonces_mem.insert(trimmed.to_string());
        inner.seen_nonces_disk.insert(trimmed.to_string());
        let cnt = inner.nonce_accepts.entry(trimmed.to_string()).or_insert(0);
        *cnt += 1;

        if let Some(ref tr) = self.trace {
            let mut mem_sorted: Vec<&String> = inner.seen_nonces_mem.iter().collect();
            mem_sorted.sort();
            let mut disk_sorted: Vec<&String> = inner.seen_nonces_disk.iter().collect();
            disk_sorted.sort();
            tr.record_action(
                "AcceptNonce",
                json!({
                    "seenNoncesMem": mem_sorted,
                    "seenNoncesDisk": disk_sorted,
                }),
            );
        }
        Ok(true)
    }

    /// Append a structured telemetry line to `shield_events.jsonl`.
    pub fn append_event(&self, event: &ShieldEvent) -> io::Result<()> {
        let path = self.events_path();
        let mut f = OpenOptions::new().create(true).append(true).open(&path)?;
        let line = serde_json::to_string(event)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        writeln!(f, "{line}")?;
        Ok(())
    }

    /// Read the most recent `limit` JSONL events from `shield_events.jsonl`.
    pub fn read_recent_events(&self, limit: usize) -> io::Result<Vec<Value>> {
        let path = self.events_path();
        if !path.exists() {
            return Ok(Vec::new());
        }
        let f = File::open(&path)?;
        let mut all = Vec::new();
        for line in BufReader::new(f).lines().map_while(Result::ok) {
            if let Ok(v) = serde_json::from_str::<Value>(&line) {
                all.push(v);
            }
        }
        if all.len() > limit {
            Ok(all.split_off(all.len() - limit))
        } else {
            Ok(all)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn bounded_cardinality_evicts_oldest_and_nonces_persist_across_restart() {
        let dir = tempdir().unwrap();
        let store = DecoySessionStore::load(dir.path(), 2, 2).unwrap();
        store.set_mode(ShieldMode::Enforce).unwrap();

        store.admit_trapped_session("s1");
        store.admit_trapped_session("s2");
        assert_eq!(store.session_count(), 2);

        // Third source evicts oldest ("s1") so cardinality never exceeds max_sessions
        store.admit_trapped_session("s3");
        assert_eq!(store.session_count(), 2);
        assert!(store.get_session("s1").is_none());
        assert!(store.get_session("s2").is_some());
        assert!(store.get_session("s3").is_some());

        // Per-source RPM budget
        let now = now_secs();
        assert_eq!(store.consume_budget("s2", now), BudgetDecision::Allowed);
        assert_eq!(store.consume_budget("s2", now), BudgetDecision::Allowed);
        assert!(matches!(
            store.consume_budget("s2", now),
            BudgetDecision::Throttled { .. }
        ));

        // Nonce replay defense persists across restart
        assert!(store.check_and_record_nonce("nonce-abc").unwrap());
        assert!(!store.check_and_record_nonce("nonce-abc").unwrap());

        let reloaded = DecoySessionStore::load(dir.path(), 2, 2).unwrap();
        assert!(!reloaded.check_and_record_nonce("nonce-abc").unwrap());
        assert!(reloaded.check_and_record_nonce("nonce-def").unwrap());
    }
}
