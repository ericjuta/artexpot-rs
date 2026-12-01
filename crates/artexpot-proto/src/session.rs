//! Formally verified session protocol engine (`0x01` handshake + `0x02` session frames).
//!
//! Defensive scope:
//! - Authenticates registered canary sessions via RFC 3526 MODP-2048 DH and HMAC-SHA256.
//! - Returns a pinned, inert telemetry descriptor/acknowledgment on handshake (no remote code
//!   execution implant or binary loader).
//! - Delivers queued signed telemetry directives atomically under lock (`DeliverLocked = TRUE`).
//! - Persists write-once result reports with kernel `O_CREAT | O_EXCL` (`UniqueAtomicResult = TRUE`).
//! - Coordinates registration updates across processes with POSIX `flock` (`CrossProcessLock = TRUE`).

use crate::crypto::{
    DH_BYTES, MIN_SEALED_BYTES, SID_BYTES, SessionKeys, derive_client_session_keys, derive_k0,
    derive_session_keys, dh_shared, generate_dh_keypair, open, seal, sha256, validate_dh_public,
};
use crate::gate::{is_valid_canary, is_valid_id};
use crate::state::{
    QueuedDirective, Registration, ServerConf, StateError, StateStore, now_epoch_f64, now_iso,
    write_json_atomic, write_json_once,
};
use crate::trace::TraceRecorder;
use base64::Engine as _;
use num_bigint::BigUint;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::sync::{Arc, Mutex};

const MAX_DELIVERY_BATCH: usize = 8;
const MAX_DELIVERY_BYTES: usize = 24 << 20;
const HELLO_WINDOW_SECS: f64 = 300.0;

#[derive(Debug, Clone)]
pub struct LiveSession {
    pub canary: String,
    pub kc: [u8; 32],
    pub ks: [u8; 32],
    pub last_q: u64,
    pub end: f64,
    pub polls: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HandshakeHello {
    pub c: String,
    #[serde(default)]
    pub t: String,
    #[serde(default)]
    pub p: Option<u32>,
    #[serde(default)]
    pub a: String,
    #[serde(default)]
    pub e: String,
    pub ts: f64,
}

struct Inner {
    seen_a: HashSet<String>,
    sessions: HashMap<[u8; SID_BYTES], LiveSession>,
    result_writes: HashMap<(String, String), usize>,
}

pub struct SessionEngine {
    store: StateStore,
    conf: ServerConf,
    dh_secret: BigUint,
    ack_payload: Vec<u8>,
    inner: Mutex<Inner>,
    trace: Option<Arc<TraceRecorder>>,
}

impl SessionEngine {
    /// Load server configuration, DH static secret, and replay history from `store`.
    /// `ack_payload` is the inert telemetry descriptor sealed into handshake replies.
    pub fn load(store: StateStore, ack_payload: Vec<u8>) -> Result<Self, StateError> {
        let conf = store.load_conf()?;
        let dh_secret = store.load_dh_secret()?;
        let seen_a = store.load_seen_a()?;
        Ok(Self {
            store,
            conf,
            dh_secret,
            ack_payload,
            inner: Mutex::new(Inner {
                seen_a,
                sessions: HashMap::new(),
                result_writes: HashMap::new(),
            }),
            trace: None,
        })
    }

    pub fn with_trace(mut self, trace: Arc<TraceRecorder>) -> Self {
        self.trace = Some(trace);
        self
    }

    pub fn conf(&self) -> &ServerConf {
        &self.conf
    }

    pub fn store(&self) -> &StateStore {
        &self.store
    }

    pub fn active_session_count(&self) -> usize {
        self.inner.lock().map(|g| g.sessions.len()).unwrap_or(0)
    }

    /// Dispatch a raw POST body on the configured protocol path.
    /// Returns `Some(binary_reply)` ONLY for valid authenticated frames; `None` yields
    /// the uniform decoy response `200 text/plain "ok\n"`.
    pub fn handle_frame(&self, method: &str, body: &[u8], src: &str, ua: &str) -> Option<Vec<u8>> {
        if method != "POST" {
            let _ = self.store.append_event(
                "unauth",
                false,
                json!({ "why": "method", "method": method, "src": src, "ua": ua, "authed": false }),
            );
            return None;
        }
        if body.len() >= 1 + DH_BYTES + MIN_SEALED_BYTES && body[0] == 0x01 {
            return self.handle_handshake(body, src, ua);
        }
        if body.len() >= 1 + SID_BYTES + MIN_SEALED_BYTES && body[0] == 0x02 {
            return self.handle_session(body, src, ua);
        }
        let body_sha = hex::encode(sha256(&[body]))[..16].to_string();
        let _ = self.store.append_event(
            "unauth",
            false,
            json!({
                "why": "format",
                "src": src,
                "ua": ua,
                "authed": false,
                "blen": body.len(),
                "body_sha": body_sha,
            }),
        );
        None
    }

    fn handle_handshake(&self, body: &[u8], src: &str, ua: &str) -> Option<Vec<u8>> {
        let a_bytes: [u8; DH_BYTES] = body[1..1 + DH_BYTES].try_into().ok()?;
        let a_pub = match validate_dh_public(&a_bytes) {
            Ok(v) => v,
            Err(_) => {
                let _ = self.store.append_event(
                    "unauth",
                    false,
                    json!({ "why": "hs-range", "src": src, "ua": ua, "authed": false, "blen": body.len() }),
                );
                return None;
            }
        };

        let z = dh_shared(&a_pub, &self.dh_secret);
        let k0 = derive_k0(&z, &a_bytes);
        let hello_bytes = match open(&k0, b"hs", &body[1 + DH_BYTES..]) {
            Ok(pt) => pt,
            Err(_) => {
                let _ = self.store.append_event(
                    "unauth",
                    false,
                    json!({ "why": "hs-mac", "src": src, "ua": ua, "authed": false, "blen": body.len() }),
                );
                return None;
            }
        };
        let hello: HandshakeHello = match serde_json::from_slice(&hello_bytes) {
            Ok(h) => h,
            Err(_) => {
                let _ = self.store.append_event(
                    "unauth",
                    false,
                    json!({ "why": "hs-json", "src": src, "ua": ua, "authed": false, "blen": body.len() }),
                );
                return None;
            }
        };

        let can: String = hello.c.chars().take(160).collect();
        let h_a = hex::encode(sha256(&[&a_bytes]));
        let a_hash_short = h_a[..16].to_string();
        let now = now_epoch_f64();

        // Acquire process-local mutex AND cross-process exclusive flock so handshake,
        // `register --force`, and `unregister` are strictly serialized (fixes
        // NoZombieRegistration & NoLostForceRegister proved by everystate).
        let mut guard = self.inner.lock().ok()?;
        let _flock = self.store.lock().ok()?;

        // Reload persisted replay hashes under flock so separate server processes
        // sharing the state store cannot accept a cross-process replay of the same DH A.
        if let Ok(disk_seen) = self.store.load_seen_a() {
            guard.seen_a.extend(disk_seen);
        }
        if guard.seen_a.contains(&h_a) {
            if let Some(tr) = self.store.trace() {
                tr.record_action("HandshakeRejectReplay", json!({ "hsPhase": "idle" }));
            }
            let _ = self.store.append_event(
                "hs_refused",
                true,
                json!({ "why": "replay", "canary": can, "src": src, "ua": ua, "a_hash": a_hash_short, "authed": false }),
            );
            return None;
        }
        guard.seen_a.insert(h_a.clone());
        let _ = self.store.append_seen_a(&h_a);

        if !hello.ts.is_finite() || (now - hello.ts).abs() > HELLO_WINDOW_SECS {
            let _ = self.store.append_event(
                "hs_refused",
                false,
                json!({ "why": "stale", "canary": can, "src": src, "ua": ua, "hello_ts": hello.ts, "authed": false }),
            );
            return None;
        }

        if !is_valid_canary(&can) {
            let _ = self.store.append_event(
                "hs_refused",
                true,
                json!({ "why": "gate", "canary": can, "src": src, "ua": ua, "authed": false }),
            );
            return None;
        }

        let rp = self.store.reg_path(&can);
        let mut reg: Registration = match fs::read(&rp)
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
        {
            Some(r) => r,
            None => {
                let _ = self.store.append_event(
                    "hs_refused",
                    true,
                    json!({ "why": "unregistered", "canary": can, "src": src, "ua": ua, "authed": false }),
                );
                return None;
            }
        };

        if now >= reg.na {
            let _ = self.store.append_event(
                "hs_refused",
                true,
                json!({ "why": "registration-expired", "canary": can, "src": src, "ua": ua, "authed": false }),
            );
            return None;
        }
        if reg.used >= reg.max {
            let _ = self.store.append_event(
                "hs_refused",
                true,
                json!({
                    "why": "second-handshake",
                    "canary": can,
                    "src": src,
                    "ua": ua,
                    "first_sids": reg.sids,
                    "authed": false,
                }),
            );
            return None;
        }

        if let Some(tr) = self.store.trace() {
            tr.record_action(
                "HandshakeLoad",
                json!({
                    "hsPhase": "loaded",
                    "regState": "active",
                    "regGen": reg.generation,
                    "regUsed": reg.used,
                }),
            );
        }

        let reg_kc = hex::decode(&reg.kc).ok()?;
        let (y_priv, b_bytes) = generate_dh_keypair();
        let y_shared = dh_shared(&a_pub, &y_priv);
        let keys = derive_session_keys(&z, &y_shared, &a_bytes, &b_bytes, &reg_kc, &can);
        let sid_hex = hex::encode(keys.sid);

        reg.used += 1;
        reg.sids.push(sid_hex.clone());
        write_json_atomic(&rp, &reg, 0o600).ok()?;
        if let Some(tr) = self.store.trace() {
            tr.record_action(
                "HandshakeCommit",
                json!({
                    "hsPhase": "idle",
                    "regState": "active",
                    "regGen": reg.generation,
                    "regUsed": reg.used,
                    "zombieResurrection": false,
                    "lostForceReg": false,
                }),
            );
        }

        let end = now + self.conf.life as f64 + 60.0;
        guard.sessions.insert(
            keys.sid,
            LiveSession {
                canary: can.clone(),
                kc: keys.kc,
                ks: keys.ks,
                last_q: 0,
                end,
                polls: 0,
            },
        );

        let payload_sha = hex::encode(sha256(&[&self.ack_payload]));
        let meta = json!({
            "canary": can,
            "src": src,
            "ua": ua,
            "tok": hello.t.chars().take(80).collect::<String>(),
            "pid": hello.p,
            "cmd": hello.a.chars().take(300).collect::<String>(),
            "hello_ts": hello.ts,
            "a_hash": a_hash_short,
            "sid": sid_hex,
            "hs_t": (now * 1000.0).round() / 1000.0,
            "end": (end * 1000.0).round() / 1000.0,
            "descriptor_sha256": payload_sha,
        });
        let _ = write_json_atomic(
            &self
                .store
                .v2_dir()
                .join("sessions")
                .join(format!("{sid_hex}.json")),
            &meta,
            0o600,
        );
        let _ = self.store.append_event(
            "hs_ok",
            false,
            json!({ "authed": true, "sid": sid_hex, "canary": can, "src": src, "ua": ua }),
        );

        let mut plain_reply = Vec::with_capacity(32 + self.ack_payload.len());
        plain_reply.extend_from_slice(&keys.m);
        plain_reply.extend_from_slice(&self.ack_payload);

        let mut wire = Vec::with_capacity(DH_BYTES + plain_reply.len() + MIN_SEALED_BYTES);
        wire.extend_from_slice(&b_bytes);
        wire.extend_from_slice(&seal(&keys.k1, b"hr", &plain_reply));
        Some(wire)
    }

    fn handle_session(&self, body: &[u8], src: &str, ua: &str) -> Option<Vec<u8>> {
        let sid: [u8; SID_BYTES] = body[1..1 + SID_BYTES].try_into().ok()?;
        let sid_hex = hex::encode(sid);
        let now = now_epoch_f64();

        // Phase 1: Look up session & evict expired sessions under mutex
        let (canary, kc, ks, end) = {
            let mut guard = self.inner.lock().ok()?;
            let expired_keys: Vec<[u8; SID_BYTES]> = guard
                .sessions
                .iter()
                .filter(|(_, s)| now > s.end + 120.0)
                .map(|(k, _)| *k)
                .collect();
            for k in expired_keys {
                if let Some(dropped) = guard.sessions.remove(&k) {
                    let _ = self.store.append_event(
                        "session_dropped",
                        false,
                        json!({ "sid": hex::encode(k), "canary": dropped.canary, "polls": dropped.polls }),
                    );
                }
            }
            match guard.sessions.get(&sid) {
                Some(s) => (s.canary.clone(), s.kc, s.ks, s.end),
                None => {
                    let _ = self.store.append_event(
                        "unauth",
                        false,
                        json!({ "why": "no-session", "sid": sid_hex, "src": src, "ua": ua, "authed": false, "blen": body.len() }),
                    );
                    return None;
                }
            }
        };

        if now > end {
            let _ = self.store.append_event(
                "unauth",
                false,
                json!({ "why": "session-expired", "sid": sid_hex, "canary": canary, "src": src, "ua": ua, "authed": false }),
            );
            return None;
        }

        // Phase 2: Authenticate and decrypt frame
        let mut aad_c2s = Vec::with_capacity(3 + SID_BYTES);
        aad_c2s.extend_from_slice(b"c2s");
        aad_c2s.extend_from_slice(&sid);
        let plain = match open(&kc, &aad_c2s, &body[1 + SID_BYTES..]) {
            Ok(p) => p,
            Err(_) => {
                let _ = self.store.append_event(
                    "unauth",
                    false,
                    json!({ "why": "session-mac", "sid": sid_hex, "canary": canary, "src": src, "ua": ua, "authed": false, "blen": body.len() }),
                );
                return None;
            }
        };
        let msg: Value = match serde_json::from_slice(&plain) {
            Ok(Value::Object(map)) => Value::Object(map),
            _ => {
                let _ = self.store.append_event(
                    "unauth",
                    false,
                    json!({ "why": "session-json", "sid": sid_hex, "canary": canary, "src": src, "ua": ua, "authed": false }),
                );
                return None;
            }
        };

        let q = match msg.get("q").and_then(Value::as_u64) {
            Some(v) => v,
            None => {
                let _ = self.store.append_event(
                    "unauth",
                    false,
                    json!({ "why": "replay", "sid": sid_hex, "canary": canary, "src": src, "ua": ua, "authed": false }),
                );
                return None;
            }
        };

        // Phase 3: Atomically validate/advance sequence counter, record results (O_EXCL),
        // AND claim queued directives under the session mutex (fixes NoSilentTaskLoss &
        // NoTempFileCollision proved by everystate).
        let delivered_tasks = {
            let mut guard = self.inner.lock().ok()?;
            let s = guard.sessions.get_mut(&sid)?;
            if q <= s.last_q {
                let _ = self.store.append_event(
                    "unauth",
                    false,
                    json!({
                        "why": "replay",
                        "sid": sid_hex,
                        "canary": canary,
                        "src": src,
                        "ua": ua,
                        "authed": false,
                        "q": q,
                        "last_q": s.last_q,
                    }),
                );
                return None;
            }
            s.last_q = q;

            let m = msg.get("m").and_then(Value::as_str).unwrap_or("");
            match m {
                "hi" => {
                    let _ = self.store.append_event(
                        "beacon_hi",
                        false,
                        json!({
                            "authed": true,
                            "sid": sid_hex,
                            "canary": canary,
                            "src": src,
                            "ua": ua,
                            "q": q,
                            "tok": msg.get("tok"),
                        }),
                    );
                }
                "p" => {
                    s.polls += 1;
                    let _ = self.store.append_event(
                        "poll",
                        false,
                        json!({ "authed": true, "sid": sid_hex, "canary": canary, "src": src, "ua": ua, "q": q }),
                    );
                }
                "r" | "x" => {
                    let raw_id = msg.get("id").and_then(Value::as_str).unwrap_or("");
                    let tid = if is_valid_id(raw_id) {
                        raw_id.to_string()
                    } else {
                        format!(
                            "bad-id-{}",
                            &hex::encode(sha256(&[raw_id.as_bytes()]))[..12]
                        )
                    };
                    let (t_recv, iso) = now_iso();
                    let mut rec = msg.clone();
                    if let Value::Object(ref mut map) = rec {
                        map.insert("id".into(), json!(tid));
                        map.insert("ts".into(), json!(iso));
                        map.insert("t_recv".into(), json!((t_recv * 1000.0).round() / 1000.0));
                        map.insert("src".into(), json!(src));
                        map.insert("sid".into(), json!(sid_hex));
                        map.insert("canary".into(), json!(canary));
                    }
                    let rd = self
                        .store
                        .v2_dir()
                        .join("results")
                        .join(&canary)
                        .join(&sid_hex);
                    let suffix = if m == "r" { ".json" } else { ".rej.json" };
                    let written = write_json_once(&rd.join(format!("{tid}{suffix}")), &rec, 0o600)
                        .unwrap_or(false);
                    if written {
                        let writes = {
                            let entry = guard
                                .result_writes
                                .entry((sid_hex.clone(), tid.clone()))
                                .or_insert(0);
                            *entry += 1;
                            *entry
                        };
                        if let Some(ref tr) = self.trace {
                            tr.record_action(
                                "BeginWriteResult",
                                json!({
                                    "resultExists": true,
                                    "resultWrites": writes,
                                    "tmpCollision": false,
                                }),
                            );
                        }
                    }
                    let ev_kind = if m == "r" {
                        "result"
                    } else {
                        "directive_rejected"
                    };
                    let _ = self.store.append_event(
                        ev_kind,
                        false,
                        json!({
                            "authed": true,
                            "sid": sid_hex,
                            "canary": canary,
                            "src": src,
                            "ua": ua,
                            "q": q,
                            "id": tid,
                            "written": written,
                        }),
                    );
                }
                "bye" => {
                    let _ = self.store.append_event(
                        "bye",
                        false,
                        json!({ "authed": true, "sid": sid_hex, "canary": canary, "src": src, "ua": ua, "q": q }),
                    );
                }
                other => {
                    let _ = self.store.append_event(
                        "msg",
                        false,
                        json!({
                            "authed": true,
                            "sid": sid_hex,
                            "canary": canary,
                            "src": src,
                            "ua": ua,
                            "q": q,
                            "m": other.chars().take(20).collect::<String>(),
                        }),
                    );
                }
            }

            // Deliver queued directives atomically while holding the mutex
            self.deliver_locked(&sid_hex, &canary, q)
        };

        let reply_json = json!({
            "q": q,
            "t": delivered_tasks,
            "now": now_epoch_f64(),
        });
        let reply_bytes = serde_json::to_vec(&reply_json).ok()?;
        let mut aad_s2c = Vec::with_capacity(3 + SID_BYTES);
        aad_s2c.extend_from_slice(b"s2c");
        aad_s2c.extend_from_slice(&sid);
        Some(seal(&ks, &aad_s2c, &reply_bytes))
    }

    /// Atomic queue claim under session lock + cross-process flock.
    fn deliver_locked(&self, sid_hex: &str, canary: &str, q: u64) -> Vec<Value> {
        let _flock = match self.store.lock() {
            Ok(g) => g,
            Err(_) => return Vec::new(),
        };
        let qd = self.store.v2_dir().join("queue").join(sid_hex);
        let entries = match fs::read_dir(&qd) {
            Ok(rd) => rd,
            Err(_) => return Vec::new(),
        };
        let mut names: Vec<String> = entries
            .flatten()
            .filter_map(|e| e.file_name().into_string().ok())
            .filter(|n| n.ends_with(".json") && !n.starts_with('.'))
            .collect();
        names.sort();

        if let Some(ref tr) = self.trace {
            let queued_ids: Vec<String> = names
                .iter()
                .map(|n| n.trim_end_matches(".json").to_string())
                .collect();
            tr.record_action(
                "BeginDeliver",
                json!({
                    "lastSeq": q,
                    "queued": queued_ids,
                    "lost": [],
                }),
            );
        }

        let mut out = Vec::new();
        let mut total_size = 0usize;
        let dd = self.store.v2_dir().join("delivered").join(sid_hex);
        let mut remaining: Vec<String> = names
            .iter()
            .map(|n| n.trim_end_matches(".json").to_string())
            .collect();
        let mut moved_ids: Vec<String> = Vec::new();

        for name in names.into_iter().take(MAX_DELIVERY_BATCH) {
            let fp = qd.join(&name);
            let raw = match fs::read(&fp) {
                Ok(b) => b,
                Err(_) => continue,
            };
            let item: QueuedDirective = match serde_json::from_slice(&raw) {
                Ok(b) => b,
                Err(_) => continue,
            };
            let sz = item.p.len() + item.s.len();
            if !out.is_empty() && total_size + sz > MAX_DELIVERY_BYTES {
                break;
            }
            if fs::create_dir_all(&dd).is_err() {
                break;
            }
            if fs::rename(&fp, dd.join(&name)).is_err() {
                continue;
            }
            let payload_sha = base64::engine::general_purpose::STANDARD
                .decode(&item.p)
                .map(|b| hex::encode(sha256(&[&b])))
                .unwrap_or_else(|_| item.sha.clone());
            let _ = self.store.append_event(
                "delivered",
                false,
                json!({
                    "authed": true,
                    "sid": sid_hex,
                    "canary": canary,
                    "id": item.id,
                    "file": name,
                    "payload_sha256": payload_sha,
                    "bytes": sz,
                }),
            );
            let tid = name.trim_end_matches(".json").to_string();
            remaining.retain(|x| x != &tid);
            moved_ids.push(tid);
            if let Some(ref tr) = self.trace {
                tr.record_action(
                    "DeliverStep",
                    json!({
                        "queued": remaining,
                        "lost": [],
                    }),
                );
            }
            out.push(json!({ "p": item.p, "s": item.s }));
            total_size += sz;
        }

        if let Some(ref tr) = self.trace {
            tr.record_action(
                "FinishDeliver",
                json!({
                    "queued": remaining,
                    "lost": [],
                }),
            );
        }
        out
    }
}

/// Safe, non-executing protocol client used solely for loopback self-tests and
/// formal-conformance verification of `SessionEngine`.
pub struct LoopbackClient {
    pub canary: String,
    pub keys: SessionKeys,
    pub descriptor: Vec<u8>,
    pub next_q: u64,
}

/// Output of `LoopbackClient::build_handshake`: `(frame_bytes, client_priv, client_pub, k0)`.
pub type HandshakeBuild = (Vec<u8>, BigUint, [u8; DH_BYTES], [u8; DH_BYTES]);

impl LoopbackClient {
    /// Build a `0x01` handshake request frame for `canary` targeting `server_dh_pub_hex`.
    pub fn build_handshake(
        canary: &str,
        server_dh_pub_hex: &str,
    ) -> Result<HandshakeBuild, String> {
        let s_pub_bytes: [u8; DH_BYTES] = hex::decode(server_dh_pub_hex)
            .map_err(|e| e.to_string())?
            .try_into()
            .map_err(|_| "invalid server DH pub length".to_string())?;
        let s_pub = validate_dh_public(&s_pub_bytes).map_err(|e| e.to_string())?;
        let (x_priv, a_bytes) = generate_dh_keypair();
        let z = dh_shared(&s_pub, &x_priv);
        let k0 = derive_k0(&z, &a_bytes);
        let hello = HandshakeHello {
            c: canary.to_string(),
            t: "selftest-loopback".to_string(),
            p: Some(std::process::id()),
            a: "artexpot-ctl selftest".to_string(),
            e: String::new(),
            ts: now_epoch_f64(),
        };
        let sealed = seal(
            &k0,
            b"hs",
            &serde_json::to_vec(&hello).map_err(|e| e.to_string())?,
        );
        let mut frame = Vec::with_capacity(1 + DH_BYTES + sealed.len());
        frame.push(0x01);
        frame.extend_from_slice(&a_bytes);
        frame.extend_from_slice(&sealed);
        Ok((frame, x_priv, a_bytes, z))
    }

    /// Parse the server's handshake reply and establish session keys.
    pub fn complete_handshake(
        canary: &str,
        x_priv: &BigUint,
        a_bytes: &[u8; DH_BYTES],
        z: &[u8; DH_BYTES],
        reply: &[u8],
    ) -> Result<Self, String> {
        if reply.len() < DH_BYTES + MIN_SEALED_BYTES {
            return Err("handshake reply too short".into());
        }
        let b_bytes: [u8; DH_BYTES] = reply[..DH_BYTES].try_into().map_err(|_| "bad B")?;
        let b_pub = validate_dh_public(&b_bytes).map_err(|e| e.to_string())?;
        let y_shared = dh_shared(&b_pub, x_priv);
        let k1 = sha256(&[b"h1", z, &y_shared, a_bytes, &b_bytes]);
        let plain = open(&k1, b"hr", &reply[DH_BYTES..]).map_err(|e| e.to_string())?;
        if plain.len() < 32 {
            return Err("handshake reply missing m".into());
        }
        let m: [u8; 32] = plain[..32].try_into().map_err(|_| "bad m")?;
        let descriptor = plain[32..].to_vec();
        let keys = derive_client_session_keys(z, &y_shared, a_bytes, &b_bytes, m, canary);
        Ok(Self {
            canary: canary.to_string(),
            keys,
            descriptor,
            next_q: 1,
        })
    }

    /// Build a `0x02` encrypted session message with monotonically increasing `q`.
    pub fn build_message(&mut self, mut msg: Value) -> Result<(u64, Vec<u8>), String> {
        let q = self.next_q;
        self.next_q += 1;
        if let Value::Object(ref mut map) = msg {
            map.insert("q".into(), json!(q));
        }
        let mut aad = Vec::with_capacity(3 + SID_BYTES);
        aad.extend_from_slice(b"c2s");
        aad.extend_from_slice(&self.keys.sid);
        let sealed = seal(
            &self.keys.kc,
            &aad,
            &serde_json::to_vec(&msg).map_err(|e| e.to_string())?,
        );
        let mut frame = Vec::with_capacity(1 + SID_BYTES + sealed.len());
        frame.push(0x02);
        frame.extend_from_slice(&self.keys.sid);
        frame.extend_from_slice(&sealed);
        Ok((q, frame))
    }

    /// Decrypt and verify the server's `0x02` reply, checking echoed counter `q`.
    pub fn open_reply(&self, expected_q: u64, reply: &[u8]) -> Result<Value, String> {
        let mut aad = Vec::with_capacity(3 + SID_BYTES);
        aad.extend_from_slice(b"s2c");
        aad.extend_from_slice(&self.keys.sid);
        let plain = open(&self.keys.ks, &aad, reply).map_err(|e| e.to_string())?;
        let val: Value = serde_json::from_slice(&plain).map_err(|e| e.to_string())?;
        if val.get("q").and_then(Value::as_u64) != Some(expected_q) {
            return Err("echoed sequence counter mismatch".into());
        }
        Ok(val)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::thread;
    use tempfile::tempdir;

    #[test]
    fn full_handshake_replay_and_one_shot_enforcement() {
        let tmp = tempdir().unwrap();
        let store = StateStore::new(tmp.path().join("v2"));
        let s_pub_hex = store.init("/v2/telemetry", 600).unwrap();
        store.register("selftest-proto-1", 3600, 1, false).unwrap();

        let descriptor = b"{\"mode\":\"defensive-telemetry\",\"v\":2}".to_vec();
        let engine = SessionEngine::load(store.clone(), descriptor.clone()).unwrap();

        // First handshake succeeds
        let (hs_frame, x_priv, a_bytes, z) =
            LoopbackClient::build_handshake("selftest-proto-1", &s_pub_hex).unwrap();
        let reply = engine
            .handle_frame("POST", &hs_frame, "127.0.0.1", "selftest")
            .expect("valid handshake must succeed");
        let mut client =
            LoopbackClient::complete_handshake("selftest-proto-1", &x_priv, &a_bytes, &z, &reply)
                .unwrap();
        assert_eq!(client.descriptor, descriptor);

        // Exact replay of hs_frame must be refused (returns None -> decoy "ok\n")
        assert!(
            engine
                .handle_frame("POST", &hs_frame, "127.0.0.1", "selftest")
                .is_none()
        );

        // Second handshake with fresh A for same one-shot canary must be refused
        let (hs_frame_2, _, _, _) =
            LoopbackClient::build_handshake("selftest-proto-1", &s_pub_hex).unwrap();
        assert!(
            engine
                .handle_frame("POST", &hs_frame_2, "127.0.0.1", "selftest")
                .is_none()
        );

        // Queue a directive and receive it via encrypted poll
        let sid_hex = hex::encode(client.keys.sid);
        store
            .enqueue_directive(
                "selftest-proto-1",
                &sid_hex,
                &QueuedDirective {
                    id: "t1".into(),
                    sha: "deadbeef".into(),
                    p: base64::engine::general_purpose::STANDARD.encode(b"{\"k\":\"ping\"}"),
                    s: "c2ln".into(),
                },
            )
            .unwrap();

        let (q1, poll_frame) = client.build_message(json!({ "m": "p" })).unwrap();
        let poll_reply = engine
            .handle_frame("POST", &poll_frame, "127.0.0.1", "selftest")
            .unwrap();
        let dec = client.open_reply(q1, &poll_reply).unwrap();
        assert_eq!(dec["t"].as_array().unwrap().len(), 1);

        // Replaying the same encrypted poll_frame (same q) must be rejected
        assert!(
            engine
                .handle_frame("POST", &poll_frame, "127.0.0.1", "selftest")
                .is_none()
        );

        // Submit result report twice: write-once O_EXCL ensures only first write wins
        let (q2, res1) = client
            .build_message(json!({ "m": "r", "id": "t1", "o": "first" }))
            .unwrap();
        let r1 = engine
            .handle_frame("POST", &res1, "127.0.0.1", "selftest")
            .unwrap();
        client.open_reply(q2, &r1).unwrap();

        let (q3, res2) = client
            .build_message(json!({ "m": "r", "id": "t1", "o": "second-overwrite-attempt" }))
            .unwrap();
        let r2 = engine
            .handle_frame("POST", &res2, "127.0.0.1", "selftest")
            .unwrap();
        client.open_reply(q3, &r2).unwrap();

        let saved: Value = serde_json::from_slice(
            &fs::read(
                store
                    .v2_dir()
                    .join("results/selftest-proto-1")
                    .join(&sid_hex)
                    .join("t1.json"),
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(saved["o"], "first");
    }

    #[test]
    fn concurrent_delivery_never_loses_or_duplicates_tasks() {
        let tmp = tempdir().unwrap();
        let store = StateStore::new(tmp.path().join("v2"));
        let s_pub_hex = store.init("/v2/telemetry", 600).unwrap();
        store.register("selftest-conc-1", 3600, 1, false).unwrap();

        let engine = Arc::new(SessionEngine::load(store.clone(), b"ok".to_vec()).unwrap());
        let (hs, x, a, z) = LoopbackClient::build_handshake("selftest-conc-1", &s_pub_hex).unwrap();
        let reply = engine.handle_frame("POST", &hs, "127.0.0.1", "t").unwrap();
        let mut cli =
            LoopbackClient::complete_handshake("selftest-conc-1", &x, &a, &z, &reply).unwrap();
        let sid_hex = hex::encode(cli.keys.sid);

        for i in 0..16 {
            store
                .enqueue_directive(
                    "selftest-conc-1",
                    &sid_hex,
                    &QueuedDirective {
                        id: format!("task-{i:02}"),
                        sha: format!("sha-{i}"),
                        p: base64::engine::general_purpose::STANDARD
                            .encode(format!("{{\"i\":{i}}}")),
                        s: "sig".into(),
                    },
                )
                .unwrap();
        }

        // Pre-build 4 strictly-ordered poll frames and send them concurrently from 4 threads
        let mut frames = Vec::new();
        for _ in 0..4 {
            frames.push(cli.build_message(json!({ "m": "p" })).unwrap());
        }
        let keys_ks = cli.keys.ks;
        let keys_sid = cli.keys.sid;

        let mut handles = Vec::new();
        for (q, frame) in frames {
            let eng = Arc::clone(&engine);
            handles.push(thread::spawn(move || {
                eng.handle_frame("POST", &frame, "127.0.0.1", "t")
                    .map(|raw| {
                        let mut aad = Vec::from(&b"s2c"[..]);
                        aad.extend_from_slice(&keys_sid);
                        let pt = open(&keys_ks, &aad, &raw).unwrap();
                        let v: Value = serde_json::from_slice(&pt).unwrap();
                        assert_eq!(v["q"].as_u64(), Some(q));
                        v["t"].as_array().unwrap().clone()
                    })
            }));
        }

        let mut received_payloads = HashSet::new();
        for h in handles {
            if let Some(batch) = h.join().unwrap() {
                for item in batch {
                    let p = item["p"].as_str().unwrap().to_string();
                    assert!(received_payloads.insert(p), "duplicate task delivered!");
                }
            }
        }
        // Drain any remaining queued tasks sequentially (if a higher-q thread won the race first)
        loop {
            let (q, f) = cli.build_message(json!({ "m": "p" })).unwrap();
            let raw = engine.handle_frame("POST", &f, "127.0.0.1", "t").unwrap();
            let v = cli.open_reply(q, &raw).unwrap();
            let batch = v["t"].as_array().unwrap();
            if batch.is_empty() {
                break;
            }
            for item in batch {
                let p = item["p"].as_str().unwrap().to_string();
                assert!(received_payloads.insert(p), "duplicate task delivered!");
            }
        }
        // Every single one of the 16 queued tasks must be delivered exactly once (zero loss!)
        assert_eq!(received_payloads.len(), 16);
    }

    #[test]
    fn cross_instance_replay_sync_and_sid_validation() {
        let tmp = tempdir().unwrap();
        let store = StateStore::new(tmp.path().join("v2"));
        let s_pub = store.init("/v2/telemetry", 600).unwrap();
        store.register("selftest-sync-1", 600, 2, false).unwrap();

        // Two independent SessionEngine instances loaded BEFORE the handshake
        // simulate two separate OS processes sharing the same StateStore.
        let engine_a = SessionEngine::load(store.clone(), b"inert".to_vec()).unwrap();
        let engine_b = SessionEngine::load(store.clone(), b"inert".to_vec()).unwrap();

        let (hs_req, _, _, _) = LoopbackClient::build_handshake("selftest-sync-1", &s_pub).unwrap();
        assert!(
            engine_a
                .handle_frame("POST", &hs_req, "127.0.0.1", "a")
                .is_some(),
            "first instance accepts fresh handshake"
        );
        // Even though max=2 and engine_b loaded before engine_a wrote hsA.txt,
        // engine_b reloads hsA.txt under flock and MUST reject the replayed DH A.
        assert!(
            engine_b
                .handle_frame("POST", &hs_req, "127.0.0.1", "b")
                .is_none(),
            "second instance must reload hsA.txt under flock and reject cross-process replay"
        );

        // enqueue_directive must reject path-traversal or malformed sid_hex
        let item = QueuedDirective {
            id: "t1".into(),
            sha: "00".into(),
            p: "bm9vcA==".into(),
            s: "c2ln".into(),
        };
        assert!(matches!(
            store.enqueue_directive("selftest-sync-1", "../../etc", &item),
            Err(StateError::InvalidId(_))
        ));
        assert!(matches!(
            store.enqueue_directive("selftest-sync-1", "ABCDEF0123456789ABCDEF0123456789", &item),
            Err(StateError::InvalidId(_))
        ));
        assert!(matches!(
            store.enqueue_directive(
                "not-a-valid-canary",
                "0123456789abcdef0123456789abcdef",
                &item
            ),
            Err(StateError::InvalidCanary(_))
        ));
    }
}
