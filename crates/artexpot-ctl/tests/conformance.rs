//! Live execution conformance tests against the formally verified TLA+ specs
//! (`specs/SessionServer.tla`, `specs/CanaryHandshake.tla`, `specs/TlsListener.tla`)
//! plus an end-to-end CLI smoke test for `artexpot-ctl`.

use artexpot_listener::{GuardedTranscript, ReplayCache, build_hello, now_secs};
use artexpot_proto::session::{LoopbackClient, SessionEngine};
use artexpot_proto::state::{QueuedDirective, StateStore};
use artexpot_proto::trace::TraceRecorder;
use serde_json::json;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use tempfile::tempdir;

fn specs_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("specs")
}

fn find_everystate() -> PathBuf {
    if let Ok(p) = std::env::var("EVERYSTATE_BIN") {
        let pb = PathBuf::from(p);
        if pb.is_file() {
            return pb;
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        let local = PathBuf::from(home).join(".local/node/bin/everystate");
        if local.is_file() {
            return local;
        }
    }
    PathBuf::from("everystate")
}

fn assert_trace_conforms(spec_file: &str, cfg_file: &str, trace_path: &Path) {
    let specs = specs_dir();
    let bin = find_everystate();
    let output = Command::new(&bin)
        .current_dir(&specs)
        .arg("conform")
        .arg("-config")
        .arg(specs.join(cfg_file))
        .arg("-trace")
        .arg(trace_path)
        .arg(specs.join(spec_file))
        .output()
        .unwrap_or_else(|e| {
            panic!(
                "failed to run `{}`: {e}\nInstall everystate with `npm i -g everystate` or set EVERYSTATE_BIN=/path/to/everystate",
                bin.display()
            )
        });

    assert!(
        output.status.success(),
        "everystate conform failed for {spec_file} ({cfg_file})\nexit: {:?}\nstdout:\n{}\nstderr:\n{}",
        output.status.code(),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
}

#[test]
fn live_session_server_conforms_to_tla_spec() {
    let dir = tempdir().unwrap();
    let store = StateStore::new(dir.path().join("v2"));
    let s_pub = store.init("/v2/telemetry", 3600).unwrap();
    store.register("selftest-conf-01", 3600, 1, false).unwrap();

    // Attach live production trace recorder directly to SessionEngine
    let trace_path = dir.path().join("session_trace.jsonl");
    let recorder = Arc::new(TraceRecorder::create(&trace_path).unwrap());
    recorder.record_init(json!({
        "lastSeq": 0,
        "queued": ["t1", "t2"],
        "delivered": [],
        "received": [],
        "lost": [],
        "resultExists": false,
        "resultWrites": 0,
        "tmpCollision": false,
    }));

    let engine = SessionEngine::load(store.clone(), b"inert-telemetry".to_vec())
        .unwrap()
        .with_trace(Arc::clone(&recorder));

    // Establish live authenticated session first
    let (hs_req, x_priv, a_bytes, z) =
        LoopbackClient::build_handshake("selftest-conf-01", &s_pub).unwrap();
    let hs_resp = engine
        .handle_frame("POST", &hs_req, "127.0.0.1", "conformance-agent")
        .expect("handshake succeeds");
    let mut client =
        LoopbackClient::complete_handshake("selftest-conf-01", &x_priv, &a_bytes, &z, &hs_resp)
            .expect("client handshake completes");
    let sid_hex = hex::encode(client.keys.sid);

    // Enqueue two directives matching Tasks = {"t1", "t2"} in SessionServerFixed.cfg
    for tid in ["t1", "t2"] {
        store
            .enqueue_directive(
                "selftest-conf-01",
                &sid_hex,
                &QueuedDirective {
                    id: tid.to_string(),
                    sha: "deadbeef".to_string(),
                    p: "bm9vcA==".to_string(),
                    s: "c2ln".to_string(),
                },
            )
            .unwrap();
    }

    // Real poll q=1 delivers both queued tasks atomically under lock, emitting
    // BeginDeliver -> DeliverStep -> DeliverStep -> FinishDeliver directly from SessionEngine.
    let (q1, poll_frame) = client.build_message(json!({ "m": "p" })).unwrap();
    let poll_reply = engine
        .handle_frame("POST", &poll_frame, "127.0.0.1", "conformance-agent")
        .expect("poll reply");
    let dec = client.open_reply(q1, &poll_reply).expect("decrypt reply");
    let tasks = dec["t"].as_array().expect("tasks array");
    assert_eq!(tasks.len(), 2);
    assert_eq!(tasks[0]["p"], "bm9vcA==");
    assert_eq!(tasks[1]["p"], "bm9vcA==");

    // Verify queue dir is empty and delivered dir holds both tasks
    let q_dir = store.v2_dir().join("queue").join(&sid_hex);
    let d_dir = store.v2_dir().join("delivered").join(&sid_hex);
    assert_eq!(std::fs::read_dir(&q_dir).unwrap().count(), 0);
    assert_eq!(std::fs::read_dir(&d_dir).unwrap().count(), 2);

    // Real write-once result submission (q=2) emits BeginWriteResult -> BeginDeliver -> FinishDeliver
    let (_q2, res_frame) = client
        .build_message(json!({
            "m": "r",
            "id": "t1",
            "rc": 0,
            "o": "ok",
            "e": "",
        }))
        .unwrap();
    let _ = engine
        .handle_frame("POST", &res_frame, "127.0.0.1", "conformance-agent")
        .expect("result reply");

    // Duplicate result submission for same tid (q=3) must NOT overwrite or emit a second write
    let (_q3, dup_frame) = client
        .build_message(json!({
            "m": "r",
            "id": "t1",
            "rc": 99,
            "o": "tampered",
            "e": "",
        }))
        .unwrap();
    let _ = engine
        .handle_frame("POST", &dup_frame, "127.0.0.1", "conformance-agent")
        .expect("dup reply");

    let res_file = store
        .v2_dir()
        .join("results")
        .join("selftest-conf-01")
        .join(&sid_hex)
        .join("t1.json");
    let stored: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&res_file).unwrap()).unwrap();
    assert_eq!(
        stored["rc"], 0,
        "write-once result file must preserve first write"
    );

    assert_trace_conforms("SessionServer.tla", "SessionServerFixed.cfg", &trace_path);
}

#[test]
fn live_canary_handshake_conforms_to_tla_spec() {
    let dir = tempdir().unwrap();
    let trace_path = dir.path().join("handshake_trace.jsonl");
    let recorder = Arc::new(TraceRecorder::create(&trace_path).unwrap());

    let store = StateStore::new(dir.path().join("v2")).with_trace(Arc::clone(&recorder));
    let s_pub = store.init("/v2/telemetry", 3600).unwrap();

    // Active gen 1 registration (non-force initial state)
    store.register("selftest-hs-01", 3600, 1, false).unwrap();
    let engine = SessionEngine::load(store.clone(), b"inert".to_vec())
        .unwrap()
        .with_trace(Arc::clone(&recorder));

    recorder.record_init(json!({
        "now": 0,
        "regState": "active",
        "regGen": 1,
        "regUsed": 0,
        "zombieResurrection": false,
        "lostForceReg": false,
    }));

    // Client c1 performs one-shot handshake (serialized under flock);
    // production SessionEngine emits HandshakeLoad + HandshakeCommit.
    let (hs_req, _x_priv, _a_bytes, _z) =
        LoopbackClient::build_handshake("selftest-hs-01", &s_pub).unwrap();
    let reply = engine.handle_frame("POST", &hs_req, "127.0.0.1", "ua");
    assert!(reply.is_some());

    // Replay of exact same DH public value A is rejected;
    // production SessionEngine emits HandshakeRejectReplay.
    assert!(
        engine
            .handle_frame("POST", &hs_req, "127.0.0.1", "ua")
            .is_none(),
        "replayed DH A must be rejected"
    );

    // Operator unregisters under flock; production StateStore emits Unregister.
    assert!(store.unregister("selftest-hs-01").unwrap());

    // Operator force-registers fresh generation under flock;
    // production StateStore persists monotonic gen=2 and emits ForceRegister.
    let reg2 = store.register("selftest-hs-01", 3600, 1, true).unwrap();
    assert_eq!(reg2.used, 0);
    assert_eq!(reg2.generation, 2);

    assert_trace_conforms(
        "CanaryHandshake.tla",
        "CanaryHandshakeFixed.cfg",
        &trace_path,
    );
}

#[test]
fn live_tls_listener_conforms_to_tla_spec() {
    let dir = tempdir().unwrap();
    let cache_path = dir.path().join("seen_hellos.txt");
    let log_path = dir.path().join("session.log");
    let link_key = b"test-link-key-32-bytes-minimum!!";
    let now = now_secs();
    let hello = build_hello(link_key, now, [0x42; 16], 1);

    let trace_path = dir.path().join("tls_trace.jsonl");
    let recorder = Arc::new(TraceRecorder::create(&trace_path).unwrap());
    recorder.record_init(json!({
        "now": 0,
        "seenMem": [],
        "seenDisk": [],
        "sessState": "none",
        "logOpen": false,
        "writeAfterClose": false,
    }));

    // Accept hello h1 and open guarded transcript;
    // production ReplayCache emits AcceptHello.
    let cache =
        ReplayCache::load_with_trace(cache_path.clone(), 120, Arc::clone(&recorder)).unwrap();
    assert_eq!(cache.verify_and_record(link_key, &hello, now), Ok(1));
    let transcript = Arc::new(
        GuardedTranscript::open(&log_path)
            .unwrap()
            .with_trace(Arc::clone(&recorder)),
    );
    assert!(!transcript.is_closed());

    // Control handler grabs Arc reference while session is lingering;
    // production GuardedTranscript emits CtlGrabRef.
    let ctl_ref = transcript.acquire_ctl_ref();

    // Serve closes guarded transcript;
    // production GuardedTranscript emits ServeBeginClose + ServeFinishClose.
    transcript.close();
    assert!(transcript.is_closed());

    // Control handler attempts write after close -> safely rejected (0 bytes written);
    // production GuardedTranscript emits CtlAcquireAndWrite.
    assert_eq!(ctl_ref.write_peer_bytes(b"late-write"), 0);

    // Simulate daemon restart: drop cache, reopen from disk ->
    // production ReplayCache emits Restart and still rejects replayed hello h1.
    drop(cache);
    let restarted = ReplayCache::load_with_trace(cache_path, 120, Arc::clone(&recorder)).unwrap();
    assert_eq!(
        restarted.verify_and_record(link_key, &hello, now + 1),
        Err("replayed hello"),
        "restarted daemon must still reject replayed hello h1"
    );

    assert_trace_conforms("TlsListener.tla", "TlsListenerFixed.cfg", &trace_path);
}

#[test]
fn cross_process_flock_handshake_vs_cli_concurrency() {
    let dir = tempdir().unwrap();
    let state = dir.path().join("state");
    let v2 = state.join("c2").join("v2");
    let ctl = env!("CARGO_BIN_EXE_artexpot-ctl");

    let store = StateStore::new(&v2);
    let s_pub = store.init("/v2/telemetry", 3600).unwrap();
    let engine = Arc::new(SessionEngine::load(store.clone(), b"inert".to_vec()).unwrap());

    // Phase A: concurrent handshakes vs child-process `artexpot-ctl unregister`
    // Invariant (NoZombieRegistration): once unregister succeeds, registration is NEVER resurrected.
    for i in 0..10u32 {
        let canary = format!("selftest-unreg-{i:02}");
        store.register(&canary, 3600, 4, false).unwrap();
        let (hs1, _, _, _) = LoopbackClient::build_handshake(&canary, &s_pub).unwrap();
        let (hs2, _, _, _) = LoopbackClient::build_handshake(&canary, &s_pub).unwrap();

        let eng = Arc::clone(&engine);
        let t_hs = std::thread::spawn(move || {
            let _ = eng.handle_frame("POST", &hs1, "127.0.0.1", "race-1");
            let _ = eng.handle_frame("POST", &hs2, "127.0.0.1", "race-2");
        });

        let out = Command::new(ctl)
            .arg("--state-dir")
            .arg(&state)
            .args(["unregister", &canary])
            .output()
            .expect("spawn artexpot-ctl unregister");
        assert!(
            out.status.success(),
            "unregister failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        t_hs.join().unwrap();

        assert!(
            store
                .list_registrations()
                .unwrap()
                .iter()
                .all(|r| r.canary != canary),
            "zombie resurrection detected for {canary} after cross-process unregister"
        );
    }

    // Phase B: concurrent handshake vs child-process `artexpot-ctl register --force`
    // Invariant (NoLostForceRegister): gen-2 force registration (max=5) is NEVER clobbered by gen-1 handshake.
    for i in 0..10u32 {
        let canary = format!("selftest-force-{i:02}");
        store.register(&canary, 3600, 1, false).unwrap();
        let (hs, _, _, _) = LoopbackClient::build_handshake(&canary, &s_pub).unwrap();

        let eng = Arc::clone(&engine);
        let t_hs = std::thread::spawn(move || {
            let _ = eng.handle_frame("POST", &hs, "127.0.0.1", "race-force");
        });

        let out = Command::new(ctl)
            .arg("--state-dir")
            .arg(&state)
            .args([
                "register", &canary, "--ttl", "3600", "--max", "5", "--force",
            ])
            .output()
            .expect("spawn artexpot-ctl register --force");
        assert!(
            out.status.success(),
            "register --force failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        t_hs.join().unwrap();

        let reg = store
            .list_registrations()
            .unwrap()
            .into_iter()
            .find(|r| r.canary == canary)
            .expect("force-registered canary must exist");
        assert_eq!(
            reg.generation, 2,
            "lost force-registration generation for {canary}"
        );
        assert_eq!(
            reg.max, 5,
            "force-registered max=5 was clobbered by stale handshake for {canary}"
        );
        assert!(
            reg.used <= 1,
            "unexpected used count {} for {canary}",
            reg.used
        );
    }
}

#[test]
fn cli_end_to_end_smoke_test() {
    let dir = tempdir().unwrap();
    let state = dir.path().join("state");
    let ctl = env!("CARGO_BIN_EXE_artexpot-ctl");

    let run = |args: &[&str]| {
        let out = Command::new(ctl)
            .arg("--state-dir")
            .arg(&state)
            .args(args)
            .output()
            .expect("spawn artexpot-ctl");
        assert!(
            out.status.success(),
            "artexpot-ctl {:?} failed\nstdout:\n{}\nstderr:\n{}",
            args,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr),
        );
        String::from_utf8_lossy(&out.stdout).into_owned()
    };

    let out = run(&["keygen", "--bits", "2048"]);
    assert!(out.contains("RSA-2048"));
    assert!(state.join("keys/c2_priv.pem").exists());
    assert!(state.join("pub.json").exists());

    let out = run(&["init", "--path", "/v2/telemetry", "--life", "3600"]);
    assert!(out.contains("dh_pub_fp="));

    let out = run(&[
        "register",
        "artexcanary-i0-deadbeef",
        "--ttl",
        "3600",
        "--max",
        "1",
    ]);
    assert!(out.contains("registered artexcanary-i0-deadbeef"));

    let out = run(&["selftest", "--canary", "artexcanary-i0-deadbeef"]);
    assert!(out.contains("SELFTEST OK"));

    let out = run(&["list"]);
    assert!(out.contains("artexcanary-i0-deadbeef"));

    let out = run(&["timeline", "--limit", "10"]);
    assert!(out.contains("hs_ok"));

    let out = run(&["unregister", "artexcanary-i0-deadbeef"]);
    assert!(out.contains("unregistered artexcanary-i0-deadbeef"));
}
