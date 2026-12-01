# Formal Verification Specs (`everystate` / TLA+)

Three TLA+ specifications model the concurrent state machines of upstream [NebuSec/ArtexPot](https://github.com/NebuSec/ArtexPot) (audited at commit `45e6add`) alongside the hardened Rust rewrite in `artexpot-rs`.

Every specification supports toggling between the upstream behavior and the `artexpot-rs` fix via configuration constants, so `verify.sh` both **proves the fixed designs exhaustively** and **reproduces all 6 upstream invariant violations** as counterexample traces.

## Run

Requires [`everystate`](https://www.npmjs.com/package/everystate) (`0.4.5+`, no Java needed):

```sh
sh specs/verify.sh
```

To check live Rust execution traces against the verified specs:

```sh
cargo test -p artexpot-ctl --test conformance
```

## Specifications and Upstream Mapping

### 1. `SessionServer.tla` — HTTP Session Delivery & Write-Once Results

- **Upstream code:** `c2/server.py` lines `59-66` (`_wjson`), `191-215` (`_deliver`), `218-277` (`session`)
- **Rust implementation:** `crates/artexpot-proto/src/state.rs` (`write_json_atomic`, `write_json_once`) and `crates/artexpot-proto/src/session.rs` (`deliver_locked`)
- **Bounds:** `Workers = {w1, w2}`, `Tasks = {t1, t2}`, `MaxSeq = 3`
- **Configs:**
  - `SessionServerFixed.cfg` (`DeliverLocked = TRUE`, `UniqueAtomicResult = TRUE`) — **PASS** (64 distinct states, depth 7)
  - `SessionServerBuggy.cfg` (`UniqueAtomicResult = FALSE`) — **FAIL (exit 12)** violating `NoTempFileCollision`: upstream `_wjson` creates a PID-keyed temp path `.name.<pid>.tmp` outside `LOCK` inside `ThreadingHTTPServer`, so two threads collide on the same temp file and bypass `overwrite=False`.
  - `SessionServerBuggyDeliver.cfg` (`DeliverLocked = FALSE`) — **FAIL (exit 12)** violating `NoSilentTaskLoss`: upstream `session()` releases `LOCK` before `_deliver()`, allowing two concurrent polls (`q=1`, `q=2`) to snapshot the same `queue/<sid>/` directory; when one thread renames a task first, the other hits `FileNotFoundError` inside `os.replace`, aborting `session()` after earlier tasks in its batch were already moved to `delivered/`, silently dropping them.

### 2. `CanaryHandshake.tla` — Registration & One-Shot Handshake Coordination

- **Upstream code:** `c2/server.py` lines `136-187` (`handshake`), `c2/c2ctl.py` lines `240-249` (`R_REG --force`) and `265-271` (`R_UNREG`)
- **Rust implementation:** `crates/artexpot-proto/src/state.rs` (`StateStore::lock` POSIX `flock`, `register`, `unregister`) and `crates/artexpot-proto/src/session.rs` (`handle_handshake`)
- **Bounds:** `Clients = {c1, c2}`, `MaxSessions = 1`, `MaxTime = 2`, `MaxGen = 2`
- **Configs:**
  - `CanaryHandshakeFixed.cfg` (`CrossProcessLock = TRUE`) — **PASS** (120 distinct states, depth 10)
  - `CanaryHandshakeBuggy.cfg` (`CrossProcessLock = FALSE`) — **FAIL (exit 12)** violating `NoZombieRegistration`: `c2/server.py` only holds a process-local `threading.Lock`, while `c2ctl.py unregister` runs in a separate OS process without `flock`. If `unregister` deletes `reg/<canary>.json` between the server's read and its write-back of `used += 1`, the server recreates the deleted registration file on disk.
  - `CanaryHandshakeBuggyForce.cfg` (`CrossProcessLock = FALSE`) — **FAIL (exit 12)** violating `NoLostForceRegister`: same missing cross-process lock when `c2ctl.py register --force` installs a fresh generation (`K_c`, `used=0`, new TTL) mid-handshake; the server's stale write-back silently overwrites the new registration.

### 3. `TlsListener.tla` — Hello Replay Persistence & Transcript Teardown

- **Upstream code:** `listener/hp-shelld.py` lines `56` (`seen_hellos = {}`), `162-169` (`Session.exec`), `230-249` (`serve`), `263-275` (`on_ctl`), `297-317` (`close_stale`)
- **Rust implementation:** `crates/artexpot-listener/src/lib.rs` (`ReplayCache`, `GuardedTranscript`)
- **Bounds:** `Hellos = {h1, h2}`, `MaxTime = 2`, `Window = 1`
- **Configs:**
  - `TlsListenerFixed.cfg` (`PersistSeenHellos = TRUE`, `GuardedTeardown = TRUE`) — **PASS** (57 distinct states, depth 9)
  - `TlsListenerBuggy.cfg` (`PersistSeenHellos = FALSE`) — **FAIL (exit 12)** violating `HelloAcceptedAtMostOnce`: upstream stores `seen_hellos` only in RAM, so a daemon restart within the ±120s timestamp window accepts a captured 57-byte HMAC hello a second time.
  - `TlsListenerBuggyClose.cfg` (`GuardedTeardown = FALSE`) — **FAIL (exit 12)** violating `NoWriteAfterClose`: upstream `on_ctl()` holds a session reference while waiting on `s.lock`, and `serve()` closes `s.log` in `finally:` without marking `closed` under `s.lock`, allowing a late control write against a closed file descriptor.

## Modeling Assumptions

- Cryptographic primitives (MODP-2048 DH, SHA-256, HMAC-SHA256, AES-256-CTR/HMAC-SHA256-CTR, RSA-3072 PKCS#1 v1.5) are treated as ideal; their concrete implementation and edge-case rejection (e.g., trivial DH public values, tamper detection, replay rejection) are covered by unit tests in `crates/artexpot-proto`.
- POSIX `flock` (`LOCK_EX`) and `O_CREAT | O_EXCL` (`OpenOptions::create_new`) are assumed atomic on the local filesystem storing the state directory.
- Liveness properties are not checked (`CHECK_DEADLOCK FALSE`); all checked properties are safety invariants.
