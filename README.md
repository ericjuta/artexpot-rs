# artexpot-rs

A formally verified, defensive-only Rust rewrite of the honeypot telemetry, protocol, decoy object store, and passive TLS listener infrastructure from [NebuSec/ArtexPot](https://github.com/NebuSec/ArtexPot) (audited at commit `45e6add`).

## Defensive-Only Scope

Upstream ArtexPot bundles defensive honeypot infrastructure together with offensive hack-back components (an in-memory Python RCE implant using `exec` and `memfd_create`, a covert loader, a libc-free obfuscated C dropper, weaponized pickle/pyc/C exploit payload generators, and an interactive reverse-shell control channel).

**`artexpot-rs` intentionally excludes every offensive component.** There is no implant, no loader, no dropper, no exploit payload builder, and no remote command execution path:

- The authenticated `0x01` handshake returns an **inert telemetry descriptor** instead of executable code.
- The TLS listener (`artexpot-listener`) is a **strictly passive probe recorder and tarpit** — it authenticates and logs inbound connections and never sends commands back to peers.
- The S3 decoy server (`artexpot-s3`) serves read-only decoy objects with strict path-traversal protection and logs access attempts.

## 6 Upstream Concurrency & Persistence Bugs Found by `everystate`

Before writing Rust code, we modeled ArtexPot's state machines in TLA+ (`specs/`) and exhaustively checked them with `everystate`. Model checking caught **6 distinct bugs** in upstream `NebuSec/ArtexPot@45e6add` — all 6 are reproduced automatically by `sh specs/verify.sh` and eliminated by design in `artexpot-rs`:

| # | Upstream Location | Bug / Violated Invariant | Counterexample | `artexpot-rs` Fix |
|---|---|---|---|---|
| 1 | `c2/server.py:59-66` (`_wjson`) | `NoTempFileCollision`: temp filename uses only `os.getpid()` inside `ThreadingHTTPServer`, so concurrent threads overwrite each other's temp file and race `overwrite=False`. | 3 steps (`SessionServerBuggy.cfg`) | Unique per-write temp filenames (PID + atomic counter) for atomic writes and `O_CREAT \| O_EXCL` (`create_new(true)`) for write-once results. |
| 2 | `c2/server.py:191-215, 268` (`_deliver`) | `NoSilentTaskLoss`: `session()` releases `LOCK` before `_deliver()`; concurrent polls race `os.replace`, causing `FileNotFoundError` after earlier batch items were already moved to `delivered/`. | 6 steps (`SessionServerBuggyDeliver.cfg`) | Queue enumeration and `queue/` -> `delivered/` moves execute atomically under the session mutex and cross-process `flock`. |
| 3 | `c2/server.py:150-179` vs `c2/c2ctl.py:265-271` | `NoZombieRegistration`: `server.py` uses a process-local `threading.Lock`, while `c2ctl.py unregister` runs in another OS process with no `flock`; mid-handshake write-back resurrects a deleted registration. | 4 steps (`CanaryHandshakeBuggy.cfg`) | Shared exclusive POSIX `flock` (`StateStore::lock`) across server and CLI for all registration mutations and handshakes. |
| 4 | `c2/server.py:150-179` vs `c2/c2ctl.py:240-249` | `NoLostForceRegister`: `c2ctl.py register --force` installs a fresh generation mid-handshake without `flock`; stale server write-back silently overwrites the new key and TTL. | 4 steps (`CanaryHandshakeBuggyForce.cfg`) | Same cross-process `flock` plus explicit registration `generation` tracking. |
| 5 | `listener/hp-shelld.py:56` (`seen_hellos`) | `HelloAcceptedAtMostOnce`: replay cache lives only in RAM, so a daemon restart inside the ±120s window accepts a replayed 57-byte HMAC hello. | 4 steps (`TlsListenerBuggy.cfg`) | `ReplayCache` persists every accepted 25-byte hello header hash + expiry to disk with `sync_all()` and reloads unexpired entries on startup. |
| 6 | `listener/hp-shelld.py:162-169, 234-249, 274` | `NoWriteAfterClose`: `serve()` closes `s.log` in `finally:` while `on_ctl()` holds a reference waiting on `s.lock`, permitting writes to a closed transcript handle. | 6 steps (`TlsListenerBuggyClose.cfg`) | `GuardedTranscript` guards `closed` and `Option<File>` behind one `Mutex`; `close()` flushes, drops the handle, and flips `closed = true` atomically. |

## Architecture Walkthrough

An interactive [Isodia](https://github.com/ericjuta/isodia-mcp) architecture walkthrough lives under [`docs/walkthrough/`](docs/walkthrough/):

- Publication snapshot: [`docs/walkthrough/artexpot-rs-v1.json`](docs/walkthrough/artexpot-rs-v1.json) (checksum in [`docs/walkthrough/SHA256SUMS`](docs/walkthrough/SHA256SUMS))
- Source model & manifest: [`docs/walkthrough/artexpot-rs.isoflow.json`](docs/walkthrough/artexpot-rs.isoflow.json), [`docs/walkthrough/artexpot-rs.walkthrough.json`](docs/walkthrough/artexpot-rs.walkthrough.json)

| Step | View | Focus | Preview |
|---|---|---|---|
| 1. `defensive-overview` | Defensive Overview | `artexpot-server` | [`defensive-overview.png`](docs/walkthrough/cards/defensive-overview.png) |
| 2. `canary-handshake` | Canary Handshake & Flock | `StateStore (flock)` | [`canary-handshake.png`](docs/walkthrough/cards/canary-handshake.png) |
| 3. `atomic-session-state` | Atomic Session State | `SessionEngine` | [`atomic-session-state.png`](docs/walkthrough/cards/atomic-session-state.png) |
| 4. `s3-decoy-store` | Read-Only S3 Decoy | `artexpot-s3` | [`s3-decoy-store.png`](docs/walkthrough/cards/s3-decoy-store.png) |
| 5. `passive-tls-tarpit` | Passive TLS Tarpit | `ReplayCache` | [`passive-tls-tarpit.png`](docs/walkthrough/cards/passive-tls-tarpit.png) |
| 6. `formal-verification` | Formal Verification & Conformance | `everystate CLI` | [`formal-verification.png`](docs/walkthrough/cards/formal-verification.png) |

Preview interactively with `isodia-mcp`:

```sh
ISODIA_WALKTHROUGHS_DIR="$(pwd)/docs/walkthrough" bun start
# Open http://localhost:4400/w/artexpot-rs-v1
```

## Workspace Layout

```text
Dockerfile                  Multi-stage build targeting artexpot-server, artexpot-s3,
                            artexpot-listener, and artexpot-ctl (non-root uid 10001)
compose.yaml                Hardened local defensive stack (loopback-only defaults)
deploy/                     Idempotent state init script, read-only S3 decoy fixtures,
                            and listener allowlist template
docs/walkthrough/           Isodia architecture walkthrough snapshot, checksum, and cards
specs/                      TLA+ specifications, fixed + buggy configs, verify.sh
crates/
  artexpot-proto/           MODP-2048 DH, SHA256-CTR/HMAC-SHA256 AEAD, RSA-3072,
                            lab canary gate, flock-backed StateStore, SessionEngine,
                            and JSONL TraceRecorder for `everystate conform`
  artexpot-server/          Axum HTTP callback sink + decoy responses + protocol router
  artexpot-s3/              Read-only S3 decoy server (SigV4/SigV2 key extraction,
                            ListBuckets, ListObjectsV2, GetObject/HeadObject, traversal guard)
  artexpot-listener/        Passive TLS probe recorder/tarpit with durable ReplayCache
                            and GuardedTranscript
  artexpot-ctl/             Operator CLI (keygen, init, register, unregister, list,
                            timeline, selftest) + live `everystate conform` tests
```

## Verification & Testing

**Prerequisite:** Both `specs/verify.sh` and the live TLA+ trace conformance tests in `cargo test --workspace` require the [`everystate`](https://www.npmjs.com/package/everystate) CLI (Node.js 22+):

```sh
npm i -g everystate
# Or point to a custom binary path via EVERYSTATE_BIN=/path/to/everystate
```

Run the TLA+ model checks (3 exhaustive fixed models + 6 upstream bug reproductions):

```sh
sh specs/verify.sh
```

Run all Rust unit tests, live TCP/TLS/HTTP & cross-process `flock` integration tests, live `everystate conform` trace conformance tests, and strict Clippy lints:

```sh
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
```

## Quickstart (`artexpot-ctl`)

```sh
# 1. Generate operator RSA-3072 signing keypair
cargo run -p artexpot-ctl -- --state-dir /tmp/artexpot-lab keygen

# 2. Initialize v2 state layout and server MODP-2048 DH keypair
cargo run -p artexpot-ctl -- --state-dir /tmp/artexpot-lab init --path /v2/telemetry --life 3600

# 3. Register a lab-gated canary (serialized with server via POSIX flock)
cargo run -p artexpot-ctl -- --state-dir /tmp/artexpot-lab register artexcanary-i0-deadbeef --ttl 3600 --max 1

# 4. Run end-to-end loopback handshake, poll, and replay-rejection self-test
cargo run -p artexpot-ctl -- --state-dir /tmp/artexpot-lab selftest --canary artexcanary-i0-deadbeef

# 5. Inspect state and timeline
cargo run -p artexpot-ctl -- --state-dir /tmp/artexpot-lab list
cargo run -p artexpot-ctl -- --state-dir /tmp/artexpot-lab timeline --limit 20
```

## Local Container Stack (Docker Compose)

Run `artexpot-server`, `artexpot-s3`, and `artexpot-listener` together as a hardened, loopback-bound local defensive stack:

```sh
# Optional: customize ports or pre-register a lab canary
cp .env.example .env

# Build all targets and start the stack (artexpot-init bootstraps /state automatically)
docker compose up --build -d
docker compose ps
```

Default loopback endpoints (`ARTEXPOT_BIND_IP=127.0.0.1`):

- `http://127.0.0.1:18080` — `artexpot-server` (HTTP callback sink + authenticated `/v2/telemetry` endpoint)
- `http://127.0.0.1:18090` — `artexpot-s3` (read-only decoy S3 buckets from `deploy/s3/`)
- `tls://127.0.0.1:62311` — `artexpot-listener` (passive TLS 1.2+ tarpit and probe recorder)

Operate against the live shared `flock`-backed state volume with the `operator` profile:

```sh
docker compose --profile operator run --rm artexpot-ctl register selftest-lab-1 --ttl 3600 --max 1
docker compose --profile operator run --rm artexpot-ctl list
docker compose --profile operator run --rm artexpot-ctl timeline --limit 20
docker compose --profile operator run --rm artexpot-ctl selftest
```

Security defaults in [`compose.yaml`](compose.yaml) and [`Dockerfile`](Dockerfile):

- Non-root `artexpot` user (`10001:10001`), read-only root filesystems, `cap_drop: [ALL]`, and `no-new-privileges:true`.
- Compartmented named volumes (`artexpot-state`, `artexpot-s3-logs`, `artexpot-listener-conf`, `artexpot-listener-logs`) so `artexpot-s3` and `artexpot-listener` never mount server private keys.
- Silent `/proc/net/tcp` listening-socket healthchecks so container probes never pollute `callbacks.jsonl`, `s3_access.jsonl`, or `sessions.jsonl`.

## License & Attribution

Licensed under the **PolyForm Noncommercial License 1.0.0** (see [`LICENSE`](LICENSE)), preserving the license of upstream [NebuSec/ArtexPot](https://github.com/NebuSec/ArtexPot).

Required Notice: `Copyright NebuSec (https://nebusec.ai)`
