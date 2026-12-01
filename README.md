# artexpot-rs

A formally verified, defensive-only Rust rewrite of the honeypot telemetry, protocol, decoy object store, and passive TLS listener infrastructure from [NebuSec/ArtexPot](https://github.com/NebuSec/ArtexPot) (audited at commit `45e6add`).

## Defensive-Only Scope

Upstream ArtexPot bundles defensive honeypot infrastructure together with offensive hack-back components (an in-memory Python RCE implant using `exec` and `memfd_create`, a covert loader, a libc-free obfuscated C dropper, weaponized pickle/pyc/C exploit payload generators, and an interactive reverse-shell control channel).

**`artexpot-rs` intentionally excludes every offensive component.** There is no implant, no loader, no dropper, no exploit payload builder, and no remote command execution path:

- The authenticated `0x01` handshake returns an **inert telemetry descriptor** instead of executable code.
- The TLS listener (`artexpot-listener`) is a **strictly passive probe recorder and tarpit** — it authenticates and logs inbound connections and never sends commands back to peers.
- The S3 decoy server (`artexpot-s3`) serves read-only decoy objects with strict path-traversal protection, logs access attempts, statelessly verifies HMAC-minted `artexpot-shield` canary credentials, and asynchronously escalates verified hits to `artexpot-shield` via signed internal POST.
- **`artexpot-shield`** is an observe-by-default defensive web deception and active-defense engine (`watch.js` + `watch.js.map` sensor assets, decoy probe paths, bounded `journeyPrefix` maze, HMAC-minted S3 canaries, split edge vs internal/admin listeners, `trusted_proxies` CIDR + optional Edge HMAC auth, HTTPS `WebhookBlockSink`, SIGHUP/mtime `shield.json` hot-reload, Prometheus `/metrics`, and fail-open `ext_authz` / WAF block sinks). It never intercepts real routes, `/.well-known/*`, `/robots.txt`, non-GET/HEAD writes, or verified crawlers.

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
| 6. `artexpot-shield` | artexpot-shield Web Deception | `artexpot-shield` | [`artexpot-shield.png`](docs/walkthrough/cards/artexpot-shield.png) |
| 7. `shield-trust-boundary` | Shield Trust Boundary | `Edge listener :18070` | [`shield-trust-boundary.png`](docs/walkthrough/cards/shield-trust-boundary.png) |
| 8. `formal-verification` | Formal Verification & Conformance | `everystate CLI` | [`formal-verification.png`](docs/walkthrough/cards/formal-verification.png) |

Preview interactively with `isodia-mcp`:

```sh
ISODIA_WALKTHROUGHS_DIR="$(pwd)/docs/walkthrough" bun start
# Open http://localhost:4400/w/artexpot-rs-v1
```

## Workspace Layout

```text
Dockerfile                  Multi-stage build targeting artexpot-server, artexpot-s3,
                            artexpot-listener, artexpot-shield, and artexpot-ctl (uid 10001)
compose.yaml                Hardened local defensive stack (loopback-only defaults)
deploy/                     Idempotent state init script, read-only S3 decoy fixtures,
                            listener allowlist template, and Shield edge adapters
                            (Cloudflare Worker, Caddy, Nginx, route config example)
docs/walkthrough/           Isodia architecture walkthrough snapshot, checksum, and cards
specs/                      6 TLA+ specifications, 19 fixed + buggy configs, verify.sh
crates/
  artexpot-proto/           MODP-2048 DH, SHA256-CTR/HMAC-SHA256 AEAD, RSA-3072,
                            lab canary gate, flock-backed StateStore, SessionEngine,
                            and JSONL TraceRecorder for `everystate conform`
  artexpot-server/          Axum HTTP callback sink + decoy responses + protocol router
  artexpot-s3/              Read-only S3 decoy server (SigV4/SigV2 key extraction,
                            stateless Shield HMAC canary verification, ListBuckets,
                            ListObjectsV2, GetObject/HeadObject, traversal guard)
  artexpot-listener/        Passive TLS probe recorder/tarpit with durable ReplayCache
                            and GuardedTranscript
  artexpot-shield/          Observe-by-default web deception engine (sensor assets,
                            decoy maze, HMAC S3 canary minting, bounded sessions/RPM,
                            Local/Webhook/Noop block sinks, ext_authz HTTP API)
  artexpot-ctl/             Operator CLI (keygen, init, register, unregister, list,
                            timeline, selftest, and `shield` subcommands) + live
                            6-spec `everystate conform` tests
```

## Verification & Testing

**Prerequisite:** Both `specs/verify.sh` and the live TLA+ trace conformance tests in `cargo test --workspace` require the [`everystate`](https://www.npmjs.com/package/everystate) CLI (Node.js 22+):

```sh
npm i -g everystate
# Or point to a custom binary path via EVERYSTATE_BIN=/path/to/everystate
```

Run the TLA+ model checks (6 exhaustive fixed models + 13 negative invariant-violation reproductions):

```sh
sh specs/verify.sh
```

Run all Rust unit tests, live TCP/TLS/HTTP & cross-process `flock` integration tests, live 6-spec `everystate conform` trace conformance tests, strict Clippy lints, Cloudflare Worker edge adapter tests, and dependency security audits:

```sh
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
node --test deploy/shield/cloudflare-worker.test.mjs
cargo audit --deny warnings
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

Run `artexpot-server`, `artexpot-s3`, `artexpot-shield`, and `artexpot-listener` together as a hardened, loopback-bound local defensive stack:

```sh
# Optional: customize ports or pre-register a lab canary
cp .env.example .env

# Build all targets and start the stack (artexpot-init bootstraps /state automatically)
docker compose up --build -d
docker compose ps
```

Default loopback endpoints (`ARTEXPOT_BIND_IP=127.0.0.1`):

- `http://127.0.0.1:18080` — `artexpot-server` (HTTP callback sink + authenticated `/v2/telemetry` endpoint)
- `http://127.0.0.1:18090` — `artexpot-s3` (read-only decoy S3 buckets from `deploy/s3/`, stateless Shield HMAC canary verification, and live signed escalation to `artexpot-shield:18071`)
- `http://127.0.0.1:18070` — `artexpot-shield` edge listener (observe-by-default web deception engine + `/internal/shield/check` `ext_authz` service; internal/admin `/internal/shield/status`, `/internal/shield/s3-canary-hit`, and Prometheus `/metrics` are isolated on container-internal `artexpot-shield:18071`)
- `tls://127.0.0.1:62311` — `artexpot-listener` (passive TLS 1.2+ tarpit and probe recorder)

Operate against the live shared `flock`-backed state volumes with the `operator` profile:

```sh
# ArtexPot core commands
docker compose --profile operator run --rm artexpot-ctl register selftest-lab-1 --ttl 3600 --max 1
docker compose --profile operator run --rm artexpot-ctl list
docker compose --profile operator run --rm artexpot-ctl timeline --limit 20
docker compose --profile operator run --rm artexpot-ctl selftest

# ArtexPot Shield commands (Observe -> Enforce -> Off / emergency pause)
docker compose --profile operator run --rm artexpot-ctl shield status
docker compose --profile operator run --rm artexpot-ctl shield preview-route /.env
docker compose --profile operator run --rm artexpot-ctl shield mode enforce
docker compose --profile operator run --rm artexpot-ctl shield activity --limit 20
docker compose --profile operator run --rm artexpot-ctl shield unblock 203.0.113.88
docker compose --profile operator run --rm artexpot-ctl shield mode off
docker compose --profile operator run --rm artexpot-ctl shield selftest
```

Edge reverse-proxy adapters ready to drop in under [`deploy/shield/`](deploy/shield/):

- [`cloudflare-worker.mjs`](deploy/shield/cloudflare-worker.mjs) + [`wrangler.example.toml`](deploy/shield/wrangler.example.toml) — fail-open edge Worker that strips sensitive headers/bodies before forwarding decoy routes (`node --test deploy/shield/cloudflare-worker.test.mjs`)
- [`caddy.conf`](deploy/shield/caddy.conf) — Caddy `forward_auth` + explicit probe/journey routing
- [`nginx.conf`](deploy/shield/nginx.conf) — Nginx `auth_request` fail-open block check + decoy locations
- [`shield-routes.example.json`](deploy/shield/shield-routes.example.json) — example Shield policy/route configuration

Security defaults in [`compose.yaml`](compose.yaml) and [`Dockerfile`](Dockerfile):

- Non-root `artexpot` user (`10001:10001`), read-only root filesystems, `cap_drop: [ALL]`, and `no-new-privileges:true`.
- Compartmented named volumes (`artexpot-state`, `artexpot-shield-state`, `artexpot-shield-canary`, `artexpot-s3-logs`, `artexpot-listener-conf`, `artexpot-listener-logs`) so `artexpot-shield`, `artexpot-s3`, and `artexpot-listener` never mount server private keys, and `artexpot-s3` only reads `/run/artexpot-canary/s3_canary.key` read-only.
- Silent `/proc/net/tcp` listening-socket healthchecks so container probes never pollute `callbacks.jsonl`, `s3_access.jsonl`, `sessions.jsonl`, or `shield_events.jsonl`.

## Release Artifacts & Supply-Chain Verification

Tagged releases (`v*`) publish via [`.github/workflows/release.yml`](.github/workflows/release.yml):

- **Prebuilt binary tarballs** for `x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu`, and `aarch64-apple-darwin`, accompanied by `SHA256SUMS` (and `SHA256SUMS.sigstore.json` on public releases).
- **Multi-arch GHCR container images** (`linux/amd64` and `linux/arm64`) for all five services (`artexpot-ctl`, `artexpot-listener`, `artexpot-server`, `artexpot-s3`, `artexpot-shield`), assembled natively without QEMU via `docker buildx imagetools create` with BuildKit **SLSA `mode=max` provenance** and **SPDX SBOM** attestations attached to each platform manifest.
- **Public signed provenance:** When the repository is public (or `enable_public_signing=true` on GitHub Enterprise Cloud), releases automatically publish GitHub Artifact Attestations (`actions/attest@v4`) for all release tarballs, `SHA256SUMS`, and multi-arch GHCR image indexes, plus keyless Sigstore Cosign signatures (`SHA256SUMS.sigstore.json` and OCI image signatures). Both are automatically skipped on non-Enterprise private repositories to prevent accidental repository-name disclosure to the public Rekor transparency log.

Verify release artifacts and container provenance locally:

```sh
# 1. Verify release tarball checksums
sha256sum -c SHA256SUMS

# 2. Inspect multi-arch GHCR manifest, BuildKit SLSA provenance, and SPDX SBOM
docker buildx imagetools inspect ghcr.io/ericjuta/artexpot-rs/artexpot-shield:v0.3.0
docker buildx imagetools inspect ghcr.io/ericjuta/artexpot-rs/artexpot-shield:v0.3.0 --format '{{json .Provenance}}'
docker buildx imagetools inspect ghcr.io/ericjuta/artexpot-rs/artexpot-shield:v0.3.0 --format '{{json .SBOM}}'

# 3. Verify GitHub Artifact Attestations and keyless Cosign signatures (public releases)
gh attestation verify artexpot-rs-v0.3.0-x86_64-unknown-linux-gnu.tar.gz --repo ericjuta/artexpot-rs
gh attestation verify oci://ghcr.io/ericjuta/artexpot-rs/artexpot-shield:v0.3.0 --repo ericjuta/artexpot-rs
cosign verify-blob SHA256SUMS \
  --bundle SHA256SUMS.sigstore.json \
  --certificate-identity-regexp '^https://github\.com/ericjuta/artexpot-rs/\.github/workflows/release\.yml@' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
cosign verify ghcr.io/ericjuta/artexpot-rs/artexpot-shield:v0.3.0 \
  --certificate-identity-regexp '^https://github\.com/ericjuta/artexpot-rs/\.github/workflows/release\.yml@' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

## License & Attribution

Licensed under the **PolyForm Noncommercial License 1.0.0** (see [`LICENSE`](LICENSE)), preserving the license of upstream [NebuSec/ArtexPot](https://github.com/NebuSec/ArtexPot).

Required Notice: `Copyright NebuSec (https://nebusec.ai)`
