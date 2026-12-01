# artexpot-ctl CLI and TLA+ Verification Suite

This reference lists all `artexpot-ctl` subcommands and flags (`crates/artexpot-ctl/src/main.rs`) and catalogs every TLA+ model and `.cfg` regression verified by `specs/verify.sh`.

## `artexpot-ctl` Global Flags

| Flag | Environment Variable | Default | Description |
| --- | --- | --- | --- |
| `--state-dir` | `ARTEXPOT_STATE` | `/state` | Root v2 state directory (`keys/`, `pub.json`, `dh_pub.hex`, `c2/v2/`) |
| `--shield-state-dir` | `ARTEXPOT_SHIELD_STATE` | `/var/lib/artexpot-shield` | Isolated Shield state directory |
| `--shield-canary-key` | `ARTEXPOT_SHIELD_CANARY_KEY` | `/run/artexpot-canary/s3_canary.key` | Shared 32-byte S3 canary HMAC key path |

## Top-Level `artexpot-ctl` Subcommands

| Subcommand | Arguments and Flags | Description |
| --- | --- | --- |
| `keygen` | `--force`, `--bits <usize>` (default `3072`) | Generate an RSA PKCS#1 v1.5 signing keypair (`keys/c2_priv.pem` `0o600`, `pub.json`) and self-verify |
| `init` | `--path <string>` (default `/v2/telemetry`), `--life <u64>` (default `3600`) | Initialize `c2/v2/`, server MODP-2048 DH key, `conf.json`, and `dh_pub.hex` |
| `register` | `<canary>`, `--ttl <u64>` (default `43200`), `--max <u32>` (default `1`), `--force` | Register a lab canary under cross-process POSIX `flock` |
| `unregister` | `<canary>` | Remove a canary registration under POSIX `flock` |
| `list` | None | Output JSON summary of registrations, sessions, and up to 50 recent alerts |
| `timeline` | `--limit <usize>` (default `50`) | Output recent `timeline.jsonl` events as JSON |
| `selftest` | `--canary <string>` (default `selftest-loopback-1`) | Run local loopback handshake, encrypted poll, replay rejection, and write-once result check |
| `shield` | `<subcommand>` | Operate `artexpot-shield` (see table below) |

## `artexpot-ctl shield` Subcommands

| Subcommand | Arguments and Flags | Description |
| --- | --- | --- |
| `shield init` | `--site-seed <string>` (default `artexpot-shield-default-seed`), `--journey-prefix <string>` (default `/__shield/j/`), `--force` | Initialize `shield.json` (`observe` mode), `policy.json`, and `0o600` `s3_canary.key` |
| `shield mode` | `<observe \| enforce \| off>` | Update `policy.json` atomically (`off` sets `paused=true`, reverts to `observe`, and clears local blocks) |
| `shield status` | None | Print JSON status: `state_dir`, `mode`, `paused`, `policy_gen`, route settings, `active_block_count`, `active_blocks`, `canary_key_present`, `probe_path_count` |
| `shield preview-route` | `<path>`, `--method <string>` (default `GET`), `--verified-bot` | Dry-run `RouteClassifier::classify` against active `shield.json` without mutating state |
| `shield snippet` | `--origin <string>` (default `https://shield.example.invalid`) | Emit Mode 1 async Watch sensor `<script>` tag with exact SHA-384 Subresource Integrity hash |
| `shield unblock` | `<source>` | Immediately remove a source IP from local Shield blocks |
| `shield activity` | `--limit <usize>` (default `50`) | Print recent events from `shield_events.jsonl` as JSON |
| `shield selftest` | None | Run an isolated local end-to-end Shield self-test in a temporary directory |

## TLA+ Specifications and Regressions (`specs/verify.sh`)

`specs/` contains 6 TLA+ specifications and 19 `.cfg` model checks executed by `sh specs/verify.sh` using `everystate`:

### Fixed `artexpot-rs` Designs (6 `PASS` Verdicts)

| Configuration | Specification | Scope |
| --- | --- | --- |
| `SessionServerFixed.cfg` | `specs/SessionServer.tla` | Atomic session temp-file naming, `flock` task queue delivery, write-once results |
| `CanaryHandshakeFixed.cfg` | `specs/CanaryHandshake.tla` | Cross-process `flock` canary registration, generation monotonicity, replay log |
| `TlsListenerFixed.cfg` | `specs/TlsListener.tla` | Disk-persisted hello replay cache and guarded transcript close-once semantics |
| `ShieldPolicyFixed.cfg` | `specs/ShieldPolicy.tla` | Observe-by-default safety, two-step decoy-lead confirmation, `LastKnownGoodConfig` |
| `ShieldBudgetAndSessionFixed.cfg` | `specs/ShieldBudgetAndSession.tla` | Per-source RPM budget, bounded session cardinality, single-use edge nonces, `policy_gen` ordering |
| `WafBlockSinkFixed.cfg` | `specs/WafBlockSink.tla` | Bounded block TTLs, durable pending-delete reconciliation, fail-open on sink outage |

### Upstream `NebuSec/ArtexPot@45e6add` Bug Regressions (6 Expected `FAIL*` Exit 12 Verdicts)

| Configuration | Specification | Violated Invariant |
| --- | --- | --- |
| `SessionServerBuggy.cfg` | `specs/SessionServer.tla` | `NoTempFileCollision` |
| `SessionServerBuggyDeliver.cfg` | `specs/SessionServer.tla` | `NoSilentTaskLoss` |
| `CanaryHandshakeBuggy.cfg` | `specs/CanaryHandshake.tla` | `NoZombieRegistration` |
| `CanaryHandshakeBuggyForce.cfg` | `specs/CanaryHandshake.tla` | `NoLostForceRegister` |
| `TlsListenerBuggy.cfg` | `specs/TlsListener.tla` | `HelloAcceptedAtMostOnce` |
| `TlsListenerBuggyClose.cfg` | `specs/TlsListener.tla` | `NoWriteAfterClose` |

### `artexpot-shield` Failure-Mode Regressions (7 Expected `FAIL*` Exit 12 Verdicts)

| Configuration | Specification | Violated Invariant |
| --- | --- | --- |
| `ShieldPolicyBuggyObserve.cfg` | `specs/ShieldPolicy.tla` | `ObserveNeverActs` |
| `ShieldPolicyBuggyOneShotBlock.cfg` | `specs/ShieldPolicy.tla` | `TrapRequiresDecoyLead` |
| `ShieldPolicyBuggyBadConfig.cfg` | `specs/ShieldPolicy.tla` | `LastKnownGoodConfig` |
| `ShieldBudgetBuggyUnbounded.cfg` | `specs/ShieldBudgetAndSession.tla` | `BoundedSessionCardinality` |
| `ShieldBudgetBuggyNonce.cfg` | `specs/ShieldBudgetAndSession.tla` | `EdgeNonceAcceptedAtMostOnce` |
| `WafBlockSinkBuggyStaleBlock.cfg` | `specs/WafBlockSink.tla` | `WafBlockBoundedTTL` |
| `WafBlockSinkBuggyFailClosed.cfg` | `specs/WafBlockSink.tla` | `FailOpenOnAdapterOrWafFailure` |

## GitHub Actions CI Checks (`.github/workflows/ci.yml`)

| Check Name | Coverage |
| --- | --- |
| `Formal Verification (TLA+ / everystate)` | Runs `sh specs/verify.sh` and `(cd docs/walkthrough && sha256sum -c SHA256SUMS)` |
| `Rust Clippy, Tests & Live Trace Conformance` | Runs `cargo clippy --workspace --all-targets -- -D warnings`, workspace tests + live `everystate conform` checks, and `node --test deploy/shield/cloudflare-worker.test.mjs` |
| `Dependency Security Audit (cargo-audit)` | Audits `Cargo.lock` against the RustSec advisory database |
| `Docker Build, Live Stack & Edge Adapter Smoke Tests` | Builds all 5 Dockerfile targets, runs live container smoke tests (including Shield trust boundary, S3-to-Shield escalation, and hot-reload), and tests live Nginx and Caddy edge adapters |
