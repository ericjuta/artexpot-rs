# AGENTS.md — `artexpot-rs`

## Scope & Safety Boundary
- Strictly **defensive-only**. Never add offensive implants, loaders, droppers, exploit payload builders, or remote command execution paths.
- Never commit secrets, `VISION.md`, private keys, or live credentials.
- Never weaken TLA+ invariants, Clippy (`-D warnings`), tests, or `docs/walkthrough/SHA256SUMS`.

## Workspace Map
- `crates/artexpot-proto/` — MODP-2048 DH, SHA256-CTR/HMAC-SHA256 AEAD, RSA-3072, lab canary gate, `flock`-backed `StateStore`, bounded JSONL rotation, `0o600` secret-file loader, `SessionEngine`, and `TraceRecorder`.
- `crates/artexpot-server/` — HTTP callback sink and authenticated `/v2/telemetry` endpoint.
- `crates/artexpot-s3/` — Read-only S3 decoy store, stateless `shield_hmac` verification, and async fail-open signed escalation to `artexpot-shield`.
- `crates/artexpot-listener/` — Passive TLS 1.2+ probe recorder/tarpit with durable compacted `ReplayCache` and `GuardedTranscript`.
- `crates/artexpot-shield/` — Observe-by-default web deception engine with split edge (`:18070`) vs internal/admin (`:18071`) routers, `trusted_proxies` + Edge HMAC verification, HTTPS `WebhookBlockSink`, SIGHUP/mtime `shield.json` hot-reload, and Prometheus `/metrics`.
- `crates/artexpot-ctl/` — Operator CLI + 6-spec live `everystate conform` conformance suite.
- `deploy/shield/` — Cloudflare Worker (`cloudflare-worker.mjs` + `cloudflare-worker.test.mjs`), `nginx.conf`, `caddy.conf`, `wrangler.example.toml`, and `shield-routes.example.json`.
- `specs/` — 6 TLA+ specs, 19 fixed + buggy `.cfg` regressions, and `verify.sh`.

## Security & Runtime Invariants
- **Edge vs internal split**: `--listen` (`edge_router`) must never mount `/internal/shield/status`, `/internal/shield/s3-canary-hit`, or `/metrics`; those belong exclusively on `--internal-listen` (`internal_router`).
- **Header trust**: `X-Forwarded-For`, `X-Real-IP`, and `X-Shield-Verified-Bot` are honored only when the TCP peer matches `trusted_proxies` CIDRs (and optional Edge HMAC passes with replay-checked nonce).
- **Policy precedence**: `policy.json` (`mode` and `paused`) is owned by `artexpot-ctl shield mode`; `shield.json` hot-reloads must preserve `policy.json` state and keep last-known-good config on invalid/oversized files.
- **Degrade-404 on Shield routes**: Edge adapters must degrade Shield 5xx/timeouts on `/__shield/*` and decoy probe paths to plain `404` (`X-Robots-Tag: noindex, nofollow`, `X-Shield-Decision: degrade-404`) rather than forwarding decoy paths to origin.
- **Secret handling**: Redact secrets in `Debug`, skip serializing inline secrets into `shield.json`, and load secret files with `0o600` non-symlink enforcement (`read_secret_file`).

## Verification Commands
```sh
sh specs/verify.sh
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
node --test deploy/shield/cloudflare-worker.test.mjs
cargo audit --deny warnings
(cd docs/walkthrough && sha256sum -c SHA256SUMS)
```

## Change Discipline
- Keep changes minimal, tested, and free of `todo!()`, `unimplemented!()`, or stubs.
- Commit in logical pieces with clear messages; push and confirm CI green before handoff.
