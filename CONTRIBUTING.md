# Contributing to `artexpot-rs`

Thank you for your interest in improving `artexpot-rs`. This project is designed around strict defensive boundaries, formal verification, and minimal operator surprises.

## Acceptance Boundary

Contributions must stay strictly **defensive-only**:

- Accepted: defensive deception telemetry, passive probe analysis, Shield detection/tarpit logic, edge adapters (Nginx, Caddy, Cloudflare Worker), TLA+ specifications and conformance harnesses, security hardening, packaging, and documentation.
- Rejected: offensive implants, loaders, droppers, exploit payload builders, unauthorized active scanning, or remote command execution paths.
- Never commit secrets, private keys, live credentials, or `.env` files.
- Never weaken TLA+ invariants, Clippy `-D warnings`, unit/integration tests, `cargo audit`, or `docs/walkthrough/SHA256SUMS`.

## Key Security Invariants to Preserve

Before modifying runtime code, keep these architectural guarantees intact:

- **Edge vs internal split**: `artexpot-shield --listen` (`edge_router`) must never mount `/internal/shield/status`, `/internal/shield/s3-canary-hit`, or `/metrics`; those belong strictly on `--internal-listen` (`internal_router`).
- **Header trust**: `X-Forwarded-For`, `X-Real-IP`, and `X-Shield-Verified-Bot` are honored only when the TCP peer matches `trusted_proxies` CIDRs (and optional Edge HMAC passes with a replay-checked nonce).
- **Policy precedence**: `policy.json` (`mode` and `paused`) is owned by `artexpot-ctl shield mode`; `shield.json` hot-reloads must preserve `policy.json` state and keep last-known-good config on invalid or oversized files.
- **Degrade-404 on Shield routes**: Edge adapters must degrade Shield 5xx or timeouts on `/__shield/*` and decoy probe paths to plain `404` (`X-Robots-Tag: noindex, nofollow`, `X-Shield-Decision: degrade-404`) rather than forwarding decoy paths to origin.
- **Secret handling**: Redact secrets in `Debug`, never serialize inline secrets back to `shield.json`, and load secret files with `0o600` non-symlink enforcement (`read_secret_file`).

## Local Verification Checklist

Run the full local suite before opening a pull request:

```sh
sh specs/verify.sh
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
node --test deploy/shield/cloudflare-worker.test.mjs
cargo audit --deny warnings
(cd docs/walkthrough && sha256sum -c SHA256SUMS)
```

If you change protocol state transitions, Shield escalation rules, S3 canary validation, or policy persistence:

1. Update the corresponding TLA+ specification in `specs/` and confirm `sh specs/verify.sh` passes all 6 specs and 19 `.cfg` regressions.
2. Add or update live trace conformance tests in `crates/artexpot-ctl` so the Rust implementation stays checked against the TLA+ model.
3. Keep changes free of `todo!()`, `unimplemented!()`, or stubs.

## Pull Request Expectations

- Keep PRs focused on one logical change with a clear description of what changed and how it was verified.
- All four CI workflows must pass before merge:
  - `Formal Verification (TLA+ / everystate)`
  - `Rust Clippy, Tests & Live Trace Conformance`
  - `Dependency Security Audit (cargo-audit)`
  - `Docker Build, Live Stack & Edge Adapter Smoke Tests`

## License Notice

This repository is licensed under the PolyForm Noncommercial License 1.0.0 (see `LICENSE`). By submitting a pull request, you agree that your contribution may be distributed under the repository's license.
