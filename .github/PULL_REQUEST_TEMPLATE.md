## Summary

Describe what changed and why.

## Verification

- [ ] `sh specs/verify.sh`
- [ ] `cargo clippy --workspace --all-targets -- -D warnings`
- [ ] `cargo test --workspace`
- [ ] `node --test deploy/shield/cloudflare-worker.test.mjs`
- [ ] `cargo audit --deny warnings`
- [ ] `(cd docs/walkthrough && sha256sum -c SHA256SUMS)`

## Safety and Invariants Checklist

- [ ] Change stays strictly defensive-only (no implants, loaders, droppers, exploit builders, or RCE paths).
- [ ] No secrets, private keys, or live credentials committed.
- [ ] Security invariants preserved (edge vs internal router split, `trusted_proxies` / Edge HMAC checks, `policy.json` precedence, `degrade-404` on Shield routes, `0o600` secret file enforcement).
- [ ] TLA+ specs and live conformance tests updated if protocol or Shield state transitions changed.
