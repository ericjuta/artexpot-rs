# artexpot-rs

`artexpot-rs` is a formally verified, defensive-only Rust rewrite of `NebuSec/ArtexPot` paired with `artexpot-shield`, a self-hostable, observe-by-default active web deception and reverse-proxy check engine.

![artexpot-rs Five-Service Defensive Stack](docs/walkthrough/cards/defensive-overview.png)

## Scope and License

- **Defensive-only scope**: covers passive HTTP callback capture (`artexpot-server`), read-only S3 decoy storage (`artexpot-s3`), passive TLS 1.2+ probe-capture tarpitting (`artexpot-listener`), active HTTP web deception (`artexpot-shield`), and operator administration (`artexpot-ctl`). Offensive tooling such as remote shell execution and exploit payloads is excluded.
- **License**: **PolyForm Noncommercial License 1.0.0** ([LICENSE](LICENSE)), preserving upstream attribution to `NebuSec/ArtexPot` (`Copyright NebuSec`, `https://nebusec.ai`). This is a source-available, noncommercial license, not an OSI open-source license.

## Documentation

To bring up the local loopback stack immediately, run `docker compose up -d --build` and follow [First Run: Local Deception Stack and Verification](docs/tutorials/first-run-local-stack.md). Browse the full [Documentation Index](docs/README.md) or jump directly to the guide that fits your goal:

| Goal | Document |
| --- | --- |
| Run the five-service stack locally from scratch | [First Run: Local Deception Stack and Verification](docs/tutorials/first-run-local-stack.md) |
| Place `artexpot-shield` behind Nginx, Caddy, or Cloudflare Workers | [Deploy artexpot-shield Behind Nginx, Caddy, or Cloudflare Workers](docs/how-to/deploy-shield-edge-adapters.md) |
| Manage `policy.json`, `shield.json` hot-reload, and `0o600` secret files | [Operate policy.json, shield.json Hot-Reload, and 0600 Secret Files](docs/how-to/operate-shield-config-and-secrets.md) |
| Verify `v0.3.0` release checksums, SLSA/SPDX attestations, and signatures | [Verify v0.3.0 Release Checksums, SLSA/SPDX Attestations, and Signatures](docs/how-to/verify-release-artifacts.md) |
| Look up crates, binaries, ports, HTTP endpoints, schemas, CLI, and TLA+ specs | [Workspace and Binaries](docs/reference/workspace-and-binaries.md) / [Shield HTTP and Config](docs/reference/shield-http-and-config.md) / [CLI and Formal Specs](docs/reference/cli-and-formal-specs.md) |
| Understand trust boundaries, fail-open vs `degrade-404`, and trace conformance | [Architecture and Trust Boundaries](docs/explanation/architecture-and-trust-boundaries.md) / [Shield Safety Invariants](docs/explanation/shield-safety-invariants.md) |

## Architecture Walkthrough

The repository ships an 8-scene interactive Isodia architecture walkthrough verified by `docs/walkthrough/SHA256SUMS`:

- Walkthrough bundle: [docs/walkthrough/artexpot-rs-v1.json](docs/walkthrough/artexpot-rs-v1.json) ([SHA256SUMS](docs/walkthrough/SHA256SUMS))
- Diagram source: [docs/walkthrough/artexpot-rs.isoflow.json](docs/walkthrough/artexpot-rs.isoflow.json)
- Scene cards: [defensive-overview.png](docs/walkthrough/cards/defensive-overview.png), [canary-handshake.png](docs/walkthrough/cards/canary-handshake.png), [atomic-session-state.png](docs/walkthrough/cards/atomic-session-state.png), [s3-decoy-store.png](docs/walkthrough/cards/s3-decoy-store.png), [passive-tls-tarpit.png](docs/walkthrough/cards/passive-tls-tarpit.png), [artexpot-shield.png](docs/walkthrough/cards/artexpot-shield.png), [shield-trust-boundary.png](docs/walkthrough/cards/shield-trust-boundary.png), [formal-verification.png](docs/walkthrough/cards/formal-verification.png)

## Release Artifacts & Supply-Chain Verification

See [Verify v0.3.0 Release Checksums, SLSA/SPDX Attestations, and Signatures](docs/how-to/verify-release-artifacts.md) for `v0.3.0` binary tarball checksums, multi-arch GHCR image BuildKit SLSA/SPDX checks, and public Cosign / GitHub attestation verification.

For security reporting and contribution checks, see [SECURITY.md](SECURITY.md) and [CONTRIBUTING.md](CONTRIBUTING.md).
