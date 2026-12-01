# artexpot-rs Documentation

This documentation set covers `artexpot-rs` v0.3.1, a formally verified, defensive-only Rust rewrite of `NebuSec/ArtexPot` paired with `artexpot-shield`, a self-hostable active web deception and reverse-proxy check daemon.

The repository is licensed under the PolyForm Noncommercial License 1.0.0 ([LICENSE](../LICENSE)), which is a source-available, noncommercial license rather than an OSI open-source license.

## Documentation Map

| Quadrant | Purpose | Documents |
| --- | --- | --- |
| **Tutorials** | Learning-oriented walkthrough from zero context to a verified local stack | [First Run: Local Deception Stack and Verification](tutorials/first-run-local-stack.md) |
| **How-To Guides** | Task-oriented operational procedures for production edge adapters, config reload, and artifact checks | [Deploy artexpot-shield Behind Nginx, Caddy, or Cloudflare Workers](how-to/deploy-shield-edge-adapters.md)<br>[Operate policy.json, shield.json Hot-Reload, and 0600 Secret Files](how-to/operate-shield-config-and-secrets.md)<br>[Verify v0.3.1 Release Checksums, SLSA/SPDX Attestations, and Signatures](how-to/verify-release-artifacts.md) |
| **Reference** | Authoritative technical specifications for crates, binaries, HTTP routes, schemas, CLI, and TLA+ models | [Workspace Crates, Binaries, Ports, and Environment Variables](reference/workspace-and-binaries.md)<br>[Shield HTTP Endpoints, Metrics, and Configuration Schemas](reference/shield-http-and-config.md)<br>[artexpot-ctl CLI and TLA+ Verification Suite](reference/cli-and-formal-specs.md)<br>[Formal Specifications Directory Index](../specs/README.md) |
| **Explanation** | Design context, trust boundaries, safety invariants, and formal conformance rationale | [Architecture, Trust Boundaries, and Defensive Scope](explanation/architecture-and-trust-boundaries.md)<br>[Shield Safety Invariants and Formal Trace Conformance](explanation/shield-safety-invariants.md) |

## Visual Walkthrough and Governance

- **Interactive Walkthrough Bundle**: [artexpot-rs-v1.json](walkthrough/artexpot-rs-v1.json) and [SHA256SUMS](walkthrough/SHA256SUMS)
- **Isodia Diagram Source**: [artexpot-rs.isoflow.json](walkthrough/artexpot-rs.isoflow.json)
- **Security Policy and Responsible Disclosure**: [SECURITY.md](../SECURITY.md)
- **Contribution and CI Workflow**: [CONTRIBUTING.md](../CONTRIBUTING.md)
