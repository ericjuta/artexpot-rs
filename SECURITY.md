# Security Policy

## Scope and Defensive-Only Boundary

`artexpot-rs` is a strictly defensive deception stack, passive listener, decoy S3 service, and web Shield. It does not ship offensive implants, loaders, droppers, exploit payload builders, or remote command execution capabilities.

## Supported Versions

Security fixes are applied to `main` and released on the current minor release line.

| Version | Supported |
| --- | --- |
| `0.3.x` | Yes |
| `< 0.3.0` | No |

## Reporting a Vulnerability

Do not open public GitHub issues for suspected security vulnerabilities.

Use GitHub Private Vulnerability Reporting on this repository (`Security` -> `Advisories` -> `Report a vulnerability`). If Private Vulnerability Reporting is not available on your view of the repository, contact the maintainer directly via GitHub profile channels before disclosing details publicly.

Include the following details so triage can reproduce the issue quickly:

- Affected component (`artexpot-proto`, `artexpot-server`, `artexpot-listener`, `artexpot-s3`, `artexpot-shield`, `artexpot-ctl`, an edge adapter under `deploy/shield/`, or a TLA+ spec under `specs/`).
- Exact version tag or commit SHA.
- Minimal reproduction steps, request payloads, or configuration snippet.
- Expected security invariant vs observed behavior (for example, edge vs internal router isolation, `trusted_proxies` / Edge HMAC bypass, `0o600` secret file enforcement, or `degrade-404` fallback on Shield routes).

## What Is Not a Vulnerability (Intentional Decoys)

This repository and its runtime services intentionally synthesize fake credentials and decoy artifacts to detect unauthorized scanning and scraping:

- Decoy AWS access keys, secret keys, JWT-shaped strings, and `.env` / credential fixtures in `deploy/s3/`, `crates/artexpot-s3/`, `crates/artexpot-shield/`, and `deploy/shield/cloudflare-worker.test.mjs` are synthetic test or honeypot values, not live credentials.
- Synthetic `AKIA...` and `sk_live_...` test literals in unit tests and decoy responses are intentional and non-functional.
- Automated secret-scanner alerts against synthetic decoy generators or unit test fixtures will be closed as expected behavior.

## Verification of Release Artifacts

Release tarballs and multi-arch container images include `SHA256SUMS` and BuildKit SLSA provenance + SPDX SBOM manifests (with GitHub Artifact Attestations and keyless Sigstore Cosign signatures on public releases). See the `Release Artifacts & Supply-Chain Verification` section of `README.md` for verification commands.
