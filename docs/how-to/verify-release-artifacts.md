# Verify v0.3.1 Release Checksums, SLSA/SPDX Attestations, and Signatures

Follow these procedures to verify `artexpot-rs` `v0.3.1` release binary tarballs, multi-arch GHCR container images, BuildKit attestations, public keyless signatures, and repository walkthrough digests before deployment.

## 1. Verify Release Binary Tarballs with SHA256SUMS

1. Download `SHA256SUMS` and your target archive (`artexpot-rs-v0.3.1-x86_64-unknown-linux-gnu.tar.gz`, `artexpot-rs-v0.3.1-aarch64-unknown-linux-gnu.tar.gz`, or `artexpot-rs-v0.3.1-aarch64-apple-darwin.tar.gz`) from GitHub Releases.
2. Check the SHA-256 digest on Linux:

```sh
sha256sum --ignore-missing -c SHA256SUMS
```

Or on macOS:

```sh
shasum -a 256 --ignore-missing -c SHA256SUMS
```

3. Extract the verified tarball only after receiving `OK`.

## 2. Verify Multi-Arch GHCR Images and BuildKit SLSA/SPDX Attestations

1. Inspect the multi-arch OCI index for each published image (`artexpot-server`, `artexpot-s3`, `artexpot-listener`, `artexpot-shield`, `artexpot-ctl`) and confirm it lists both `linux/amd64` and `linux/arm64` platform entries plus paired `attestation-manifest` entries:

```sh
docker buildx imagetools inspect ghcr.io/ericjuta/artexpot-rs/artexpot-shield:v0.3.1
```

2. Inspect the embedded BuildKit SLSA provenance and SPDX SBOM attestations directly with Docker Buildx:

```sh
docker buildx imagetools inspect ghcr.io/ericjuta/artexpot-rs/artexpot-shield:v0.3.1 --format '{{json .Provenance}}'
docker buildx imagetools inspect ghcr.io/ericjuta/artexpot-rs/artexpot-shield:v0.3.1 --format '{{json .SBOM}}'
```

3. Record the verified index digest (`sha256:...`) from step 1 and pin your deployment manifest to `ghcr.io/ericjuta/artexpot-rs/artexpot-shield@sha256:<INDEX_DIGEST>`.

## 3. Verify Keyless Cosign Signatures and GitHub Attestations (Public Releases)

Run these steps for public releases or workflow runs triggered with `enable_public_signing=true`:

1. Verify `SHA256SUMS` against `SHA256SUMS.sigstore.json` with Cosign:

```sh
cosign verify-blob SHA256SUMS \
  --bundle SHA256SUMS.sigstore.json \
  --certificate-identity-regexp='^https://github\.com/ericjuta/artexpot-rs/\.github/workflows/release\.yml@' \
  --certificate-oidc-issuer='https://token.actions.githubusercontent.com'
```

2. Verify each container image index digest with Cosign:

```sh
cosign verify "ghcr.io/ericjuta/artexpot-rs/artexpot-shield@sha256:<INDEX_DIGEST>" \
  --certificate-identity-regexp='^https://github\.com/ericjuta/artexpot-rs/\.github/workflows/release\.yml@' \
  --certificate-oidc-issuer='https://token.actions.githubusercontent.com'
```

3. Verify release tarballs and container images with the GitHub CLI:

```sh
gh attestation verify artexpot-rs-v0.3.1-x86_64-unknown-linux-gnu.tar.gz --repo ericjuta/artexpot-rs
gh attestation verify "oci://ghcr.io/ericjuta/artexpot-rs/artexpot-shield@sha256:<INDEX_DIGEST>" --repo ericjuta/artexpot-rs
```

## 4. Verify Repository Walkthrough Checksums

Run this check from a local clone to verify `docs/walkthrough/artexpot-rs-v1.json`:

```sh
(cd docs/walkthrough && sha256sum -c SHA256SUMS)
```

Confirm the command prints `artexpot-rs-v1.json: OK` and exits `0`.
