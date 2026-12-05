# Aegix v1.0.0

**Target release date:** 2026-12-31

This file is the release body. Update it for each tagged release.

Aegix is a local-first security scanner written in Rust. This is the first
stable release of the open-source CLI and local scanning engines.

This is a self-audited release, not a certified product. Read
[What Aegix Is and Is Not](WHAT_AEGIX_IS.md) and the
[self-audit](SECURITY_AUDIT.md) before relying on it.

## Highlights

- **One-command setup:** `aegix init` writes a config, an empty baseline, a
  GitHub Actions workflow, and a `.gitignore` entry.
- **Local scanning:** SAST, secret detection, Cargo/npm lockfile auditing,
  Dockerfile linting, IaC, cloud configuration, CI/CD, mobile manifests, and API
  specification checks.
- **Scope-gated network testing:** recon and DAST require a signed scope file and
  fail closed without one.
- **Standard output:** OASIS SARIF v2.1.0 with deterministic
  `logicalLocationTokenHash/v2` fingerprints, baselines, and inline
  suppressions.
- **Agent integration:** an MCP stdio server with workspace-confined paths and
  read-only defaults.
- **Release engineering:** archives for Linux x86_64/aarch64 musl and macOS
  x86_64/aarch64 (with the license, README, and changelog inside), a release
  manifest, SHA-256 checksums, keyless Cosign signatures, a CycloneDX SBOM, and
  SLSA build provenance.
- **Proof gates:** 28 paired rule cases, parser fuzz smoke targets, `cargo-audit`
  and `cargo-deny` policies, a dogfood scan with a reviewed baseline, and a
  byte-for-byte reproducibility check.

## Install

Linux and macOS:

```bash
curl -fsSL https://raw.githubusercontent.com/yusufjohn-shaik/AEGIX/main/install.sh | sh
```

Pin this release:

```bash
curl -fsSL https://raw.githubusercontent.com/yusufjohn-shaik/AEGIX/main/install.sh \
  | AEGIX_VERSION=1.0.0 sh
```

Container (Linux amd64):

```bash
docker run --rm -v "$PWD:/work" -w /work \
  ghcr.io/yusufjohn-shaik/aegix:v1.0.0 scan .
```

The image runs as UID 65532, so the workspace must be readable by that user.
On SELinux hosts, add `:z` to the mount (`-v "$PWD:/work:ro,z"`).

From source:

```bash
cargo install --git https://github.com/yusufjohn-shaik/AEGIX.git --locked aegix-cli
```

## Verify the release

```bash
sha256sum -c SHA256SUMS.txt --ignore-missing
gh attestation verify aegix-x86_64-unknown-linux-musl.tar.gz \
  --repo yusufjohn-shaik/AEGIX
cosign verify-blob \
  --bundle SHA256SUMS.txt.sigstore.json \
  --certificate-identity-regexp \
    'https://github.com/yusufjohn-shaik/AEGIX/.github/workflows/release.yml@refs/tags/v.*' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  SHA256SUMS.txt
```

The release also includes `aegix-sbom.cdx.json` and
`release-manifest.json`.

## Upgrade notes from 0.9.0

- Baselines must use schema v2 and `logicalLocationTokenHash/v2` fingerprints.
  Version 1 baselines are rejected rather than silently failing to suppress.
- `aegix scan` now supports repeatable `--exclude` paths.
- `aegix audit .` now discovers lockfiles correctly when the root is `.`.
- Release archives now contain the binary at the archive root and ship with a
  manifest, checksums, signatures, and an SBOM.

## Known limits

- No independent penetration test, SOC 2, or ISO 27001 certification.
- SAST is line-scoped pattern matching, not whole-program taint analysis.
- The SCA advisory catalog is embedded; live OSV/GHSA sync is planned for v1.1.
- OCI layer traversal is incomplete.
- Windows is not a tested release target.
- `aegix fix` is dry-run by default; `--auto` writes patches that still need
  review.
- The container image is published for Linux amd64 only; the release archives
  cover Linux aarch64 and macOS.

## Sponsorship

Aegix is maintained in the open by one person. Sponsorship funds maintenance,
security response, release engineering, fixtures, fuzzing, benchmarks, and
independent review. Sponsors do not receive different scan results or hidden
findings. See [SPONSORSHIP.md](SPONSORSHIP.md).
