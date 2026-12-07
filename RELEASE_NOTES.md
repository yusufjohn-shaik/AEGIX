# Aegix v1.0.1

**Release date:** 2026-12-07

Aegix is a local-first security scanner written in Rust. This patch release
replaces a JSON parser affected by two advisories in the `v1.0.0` artifacts and
fixes a small set of correctness issues in the CLI, SCA output, and terminal
dashboard.

This is a self-audited release, not a certified product. Read
[What Aegix Is and Is Not](WHAT_AEGIX_IS.md) and the
[self-audit](SECURITY_AUDIT.md) before relying on it.

## Security

- Upgrades `serde_json` from 1.0.154 to 1.0.157, fixing
  [RUSTSEC-2026-0649](https://rustsec.org/advisories/RUSTSEC-2026-0649)
  (RawValue validation bypass) and
  [RUSTSEC-2026-0650](https://rustsec.org/advisories/RUSTSEC-2026-0650)
  (stack overflow when parsing untrusted `Value` input).
- The `v1.0.0` archives and container image contain the affected version.
  Upgrade before scanning untrusted JSON, YAML, or IaC inputs with `v1.0.0`.

## Fixed

- SCA SARIF findings now reference the lockfile that contains the vulnerable
  package instead of always the first lockfile in the scan.
- Executive terminal dashboard rows keep a uniform 80-column width when ANSI
  colors are enabled.
- An explicitly requested `--config` file that is missing or malformed now
  fails the command instead of silently running with defaults.
- `general.log_level` and `general.workspace_dir` are now honored. The MCP
  server uses the configured workspace when `--workspace` is omitted.
- Removed the unimplemented `aegix mcp --port` option; `aegix mcp` runs the MCP
  JSON-RPC server over stdio.
- Removed the scan banner's `Workspace:` line because it displayed an unrelated
  configuration field rather than the scan target.

## Install

Linux and macOS:

```bash
curl -fsSL https://raw.githubusercontent.com/yusufjohn-shaik/AEGIX/main/install.sh | sh
```

Pin this release:

```bash
curl -fsSL https://raw.githubusercontent.com/yusufjohn-shaik/AEGIX/main/install.sh \
  | AEGIX_VERSION=1.0.1 sh
```

Container (Linux amd64):

```bash
docker run --rm -v "$PWD:/work" -w /work \
  ghcr.io/yusufjohn-shaik/aegix:v1.0.1 scan .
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
