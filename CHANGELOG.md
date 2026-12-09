# Changelog

All notable changes to Aegix are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Security

- Updated the yanked `serde`, `serde_core`, and `serde_derive` 1.0.229
  releases to 1.0.230.

### Added

- Fuzz targets for the Terraform HCL parser, XML/binary plist and
  entitlements depth guard, and the OpenAPI/Swagger spec parser, added to the
  CI fuzz-smoke matrix.
- SCA now parses pinned pip `requirements*.txt` files (`name==version`),
  including extras, environment markers, `--hash` options, comments, line
  continuations, and `requirements/*.txt` layouts, and matches them against the
  embedded PyPI advisory catalog.

- `aegix scan` and `aegix audit` accept `--output FILE` for machine-readable
  formats, with `reporting.output_file` as the configured default.

### Changed

- Replaced the deprecated `serde_yaml`/`unsafe-libyaml` stack with
  `serde_norway` and the maintained `unsafe-libyaml-norway`, and replaced
  `chrono` with `time` for timestamps and RFC 3339 parsing. `deny.toml` no
  longer carries an advisory ignore list.
- `process.timeout_seconds` and `process.max_output_bytes` now apply to
  supervised nuclei, nmap, and Schemathesis runs instead of being ignored. The
  default timeout is 120 seconds so existing nmap and Schemathesis scans are
  not shortened.
- `reporting.sarif_enabled: false` now fails `--format sarif` with a clear
  configuration error, and `reporting.output_file` is honored for machine
  output.

## [1.0.1] - 2026-12-07

### Security

- Bumped `serde_json` from 1.0.154 to 1.0.157, fixing RUSTSEC-2026-0649
  (RawValue validation bypass) and RUSTSEC-2026-0650 (stack overflow when
  parsing untrusted `Value` input).

### Fixed

- SCA SARIF findings now reference the lockfile that contains the vulnerable
  package instead of always the first lockfile in the scan.
- Executive terminal dashboard rows now keep a uniform 80-column width when
  ANSI colors are enabled.
- An explicitly requested `--config` file that is missing or malformed now
  fails the command instead of silently running with defaults.
- `general.log_level` and `general.workspace_dir` are now honored; the MCP
  server uses the configured workspace when `--workspace` is omitted.

### Changed

- Removed the unimplemented `aegix mcp --port` option; `aegix mcp` runs the MCP
  JSON-RPC server over stdio.
- Removed the scan banner's `Workspace:` line because it displayed an unrelated
  configuration field rather than the scan target.

## [1.0.0] - 2026-12-06

### Added

- Paired known-bad / known-good fixtures for every built-in SAST, secret,
  Dockerfile, and DAST header rule.
- `cargo-fuzz` smoke targets for Cargo.lock, npm lockfiles, Dockerfiles, and OCI
  tar streams.
- `cargo-audit` and `cargo-deny` CI gates with a documented license and source
  policy.
- Dogfood self-scan with SARIF upload and a reviewed baseline for intentional
  test fixtures.
- A December 2026 self-audit with closed findings and accepted risks.
- Repeatable `--exclude` paths for `aegix scan`, applied to SAST and secret
  discovery.
- Tag-driven release workflow with Linux and macOS archives containing the
  binary, license, README, and changelog; a release manifest; SHA-256 checksums;
  keyless Cosign signatures; a CycloneDX SBOM; and SLSA build provenance.
- Distroless, non-root container image definition for GHCR.
- Checksum-verifying `install.sh` for Linux and macOS.
- `aegix init` bootstraps a repository with a config, empty baseline, GitHub
  Actions workflow, and a `.gitignore` entry for generated SARIF. It refuses to
  overwrite existing files without `--force` and refuses to write through
  symlinks.
- A reproducible local benchmark (`scripts/benchmark.sh`) with wall-time,
  peak-RSS, and fixture detection checks, plus the results in `BENCHMARK.md`.
- Reproducible build instructions and a CI check that compares two clean Linux
  musl builds byte for byte.
- All GitHub Actions are pinned to commit SHAs, with weekly Dependabot updates.
- A `WHAT_AEGIX_IS.md` page that states the supported scope and the claims the
  project does not make.
- `security.txt`, funding metadata, and this changelog.

### Changed

- SAST rules now match line by line, so unrelated tokens on separate lines
  cannot combine into a false positive.
- SQL injection and command injection patterns require a real sink and catch
  f-string and template-string interpolation.
- README, threat model, and security policy now match the implementation:
  SHA-256 / `logicalLocationTokenHash/v2` fingerprints, bounded rule automata,
  current scan output, and best-effort response targets.
- Release manifests record the actual version and `GIT_COMMIT` instead of a
  hardcoded value.
- Container base images are pinned by digest, and the runtime image carries OCI
  metadata labels.

### Fixed

- `aegix dist manifest --help` and `aegix dist package --help` no longer panic
  on duplicate `-v` short options.
- The release profile now uses thin LTO, one codegen unit, symbol stripping, and
  abort-on-panic for smaller binaries.
- `aegix audit .` now discovers lockfiles when the scan root is `.` or a hidden
  directory instead of silently reporting zero dependencies.

## [0.9.0] - 2026-12-04

### Added

- Local-first SAST, secret, SCA, container, IaC, cloud, pipeline, mobile, API,
  threat-modeling, attack-graph, risk, remediation, reporting, and distribution
  engines.
- OASIS SARIF v2.1.0 and OCSF v1.3.0 output, baselines, and inline
  suppressions.
- MCP stdio server with workspace-confined paths and read-only defaults.
- Mandatory HMAC scope gates for network and dynamic scanning.
- Apache-2.0 license, DCO enforcement, code of conduct, and security policy.

[1.0.1]: https://github.com/yusufjohn-shaik/AEGIX/releases/tag/v1.0.1
[1.0.0]: https://github.com/yusufjohn-shaik/AEGIX/releases/tag/v1.0.0
[0.9.0]: https://github.com/yusufjohn-shaik/AEGIX/releases/tag/v0.9.0
