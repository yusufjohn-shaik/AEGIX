# 📋 Aegix Master TODO & Execution Backlog

This document is the permanent, exhaustive tracking log for all improvements, technical debts, roadmap milestones, and commercialization requirements for the **Aegix** platform.

---

## ⚡ BUCKET 1: WHAT WE HAVE TO DO NOW (During Modules 10–21)

These items address core credibility, developer adoption primitives, parser robustness, and roadmap execution. They must be implemented inline before or alongside the remaining modules.

### Phase 1.1: Immediate Credibility & Tone Correction (Completed ✅)
- [x] **README Tone Overhaul:** Rewrote `README.md` to remove marketing hyperbole (e.g. dropped *"#1 open-source security project"*, *"mathematically immune to ReDoS"*). Replaced with exact, measurable engineering claims (e.g. *"Linear-time non-backtracking DFA regular expression engine avoiding ReDoS worst-cases"*, *"Zero external runtime JVM/Python dependencies"*).
- [x] **Formal Threat Model (`SECURITY_MODEL.md`):** Published an honest, developer-first document defining:
  - Exact detection capabilities and boundaries.
  - Explicit **Non-Goals** (e.g., cannot detect complex business-logic authorization bypasses or cross-service semantic flaws without full runtime tracing).
  - Parser security and local execution boundaries.
- [x] **CI Dogfooding (`.github/workflows/dco_and_lint.yml`):** Run Aegix on itself in GitHub Actions CI:
  - Build `aegix` release binary.
  - Run `aegix scan .` (SAST) on the workspace itself and verify SARIF telemetry export.
- [x] **Project Renaming Decision & Refactor:** Migrated away from the generic/trademark-conflicted name *"CyberGuard"* to **Aegix** (`aegix`). Updated CLI binary target, Clap definitions, and integration tests.

### Phase 1.2: Core Adoption Primitives (In-Engine Mechanics - Completed ✅)
- [x] **Baseline File Support (`--baseline <FILE>`):**
  - Implemented `--save-baseline .aegix-baseline.json` and `--baseline .aegix-baseline.json`.
  - Suppresses pre-existing legacy findings so enterprise teams can adopt the scanner on legacy repositories without breaking CI builds.
- [x] **Inline Suppression Comments:**
  - Support code comments to suppress specific findings in code:
    - `# aegix:ignore <RULE_ID> [reason]` (Python, Bash, YAML, Dockerfile)
    - `// aegix:ignore <RULE_ID> [reason]` (Rust, Go, C/C++, JS/TS)
    - `/* aegix:ignore <RULE_ID> */` (CSS, C/Rust block comments)
    - `<!-- aegix:ignore <RULE_ID> -->` (HTML/XML)
    - Backward compatible with `cyberguard:ignore`.
- [x] **Confidence Ratings on Findings:**
  - Added typed confidence enum (`High`, `Medium`, `Low`) to every `SarifResult` / `Finding` alongside Severity and integrated into SARIF metadata and terminal reporting.

### Phase 1.3: Parser Rigor & Defensive Hardening
- [ ] **Parser Fuzz Testing (`cargo-fuzz` / libFuzzer):**
  - Setup `fuzz/` target to fuzz untrusted parsers against memory exhaustion, infinite loops, and panics:
    - `fuzz_cargo_lock`: Cargo.lock TOML dependency parser.
    - `fuzz_npm_lock`: package-lock.json v1/v2/v3 parser.
    - `fuzz_dockerfile`: Dockerfile directive parser.
    - `fuzz_oci_tar`: Tarball header extractor and path traversal / zip-slip prevention.
- [ ] **Paired Regression Test Fixtures:**
  - Ensure every security rule in SAST, Secret, Container, and DAST has paired **known-bad (true positive)** and **known-good (true negative)** test fixtures.

### Phase 1.4: Core Engine Upgrades (Modules 10–15)
- [x] **Module 10: API Security & Spec Fuzzing (`cyberguard-api` / `aegix-api`):** OpenAPI 3.0 / 3.1 & Swagger 2.0 contract validator and autonomous contract boundary mutation fuzzing engine.
- [x] **Module 11: Cloud Security (`aegix-cloud` / `cyberguard-cloud`):** AWS, GCP, Azure IAM and cloud security posture (CSPM/CIEM).
- [x] **Module 12: IaC Security (`aegix-iac` / `cyberguard-iac`):** Terraform, Kubernetes, Helm static security linters and posture evaluation.
- [x] **Module 13: CI/CD Pipeline & SLSA Provenance (`aegix-pipeline` / `cyberguard-pipeline`):** GitHub Actions & GitLab CI workflow auditor, DSSE envelope unwrapper, and SLSA v0.2/v1.0 provenance verifier.
- [x] **Module 14: Mobile Security (`aegix-mobile` / `cyberguard-mobile`):** Android APK (`AndroidManifest.xml`, `network_security_config.xml`) & iOS IPA (`Info.plist`, `*.entitlements`) static security auditor, AXML / binary plist ingestion, and MASVS/OWASP rules engine.
- [x] **Module 15: Threat Modeling & ATT&CK Matrix (`aegix-threat` / `cyberguard-threat`):** Automated MITRE ATT&CK Enterprise/Cloud/Mobile/Container matrix mapping, STRIDE classification, asymptotic saturation scoring, and ATT&CK Navigator v4.5/v5.0 layer export.
- [ ] **Live Vulnerability Advisory Sync:** Automated synchronization with live OSV.dev and GitHub Security Advisories.
- [ ] **Verified Secret Liveness Checks:** Optional safe active API verification (`--verify-secrets`) to test if discovered keys are active.

### Phase 1.5: The Autonomous Differentiators (Modules 16–19)
- [x] **Module 16: Model Context Protocol (MCP) Server (`aegix-mcp` / `cyberguard-mcp`):** Native JSON-RPC 2.0 stdio MCP server enabling Cursor, Claude Code, Antigravity, and AI coding agents to invoke scans, query rules and threat models, and receive AST fix prompts.
- [x] **Module 17: Attack Path Engine (`aegix-graph` / `cyberguard-graph`):** In-memory Directed Graph (DG) connecting external entrypoints $\to$ services $\to$ reachable vulnerabilities $\to$ leaked secrets $\to$ assets $\to$ privilege escalation $\to$ terminal impacts, compounding path risk scoring, cut-vertex choke point isolation, and multi-format exporters (Terminal, Mermaid, JSON, SARIF CodeFlow).
- [x] **Module 18: Tri-Factor Prioritizer (`aegix-risk` / `cyberguard-risk`):**
  - Implemented Cargo dependency graph resolution (`cargo metadata` with scrubbed host-RCE defenses + pure-Rust `Cargo.toml`/`Cargo.lock` fallback) and zero-dependency deterministic Rust source call-graph reachability (`VerifiedReachable` through `Unreachable`).
  - Computes basis-point mathematical risk $\text{Score} = \text{round}_2(\text{CVSS} \times \text{EPSS} \times \text{Reachability})$ with calibrated priority tiers, offline EPSS catalog integration, SARIF `codeFlows`, CLI (`aegix risk`), and MCP (`aegix_risk`) support.
- [x] **Module 19: Deterministic AST & Autonomous Remediation (`aegix-fix` / `cyberguard-fix`):**
  - Implemented pure-Rust, zero-dependency multi-language AST state machines and tokenizers for Python, JavaScript/TypeScript, Go, and Rust without external C toolchains or unsafe code.
  - Intra-procedural def-use taint flow analysis tracking untrusted Sources (HTTP params, headers, CLI args, env vars) through Propagators to Sinks (SQL execution, OS command injection, path traversal, hardcoded secrets).
  - Context-aware surgical patch synthesis with parameterized query drivers (`?`, `%s`, `$1`), safe command argument arrays, path containment guards, and env var extraction.
  - Reverse line-offset patch application, POSIX unified diff generation (`diff -u`) with hunk coalescing, and autonomous eradication unit test generation for pytest, Jest, Go testing, and cargo test.
  - Full CLI (`aegix fix`) and MCP (`aegix_fix`) tool integration with `--dry-run`, `--auto`, `--sarif`, `--rules`, and `--output-diff` support.

### Phase 1.6: Developer Interfaces (Modules 20–21)
- [x] **Module 20: Terminal Dashboard & Executive Reporting (`aegix-ui` / `cyberguard-ui`):**
  - Implemented executive metrics aggregator calculating Security Posture Score (0-100), severity distributions, and compliance scorecards (OWASP Top 10, CIS Benchmarks, MITRE ATT&CK).
  - Standalone single-file HTML and printable PDF report generator with embedded responsive CSS, inline vector SVG gauges and charts, and zero external CDN dependencies.
  - Rich ANSI terminal dashboard widgets with Unicode box borders, severity gauges, and executive KPI cards.
  - Wired `aegix report` CLI subcommand (`--html`, `--json`, `--sarif`, `--no-terminal`) and `aegix_report` MCP tool.
- [x] **Module 21: Release Automation & Multi-Arch Packaging (`aegix-dist` / `cyberguard-dist`):**
  - Multi-architecture release manifest builder (`release-manifest.json`) and streaming SHA-256 / SHA-512 cryptographic digest matrix.
  - Constant-time byte array equality verification eliminating timing side-channels and monotonic SemVer progression enforcement rejecting downgrades.
  - Pure-Rust deterministic POSIX 1003.1 ustar archive packager (`.tar.gz`) on top of `flate2` with normalized UID/GID (0:0), fixed mtimes (`1700000000`), and standardized permissions (`0o755`/`0o644`).
  - Packaging metadata generators for Homebrew formula (`aegix.rb`), Debian control (`DEBIAN/control`), RPM spec (`aegix.spec`), and minimal distroless unprivileged OCI Dockerfile (`FROM scratch`, UID 10001:10001).
  - Cross-platform atomic self-updater with pre-swap canary smoke verification (`.aegix.new.<PID> --version`), Windows rename-away semantics, cross-device link (`EXDEV`) fallback, and automatic rollback on health-check failure.
  - Full CLI integration (`aegix dist build|manifest|verify|package`, `aegix update`) and MCP tool (`aegix_dist`).

---

## 🚀 BUCKET 2: WHAT WE HAVE TO DO AFTER 21 MODULES (Launch, Scale & Commercialize)

These items focus on security hardening, packaging distribution, community building, empirical benchmarks, and business model monetization now that the 21-module core engine is complete.

---

### Phase 2.0: Post-21 Modules Security Audit Hardening & System Upgrades Sprint
Comprehensive security audit remediation and system-wide upgrades prioritized for execution immediately following the completion of Modules 1–21.

#### 0. Threat Model: What an Attacker Controls
Aegix is a local security tool processing untrusted input. An attacker does not need to compromise the scanner host directly — they just need to entice a developer or CI pipeline to scan their repo, spec, archive, or URL.
- **Source files and filenames:** Crafted file names (e.g. `<img src=x onerror=...>.py`) in a scanned repository.
- **OpenAPI/Swagger specs:** Spec files declaring external `$ref` and untrusted `servers` URLs.
- **Archives:** APK, IPA, ZIP, and OCI image archives containing attacker-manipulated headers, compression declarations, and chunk sizes.
- **SARIF & Baseline files:** Tampered partial fingerprints and synthetic findings fed to `aegix risk`, `trace`, `report`, or MCP tools.
- **Target HTTP responses:** SSRF via redirects, unbounded `Retry-After`, parameter reflection, and DNS rebinding during dynamic probes.
- **MCP tool arguments:** Arbitrary paths or malicious injection delivered via autonomous AI agents or indirect prompt injections.

#### 1. Confirmed Exploits: Critical (P0)
- [ ] **C1: Scope Gate is Optional and Forgeable (`cyberguard-cli`, `cyberguard-dast`, `cyberguard-api`, `cyberguard-net`):**
  - **Attack:** Omission of `--scope` causes `cli/main.rs:1100-1139` to synthesize an ephemeral unsigned scope authorizing any target. Omission of `--scope-key` accepts forged/unsigned scope YAML files. `ApiConfig::scope_key` is never read (`api/models.rs:149`), and engines never verify HMAC signatures (`api/fuzzer.rs:49-85`). `aegix dast http://10.0.0.5:8080` probes internal hosts while falsely asserting authorization is enforced.
  - **Fix:** Make `--scope` and `--scope-key` mandatory by default, moving local unverified testing behind `--allow-localhost-unverified`; enforce cryptographic HMAC validation inside `ScopeGate` construction across all network engines.
- [ ] **C2: OpenAPI `$ref` Arbitrary File Read & Decompression Hang (`cyberguard-api`):**
  - **Attack:** In `api/parser.rs:28-33, 654-669`, passing a bare filename (e.g. `spec.yaml`) sets `path.parent() == ""`; canonicalization fallback leaves `""`, and `starts_with("")` evaluates to true for every path. An attacker spec referencing `$ref: /etc/passwd` or `$ref: ../../.aws/credentials` leaks host secrets in findings; referencing `$ref: /dev/zero` triggers unbounded reads and process OOM.
  - **Fix:** Canonicalize base directory with fallback to `std::env::current_dir()`; strictly enforce directory containment (`canonical_target.starts_with(&base_dir)`) and bound file reads with `.take(MAX_SPEC_BYTES)`.
- [ ] **C3: SSRF to Internal & Cloud Metadata Networks (`cyberguard-net`, `cyberguard-dast`):**
  - **Attack:** In `net/cidr.rs:105-181`, `is_bogon_or_metadata` omits RFC 1918 (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), CGNAT (`100.64.0.0/10`, including Alibaba IMDS `100.100.100.200`), IPv6 ULA (`fc00::/7` except `fd00:ec2::254`), and 6to4. Domain-only scopes authorize any hostname; redirects in `dast/client.rs:239-250` re-validate through this weak gate. An in-scope endpoint redirecting to cloud metadata yields authenticated probes with caller-supplied headers.
  - **Fix:** Expand bogon filtering to cover all private, CGNAT, Alibaba metadata, and IPv6 ULA ranges; fail closed on redirects and re-validate resolved IPs against the hardened bogon filter before following.
- [ ] **C4: MCP Tools Unconfined Path Access (`cyberguard-mcp`):**
  - **Attack:** In `mcp/executor/facade.rs:62-79, 923-1056, 1075-1108`, `extract_path()` only checks `path.exists()`. An AI agent executing `aegix_scan {"path":"/root/.ssh"}` streams private keys into LLM context; `aegix_fix {"path":"/etc","auto_apply":true}` rewrites system files; `sarif_path: "/proc/self/environ"` leaks process secrets.
  - **Fix:** Confine MCP tool paths strictly to the workspace root directory; reject paths resolving outside the workspace; enforce read-only execution by default and require explicit confirmation for patch application.

#### 2. Confirmed Exploits: High (P0/P1)
- [ ] **H5: SLSA / DSSE Provenance Accepted With Zero Signature Check (`cyberguard-pipeline`):**
  - **Attack:** In `pipeline/parser.rs:69-85`, `PipelineParser::parse_slsa_or_dsse` decodes `DsseEnvelope.payload` and completely ignores `envelope.signatures`. A forged in-toto attestation claiming a trusted builder and matching digest passes the provenance gate.
  - **Fix:** Enforce cryptographic signature verification (Ed25519/ECDSA) against trusted builder public keys before accepting provenance assertions.
- [ ] **H6: Archive Parser Allocation DoS from Attacker-Declared Headers (`cyberguard-mobile`):**
  - **Attack:** In `mobile/parser.rs:294-332, 813-827, 1071-1092`, a 40-byte ZIP header with `compressed_size = 0xFFFFFFFF` triggers a 4 GiB allocation; AXML `string_count = 0xFFFFFFFF` requests ~32 GiB; resource-map chunk with `chunk_size < 8` underflows `chunk_size - 8` $\to$ debug panic or infinite release loop. A tiny crafted APK crashes CI runners.
  - **Fix:** Enforce hard allocation ceilings (max 64 MB per entry, max 10,000 entries); add underflow protection for chunk headers; reject oversized archive declarations.
- [ ] **H7: External Subprocess Runners Bypass Security Controls (`cyberguard-dast`, `cyberguard-api`, `cyberguard-proc`):**
  - **Attack:** In `dast/nuclei.rs:27-49`, `api/schemathesis.rs:15-68`, and `proc/supervisor.rs:22-27`, `--nuclei` and `--schemathesis` pass raw URLs and headers to subprocesses without ScopeGate enforcement, DNS pinning, or environment sanitization. Subprocesses inherit `CYBERGUARD_SCOPE_KEY`, cloud credentials (`AWS_*`), and `PATH`. Additionally, `config.insecure` wrongly maps to `--validate-schema=false` instead of TLS bypass.
  - **Fix:** Scrub subprocess environments to a minimal safe allowlist (`PATH`, `HOME`, `LANG`); enforce network namespace / proxy egress controls; map `config.insecure` correctly to `--tls-no-verify`.
- [ ] **H8: Stored XSS in Standalone HTML Reports (`cyberguard-ui`):**
  - **Attack:** In `ui/html.rs:90-147, 157`, dynamic fields (`f.file_path`, `rule_id`, `title`, `remediation`, engine tags) are interpolated into HTML using raw `format!`. A repo file named `<img src=x onerror=alert(document.domain)>.py` executes arbitrary JavaScript when an analyst opens the report.
  - **Fix:** Implement robust contextual HTML entity escaping (`html_escape`) for all dynamic strings rendered into HTML/SVG reports.
- [ ] **H9: Autonomous AST Code Fixes Making Vulnerabilities Worse (`cyberguard-fix`):**
  - **Attack:** In `fix/synthesizer/command.rs:41-81`, `sql.rs:39-47`, and `test_gen/python.rs:23-38`: `os.system(user_cmd)` rewrites to `subprocess.run(["sh","-c",user_cmd], shell=False)` (still shell injection, plus missing `import subprocess`); JS `exec()` rewrites to `execFile("cat", [...])` hardcoding an unrelated binary; Go `exec.Command(name)` runs an attacker-chosen binary; SQL patches replace real queries with hardcoded literals; generated regression tests assert properties of literal strings without importing fixed functions, producing green CI runs on broken code.
  - **Fix:** Redesign patch synthesizers to use genuine parameterized drivers, safe command tokenization arrays, and proper module imports; author integration benchmarks validating patch AST correctness.
- [ ] **H10: Fabricated Attack Paths & Cartesian Edge Proliferation (`cyberguard-graph`):**
  - **Attack:** In `graph/correlation.rs:118-131, 149-190, 215-235, 282-301` and `ingestion.rs:51-95`, Cartesian cross-joins connect unrelated vulnerabilities, secrets, and synthetic impact nodes. Ingest classification misses Aegix's own `CG-*` rule IDs, misclassifying findings and fabricating non-existent "exfiltration to cloud" attack graphs.
  - **Fix:** Ground graph correlation in actual verified call-graph and data-flow edges; map `CG-*` rule prefixes correctly; prune unverified edges.
- [ ] **H11: DNS Pinning Fail-Open & Multi-Port Validation Bypass (`cyberguard-dast`, `cyberguard-net`):**
  - **Attack:** In `dast/client.rs:18-53`, `net/engine.rs:114-131`, and `net/scope.rs:288-297`, `PinnedResolver` falls back to live unvalidated DNS on cache miss and keys only by hostname (bracketed IPv6 `[::1]` guarantees a miss). Only `effective_ports.first()` is validated (`--ports 80,22,3389` scans all three), and `authorized_ports` is omitted from HMAC scope signatures.
  - **Fix:** Fail closed on resolver cache misses; strip IPv6 brackets; validate every port in port scan requests; include `authorized_ports` in HMAC signatures.

#### 3. Medium & Systemic Robustness Issues (P1/P2)
- [ ] **Detection Suppression & Baseline Collisions:**
  - `core/suppression.rs:94-163` matches suppression directives preceded by `//`, `#`, `<!--` anywhere in the prefix — including inside string literals and URLs — and `// aegix:ignore -- reviewed` (without a rule ID) becomes wildcard `*`. A comment inside a template literal silences findings on the next line.
  - `core/sarif.rs:229-245` trusts attacker-supplied `partialFingerprints` verbatim; hashing uses `rule_id + uri + line` without delimiters or column coordinates, causing multiple findings on the same line to collide and baselines to drop real regressions.
- [ ] **False Assurance & Swallowed Errors:**
  - `mcp/facade.rs:179-262` uses `if let Ok(...)` for all engine calls and ignores baseline load errors — a failed engine still falsely returns "✅ No security vulnerabilities detected".
- [ ] **Terminal & Prompt Injection:**
  - Unescaped `rule_id`, URIs, and banners are printed raw (`main.rs:882-920`, `facade.rs:127-149`) — ANSI escape sequences and Markdown/LLM prompt text from scanned content reach the developer's terminal or AI agent.
- [ ] **Symlink Escapes & Size Limit Bypasses:**
  - `sast/walker.rs:52-77`, `secret/engine.rs:129-175`, and `sca/engine.rs:138-169` use `path.is_file()` (which follows symlinks) with `entry.metadata()` (which reads lstat), so symlinks to `/proc/self/environ` or 10 GB files bypass size limits; direct file arguments bypass all filters.
- [ ] **Resource Exhaustion & Decompression Bombs:**
  - Unbounded `Retry-After` $\to$ `sleep(u64::MAX)` (`api/fuzzer.rs:249-260`); unlimited query-parameter probes (`dast/checks/reflection.rs:20-30`); unbounded gzip in OCI layers (`container/oci.rs:34-45`); quadratic full-file rescans per finding (`pipeline/parser.rs:132-175`); unbounded stdin/file reads across pipeline, IaC, cloud, core, and MCP.
  - Clarification on OCI container parsing: the claimed OCI "tar-slip" is not exploitable as an arbitrary file write because `container/oci.rs` validates paths and inspects in-memory without extracting to disk. The true risks are decompression bombs (OOM DoS) and PAX/GNU LongName evasion of package detection.
- [ ] **MCP Transport Buffer & Frame Handling:**
  - `mcp/transport.rs:45-69` buffers an entire line before checking `max_frame_bytes`, and oversize frames terminate the server instead of returning JSON-RPC `-32600` $\to$ IDE/agent session loss.
- [ ] **Rule Evasion via Attacker Metadata:**
  - K8s auditor suppresses privileged/root/host-PID findings for any manifest declaring `namespace: kube-system` or a name containing `cilium/calico` (`iac/k8s.rs`, `models.rs:193-209`).
  - Cloud CSPM treats any non-empty `Condition` as restricting, so `{"StringLike":{"aws:PrincipalArn":"*"}}` suppresses wildcard-grant findings (`cloud/models.rs:144-150`).
  - HCL brace counter miscounts braces in strings/comments and can underflow (`iac/parser.rs:274-334`).
- [ ] **Panic from Non-ASCII Secret Values:**
  - `pipeline/workflow.rs:387-394` slices by byte offsets; an emoji before a matched GitHub token triggers a UTF-8 character boundary panic.
- [ ] **Subprocess Supervisor Concurrency & Safety:**
  - `proc/supervisor.rs:48, 120-156`: unchecked `id as i32`, `killpg` on a possibly-recycled PID within a 50 ms window, missing `kill_on_drop(true)`, and `unsafe pre_exec` contradicting zero-unsafe claims in `SECURITY_MODEL.md:54`.
- [ ] **Scoring Manipulation & Graph Truncation:**
  - `risk/call_graph.rs:164-193` resolves calls by short function name only.
  - `risk/epss.rs:137-147` prefers untrusted SARIF `cvss`/`epss` properties.
  - `graph/traversal.rs:145-178` truncates paths before ranking, so the highest-risk chain can be discarded.
- [ ] **Stubs, Gaps & Dead Code:**
  - SCA has only 6 hardcoded advisories and no PyPI parser; SCA findings are attributed to the first lockfile at line 1.
  - Container OCI does not traverse layer tarballs (returns 0 packages on real images).
  - `aegix mcp --port` ignores `--port` and only runs stdio.
  - Config errors are swallowed via `.unwrap_or_else(|_| CyberguardConfig::default())` and most fields (`timeout_seconds`, `max_output_bytes`, `log_level`, `reporting.*`) are unwired.

#### 4. Attack Chains a Hacker Would Actually Use
1. **Repo PR $\to$ Analyst's Browser:** Malicious filename (`<img src=x onerror=...>.py`) + real secret $\to$ unescaped HTML report $\to$ stored XSS; simultaneously a string-literal `// aegix:ignore` hides the finding.
2. **Spec $\to$ Credentials Exfiltration:** `aegix api attacker.yaml` $\to$ `$ref: ~/.aws/credentials` $\to$ secrets surfaced in findings; `$ref: /dev/zero` $\to$ CI hang/OOM.
3. **APK $\to$ CI DoS:** Crafted 40-byte ZIP header $\to$ 4 GiB allocation $\to$ runner OOM; or AXML chunk underflow $\to$ hang.
4. **Domain Scope $\to$ Cloud Metadata SSRF:** In-scope domain with attacker DNS or redirect to Alibaba/AWS IMDS (`100.100.100.200` / `169.254.169.254`) $\to$ scoped GETs with custom headers; `--nuclei` runs subprocess with inherited `AWS_*` env and unvalidated URL.
5. **Malicious SARIF $\to$ MCP / Agent:** Attacker-supplied fingerprints suppress real findings; fabricated graph paths and ANSI/Markdown injection steer an AI agent.
6. **`fix --auto` $\to$ Lasting Backdoor:** Tool applies a patch that still allows shell injection (`subprocess.run(["sh","-c",user_cmd])`) and writes a passing test asserting a literal string property, so the vulnerability survives with a green CI badge.
7. **MCP $\to$ Filesystem Overwrite:** `aegix_fix` with `auto_apply: true` on an arbitrary path rewrites files outside the workspace (e.g. `/etc`).

#### 5. Fix Priority
- **P0 (before anyone uses this on a third party):** C1–C4, H5–H7 — make authorization mandatory and verified inside engines, canonicalize/confine all paths, cap all attacker-declared allocations, verify DSSE signatures, sandbox subprocess environments.
- **P1 (before trusting output):** H8–H11 plus suppression/baseline/symlink fixes and bounded readers; then prove with known-bad/known-good fixtures and cargo-fuzz targets.
- **P2 (before calling it reliable):** Live OSV sync, real taint-aware SAST, correct SCA attribution, working container layer traversal, rate limiting, config plumbing, and published precision/recall benchmarks.

#### 6. The Gap, Translated into Dev Language
| What a dev wants | Aegix today | What to build |
| :--- | :--- | :--- |
| **"Catch the CVE in my dependencies"** | 6 hardcoded advisories, no live feed | Live OSV/GHSA sync with offline cache |
| **"Don't waste my time with false alarms"** | Regex SAST, off-by-one lines, colliding fingerprints | Syntax-aware rules, dedupe, confidence-gated defaults |
| **"Tell me how to fix it"** | `aegix fix` exists but unproven | Verified syntax-preserving patches + generated tests |
| **"Install it in 10 seconds"** | Build from source only | Prebuilt binaries, package managers, pre-commit hook |
| **"Put it in my PR/CI/IDE"** | SARIF works; rest partial | GitHub Action, PR bot, VS Code inline diagnostics |
| **"Don't become a new attack vector"** | Scope-gate bypasses, path traversal, zip bombs in TODO | Fix the self-audit findings first — non-negotiable |

---

### Execution Roadmap: From Hardened Core to 10/10 Platform

#### Phase 0: Trust & Self-Audit Elimination (P0 — Immediate)
- Close C1–C4 and H5–H7:
  - Enforce mandatory scope HMAC verification inside engines; gate localhost behind `--allow-localhost-unverified`.
  - Enforce strict directory containment and size limits on OpenAPI `$ref`.
  - Add comprehensive bogon filtering (RFC 1918, CGNAT, Alibaba IMDS 100.100.100.200, IPv6 ULA) and fail-closed redirect re-validation.
  - Confine MCP tool paths strictly to workspace roots.
  - Enforce DSSE provenance signature checks.
  - Cap all parser allocations (ZIP headers, AXML strings, chunk headers).
  - Isolate external subprocess environments (scrubbed env, no credential leaks).
- Add regression test fixtures and cargo-fuzz targets for each fix.
- Reconcile `SECURITY_MODEL.md` and `README.md` with factual architecture.

#### Phase 1: Detection Depth & Scanner Soundness (P1 — Product Value)
- **SCA Overhaul:** Live OSV.dev and GHSA synchronization with local offline cache and timestamp; expand embedded advisory catalog; support PyPI and Go; fix direct vs transitive heuristics.
- **Syntax-Aware SAST:** Move beyond pure regex by leveraging tokenizer/AST state machines; implement inter-procedural taint propagation; fix line number calculation and suppression collisions.
- **Secret Verification:** Provider-specific checksum validation (AWS AKIA, GitHub, Stripe); multi-line PEM handling; reduce masked-character leakage.
- **Container Scanning:** Traverse `manifest.json` and nested layer tarballs with streaming decompression limits.
- **DAST Rate Limiting:** Actively enforce `max_rps` throttling and authenticated scan policies.

#### Phase 2: Empirical Benchmarks & Academic Proof (P1/P2 — Developer Trust)
- Benchmark against OWASP Juice Shop, DVWA, WebGoat, and OWASP Benchmark.
- Publish head-to-head empirical metrics vs Semgrep, Trivy, and Gitleaks (Precision, Recall, False Positive Rate, Scan Speed per 100k LOC, Peak RSS).
- Integrate benchmark regression tests into CI.

#### Phase 3: Zero-Friction Adoption & Distribution (P2)
- Publish multi-arch prebuilt binaries with SHA-256 sums and Cosign signatures.
- Distribute via crates.io, Homebrew core, Docker Hub / GHCR, and GitHub Marketplace Action.
- Implement `aegix init` generating configuration, CI workflows, ignore files, and baseline snapshots.
- Wire all dead configuration fields and implement `aegix mcp --port` TCP listener.
- Pre-commit scan mode: scan only git-changed files with target runtime < 2 seconds.

#### Phase 4: Developer Workflow Integration (P2)
- First-class SARIF upload to GitHub Code Scanning with concise PR comment tables.
- Official VS Code extension providing inline diagnostics and "Fix with Aegix" actions.
- Hardened MCP server: workspace confinement, read-only defaults, user confirmation on patch application.

#### Phase 5: Verified Autonomous Remediation (P2)
- Measure AST patch correctness on a benchmark corpus.
- Guarantee non-destructive syntax-preserving edits with unified diff review.
- Generate valid, runnable regression tests alongside patches.

---

### Definition of Done for "10/10"
- **≥90% Recall & ≤5% False Positive Rate** on public benchmarks with published reproducibility data.
- **Dependency Advisories Never Stale:** Live OSV/GHSA sync with resilient offline fallback.
- **Install & First Scan in <60 Seconds:** Prebuilt binaries, zero compiler required.
- **Pre-Commit Scan <2 Seconds:** Incremental scanning of changed files.
- **Zero Open Critical/High Findings:** 100% resolution of self-audit vulnerabilities.
- **Seamless Integrations:** Fully functional SARIF, PR bot, VS Code extension, and hardened MCP server.

### Phase 2.1: Packaging & Universal Distribution
- [ ] **Multi-Architecture Release Binaries:**
  - Automated GitHub Releases for `x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu`, `x86_64-apple-darwin`, `aarch64-apple-darwin` (M1/M2/M3), and `x86_64-pc-windows-msvc`.
  - SHA-256 checksums (`SHA256SUMS.txt`) and Cosign signatures.
- [ ] **Package Manager Distribution:**
  - Publish CLI to crates.io (`cargo install <new-name>`).
  - Homebrew core formula (`brew install <new-name>`).
  - Official OCI Docker container on GitHub Packages (`ghcr.io`) and Docker Hub.
  - Official GitHub Marketplace Action (`uses: <new-name>/action@v1`).
- [ ] **IDE & Developer Tooling:**
  - Official VS Code extension with real-time inline SARIF diagnostics.
  - Pre-commit hook integration (`.pre-commit-hooks.yaml`).
  - Pull-request comment bot (concise Markdown tables for GitHub / GitLab / Bitbucket).

### Phase 2.2: Empirical Benchmarks & Academic Validation
- [ ] **Vulnerable Target Benchmarks:**
  - Run the platform against standard benchmarks: OWASP Juice Shop, DVWA, WebGoat, and benchmark repos.
- [ ] **Competitive Precision & Recall Whitepaper:**
  - Measure and publish head-to-head empirical metrics vs. Semgrep, Gitleaks, and Trivy:
    - Scan execution speed (wall-clock time across 100k LOC).
    - Peak memory footprint (RSS in MB).
    - Precision, Recall, and False Positive Rate (FPR).

### Phase 2.3: Community & OpenSSF Standards
- [ ] **30-Second Terminal Demo:** Clean asciinema / GIF recording showing installation, instant scan, vulnerability discovery, and SARIF output.
- [ ] **Documentation Portal:** Comprehensive documentation site with quickstarts, complete rule reference catalog, and CI/CD copy-paste workflows.
- [ ] **Rule Authoring Guide:** Step-by-step documentation on how community contributors can write and submit new YAML declarative rules.
- [ ] **Curated Community Backlog:** Create 20+ `good first issue` tickets for community rule authors.
- [ ] **OpenSSF Best Practices Badge & Scorecard:** Achieve passing $\to$ silver badge from the Linux Foundation Open Source Security Foundation.
- [ ] **Community Support Channels:** Setup project Discord and GitHub Discussions.

### Phase 2.4: Legal, Trademark & Brand Defensibility
- [ ] **Trademark Registration:** File trademark application for the new selected brand name in the US (USPTO), UK, and EU.
- [ ] **Corporate Entity Formation:** Incorporate legal entity (e.g. Delaware C-Corp) to hold intellectual property and manage commercial operations.
- [ ] **Independent 3rd-Party Security Audit:** Commission external audit of the scanner codebase, subprocess runners, and parsers before enterprise production rollouts.

### Phase 2.5: Commercial Strategy & Open-Core Monetization
- [ ] **Open-Core Licensing Boundary:**
  - **Free & Open-Source (Apache 2.0):** CLI scanner, all local scanning engines, MCP AI agent integration, SARIF/JSON outputs, local baseline files.
  - **Commercial Paid Tier (Enterprise SaaS / On-Premise Console):**
    - Centralized multi-repo web dashboard.
    - Single Sign-On (SAML / Okta / Azure AD).
    - Team-level Role-Based Access Control (RBAC).
    - Centralized compliance policy enforcement across orgs.
    - Historical trend analytics and compliance mapping reports.
- [ ] **Compliance Framework Cross-Walks:**
  - Map finding categories to regulatory standards (SOC 2 Type II CC7.1/CC7.2, ISO/IEC 27001 A.12.6, PCI-DSS v4.0 Requirement 6).
- [ ] **Customer Discovery Program:**
  - Conduct 20–30 structured interviews with AppSec leads, CISOs, and Platform/DevOps managers to validate pricing and enterprise features.
