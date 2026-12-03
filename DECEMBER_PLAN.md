# Aegix December 2026 Launch Plan

**Owner:** Solo maintainer (student, AI-assisted)
**Goal:** Ship Aegix **v1.0.0** as a trustworthy open-source project by **2026-12-31** and turn on sponsorship.
**Cash budget:** **$0–$100**. No paid audits, ads, design, domains, or infrastructure.
**Time budget:** ~8 hours/day, 6 days/week, 4 weeks (~180 hours). Adjust if exams or health require it.

---

## 1. The honest scope

One person cannot complete every item in `TODO.md` in four weeks. “Everything free” means **every zero-cash launch deliverable**, not every 2027 paid feature.

### Must ship in December

- **Security:** close C1–C4, H6–H8, H11; DSSE fail-closed; auto-fix dry-run/PR only; graph experimental hidden; suppression/baseline/symlink fixes.
- **Docs:** README, CAPABILITIES, LIMITATIONS, SECURITY_MODEL, QUICKSTART, ARCHITECTURE, CI, MCP, RULES, FAQ, ROADMAP, SPONSORSHIP.
- **Install:** `aegix init`, install script, Homebrew tap, Docker/GHCR, release automation, checksums, SBOM.
- **Proof:** demo repo, 3-minute video/GIF, fixture benchmark, self-audit.
- **Sponsorship:** GitHub Sponsors, `FUNDING.yml`, `SPONSORS.md`, sponsor page, 20 corporate emails, grant list.
- **Community:** Discord, GitHub Discussions, 20 good-first issues, rule-authoring guide.
- **Launch:** `v1.0.0`, blog post, Hacker News/Reddit, landing page.

### Defer to 2027

- Full SAST taint, live OSV/GHSA sync, full OCI layer traversal, full DSSE, cloud live API, auto-fix rewrite, graph grounding.
- Independent pen test, SOC 2, ISO 27001.
- Paid features: MCP gateway, SSO/RBAC, compliance packs, air-gapped license, dashboard, billing.
- Paid design partners, pricing page, sales motion.
- Domain purchase, Apple/Windows signing, trademark/entity, paid ads, conference travel.
- Stretch: MCP registry, Homebrew core, VS Code extension.

---

## 2. Rules for the month

1. **Security first.** If a P0 slips, delay the launch. Do not ship a security tool with known critical bugs.
2. **One issue per change.** One branch, one PR, tests before merge.
3. **Every feature is a vertical slice:** code + test + known-bad/known-good fixture + docs + changelog.
4. **AI drafts, you verify.** Use AI for tests, docs, fixtures, boilerplate, and diff review. You review every security-critical change.
5. **No new paid tools.** GitHub free tier, GitHub Pages, Discord, OBS, mdBook, cosign, cargo-audit/deny/fuzz.
6. **No auto-apply fixes. No overclaims.**
7. **Commit with `-s`** (DCO).
8. **End each day green:** `cargo fmt --check`, `cargo clippy -- -D warnings`, `cargo test`.

---

## 3. Daily rhythm

- 15 min: plan the day, pick one issue.
- 2 × 2 h: deep work.
- 1 h: tests and fixtures.
- 1 h: docs and changelog.
- 30 min: commit, push, update the board.
- End of day: run the three checks above and record what moved.

**AI usage:** generate tests, fixtures, docs drafts, release notes, issue descriptions, and boilerplate. Ask AI to review your diff for security issues, but verify with code and tests. Never let AI invent APIs without `cargo check`.

---

## 4. Week 1 — Security foundation (Dec 3–9)

| Day | Focus | Deliverable | Done when |
|---|---|---|---|
| Thu Dec 3 | Freeze scope | `DECEMBER_SCOPE.md`, GitHub Project board, P0 issues, baseline `v0.9.0` | Board exists; all tests green |
| Fri Dec 4 | **C1 scope gate** | Mandatory `--scope` + `--scope-key`; `--allow-localhost-unverified`; HMAC inside engines; tests | `aegix dast` without scope fails; forged scope fails |
| Sat Dec 5 | **C2 `$ref` containment** | Canonicalize base dir; `take(MAX_SPEC_BYTES)`; traversal fixtures | `$ref: /etc/passwd` rejected; `/dev/zero` bounded |
| Sun Dec 6 | **C3 + H11** | RFC 1918, CGNAT, Alibaba IMDS, IPv6 ULA, 6to4; fail-closed DNS; all ports validated; HMAC includes ports | Private/metadata ranges blocked; multi-port scan validated |
| Mon Dec 7 | **C4 MCP confinement** | Workspace-root confinement; read-only default; explicit write confirmation; tests | `/root/.ssh` rejected; writes require confirmation |
| Tue Dec 8 | **H8 + H7** | Contextual HTML escaping; subprocess env scrub; tests | XSS filename escaped; child env minimal |
| Wed Dec 9 | Regression + release | Known-bad/good fixtures; full checks; `v0.9.1`; security fix log | Release tagged; fix log published |

---

## 5. Week 2 — Remaining P0 and safety (Dec 10–16)

| Day | Focus | Deliverable | Done when |
|---|---|---|---|
| Thu Dec 10 | **H6 archive caps** | Max entry size, count, compression ratio; underflow guards; tests | Crafted ZIP/AXML rejected, no OOM |
| Fri Dec 11 | **DSSE fail-closed + MVP** | PAE; Ed25519/ECDSA verify; trust store; tests | Forged/tampered rejected; unsigned = unverified |
| Sat Dec 12 | **H9 auto-fix safety** | Disable `--auto`; dry-run/PR only; unsafe-patch guards; tests | No writes without explicit approval |
| Sun Dec 13 | **H10 graph safety** | Hide experimental/cartesian edges; map `CG-*`; tests | Default graph only verified edges |
| Mon Dec 14 | Suppression/baseline/symlink | Fix collisions; bounded readers; symlink escapes; tests | Same-line findings distinct; symlink escapes blocked |
| Tue Dec 15 | Fuzz smoke | 4 `cargo-fuzz` targets; CI job; 60 s each | No crash in smoke run |
| Wed Dec 16 | Regression + honest docs | Update `SECURITY_MODEL.md`/README; `v0.9.2` | No claim contradicted by code |

---

## 6. Week 3 — Packaging, docs, demo, sponsorship (Dec 17–23)

| Day | Focus | Deliverable | Done when |
|---|---|---|---|
| Thu Dec 17 | `aegix init` | Config, CI workflow, ignore file, baseline generation | Fresh repo init works |
| Fri Dec 18 | Install + Docker | Install script, Homebrew tap, Dockerfile, GHCR image | Clean Linux install < 5 min |
| Sat Dec 19 | Release automation | Cross-build, `SHA256SUMS`, SBOM, cosign/minisign | Signed `v0.9.3` artifacts |
| Sun Dec 20 | Docs | README, CAPABILITIES, LIMITATIONS, QUICKSTART, ARCHITECTURE, SECURITY, MCP, CI, RULES, FAQ, ROADMAP, SPONSORSHIP; GitHub Pages | All links work |
| Mon Dec 21 | Demo + benchmark | Demo repo, 3-min video/GIF, fixture benchmark | Video and benchmark published |
| Tue Dec 22 | Sponsorship + landing | GitHub Sponsors, `FUNDING.yml`, `SPONSORS.md`, one-pager, grant list, Pages landing | Sponsor page live |
| Wed Dec 23 | Community + RC | Discord, Discussions, 20 good-first issues, rule guide; `v1.0.0-rc1` | Community live; RC tagged |

---

## 7. Week 4 — Launch (Dec 24–31)

| Day | Focus | Deliverable | Done when |
|---|---|---|---|
| Thu Dec 24 | Launch assets | Blog, HN/Reddit/X/LinkedIn drafts, 20 sponsor emails, press kit | All drafts ready |
| Fri Dec 25 | Rest / buffer | No work | You recover |
| Sat Dec 26 | Final QA | Fresh install, every command, SARIF, MCP, docs links | No blockers |
| Sun Dec 27 | Self-audit | `cargo audit`, `cargo deny`, secrets scan, dependency review; publish | Audit report live |
| Mon Dec 28 | `v1.0.0` | Tag, signed release, release notes, final docs | Release live |
| Tue Dec 29 | Launch | HN, Reddit, X/LinkedIn, Discord, MCP registry, Homebrew | Posts live; monitor |
| Wed Dec 30 | Follow-up | Sponsor follow-ups, issue triage, critical fixes | No P0 open |
| Thu Dec 31 | Retrospective | Metrics, January roadmap, sponsor update | Published |

---

## 8. Cut order if you fall behind

Cut from the bottom, never from security:

1. Stretch distribution: MCP registry, Homebrew core, VS Code extension.
2. Custom landing page: use README + GitHub Pages.
3. Full benchmark: publish the fixture benchmark only.
4. Open Collective: keep GitHub Sponsors only.
5. Full docs site: keep README + five core docs.
6. H9/H10 full fixes: disable the feature, document it, and move the fix to January.
7. **Never cut:** C1–C4, H6–H8, H11, install, demo, launch, honest docs.

If a P0 is still open on Dec 31, move the launch to Jan 3–5. A late launch is recoverable. A security incident is not.

---

## 9. Definition of Done for Dec 31

- [ ] `v1.0.0` tagged, signed, reproducible.
- [ ] All P0 issues closed; no known critical/high self-audit findings.
- [ ] 306+ tests pass; fmt/clippy clean; audit/deny clean or documented.
- [ ] Fuzz smoke runs in CI.
- [ ] Install → first scan under 5 minutes on Linux (and macOS if available).
- [ ] Demo video, GIF, and demo repo published.
- [ ] README and `SECURITY_MODEL.md` contain no claims contradicted by code.
- [ ] Sponsorship live: at least 10 sponsors or $1,000/month.
- [ ] Discord/Discussions active; 20+ good-first issues.
- [ ] OpenSSF Scorecard passing; Best Practices badge submitted.
- [ ] Launch post published.
- [ ] No paid features, no pricing page, no enterprise sales motion yet.

---

## 10. Sponsorship checklist (zero cash)

- [ ] GitHub Sponsors profile with tiers: $5, $25, $100, $500, $2,000/month.
- [ ] `.github/FUNDING.yml`.
- [ ] `SPONSORS.md` and `docs/SPONSORSHIP.md`.
- [ ] README “Sponsor Aegix” section.
- [ ] One-page corporate sponsor PDF or Markdown.
- [ ] Grant list: OpenSSF, Sovereign Tech Fund, NLnet/NGI Zero, GitHub Accelerator, regional FOSS funds.
- [ ] 20 personalized corporate emails.
- [ ] Monthly public update template.
- [ ] No pay-to-play policy: sponsors do not influence findings or rules.
- [ ] If GitHub Sponsors payouts are unavailable in your region, use Open Collective with a fiscal host or a simple sponsor page. Do not block the launch on this.

---

## 11. Free stack

- GitHub repo, Actions, Pages, Releases, Sponsors, Discussions, GHCR.
- Discord.
- mdBook for docs.
- OBS/asciinema for the demo.
- Canva/Figma free tier for the logo/social cards.
- cosign/minisign for signing.
- `cargo-audit`, `cargo-deny`, `cargo-fuzz`, `hyperfine`.
- GitHub Pages URL instead of a paid domain until the first sponsor.

---

## 12. January: start earning, then invest

**Week 1:** publish launch results, follow up sponsors, submit grants.
**Week 2:** open 5 paid design-partner slots ($500–$1,000/month), scoped to the MCP gateway/policy/redaction/audit MVP.
**Week 3:** start the highest-value gaps: live OSV/GHSA sync, DSSE verification, OCI layer traversal.
**Week 4:** onboard the first paid pilot; invest the first $500–$2,000 in a domain, email, and a security-review deposit — not ads.

Revenue streams for January: sponsors, grants, paid design partners, and short security-consulting engagements. Do not spend on ads, conference travel, or a custom office.

---

## 13. Risk register

| Risk | Response |
|---|---|
| P0 takes longer than planned | Cut stretch, delay launch, do not ship |
| Burnout | 6 days/week max; one full rest day; sleep |
| No macOS/Windows machine | Linux-only release in December; cross-build later |
| Sponsors unavailable | Launch with GitHub Sponsors + Open Collective; keep going |
| AI generates bad code | Tests, fixtures, manual review, `cargo check` |
| Scope creep | Re-read this file; say no; move it to January |
| No income | Zero-cash stack; do not buy tools, domains, or ads |

---

## 14. The one sentence to remember

> **December is for trust and sponsors. January is for revenue. Do not trade trust for speed.**
