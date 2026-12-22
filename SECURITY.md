# Aegix Security Policy & Coordinated Disclosure

Aegix is committed to the highest standards of security engineering and vulnerability disclosure. As a cybersecurity auditing platform, we treat vulnerabilities within our own codebase, CLI, MCP servers, and engine with maximum priority.

---

## 1. Supported Versions

We provide security patches, updates, and vulnerability disclosures for the following versions:

| Version | Supported | Security Patch Window |
| :--- | :---: | :--- |
| `v1.2.x` (Current) | ✅ | Active - 24h triage target, 30-day fix target |
| `< v1.2.0` | ❌ | Superseded by `v1.2.x` |

The current maintainer self-assessment, including accepted risks and open
limitations, is published in [SECURITY_AUDIT.md](SECURITY_AUDIT.md).

---

## 2. Reporting a Vulnerability

**Please DO NOT report security vulnerabilities through public GitHub issues, discussions, or social media.**

### Method A: GitHub Private Vulnerability Reporting (Recommended)
Submit a report privately via GitHub:
1. Navigate to the **Security** tab of the [`yusufjohn-shaik/AEGIX`](https://github.com/yusufjohn-shaik/AEGIX) repository.
2. Select **Advisories** -> **Report a vulnerability**.
3. Fill in the advisory template with reproducible steps, proof-of-concept (PoC), and impact assessment.

### Method B: Direct Maintainer Email
If GitHub Private Reporting is unavailable, send an email to the project maintainer:
- **Maintainer:** Shaik Yusuf John
- **Email:** `yusufjohn252007@gmail.com`
- **Subject:** `[SECURITY REPORT] <Short summary of vulnerability>`

---

## 3. Vulnerability Response Timeline (SLAs)

Aegix is currently maintained by one person. The following are best-effort targets, not contractual SLAs:

| Milestone | Target Response Time | Action |
| :--- | :---: | :--- |
| **Acknowledgment** | **Within 24–48 hours** | The project maintainer will confirm receipt of your report. |
| **Triage & Reproduction** | **Within 7 business days** | The maintainer will validate the flaw, assign a CVSS score, and classify severity. |
| **Fix Development** | **Within 14 business days** | A patch addressing the issue will be developed in a private security branch. |
| **Release & Disclosure** | **Within 30 calendar days** | A security advisory and patch will be published together; a CVE will be requested where the project is eligible. |

---

## 4. Vulnerability Research Safe Harbor (Project Policy)

When conducting good-faith security research against Aegix:
- The Aegix project and its maintainers will not pursue civil or criminal action against you for activities conducted in accordance with this policy.
- We will work cooperatively with you to understand and resolve the vulnerability quickly.
- We will publicly credit your contribution in our Security Advisories and Hall of Fame (unless you wish to remain anonymous).

This statement describes the Aegix project's own intentions. It is not legal
advice, does not bind other parties or authorities, and does not create
statutory immunity or a legal safe harbor. Good-faith research must still
comply with applicable law and any third-party rules or authorizations.

### Scope:
- **In Scope:** The Aegix Rust core CLI, MCP agent protocol server, SARIF parser, attack graph engine, and official GitHub action workflows.
- **Out of Scope:** Third-party upstream tools wrapped by Aegix (e.g., Trivy, Nuclei, Masscan). Vulnerabilities in upstream projects should be reported directly to their respective maintainers.
