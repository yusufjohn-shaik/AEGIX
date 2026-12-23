# Aegix: Legal Notice & Acceptable Use Policy

> **Important notice**
> This page is a project policy and general information, not legal advice. Aegix
> is intended for authorized cybersecurity auditing, defensive posture
> assessment, vulnerability research, and remediation. Using security tooling
> against systems you do not own or lack explicit written authorization to test
> can violate computer-misuse, privacy, contract, and other laws. Consult
> qualified counsel about your specific jurisdiction and situation.

---

## 1. Authorized use

Aegix includes dual-use capabilities. While its purpose is hardening software
supply chains, cloud environments, and digital infrastructure, several
capabilities (such as network port scanning, dynamic web auditing, and cloud
configuration probing) use techniques also used during adversary
reconnaissance.

By downloading, installing, or using Aegix, you must follow this policy:

1. **Explicit authorization required.** Before scanning or actively auditing IP
   addresses, domains, cloud accounts, source code repositories, or network
   assets, you must own them or possess verifiable authorization from the party
   legally entitled to grant it. A bug-bounty policy or program only authorizes
   activity within its stated scope and terms.
2. **No malicious use.** Do not use Aegix for unauthorized access, data
   exfiltration, service disruption, extortion, espionage, harassment,
   denial-of-service attacks, or any activity that violates applicable law.
3. **Respect scope controls.** Aegix's network and dynamic assessment modules
   require a signed `.security-scope.yaml` Proof-of-Authorization file. That
   control is a safety feature: it checks local configuration and does not
   determine whether you have legal permission for a target. Do not bypass or
   disable it, and do not treat it as authorization from a target owner.
4. **Follow applicable law and third-party terms.** You are responsible for
   complying with computer-misuse, privacy, export-control, sanctions, and other
   laws, as well as contracts, terms of service, and rules of engagement that
   apply to your activity.

**Aegix does not grant permission to access any system and does not create a
safe harbor, legal immunity, or defense under any law.** Only valid
authorization from the relevant target owner and applicable law can do that.

---

## 2. Legal context by jurisdiction (general information only)

The summaries below are necessarily incomplete and are not legal advice. They
do not create or expand any right or protection.

### United States

The Computer Fraud and Abuse Act (CFAA), 18 U.S.C. § 1030, prohibits certain
unauthorized access and related conduct. On May 19, 2022, the U.S. Department
of Justice issued a policy for federal prosecutors on charging decisions
involving good-faith security research. That policy is internal prosecutorial
guidance; it is not a statute, is not a defense in private or criminal
litigation, and does not bind other agencies, states, or private parties.
Authorization from the system owner and compliance with applicable law remain
essential.

### United Kingdom

The Computer Misuse Act 1990 creates offences for unauthorized access and
related acts (including sections 1, 2, and 3). A bug-bounty policy or
authorization agreement may define permitted activity, but it does not
automatically protect activity outside its scope or override other applicable
law. Obtain clear authorization before testing.

### European Union

The NIS 2 Directive (EU 2022/2555) and the Cyber Resilience Act (EU 2024/2847)
introduce vulnerability-handling and coordinated vulnerability disclosure
requirements for certain entities. These instruments do not create a blanket
safe harbor or legal immunity for security researchers, and rules differ among
EU member states. Notifying a national CSIRT or a vendor does not by itself
authorize access to a system.

### India

The Information Technology Act, 2000 (amended in 2008) includes provisions such
as sections 43, 66, and 66B addressing unauthorized access, damage, and related
offences. Testing should be based on documented contractual authorization and
should follow applicable CERT-In guidance and other relevant law. A disclosure
policy is not a substitute for authorization.

---

## 3. Third-party software and license boundaries

Aegix is distributed under the Apache License, Version 2.0 (see [LICENSE](LICENSE)).

- The core orchestrator, CLI, MCP server, and scanning engines are original
  Rust code in this repository, contributed under the Apache-2.0 license with
  Developer Certificate of Origin sign-offs.
- Third-party Rust crate licenses and notices are listed in
  [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md). The repository's
  `deny.toml` policy and `cargo-deny` CI check restrict dependencies to
  permissive licenses and block unknown registries and git sources.
- As of this release, the workspace dependency policy does not link GPL,
  AGPL, or SSPL crates into the core binary.
- Optional external tools that Aegix can invoke (for example Nmap, Nuclei,
  Masscan, Trivy, or Schemathesis) are separate third-party programs. They are
  not bundled in Aegix release archives or the container image. If you install
  and use them, their own licenses and terms apply, and they are run as separate
  processes rather than compiled into Aegix.

---

## 4. Warranty and liability

Aegix is provided on an "AS IS" basis without warranties or conditions of any
kind. The warranty disclaimer and limitation of liability in sections 7 and 8
of the [Apache License, Version 2.0](LICENSE) govern your use of Aegix. This
policy does not modify, expand, or replace those license terms; if there is any
conflict, the license controls.
