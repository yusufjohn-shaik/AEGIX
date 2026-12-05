# Governance

Aegix is an Apache-2.0 open-source project. This document describes how
decisions are made for the v1.x line and how the project plans to grow beyond a
single maintainer.

## Current model

Aegix is currently a **maintainer-led** project. Shaik Yusuf John is the
maintainer and has final responsibility for releases, security response, and the
roadmap. The project is deliberately small while the trust and proof gates for
v1.0.0 are completed.

## Decisions

- **Routine changes** (bug fixes, tests, fixtures, documentation) are decided in
  pull requests. A pull request needs a maintainer review and passing CI.
- **Detection rules and security fixes** need a paired known-bad / known-good
  fixture and a regression test before merge.
- **Breaking changes and roadmap changes** are discussed in a public issue or
  discussion before implementation.
- **Security reports** are handled privately under [SECURITY.md](SECURITY.md).
  A fix is not disclosed until a patched release is available.

Consensus is preferred. When consensus is not reached, the maintainer decides
and records the reasoning in the issue or pull request.

## Becoming a maintainer

Contributors who repeatedly land high-quality changes, review others' work, and
follow the security and disclosure rules can be invited as maintainers. The
maintainer will document the scope of each new maintainer's access. There is no
minimum contribution count and no paid path to maintainership.

## Releases

- Patch releases for security and correctness as needed.
- A minor release when new detection or workflow capability lands.
- Major releases only for breaking CLI, SARIF, baseline, or configuration
  changes.
- Every release includes a changelog, checksums, and a signed manifest.

## Commercial boundary

The open-source CLI and local scanning engines remain Apache-2.0. A future paid
control plane may cover team governance, SSO/RBAC, centralized policy, audit
history, compliance reporting, air-gapped operations, and support. No open-source
detection capability will be removed to create a paid tier.

## Code of conduct

Participation is governed by [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).
