# Project Governance — Runtime-Slayers/QuantumGuard

This document defines decision-making, maintainer continuity, review standards, and security accountability for **QuantumGuard** (`quantumguard-cnsa2`), aligned with **OpenSSF Best Practices (Silver & Gold)**.

## Maintainers & Roles (Bus Factor & Access Continuity)

| Role | Responsibilities | Continuity Policy |
|---|---|---|
| **Lead Maintainer(s)** (`@BRR1154`, `@sepas1609`, `@<friend-2-handle>`) | Release signing, PyPI Trusted Publishing (OIDC), branch protection, security advisory triage | Minimum **2 maintainers** designated with repository admin, PyPI publisher, and OpenSSF Best Practices access so operations continue seamlessly if any maintainer is unavailable |
| **Security & Crypto Reviewers** | Audit changes to `quantumguard/crypto_core.py`, `guard.py`, `tunnel.py`, `formal/*.spthy`, and `demo_server/` | Required sign-off on cryptographic/wire-protocol changes |
| **Community Contributors** | Bug reports, tests, docs, CBOM rules, and PRs labeled `good first issue` | Open to all contributors agreeing to [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) and DCO 1.1 |

> **Continuity Note:** GitHub organization ownership (`Runtime-Slayers`) supports adding a secondary co-maintainer with independent MFA-protected GitHub and PyPI access prior to `v1.0.0`.

## Pull Request & Two-Person Review Policy

- **`main` is branch-protected.** Direct pushes to `main` are disabled.
- **Mandatory 2-Person Review:** Before merging any substantive PR to `main`, at least **2 people** (author + 1 independent reviewer, or 2 reviewers for security-critical modules) must review the diff and confirm no unapproved bypasses or downgrade regressions.
- **Required Automated Checks:** Every PR must pass CI (`verify-quantumguard`, `CodeQL`, `cbom-compliance-gate`, `formal-verification-tamarin`, `fuzz-hypothesis`), coverage gating (`>= 90%` statement coverage), and zero `ruff`/`bandit`/`semgrep` findings.

## Developer Certificate of Origin (DCO 1.1)

All commits contributed to this repository must include a valid **DCO 1.1** sign-off confirming the author has the right to submit the contribution under the MIT License:

```bash
git commit -s -m "feat: concise summary"
```

This appends:

```text
Signed-off-by: Your Name <your.email@example.com>
```

## Automated Testing Policy

- **Every new feature** MUST ship with automated unit or integration tests in `tests/`.
- **Every bug fix** MUST ship with a regression test that fails before the fix and passes after.
- Changes that drop statement coverage below `90%` or weaken branch/negative-path validation are rejected in review.

## Vulnerability Handling & Reporter Credit

- Vulnerabilities are handled privately under ISO/IEC 29147:2018 via GitHub Private Vulnerability Reporting — see [SECURITY.md](SECURITY.md) for SLA (`48h` ack, `7d` triage, `90d` coordinated disclosure).
- With the reporter's consent, fixed advisories credit the discovering researcher in release notes and GitHub Security Advisories.

## Changes to Governance

Updates to this document require a pull request, public discussion period of at least 7 days (except urgent security contacts), and maintainer consensus.
