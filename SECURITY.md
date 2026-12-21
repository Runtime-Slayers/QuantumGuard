# Security Policy

## Supported Versions

| Version | Supported | Security Updates |
|---|---|---|
| `0.2.x` (`quantumguard-cnsa2`) | :white_check_mark: Yes | Active patches & advisory responses |
| `< 0.2.0` | :x: No | Please upgrade via `pip install --upgrade quantumguard-cnsa2` |

## Coordinated Vulnerability Disclosure (ISO/IEC 29147:2018)

If you discover a security vulnerability in **Runtime-Slayers/QuantumGuard**, please report it privately before public disclosure:

1. **Preferred Channel (GitHub Private Vulnerability Reporting):**  
   Submit an encrypted advisory directly at:  
   `https://github.com/Runtime-Slayers/QuantumGuard/security/advisories/new`
2. **Include in Your Report:**
   - Affected component/file and version (`quantumguard-cnsa2` release or commit SHA)
   - Reproduction steps, proof-of-concept script, or failing wire frame / CBOM fixture
   - Assessed impact (e.g., downgrade bypass, key-ID replay, timing leak, DoS/OOM, CBOM evasion)
3. **Response SLA:**
   - **Acknowledgement:** within **48 hours**
   - **Triage & Severity Assessment:** within **7 days**
   - **Coordinated Disclosure Target:** **90 days** (or earlier upon patched release)

## Public Red-Team & Downgrade Challenge Rules

Good-faith security testing and automated PQC scanning are explicitly welcomed within these boundaries:

### In-Scope
- Core library: `quantumguard/` (`crypto_core.py`, `guard.py`, `tunnel.py`, `cbom_scanner.py`, `sidechannel.py`, `kme_mock.py`, `dashboard.py`)
- Public demo endpoint: `demo_server/` (`/health`, `/pqc-status`, `/challenge-verify`)
- Formal specification: `formal/quantumguard_handshake.spthy`
- Target classes: `ML-KEM-1024` / `ML-DSA-87` / `ETSI GS QKD 014` downgrade bypasses, `qkd_key_id` replay/substitution, Dependent-Key attacks, asymmetric-abort bypasses, timing side-channels (`TEC 91011:2026` `|t| >= 4.5`), parser OOM/crash bugs, and CBOM evasion.

### Out-of-Scope
- Volumetric DoS/DDoS against hosted demo instances or rate-limit exhaustion
- Third-party infrastructure (GitHub, PyPI, Render, Fly.io)
- Social engineering, phishing, or attacks against maintainer accounts

## Third-Party Scanners & Supply-Chain Grading

The repository is configured for independent verification by:
- **OpenSSF Scorecard** (`.github/workflows/scorecard.yml`, pinned actions, least-privilege permissions, SARIF upload)
- **External PQC Checkers** (DigiCert PQC Checker, ThreatPrevent, Encryption Consulting PQC Checker) against deployed `demo_server/` HTTPS instances
- **Open Bug Bounty** compatible non-intrusive disclosure

## Safe Harbor

We will not pursue legal action against researchers who conduct good-faith security testing in compliance with this policy, avoid accessing or disrupting other users' data, and report findings privately for remediation.
