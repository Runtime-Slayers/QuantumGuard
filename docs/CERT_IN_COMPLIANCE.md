# CERT-In PQC Advisory Mapping — QuantumGuard (`v0.2.2`)

This document provides a factual engineering mapping of **Runtime-Slayers/QuantumGuard** (`quantumguard-cnsa2 v0.2.2`) against:

- **India CERT-In Critical PQC Advisory:** `CIAD-2026-0063` (Dec 2026)
- **NSA CNSA 2.0** (incl. Advisory `PP-26-4956`)
- **NIST FIPS 203 (`ML-KEM-1024`) & FIPS 204 (`ML-DSA-87`)**

> **Non-Certification Notice:** QuantumGuard is an open-source software toolkit and verification suite. It is **not** a formally FIPS 140-3 validated module or an accredited government certification. Deploying organizations remain responsible for operational governance, accredited evaluation, and infrastructure security.

---

## 1. Technical Controls Enforced in Code (`v0.2.2`)

| Advisory / Standard Requirement | QuantumGuard Implementation | Verification Artifact |
|---|---|---|
| **Quantum-Safe Key Establishment** (`FIPS 203`, `CNSA 2.0`, `RFC 10024`) | Real `SecP384r1MLKEM1024` hybrid key share (`0x11ED`, `1,665 B`: `97 B` P-384 + `1,568 B` `ML-KEM-1024`) mixed with optional `ETSI GS QKD 014` via transcript-bound `HKDF-SHA384` | `quantumguard/crypto_core.py`, `tests/test_wycheproof_and_kat.py` |
| **Quantum-Safe Authentication** (`FIPS 204`, `CNSA 2.0`) | Real `ML-DSA-87` (`pk=2,592 B`, `sig=4,627 B`) over canonical `CH`/`SH` transcripts; optional peer pinning via `SecurityPolicy.trusted_peer_fingerprints` | `quantumguard/guard.py`, `tests/test_crypto_core.py` |
| **CNSA 2.0 Symmetric AEAD** | `AES-256-GCM` with directional AAD separation and strict monotonic `(epoch, seq)` 96-bit nonces + HKDF-SHA384 ratcheting | `quantumguard/crypto_core.py`, `tests/test_wycheproof_and_kat.py` (`316` Wycheproof vectors) |
| **QKD Integration Interface** (`ETSI GS QKD 014 v1.1.1`) | `Etsi014Client` (verified HTTPS using HTTPX's default trust store, or a caller-provided CA file/directory) + `SimulatedLEOBB84Provider` (UUIDv7 TTL + eviction floor) | `quantumguard/crypto_core.py`, `quantumguard/kme_mock.py` |
| **Automated Cryptographic Discovery / CBOM** (`CIAD-2026-0063`, `EO 14412`) | Recursive Python AST + multi-language regex scanner emitting **CycloneDX v1.6** JSON; flags `RSA`, `ECDSA/P-256`, `X25519`, `MD5/SHA-1`, `TLS <= 1.2`, and sub-CNSA `ML-KEM-512`/`768` & `ML-DSA-44`/`65` (`exit 1` on violation) | `quantumguard/cbom_scanner.py`, `.github/workflows/quantumguard-cbom.yml` |
| **Active Downgrade & Replay Defense** (`PP-26-4956`) | Rejects legacy suites/groups, truncated key shares, swapped/replayed `qkd_key_id`, stale timestamps, and pre-auth frames `> 64 KiB`; enforces `CLIENT_FINISH` + `SERVER_COMMIT_ACK` barrier before `AppData` | `quantumguard/guard.py`, `quantumguard/tunnel.py`, `1,000/1,000` + `460/460` live probes blocked |
| **Formal & Side-Channel Assurance** (`TEC 91011:2026` / `dudect`) | Tamarin Prover symbolic handshake model (`4/4` lemmas proved in CI, incl. secrecy under classical P-384 compromise) + Welch's `\|t\| < 4.5` timing suite (`N=10,000`/class) | `formal/quantumguard_handshake.spthy`, `quantumguard/sidechannel.py`, `benchmarks/EXTENDED_ASSURANCE_REPORT.md` |
| **Software Supply-Chain Integrity** | SHA-pinned GitHub Actions, digest-pinned Docker base images, Dependabot, CodeQL SAST, Bandit, Ruff, Semgrep, `>= 90%` stmt / `>= 80%` branch CI coverage gates, Cosign keyless Sigstore release bundles, and Sigstore build provenance attestations | `.github/workflows/{ci,codeql,scorecard,release-signed}.yml`, `GOVERNANCE.md` |

---

## 2. Responsibilities Left to the Deploying Organization

QuantumGuard supplies protocol code, CI policy gates, and verification harnesses; it does **not** supply:

1. **HSM / Key Custody & Zeroization Beyond CPython:** Hardware Security Module (HSM) protection for long-term `ML-DSA-87` signing keys, KMS secrets, and OS-level memory locking (CPython immutable `bytes` persist in process memory until GC).
2. **PKI & CA Issuance / Trust Stores:** Operating a PQC-capable Certificate Authority and certificate rotation/revocation (OCSP/CRL); populate `SecurityPolicy.trusted_peer_fingerprints` to pin tunnel peer identities. Separately, configure KME server trust and, when required, an `Etsi014Client` client certificate for KME mutual TLS; KME client certificates do not authenticate tunnel peers.
3. **Production QKD Hardware & Link Assurance:** Physical optical/quantum hardware calibration, dark-count monitoring, trusted-node physical security, and enforcing operational QBER policy thresholds on external REST KME telemetry (`Etsi014Client.get_key` reports `qber` to callers).
4. **Organizational Migration Governance:** Enterprise asset inventory outside scanned source repositories, vendor procurement compliance, incident response, and accredited third-party security audits.
5. **Non-Lattice Signature Fallback (`SLH-DSA` / FIPS 205):** Not currently exposed in the `cryptography 50.0.0` Python wheel; tracked in [ROADMAP.md](ROADMAP.md).

---

## 3. Quick Compliance Verification Commands

```bash
python -m quantumguard audit . --output cbom.json
python -m quantumguard attack-test --spawn-local --count 1000
python -m quantumguard sidechannel-check --samples 2500 --strict
python -m pytest -q --cov=quantumguard --cov-branch
```
