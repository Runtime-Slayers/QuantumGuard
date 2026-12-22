# QuantumGuard Security Assurance Case

This assurance case maps explicit **top-level security claims** to reproducible, non-AI **verification evidence** inside **Runtime-Slayers/QuantumGuard**.

## Top-Level Claim

> **QuantumGuard (`quantumguard-cnsa2 v0.2.1`) enforces post-quantum CNSA 2.0 hybrid confidentiality and authentication (`SecP384r1MLKEM1024` + `ML-DSA-87` + optional `ETSI GS QKD 014`) with fail-closed downgrade/replay resistance, bounded DoS exposure, and reproducible supply-chain integrity. While `ML-DSA-87` handshake signatures are always verified cryptographically over the canonical transcript, strict peer identity pinning requires populating `SecurityPolicy.trusted_peer_fingerprints`.**

## Claim-to-Evidence Traceability Matrix

| Claim ID | Security Claim | Verification Evidence | Result |
|---|---|---|---|
| **SAC-01** | **Symbolic Post-Quantum Secrecy & Auth:** Session keys remain secret even if classical `ECDH P-384` leaks; mutual injective agreement holds; no `AppData` precedes `SERVER_COMMIT_ACK`. | `formal/quantumguard_handshake.spthy` proved via **Tamarin Prover 1.12.0** + Maude 3.5.1 in Ubuntu 24.04 CI ([Run 47609459438](https://github.com/Runtime-Slayers/QuantumGuard/actions/runs/47609459438)) | **4/4 lemmas verified** (`22.02s`) |
| **SAC-02** | **Standards Conformance (KATs):** Exact FIPS 203/204 byte sizes, implicit rejection, and edge-case rejection for `AES-GCM`, `ECDH P-384`, and `HKDF-SHA384`. | `tests/test_wycheproof_and_kat.py` + `tests/vectors/SHA256SUMS.txt` (`316` AES-GCM, `1,047` P-384, `83` HKDF-SHA384, `55+25` ML-KEM-1024, `25+60` ML-DSA-87) | **7/7 manifests, 0 mismatches** |
| **SAC-03** | **Timing Side-Channel Resistance (`TEC 91011:2026`):** Secret-dependent decapsulation, signing, MAC verification, and key-ID comparison stay within `\|t\| < 4.5`. | `quantumguard/sidechannel.py` (`N=2,500`) & `benchmarks/extended_assurance_report_2026_12.json` (`N=10,000`/class) | **5/6 PASS** (`ML-KEM` `0.4427`, hybrid `0.3962`, `ML-DSA` `0.1353`/`1.2215`, GCM byte0-vs-last `0.2561`) *(valid vs invalid Python `InvalidTag` alloc `43.0057` documented)* |
| **SAC-04** | **Active Downgrade, Replay, Splicing & Abort Defense:** Zero bypasses under hostile TCP inputs and concurrent asymmetric aborts. | `quantumguard attack-test --count 1000` + `Suite B` in `benchmarks/EXTENDED_ASSURANCE_REPORT.md` | **1,000/1,000** + **460/460** rejected (`0` bypasses; `60`-conn slowloris recovered cleanly) |
| **SAC-05** | **Wire-Parser & API Memory Safety:** Arbitrary/truncated/`0xFFFFFFFF` frames and malformed ASGI payloads never crash, hang, or allocate unbounded RAM. | `tests/test_security_fuzz.py` (`Hypothesis` + `Schemathesis` across 8 FastAPI routes) + `fuzz-hypothesis` CI job | **100% PASS** (`0` HTTP 500s, `0` OOMs) |
| **SAC-06** | **Static Security, CBOM & SCA Hygiene:** Zero high/critical defects across static analysis, semantic security rules, dependency CVEs, and CNSA 2.0 policy gating. | `CodeQL` (`.github/workflows/codeql.yml`), `Bandit`, `Ruff`, `Semgrep`, `pip-audit`, and `quantumguard audit .` (CycloneDX v1.6) | **0** Bandit / **0** Ruff / **0** Semgrep / **0** closure CVEs / **0** CBOM violations |
| **SAC-07** | **Supply-Chain Integrity:** Immutable SHA-pinned Actions, digest-pinned Docker images, automated Dependabot, DCO 1.1, SPDX headers, and Sigstore-attested releases. | `.github/dependabot.yml`, `.github/workflows/scorecard.yml`, `.github/workflows/release-signed.yml`, `GOVERNANCE.md` | **OpenSSF Scorecard live (`4.8/10` pre-boost)** |

## Known Limitations & Residual Risks

1. **Immutable CPython `bytes`:** `zeroize_bytes()` wipes mutable `bytearray`/`memoryview` scratch buffers (`ikm_buf`), whereas immutable `bytes` returned by C/OpenSSL bindings persist until GC.
2. **Python `InvalidTag` Exception Timing:** `AESGCM.decrypt()` raises `InvalidTag` on failure vs returning `bytes` on success (`+0.630 µs`, `|t| = 43.0057`); underlying OpenSSL GHASH comparison shows no byte-position leak (`|t| = 0.2561`).
3. **`SLH-DSA` (FIPS 205):** Not yet exposed in the `cryptography 50.0.0` Python wheel; multi-family non-lattice signature fallback waits for upstream exposure (tracked in [ROADMAP.md](ROADMAP.md)).
