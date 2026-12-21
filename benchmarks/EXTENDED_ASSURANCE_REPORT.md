# QuantumGuard Extended Adversarial Assurance Report (Dec 2026)

- **Repository:** `Runtime-Slayers/QuantumGuard` (`quantumguard-cnsa2 v0.2.0`)
- **Branch:** `feat/extended-assurance-suite-v021` (branched from `main @ f615149`)
- **Timestamp (UTC):** `2026-12-21T04:26:16.796274+00:00`
- **Host / Runtime:** `Windows 11 (AMD64)`, `Python 3.13.3`, `cryptography 50.0.0` (`OpenSSL 4.0.1 9 Jun 2026`), stdlib `ssl` (`OpenSSL 3.0.16 11 Feb 2025`)
- **Raw Data Artifact:** [`benchmarks/extended_assurance_report_2026_12.json`](extended_assurance_report_2026_12.json)
- **NVIDIA NIM Swarm Note:** `NVIDIA_API_KEY` was unset in shell env. The `nvidia-nim` MCP fallback chain (`nemotron_550b`) returned `HTTP 410` (EOL `deepseek-ai/deepseek-v4.1-flash`), so it was auto-skipped per directive. No `.quantumguard_swarm_state/nim_api_audit.jsonl` entries were fabricated.

---

## Defects Discovered & Fixed on This Branch

| Defect | Location | Initial Result | Root Cause | Fix & Post-Fix Result |
|---|---|---|---|---|
| **D1. `ML-KEM-512` unflagged by CBOM** | `quantumguard/cbom_scanner.py` | `mlkem512_flagged = false` (`8` violations) | Python AST & non-Python regex lacked `ML-KEM-512` / `ml_kem_512` / `kyber512` rules | Added `QG-CNSA-001` AST check + `QG-EXT-SUBPQC` regex -> **`mlkem512_flagged = true` (`9` violations)** |
| **D2. Stale CBOM tool version** | `quantumguard/cbom_scanner.py` | `"version": "0.1.0"` | Hardcoded string in `generate_cyclonedx_cbom` | Dynamic `importlib.metadata.version("quantumguard-cnsa2")` with `"0.2.0"` fallback (avoids circular import) -> **`"0.2.0"`** |
| **D3. PQC-only fallback failed during KME absence** | `quantumguard/tunnel.py` | `pqc_only_tunnel_fallback_ok = false` (`ERR_NO_COMMIT_ACK`) | `TunnelClient.connect()` and `TunnelServer._handle_client()` unconditionally called `key_provider` even when `suite_id == CNSA2_SUITE_PQC_ONLY` | Guarded `key_provider` calls on `suite_id == CNSA2_SUITE_HYBRID_QKD` -> **`pqc_only_tunnel_fallback_ok = true` (`OK`)** |

---

## Suite A — Side-Channel Timing Torture (`N = 10,000`/class, `TEC 91011:2026` / `dudect`)

Gate: `|t| < 4.5` (5%–95% pooled quantile crop, `warmup = 1,000`, `gc.disable()`, `time.perf_counter_ns()`).

| Operation | `N`/class | Welch `|t|` (cropped) | Raw `|t|` | `p`-value | Mean C0 / C1 (µs) | p99 C0 / C1 (µs) | Verdict |
|---|---:|---:|---:|---:|---:|---:|:---:|
| `mlkem1024_decaps_valid_vs_1bit_flip` | 10,000 | `0.4427` | `1.1747` | `0.658` | `102.249 / 102.411` | `129.5 / 129.5` | **PASS** |
| `secp384r1_mlkem1024_hybrid_complete` | 10,000 | `0.3962` | `0.7251` | `0.69197` | `1530.32 / 1528.505` | `2426.156 / 2423.792` | **PASS** |
| `mldsa87_sign_fixed_4kb` | 10,000 | `0.1353` | `0.1257` | `0.89238` | `1661.538 / 1659.814` | `4083.404 / 4046.936` | **PASS** |
| `mldsa87_sign_varlen_64b_16kb` | 10,000 | `1.2215` | `0.2351` | `0.2219` | `1660.491 / 1644.956` | `4108.305 / 4061.828` | **PASS** |
| `aes256gcm_verify_valid_vs_tag_byte0` | 10,000 | **`43.0057`** | `45.3063` | `0.0` | `2.863 / 3.493` | `4.0 / 5.0` | **FAIL** *(API boundary)* |
| `aes256gcm_verify_tag_byte0_vs_last` | 10,000 | `0.2561` | `0.5958` | `0.79789` | `3.637 / 3.641` | `4.6 / 4.6` | **PASS** |

- **Diagnosis on `aes256gcm_verify_valid_vs_tag_byte0` (`|t| = 43.0057`):** Expected **Python/cryptography API-boundary artifact** (`+0.630 µs` on invalid tags because `AESGCM.decrypt()` allocates and raises `InvalidTag`, whereas valid calls return `bytes`). When both classes fail uniformly (`byte-0` vs `last-byte` tag flip), post-fix `|t| = 0.2561` (`3.637 µs vs 3.641 µs`). Note: during the initial pre-fix run immediately following the 20,000-sign ML-DSA-87 burst, `byte-0 vs last-byte` hit `|t| = 5.0581` (`7 ns` delta, `raw = 1.1092`) due to Windows CPU thermal/turbo jitter; a 3-trial reversed-order isolated check yielded `|t| = 1.6786 / 0.0977 / 3.2425 / 1.7583 / 2.3298 / 0.5726` (all `< 4.5`).

---

## Suite B — Active MITM, Downgrade, Replay, Splicing & Asymmetric-Abort Matrix

| Attack Class | Trials | Rejected | Bypassed | Rejection % | Verdict |
|---|---:|---:|---:|---:|:---:|
| `downgrade_rsa2048` | 50 | 50 | 0 | 100.0% | **PASS** |
| `downgrade_x25519_only` | 50 | 50 | 0 | 100.0% | **PASS** |
| `downgrade_mlkem512` | 50 | 50 | 0 | 100.0% | **PASS** |
| `boundary_len_0_1664_1665_1666_65536` | 50 | 50 | 0 | 100.0% | **PASS** |
| `replayed_handshake_nonces` | 50 | 50 | 0 | 100.0% | **PASS** |
| `bitflipped_mlkem1024_ct_implicit_reject` | 50 | 50 | 0 | 100.0% | **PASS** |
| `dup_seq_out_of_order_wrong_epoch` | 50 | 50 | 0 | 100.0% | **PASS** |
| `cross_session_transcript_splicing` | 50 | 50 | 0 | 100.0% | **PASS** |
| `concurrent_slowloris_asymmetric_abort_60` | 60 | 60 | 0 | 100.0% | **PASS** |

- **Post-flood health:** `flood_duration_ms = 300.47 ms`, `tasks_before = 2`, `tasks_after = 2`, `post_flood_healthcheck_ok = true`.
- **Minor log-noise finding:** On 1-bit flipped peer `ML-KEM-1024` encapsulation keys inside `boundary_len_*`, OpenSSL 4 raises `ValueError` in `responder_encapsulate_hybrid()` (caught safely as redacted `ERR_INTERNAL`, 100% rejected, zero leak, but emits a server warning traceback). Mapping `ValueError` to `CryptoEngineError` is a minor cleanup candidate.

---

## Suite C — Dec-2026 CIRG/CNSA-2.0 CBOM & Crypto-Agility Audit

- **CycloneDX spec version:** `1.6` | **Tool version field:** `0.2.0`
- **Vulnerable multi-primitive fixture:** `9` violations flagged (`EC-ec.SECP256R1()`, `ML-DSA-44/65`, `ML-KEM-512`, `ML-KEM-768`, `RSA-2048`, `SHA-1`, `X25519`, `ssl.PROTOCOL_TLSv1_2`). **`mlkem512_flagged = true`**.
- **Compliant hybrid multi-family fixture:** **`PASS`** (`AES-256-GCM`, `ECDH-P384`, `ML-DSA-87`, `ML-KEM-1024`, `SHA-384/512`).
- **Self-audit (`quantumguard/`, `10` files):** **`PASS`** (`0` violations).
- **Hot-swap crypto-agility (`50` alternating `Hybrid+QKD` ↔ `PQC-only` handshakes):** `mean = 14.378 ms`, `p99 = 18.93 ms`. **`pqc_only_tunnel_fallback_ok = true`**.
- **Non-lattice `SLH-DSA` (FIPS 205) probe:** **Unavailable in local Python wheel** (`cryptography.hazmat.primitives.asymmetric.slhdsa`, `pqcrypto`, `oqs`, `pyspx`, `sphincs` all `false`). Capability detection & structured fallback policy documented honestly; no mocked binary.

---

## Suite D — Fire-Control Transport Benchmark (`N = 500`, `warmup = 50`) & SatQKD QBER Sweep

| Metric | Mean (ms) | p95 (ms) | p99 (ms) | Max (ms) | One-Way Est. p99 (ms) | Rate / Throughput | `≤ 1.0 ms` p99 |
|---|---:|---:|---:|---:|---:|---:|:---:|
| **Hybrid Handshake** (`18,154.0 B`) | `15.6887` | `23.562` | `32.1651` | `43.6972` | — | — | N/A (setup) |
| **Echo `256 B`** | `0.3586` | `0.6322` | **`0.6999`** | `0.7384` | `0.3499` | `2,780.5 pkt/s` (`1.36 MB/s`) | **PASS** |
| **Echo `1 KB`** | `0.2900` | `0.4988` | **`0.5855`** | `0.6460` | `0.2928` | `3,437.9 pkt/s` (`6.71 MB/s`) | **PASS** |
| **Echo `4 KB`** | `0.2866` | `0.4374` | **`0.5631`** | `0.8311` | `0.2816` | `3,479.4 pkt/s` (`27.18 MB/s`) | **PASS** |

- **16 MB Bulk Echo (128 KB chunks):** `60.5 MB/s` *(down from earlier standalone `v0.2.0` `bench` runs — likely Windows loopback scheduling/overhead during continuous back-to-back suite load; worth profiling separately before high-rate streaming claims)*.
- **SatQKD `1%–11%` QBER Sweep (`[[144,12,12]]` BB-qLDPC, `200` shots/point, `code_capacity_memory_hold_erasure`):**
  - Reconciliation (`f_EC = 1.16`) drives asymptotic secret-key fraction to `0.0` at **`QBER = 10%`** (before the `11%` Shor-Preskill ceiling).
  - At `QBER/p = 11%`: blind block LER = **`0.815`** (`463.469 ms`) vs. 90% heralded erasure LER = **`0.000`** (`61.822 ms`, `7.5×` faster).
- **KME Outage Detection:** `kme_outage_fail_clean = true` in `764.17 ms` (`timeout_sec = 0.2` HTTP connect refusal on Windows loopback).
- **Real Model Note (`low_elev_5deg_telemetry`):** At `5°` elevation (`51.35 dB` loss), `compute_leo_decoy_bb84_telemetry` yields `QBER = 0.06433`, `SKR = 128.08 bps` (simplified background model under-estimates low-elevation dark-count/stray-light dominance).

---

## Suite E — Formal & KAT Regression Status

- **Bundled Vector Manifest (`tests/vectors/SHA256SUMS.txt`):** **`7/7` verified, `0` mismatches** (`316` AES-GCM, `1,047` P-384 ECDH, `83` HKDF-SHA384, `55` ML-KEM-1024 EncapDecap, `25` ML-KEM-1024 KeyGen, `25` ML-DSA-87 KeyGen, `60` ML-DSA-87 SigVer).
- **Tamarin Prover:** `tamarin-prover not installed locally (verified via GitHub Actions CI)`; all `4` lemmas present in `formal/quantumguard_handshake.spthy` (`executable`, `session_key_secrecy`, `mutual_authentication`, `commit_barrier_consistency`).

---

## Honest Open Weaknesses / Follow-Up Items

1. **No `SLH-DSA` (FIPS 205) Python backend** in `cryptography 50.0.0` wheel; multi-family non-lattice signature fallback waits for upstream `cryptography`/OpenSSL exposure or `liboqs`.
2. **Bulk loopback throughput (`60.5 MB/s`)** measured in Suite D is well below `v0.2.0` standalone `bench` headline; needs isolated profiling (`quantumguard bench`) if large streaming telemetry is planned.
3. **Python `InvalidTag` exception timing (`|t| = 43.0057`)** is structural at the `cryptography` API layer (cannot be eliminated inside pure Python without returning constant-time status flags from C).
4. **Immutable Python `bytes` lifetime** for session keys (`tx_key`, `rx_key`, `mac_key`) remains subject to CPython GC (only temporary `ikm_buf` is zeroized via `zeroize_bytes`).
5. **Minor traceback log noise** in `TunnelServer` when peer supplies a corrupted 1,568 B `ML-KEM-1024` EK (`ValueError` not yet wrapped into `CryptoEngineError`).
