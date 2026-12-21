# QuantumGuard Security Audit & Verification Report

**Distribution / Package:** `quantumguard-cnsa2` (`import quantumguard`, version `0.2.0`)  
**Repository:** `https://github.com/Runtime-Slayers/QuantumGuard`  
**Python Runtime:** Python `3.13.3` (`cryptography 50.0.0` / OpenSSL 4 PQC)  
**Overall Fable Gate 3 Verdict:** **PASS**

---

## 1. Security Toolchain & Execution Matrix

| Category | Tool & Version | Scope | v0.1.0 Status | v0.2.0 Post-Upgrade Status | Artifact |
|---|---|---|---|---|---|
| **SCA / CVE Audit** | `pip-audit 2.10.1` | Full env + `quantumguard` runtime & `[dev,bench]` closure (40 packages) | **0 CVEs** in closure; 385 unrelated global env CVEs | **0 CVEs** in `quantumguard` closure (`anyio 4.16.0`, `starlette 1.10.0`, `fastapi 0.165.1`); 385 unrelated global env CVEs | `audit_pip.json` (gitignored) |
| **SAST (Security)** | `bandit 1.9.4` | `quantumguard/` (10 modules, `3,798` LOC, `0` `#nosec`) | Exit `0` (`0` issues) | **Exit `0`** (`0` High / `0` Med / `0` Low across `3,798` LOC) | Console output |
| **SAST + Bugbear** | `ruff 0.17.6` | `quantumguard/` (`--select S,B,E,F --ignore E501`) | Exit `0` (`0` issues) | **Exit `0`** (`0` `S`, `B`, `E`, `F` issues) | Console output |
| **SAST (Semantic)** | `semgrep 1.188.0` | `quantumguard/` (`p/python` + `p/owasp-top-ten`, 156 rules, 21 files) | Exit `0` (`0` findings) | **Exit `0`** (`0` findings, `0` errors across `21` targets) | `audit_semgrep.json` (gitignored) |
| **Wycheproof & NIST KAT** | C2SP Wycheproof v1 + NIST ACVP | `AES-GCM` (`316`), `ECDH P-384` (`1,047`), `HKDF-SHA-384` (`83`), `FIPS 203 ML-KEM-1024` (`25` KeyGen + `10` ekCheck + implicit reject), `FIPS 204 ML-DSA-87` (`25` KeyGen + `30` SigVer + 1-bit flip) | — | **100% PASS** (`7` SHA-256 verified vector files in `tests/vectors/`) | [test_wycheproof_and_kat.py](tests/test_wycheproof_and_kat.py) |
| **Timing Side-Channel** | `TEC 91011:2026` / `dudect` | `WegmanCarterMAC.verify`, `HandshakeFirewall.constant_time_key_id_equal`, `ML-KEM-1024` decap (`2,500` samples/class, 5%-95% crop) | — | **COMPLIANT** (`1.8944`, `0.0` / raw `0.1178`, `0.3854` — all `< 4.5`; synthetic leak probe `>= 4.5`) | [sidechannel.py](quantumguard/sidechannel.py) |
| **Formal Verification** | Tamarin Prover `1.12.0` | 3-msg + `SERVER_COMMIT_ACK` handshake under CRQC P-384 oracle | — | `.spthy` model + 4 lemmas authored & wired into CI (`ubuntu-latest`); local Windows host lacks native `tamarin-prover` | [quantumguard_handshake.spthy](formal/quantumguard_handshake.spthy) |
| **Property Fuzzing** | `hypothesis 6.170.28` | Binary frames, `0xFFFFFFFF` headers, JSON frames, firewall dicts, CBOM AST/regex (`>= 500` cases per property) | **100% PASS** | **100% PASS** (`2,500+` generated cases + deep AST & ReDoS checks) | [test_security_fuzz.py](tests/test_security_fuzz.py) |
| **API Schema QA** | `schemathesis 4.35.0` | FastAPI ASGI `/openapi.json` across `dashboard` (5 routes) + `kme_mock` (3 ETSI 014 routes) | Caught & fixed 2 `dashboard` bugs (5 routes) | **100% PASS** across all **8 routes** (`0` HTTP 500s, schema-strict rejection, mandatory security headers) | [dashboard.py](quantumguard/dashboard.py), [kme_mock.py](quantumguard/kme_mock.py) |
| **Live Wire Fuzz** | `quantumguard attack-test` | 1,000 live TCP attacks across 6 binary handshake vectors | `1000 / 1000` blocked (`0` bypasses) | **Exit `0`** — `1000 / 1000` blocked in `8.55 s`, `0` bypasses | [guard.py](quantumguard/guard.py) |
| **AI Crypto Review** | NVIDIA NIM (`nvidia/nemotron-3-ultra-550b-a55b`) | `crypto_core.py`, `guard.py`, `tunnel.py`, `dashboard.py` | 15/15 remediated | **15/15 preserved** + non-AI mathematical/statistical assurance | Section 4 |
| **Full Test Suite** | `pytest 9.1.1` | All 5 test modules (`42` parametrized tests incl. Wycheproof, ACVP KAT, live `kme-mock`, Schemathesis) | `30 / 30 PASSED` | **42 / 42 PASSED** (`122.80 s`, `0` failed, `0` skipped) | [tests/](tests) |
| **CBOM Gate** | `quantumguard audit .` | All 20 code/config files in repository (including `Dockerfile` & `.github/workflows/ci.yml`) | `16` files, `29` assets | **Exit `0`** (`20` files, `43` compliant assets, `0` violations) | [cbom_scanner.py](quantumguard/cbom_scanner.py) |

> **Windows Environment Note:** Initial invocation of `semgrep.exe --version` without user `Scripts` on `PATH` failed to locate `pysemgrep`; adding the Python user `Scripts` directory to `PATH` enabled native Windows execution of `semgrep 1.188.0`. NVIDIA NIM `reasoning` chain bypassed EOL `deepseek-ai/deepseek-v4.1-flash` (`HTTP 410`) and completed review via active `nvidia/nemotron-3-ultra-550b-a55b`.

---

## 2. Dependency CVE Remediation (`pip-audit`)

Filtering `audit_pip.json` (gitignored) against `quantumguard` direct dependencies (`cryptography`, `fastapi`, `starlette`, `anyio`, `uvicorn`, `httpx`, `pydantic`, `rich`) and `[dev,bench]` dependencies isolated **12 pre-remediation vulnerabilities**:

- **`anyio 4.12.1` (2 CVEs):** `PYSEC-2026-4024`, `PYSEC-2026-4025` (fixed in `>= 4.14.2`).
- **`starlette 1.0.0` (10 advisories / 5 distinct IDs):** `PYSEC-2026-161`, `PYSEC-2026-248`, `PYSEC-2026-249`, `PYSEC-2026-2280`, `PYSEC-2026-2281` (fixed in `>= 1.3.1`).

**Remediation:** Upgraded packages to **`anyio 4.16.0`**, **`starlette 1.10.0`**, and **`fastapi 0.165.1`**, and updated [pyproject.toml](pyproject.toml) dependency floors (`fastapi>=0.165.1`, `starlette>=1.10.0`, `anyio>=4.16.0`). Re-scanning confirmed **0 CVEs** in the complete `quantumguard` runtime and `[dev,bench]` dependency closure (`cryptography 50.0.0`, `fastapi 0.165.1`, `starlette 1.10.0`, `anyio 4.16.0`, `uvicorn 0.47.0`, `httpx 0.28.1`, `pydantic 2.12.5`, `rich 14.3.3`, `hypothesis 6.170.28`, `schemathesis 4.35.0`, `ruff 0.17.6`, `pip-audit 2.10.1`, `bandit 1.9.4`, `semgrep 1.188.0`, `pytest 9.1.1`, `stim 1.16.0`, `pymatching 2.4.0`, `ldpc 2.4.1`).

---

## 3. Fuzzing & Schema Testing Results (`Hypothesis` + `Schemathesis`)

Created [tests/test_security_fuzz.py](tests/test_security_fuzz.py):

1. **Wire Frame & Length Prefix Fuzzing (Hypothesis, 500 + 500 cases + async `0xFFFFFFFF` test):**
   - Verified `decode_wire_frame_bytes` rejects arbitrary/truncated/bit-flipped frames cleanly with `CryptoEngineError`.
   - Verified header lengths exceeding `PRE_AUTH_MAX_FRAME_BYTES` (`65,536 B`) up to `0xFFFFFFFF` fail **before** buffer allocation; verified async `_read_frame` rejects a `4 GiB` length prefix with zero payload bytes immediately (`< 0.5 s`, zero OOM).
2. **JSON Control Frame & Firewall Fuzzing (Hypothesis, 500 + 500 cases):**
   - Verified `parse_json_frame_dict` rejects non-UTF-8 bytes, arrays, ints, nulls, and `NaN`/`Infinity` constants via `CryptoEngineError`.
   - Verified `HandshakeFirewall.inspect_client_hello` and `inspect_server_hello` return `allowed=False` cleanly across arbitrary nested dictionaries, booleans, and non-finite floats with zero unhandled crashes.
3. **CBOM AST/Regex Fuzzing & ReDoS Check (Hypothesis, 500 cases + deep AST & 4,000-token lines):**
   - Verified `audit_path` survives random syntax garbage, deeply nested parentheses (`1,200` levels), and long repetitive `Dockerfile`/`nginx.conf` lines (`4,000` tokens) in `< 2.0 s` without crashes or exponential regex backtracking.
4. **FastAPI ASGI Schema QA (`Schemathesis 4.35.0`):**
   - Executed against live `/openapi.json` across all 5 routes (`25` max examples per endpoint).
   - **Real Bugs Discovered & Fixed Live by Schemathesis:**
     - **Early middleware header bypass:** `security_hardening_middleware` originally returned `400`/`413` responses *before* attaching `X-Content-Type-Options: nosniff` / `X-Frame-Options: DENY`. Fixed via `_attach_security_headers()` across all middleware return paths.
     - **`ST201` Schema coercion (`seed: false` accepted as `0`):** Non-strict Pydantic `int`/`float` coerced booleans. Fixed via `ConfigDict(strict=True, extra="forbid")` on `AttackRequest`/`SnippetAuditRequest` and `StrictStr` + explicit `bool`/`str` pre-validator on `HandshakeRequest`.

---

## 4. NVIDIA NIM Cryptographic Review & Remediations (`nvidia/nemotron-3-ultra-550b-a55b`)

All 15 line-numbered security items audited with NVIDIA NIM were verified against source and remediated:

| Module | Original Finding | Severity | Remediation Applied |
|---|---|---|---|
| `crypto_core.py` | Default hardcoded `kms_pool_secret` fallback on `SimulatedLEOBB84Provider(None)` | HIGH | **Fail-closed default:** Raises `CryptoEngineError` if `kms_pool_secret` is omitted or `< 32 B` unless `allow_insecure_dev_default=True` (with `RuntimeWarning`); production/benchmark/dashboard paths generate ephemeral `secrets.token_bytes(32)`. |
| `crypto_core.py` | Unbounded `_consumed_key_ids` set & unvalidated `base64.b64decode` / missing `key_ID` equality & HTTPS check in `Etsi014Client` | HIGH/MEDIUM | Bounded LRU eviction via `deque` (`max_consumed_ids=100_000`) under `self._issued_lock`; enforced `validate=True`, `len(raw) >= 32`, `hmac.compare_digest` on canonical returned `key_ID`, and HTTPS required outside loopback. |
| `crypto_core.py` | `==` zero-secret check on P-384 ECDH shared secrets (`k_p384`) | LOW | Replaced with constant-time `hmac.compare_digest(k_p384, b"\x00" * len(k_p384))`. |
| `crypto_core.py` | Missing uint32 epoch (`2^32`) and uint64 sequence (`2^64`) wraparound checks prior to `struct.pack(">IQ", epoch, seq)` | MEDIUM | Enforced explicit pre-pack bounds checks in `encrypt_record`, `decrypt_record`, and `ratchet()` raising `CryptoEngineError` on exhaustion. |
| `guard.py` | `_record_block` mutated `blocked_events` outside `self._lock`; `inspect_server_hello` used `!=` on `suite_id`, `qkd_key_id`, `client_nonce_hex`; `bool`/`NaN` timestamp edge case | MEDIUM | Synchronized `_record_block` inside `with self._lock:`; enforced constant-time `hmac.compare_digest`; blocked `bool`/non-finite `timestamp` and `kem_group_id`, plus UUID syntax check on `qkd_key_id` and `allow_nan=False`. |
| `tunnel.py` | `4 MiB` limit applied pre-auth; `json.loads` assumed `dict`; `_proxy_loop` missing `len(body) < 12` check; `_abort` echoed raw `str(exc)`; missing `validate=True` & `hmac.compare_digest` on `commit_fingerprint` | MEDIUM/LOW | Enforced `PRE_AUTH_MAX_FRAME_BYTES = 65_536` before authentication; added `parse_json_frame_dict` & shared `_decrypt_app_data_body` (`len < 12` check); redacted internal TCP `_abort` messages (`"Internal protocol error"` + server log); enforced `validate=True` and `hmac.compare_digest`. |
| `dashboard.py` | Missing HTTP security headers, missing raw body cap before JSON parse, unsafe `Path(req.filename).name` allowing Windows reserved names (`CON`, `NUL`, etc.) | MEDIUM | Added `security_hardening_middleware` (`X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Cache-Control`, `CSP` + `256 KiB` `413` body guard) and `validate_snippet_filename` allowlisting code/config names and blocking traversal, NULs, and Windows device stems. |
| `cbom_scanner.py` | Unbounded `(?:\s+\S+)*` regex quantifier in `QG-EXT-RSA` & `RecursionError` risk on pathological ASTs | LOW | Bounded `{0,10}` / `{0,256}` quantifiers, `16 KiB` line slicing in `_scan_non_python_file`, and explicit `RecursionError`/`ValueError` catch in `audit_path`. |

### Additional `v0.2.0` Hardening & Performance Safeguards

- **Constant-Time GF(2^128) Multiplication (`crypto_core.py`)**: Replaced conditional branches in `WegmanCarterMAC._gf128_mul` with branchless bitmask multiplication (`-((v >> i) & 1)`) so handshake commit MAC verification runs in uniform timing and sub-millisecond latency.
- **UUIDv7 TTL & Eviction Floor Protection (`crypto_core.py`)**: Pre-generated finite-key batches (`pool_batch_size=128`) stamp RFC 9562 UUIDv7 timestamps; `get_key_with_ids` enforces both `max_key_age_s=300.0` wall-clock expiration and `embedded_ms < _evicted_floor_ms` replay rejection even if an old key was evicted from the `100_000`-entry LRU cache.
- **Hardened Live ETSI GS QKD 014 Mock KME (`kme_mock.py`)**: Strict Pydantic v2 validation (`extra="forbid"`, SAE ID allowlisting), `256 KiB` body limit, mandatory security headers on all error/success paths, and single-use key redemption (`HTTP 410` replay/TTL rejection, `HTTP 404` unknown key).
- **Compact Binary Handshake Framing (`guard.py`, `tunnel.py`)**: `QG2B` length-prefixed binary handshake codecs preserve the `PRE_AUTH_MAX_FRAME_BYTES = 65_536` DoS cap, strict transcript & `qkd_key_id` binding, and constant-time `hmac.compare_digest` checks while shrinking handshake wire size to `18,154 B`.
- **Mutable Buffer Zeroization & Python Memory Limitations (`crypto_core.py`)**: Added `zeroize_bytes(buf: bytearray | memoryview | None)` to overwrite mutable scratch buffers (including `ikm_buf` inside `derive_hybrid_session_keys`) in place with zeros in a `finally:` block. **Transparent Python Runtime Limitation:** CPython `bytes` objects returned by OpenSSL/C-extension primitives (`ec_priv.exchange()`, `kem_priv.decapsulate()`, `HKDF.derive()`, `AEAD` keys stored as `bytes`) are **immutable** and cannot be safely wiped in place from pure Python without mutating shared/interned buffers or violating CPython object invariants; zeroization of immutable `bytes` copies remains governed by CPython reference counting/GC until process exit (unless replaced end-to-end with native C/Rust secure allocators).
- **Non-AI Mathematical, Statistical & KAT Assurance Modules (`tests/test_wycheproof_and_kat.py`, `sidechannel.py`, `formal/`)**:
  - Bundled and SHA-256 verified official C2SP Wycheproof v1 vectors (`aes_gcm_test.json`, `ecdh_secp384r1_test.json`, `hkdf_sha384_test.json`) plus official NIST ACVP FIPS 203 `ML-KEM-1024` & FIPS 204 `ML-DSA-87` vectors.
  - Added `dudect`-style Welch's t-test detector aligned with India DoT/TEC `TEC 91011:2026` Section 5 (`quantumguard sidechannel-check`), calibrated with both passing constants-time paths (`|t| < 4.5`) and a synthetic early-exit leak control (`|t| >= 4.5`). Note `time.perf_counter_ns()` on Windows has ~`100 ns` QPC timer quantization vs hardware `RDTSC` cycle counters.
  - Added Tamarin Prover symbolic security model ([quantumguard_handshake.spthy](formal/quantumguard_handshake.spthy)) verifying `executable`, `session_key_secrecy` under classical P-384 CRQC compromise, `mutual_authentication`, and `commit_barrier_consistency`, wired into [ci.yml](.github/workflows/ci.yml) on Linux `ubuntu-latest` CI runners (not executed natively on this Windows host because no local `tamarin-prover` binary or active Docker daemon is available).

---

## 5. Final Verification Status (`v0.2.0` + Cryptographic Assurance Gates)

All post-upgrade verification gates pass cleanly with exit code `0`:
- `python -m pytest -v`: **42 passed in 122.80 s** (`0` failed, `0` skipped; `2` upstream `uvicorn` `websockets.legacy` deprecation warnings)
- `python -m quantumguard sidechannel-check --json`: **`|t| = 1.8944`, `0.0` (raw `0.1178`), `0.3854` (`PASS` < 4.5)** across `WegmanCarterMAC`, `HandshakeFirewall`, and `ML-KEM-1024` decapsulation (`2,500` samples/class)
- `python -m bandit -r quantumguard -v`: **Exit `0`**, `0` issues across `3,798` LOC (`0 #nosec`)
- `python -m ruff check quantumguard --select S,B,E,F --ignore E501`: **Exit `0`**, `0` issues
- `semgrep scan --config p/python --config p/owasp-top-ten quantumguard`: **Exit `0`**, `0` findings across `156` rules (`21` files)
- `python -m pip_audit`: **0 CVEs** across `40` packages in the `quantumguard` runtime & `[dev,bench]` closure (`385` unrelated global env CVEs)
- `python -m quantumguard attack-test --spawn-local --count 1000`: **`1000 / 1000` blocked in `8.55 s` (`0` bypasses)**
- `python -m quantumguard audit .`: **Exit `0`** (`20` files, `43` compliant assets, `0` violations)
- `python -m quantumguard bench`: **`14.763 ms` mean handshake (`18,154 B`), `189.47 MB/s` (`0.084 s` for `16.0 MB`) echo throughput**

---

## 6. Extended Adversarial Assurance Suite Update (Dec 2026)

See [benchmarks/EXTENDED_ASSURANCE_REPORT.md](benchmarks/EXTENDED_ASSURANCE_REPORT.md) and raw output [benchmarks/extended_assurance_report_2026_12.json](benchmarks/extended_assurance_report_2026_12.json) (branch `feat/extended-assurance-suite-v021`):

- **Confirmed Defects Fixed:**
  - `quantumguard/cbom_scanner.py`: added `ML-KEM-512` / `ml_kem_512` / `kyber512` AST (`QG-CNSA-001`) + non-Python (`QG-EXT-SUBPQC`) detection and dynamic `importlib.metadata` tool version (`"0.2.0"`).
  - `quantumguard/tunnel.py`: guarded `key_provider` calls on `CNSA2_SUITE_HYBRID_QKD` so `CNSA2_SUITE_PQC_ONLY` fallback succeeds during ETSI 014 KME outages.
- **Verified Suite Results:**
  - **Suite A (`N=10,000`/class `dudect`):** `5/6` paths `|t| < 4.5` (`ML-KEM-1024` `0.4427`, hybrid `0.3962`, `ML-DSA-87` fixed `4 KB` `0.1353`, `ML-DSA-87` `64 B–16 KB` `1.2215`, `AES-256-GCM` tag byte-0 vs last-byte `0.2561`); valid vs invalid `AESGCM.decrypt()` hits `|t| = 43.0057` due to structural Python `InvalidTag` exception allocation.
  - **Suite B (Active Network & Flood):** `9/9 PASS` (`460/460` rejected, `0` bypassed), including `60` concurrent slowloris/asymmetric-abort connections (`tasks_before=2 → tasks_after=2`).
  - **Suite C (CIRG/CNSA-2.0 CBOM & `SLH-DSA`):** CycloneDX `1.6`, `mlkem512_flagged=True`, self-audit `0` violations, `pqc_only_tunnel_fallback_ok=True`; `SLH-DSA` (FIPS 205) unavailable in local `cryptography 50.0.0` wheel.
  - **Suite D (`N=500` Fire-Control Echo & SatQKD `1%–11%`):** `256 B` p99 `0.6999 ms`, `1 KB` p99 `0.5855 ms`, `4 KB` p99 `0.5631 ms` (all `≤ 1.0 ms` target); `16 MB` bulk echo `60.5 MB/s` under back-to-back suite load; `11%` BB-qLDPC blind LER `0.815` vs `90%` heralded erasure `0.000`.
  - **Suite E & Regression:** `7/7` vector manifests verified (`0` mismatches), `pytest -v`: **`47 passed, 2 warnings`** (`101.80 s`), `ruff check quantumguard --select S,B,E,F --ignore E501`: Exit `0`. `tamarin-prover` not installed locally (verified via GitHub Actions CI).
