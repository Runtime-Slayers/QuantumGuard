# Independent 9-Phase Cryptographic Evaluation Summary (`QuantumGuard v0.2.2`)

This report archives the verified outputs of the independent 9-phase cryptographic evaluation harness (`seed = 0xDEADBEEF`) executed across **Windows 11 (`Python 3.13.3`, `cryptography 50.0.0`, `OpenSSL 4.0.1`, `MSYS2 UCRT64 GCC 16.2.0`)** and **Linux Docker (`ubuntu:24.04`, `GCC 13.3.0`, `Clang 18.1.3`, `Valgrind 3.22.0`, `OpenSSL 3.0.13`, `Dieharder 3.31.1`, `PractRand 0.95`)**, together with the `v0.2.2` hardening fixes applied to `WegmanCarterMAC`.

> **Verdict Summary**
> - **`WegmanCarterMAC` (`quantumguard/crypto_core.py`):** **CONDITIONAL PASS — `TIER 2`** (`GF(2^128)` polynomial $\varepsilon$-$\text{ASU}_2$ universal hash masked by a computational `HKDF-SHA384` PRF pad derived from a 16-byte `_pad_seed`; the classical information-theoretic bound $\varepsilon \le L/2^{128}$ applies only to a truly uniform one-time pad, whereas here pad unpredictability rests on the `HKDF-SHA384` PRF assumption and unique `seq`). Prior to `v0.2.2`, misuse modes (`H = 0` or reused `seq`) fell to **`TIER 0`**; `v0.2.2` now enforces `H != 0`, `0 <= seq < 2**64`, and thread-safe key-scoped single-use `seq` tracking in code.
> - **`AES256GCMChannel` (`quantumguard/crypto_core.py`):** **`TIER 3`** (standard `OpenSSL 4.0.1` `AES-256-GCM` AEAD wrapper with directional AAD and monotonic `(epoch, seq)` nonces).

---

## 1. Key Verified Metrics

| Evaluation Area | `WegmanCarterMAC` (C `-O3 -march=native` / Python) | `AES256GCMChannel` / OpenSSL Baseline |
|---|---|---|
| **Determinism & C↔Python Parity** | `10,000/10,000` C, `2,000/2,000` Py, `8×500` MT clean, `0/2,000` `_gf128_mul` mismatches, `0` boundary/pattern mismatches (`64` KAT vectors frozen) | `0/100,000` raw `AES-256-GCM` & `0/5,000` wrapper round-trip failures; streaming = one-shot |
| **Input & Key SAC (`N = 100,000`)** | Input mean `0.499852` (`0/16,384` > 3.5σ); Key mean `0.499952` (`0/16,384` > 3.5σ); BIC `max \|r\| = 0.030186` | `SHA-256` Input mean `0.500069` (`1/8,192` > 3.5σ) |
| **Hamming Weight (`12.8M` flips)** | Mean `63.9810`, var `32.1384`, range `[38, 92]` (`χ² = 558.96`, `p = 1.50e-84` due to shared-`H` within-trial correlation) | `SHA-256` mean `128.0177` (of 256) |
| **NIST SP 800-22 Subset (5 streams, `1 Mbit` each)** | Counter `9/11`, Low-HW `10/11`, Feedback `11/11`, Key-walk `1/11`, 1-bit XOR diff `0/11` | `SHA-256` counter **`11/11`** |
| **PractRand `0.95` (`RNG_test`, `1 MB`)** | Counter: `BRank(12):256(1)` `p ≈ 6e-1570` · Feedback: `BRank(12):256(1)` `p ≈ 2.9e-792` (`94` other tests clean) · 1-bit XOR diff: `p = 0` | Confirms `GF(2)`-affine structure; never use as hash/PRF/RNG |
| **Dieharder `3.31.1`** | Counter: `1/4` pass (`bitstream`/`runs` `FAIL`) · Feedback: `4/4` pass · 1-bit XOR diff: `4/4` `FAIL` | — |
| **16-bit Sequential Collision** | `48,332.8` steps (powers of 2, `150.66×` random-oracle anomaly) | `SHA-256` `338.9` (theo `320.8`) |
| **Algebraic / Forgery (pre-`v0.2.2` misuse)** | Affine `1,000/1,000`; `2D/3D/4D` cubes `100/100`; reused-`seq` `H²` recovered in **`15.04 ms`** (`GF(2)` Gauss-Jordan; Z3 CDCL timed out at `15.1 s`) | Closed by `v0.2.2` single-use `seq` enforcement |
| **Valgrind `3.22` TIMECOP / `ctgrind`** | **`EXIT=0`** at both `-O2` and `-O3` (poisoned `h_key`, `pad16`, `data`, `compared_tag`); **negative control `EXIT=42`** | Zero secret-dependent branches or memory accesses |
| **Symmetric `dudect` (`500k`/class, `rdtscp`)** | `wc_poly_mac_ct`: **`\|t\| = 0.7872`** (`PASS`) · `wc_ct_eq16`: **`\|t\| = 0.8911`** (`PASS`) · null controls `0.2378` / `0.0692` | `objdump -d`: `0` secret branches, `0` `div/idiv`, `0` table lookups |
| **GCC `13.3` ASan+UBSan / Valgrind Memcheck** | ASan+UBSan `25,000` iters: `EXIT=0`, `0` leaks/UB · Memcheck `5,000` iters: `EXIT=0`, `0` leaks | `300/300` in-place aliasing & BE parity clean |
| **Throughput** | C `wc_poly_mac_ct`: **`47.23 cpb` @ 64 KB** (`64.65 cpb` @ 1 MB, no `PCLMULQDQ`) · Python `WegmanCarterMAC`: **`~0.18 MB/s` @ 4 KB** | Wrapper `AES256GCMChannel`: **`304.59 MB/s` @ 4 KB** · OpenSSL `4.0.1` @ 64 KB HW/SW: `AES-256-GCM` `1,752.14 / 148.19 MB/s` · OpenSSL `3.0.13` C `EVP` @ 64 KB HW/SW: `AES-256-GCM` `2,812.49 / 126.13 MB/s`, `AES-256-CTR` `3,312.63 / 204.63 MB/s`, `SHA-256` `850.96 / 215.01 MB/s` |

---

## 2. `v0.2.2` Hardening Applied (`quantumguard/crypto_core.py`)

To eliminate the `TIER 0` misuse modes discovered during evaluation without breaking constant-time timing checks or same-instance `tag()`-then-`verify()` control-plane flows:

1. **Degenerate Zero Subkey Rejection (`H = 0`):** `WegmanCarterMAC.__init__` now raises `CryptoEngineError` if `key_bytes[:16]` decodes to `0` (previously collapsed polynomial avalanche to `0.0` bits and caused universal collisions).
2. **Sequence Bounds Validation:** Pure helper `_compute_tag(data, seq)` enforces `0 <= seq < 2**64` before `struct.pack(">Q", seq)`.
3. **Single-Use `seq` Enforcement (`_signed_seqs` / `_verified_seqs`):**
   - `tag(data, seq)` raises `CryptoEngineError` on any repeated `seq` on the same instance, closing the `15.04 ms` `GF(2)` Gauss-Jordan / `O(1)` field-inversion key-recovery forgery vector.
   - `verify(data, seq, mac_tag)` calls `_compute_tag` (never `tag()`), rejects already-verified `seq` values (`return False`), and inserts `seq` into `_verified_seqs` **only after** `hmac.compare_digest` returns `True` — preventing forged probes from DoS-ing legitimate frames and keeping `quantumguard/sidechannel.py`'s `dudect` loop unbroken.
4. **Packaging Hygiene:** `pyproject.toml` explicitly excludes local `crypto_eval_suite*` (and local media/studio folders) so evaluation harnesses never leak into published wheels or sdists.

---

## 3. Honest Coverage Boundaries

Not executed in the Docker container: `Clang MSan` (`libclang_rt.msan-x86_64.a` absent from Ubuntu 24.04 `clang-18` default package), `TestU01` (`libtestu01-0-dev` absent from default Ubuntu 24.04 apt repos), and `SMHasher3` (not built in image). Note also that `WegmanCarterMAC` is strictly restricted to low-volume QKD control-plane frames; bulk data uses `AES-256-GCM` via OpenSSL without enforcing hardware acceleration (throughput figures of `1,752.14 MB/s` @ 64 KB via OpenSSL `4.0.1` and `2,812.49 MB/s` via Linux C `EVP` apply to hosts with AES hardware acceleration, whereas software-only paths without acceleration measured `148.19 MB/s` and `126.13 MB/s`, respectively).
