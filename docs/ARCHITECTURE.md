# QuantumGuard Architecture

## 1. Module Overview

| Module | Responsibility |
|---|---|
| `quantumguard/crypto_core.py` | FIPS 203 `ML-KEM-1024`, FIPS 204 `ML-DSA-87`, RFC 10024 `SecP384r1MLKEM1024` (`1,665 B`), `HKDF-SHA384` transcript-bound key schedule, `AES-256-GCM` record channel with monotonic nonces & ratcheting, branchless `GF(2^128)` `WegmanCarterMAC`, `SimulatedLEOBB84Provider` (UUIDv7 TTL + eviction floor), `Etsi014Client`, `zeroize_bytes`. |
| `quantumguard/guard.py` | Active NSA `PP-26-4956` downgrade, replay, Dependent-Key swap, and asymmetric-abort firewall (`QG2B` compact binary & JSON codecs) + 1,000-attack live TCP campaign runner. |
| `quantumguard/tunnel.py` | `asyncio` `TCP_NODELAY` encrypted proxy & tunnel (`QG2\x01`), pre-auth `64 KiB` frame ceiling (`PRE_AUTH_MAX_FRAME_BYTES`), bounded POSIX teardown (`close_writer_bounded`), `CNSA2_SUITE_PQC_ONLY` graceful fallback when no ETSI 014 KME is active. |
| `quantumguard/cbom_scanner.py` | Python AST + multi-language regex scanner outputting **CycloneDX v1.6** JSON mapped to NSA CNSA 2.0 (`ML-KEM-512`/`768`, `RSA`, `ECC-256`, `X25519`, `MD5/SHA-1`, `TLS <= 1.2`), US EO 14412, and India CERT-In / DST CII. |
| `quantumguard/sidechannel.py` | `TEC 91011:2026` Section 5 / `dudect`-style Welch's t-test timing harness (full-sample strict `|t| < 4.5`, 5%–95% pooled crop for diagnostics, independent confirmation of findings; pure-Python Wegman-Carter result is diagnostic-only because CPython big-int math is not guaranteed constant-time). |
| `quantumguard/kme_mock.py` | Hardened FastAPI **ETSI GS QKD 014 v1.1.1** HTTP Mock KME (`status`, `enc_keys`, `dec_keys`, HTTP `410` single-use burn). |
| `quantumguard/dashboard.py` | Pure-ASGI security middleware (`SecurityHardeningASGIMiddleware`) + interactive console UI. |
| `quantumguard/cli.py` | `quantumguard` CLI (`serve`, `connect`, `attack-test`, `audit`, `bench`, `demo`, `kme-mock`, `sidechannel-check`). |
| `demo_server/app.py` | Public PQC scanner & red-team endpoint (`/health`, `/pqc-status`, rate-limited `/challenge-verify`) ready for Render/Fly.io deployment. |

## 2. CNSA 2.0 Hybrid Handshake Flow (`QG2\x01` + `QG2B`)

```mermaid
sequenceDiagram
    participant C as TunnelClient
    participant FW as HandshakeFirewall
    participant KME as ETSI 014 KME (optional)
    participant S as TunnelServer

    C->>KME: POST /enc_keys (only for CNSA2_SUITE_HYBRID_QKD)
    KME-->>C: key_ID (UUIDv7) + K_QKD (32 B)
    C->>S: 0x01 CLIENT_HELLO (<= 64 KiB, P-384||ML-KEM-1024 1,665 B, key_ID, nonce, ML-DSA-87 sig)
    S->>FW: inspect_client_hello_bin() [version, suite, 0x11ED, size, nonce/TTL, sig]
    S->>KME: POST /dec_keys (single-use burn, TTL <= 300s)
    S-->>C: 0x02 SERVER_HELLO (server share 1,665 B, telemetry, ML-DSA-87 sig over CH||SH)
    C->>C: verify SERVER_HELLO + HKDF-SHA384(K_QKD||K_MLKEM||K_P384, H(CH||SH), suite||key_ID)
    C->>S: 0x03 CLIENT_FINISH (48 B HMAC-SHA384 + 16 B Wegman-Carter MAC)
    S-->>C: 0x04 SERVER_COMMIT_ACK (24 B fingerprint + 16 B WC MAC — commit barrier)
    C<<->>S: 0x10 APP_DATA (epoch[4B]||seq[8B]||AES-256-GCM ciphertext+16 B tag)
```

## 3. ETSI GS QKD 014 Failover State Machine

1. **`HYBRID_QKD_ACTIVE`**: `suite_id == SecP384r1MLKEM1024+MLDSA87+ETSI014` (`require_qkd_binding=True`); both peers consume matching single-use `key_ID` within `300 s` TTL. High-QBER rejection (`QBER >= 11%` / `SKR <= 0`) applies to QKD providers/policies that enforce QBER thresholds (e.g., `SimulatedLEOBB84Provider`); `Etsi014Client.get_key` reports link `qber` telemetry to callers for policy enforcement.
2. **`KME_DEGRADED_OR_OUTAGE`**: In default strict hybrid mode (`require_qkd_binding=True`), an unreachable KME, HTTP `404/410`, or provider-rejected key triggers **fail-closed rejection** — never a silent downgrade to PQC-only, classical, or plaintext transport.
3. **`PQC_ONLY_FALLBACK`**: Strictly an **explicit operator configuration choice** (setting `require_qkd_binding=False` and `suite_id == SecP384r1MLKEM1024+MLDSA87`). Under that explicit policy, `TunnelClient`/`TunnelServer` bypass `key_provider` cleanly and maintain full `SecP384r1MLKEM1024` + `ML-DSA-87` + `AES-256-GCM` security (`pqc_only_tunnel_fallback_ok = true`).

## 4. `demo_server` ASGI Security Middleware & Trust Boundaries

- **Pre-Auth Untrusted Boundary:** `TunnelServer` caps unauthenticated TCP reads at `PRE_AUTH_MAX_FRAME_BYTES = 65_536` **before** payload allocation and redacts internal exceptions (`ERR_INTERNAL`) on wire aborts.
- **HTTP Middleware (`SecurityHardeningASGIMiddleware`):** Attaches `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store`, and restrictive `CSP` across **all** responses including early `400/413/429/500` errors.
- **Rate Limiting & Schema Strictness:** `demo_server/app.py` enforces bounded per-IP sliding-window rate limiting (`30 req / 60 s`, `HTTP 429` + `Retry-After`) and Pydantic v2 `ConfigDict(strict=True, extra="forbid")`.
