# QuantumGuard Roadmap (`v0.2.x` → `v1.0.0`)

## `v0.2.x` — Current Hardening Track
- [x] Real FIPS 203 `ML-KEM-1024` + FIPS 204 `ML-DSA-87` + RFC 10024 `SecP384r1MLKEM1024` transport (`cryptography>=50.0.0` / OpenSSL 4.0)
- [x] Live `ETSI GS QKD 014 v1.1.1` HTTP mock KME (`kme-mock`) + UUIDv7 TTL & eviction-floor pool
- [x] `CNSA2_SUITE_PQC_ONLY` graceful fallback when no KME is reachable + `ML-KEM-512` CBOM detection
- [x] Extended `N=10,000` `dudect` timing, 9-class active attack matrix, `N=500` fire-control latency (`p99 <= 0.70 ms`)
- [x] OpenSSF Scorecard, CodeQL SAST, Dependabot, SHA-pinned Actions, digest-pinned Docker, `demo_server/` public PQC endpoint
- [x] OpenSSF Best Practices ID `18480` + Silver/Gold governance, assurance case, SPDX headers, `>= 90%` coverage gate, Sigstore signed releases

## `v0.3.0` — Live Public Red-Team & Integration Milestone (Q1 2027)
- [ ] Deploy public HTTPS `demo_server/` instance on Render/Fly.io and publish independent DigiCert / ThreatPrevent PQC checker grades
- [ ] Add ClusterFuzzLite / OSS-Fuzz continuous fuzzing enrollment to lift OpenSSF Scorecard `Fuzzing` check
- [ ] Deepen `Runtime-Slayers/quantum-radar` v3.1+ fire-control integration (add optional QKD KME failover hooks + per-battery key rotation policy)
- [ ] Profile & optimize bulk `16 MB` loopback streaming throughput variance (`60.5 MB/s` under contention vs `189.47 MB/s` standalone)

## `v0.4.0` — Non-Lattice Crypto-Agility (`SLH-DSA` / FIPS 205)
- [ ] Enable real **`SLH-DSA` (FIPS 205)** stateless hash-based signature fallback once exposed by `cryptography`/OpenSSL or vetted `liboqs` bindings
- [ ] Extend `cbom_scanner.py` rules to attest `SLH-DSA` and multi-family hybrid signatures in CycloneDX v1.6 JSON
- [ ] Add C/Rust-backed mutable secret buffer option to address CPython immutable `bytes` zeroization limits

## `v1.0.0` — Production LTS & External Audit Readiness
- [ ] Enroll secondary co-maintainer (`bus factor >= 2`) with independent MFA access across GitHub, PyPI, and OpenSSF Best Practices
- [ ] Achieve **OpenSSF Best Practices Silver/Gold** badge milestone and **Scorecard >= 8.0/10**
- [ ] Publish stable API compatibility guarantee, formal TLS 1.3 interop test matrix, and reproducible release verification guide
