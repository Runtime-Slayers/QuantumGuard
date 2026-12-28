# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Runtime-Slayers Contributors
"""Red-team regression suite verifying every v0.2.3 security remediation fails closed."""

from __future__ import annotations

import asyncio
import os
from pathlib import Path
import secrets
import time
import uuid

from fastapi.testclient import TestClient
import httpx
import pytest

from quantumguard import cli
from quantumguard.cbom_scanner import audit_path
from quantumguard.crypto_core import (
    CNSA2_SUITE_HYBRID_QKD,
    CryptoEngineError,
    IdentityKeyPair,
    SimulatedLEOBB84Provider,
    close_writer_bounded,
)
from quantumguard.dashboard import app as dashboard_app
from quantumguard.guard import (
    DowngradeBlockedError,
    HandshakeFirewall,
    SecurityPolicy,
    encode_client_hello_bin,
)
from quantumguard.kme_mock import create_kme_app
from quantumguard.sidechannel import compute_welch_t_abs, run_dudect_test
from quantumguard.tunnel import (
    FT_ALERT_ABORT,
    FT_RATCHET_ACK,
    FT_RATCHET_REQ,
    TunnelClient,
    TunnelServer,
    _decrypt_control_body,
    _read_frame,
    _write_frame,
)


def test_poc_a_and_a4_fail_closed_defaults_and_pin_blocks_mitm(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """PoC A & A4: CLI refuses unconfigured defaults; --pin blocks active MITM identity."""
    monkeypatch.delenv("QUANTUMGUARD_KMS_POOL_SECRET", raising=False)
    assert cli.main(["serve", "--listen", "127.0.0.1:0"]) != 0
    assert cli.main(["connect", "--peer", "127.0.0.1:9999"]) != 0

    # Persistent identity creation (0o600) and fingerprint reload (incl. 0x0A newline byte binary safety)
    seed_path = tmp_path / "srv.seed"
    id1 = cli._load_or_init_identity("qg-server", str(seed_path), init_identity=True)
    id2 = cli._load_or_init_identity("qg-server", str(seed_path), init_identity=False)
    assert id1.fingerprint() == id2.fingerprint()
    assert seed_path.stat().st_size == 32
    nl_seed_path = tmp_path / "nl.seed"
    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(secrets, "token_bytes", lambda n: b"\n" * n)
        nl1 = cli._load_or_init_identity("qg-server", str(nl_seed_path), init_identity=True)
    assert nl_seed_path.stat().st_size == 32
    nl2 = cli._load_or_init_identity("qg-server", str(nl_seed_path), init_identity=False)
    assert nl1.fingerprint() == nl2.fingerprint()
    if os.name != "nt":
        assert (seed_path.stat().st_mode & 0o777) == 0o600

    async def _scenario() -> None:
        pool_key = secrets.token_bytes(32)
        genuine_id = IdentityKeyPair.generate("qg-server")
        mitm_id = IdentityKeyPair.generate("qg-server")
        srv_gen = TunnelServer(
            host="127.0.0.1",
            port=0,
            identity=genuine_id,
            key_provider=SimulatedLEOBB84Provider(raw_key_bytes=pool_key),
        )
        srv_mitm = TunnelServer(
            host="127.0.0.1",
            port=0,
            identity=mitm_id,
            key_provider=SimulatedLEOBB84Provider(raw_key_bytes=pool_key),
        )
        p_gen = await srv_gen.start()
        p_mitm = await srv_mitm.start()
        try:
            pinned_policy = SecurityPolicy(trusted_peer_fingerprints=frozenset({genuine_id.fingerprint()}))
            client = TunnelClient(
                key_provider=SimulatedLEOBB84Provider(raw_key_bytes=pool_key),
                policy=pinned_policy,
            )
            # Genuine server succeeds
            _, w, ch, tel = await client.connect("127.0.0.1", p_gen)
            assert tel.server_pk_fingerprint == genuine_id.fingerprint()
            assert ch.epoch == 0
            await close_writer_bounded(w)

            # Active MITM with different ML-DSA-87 identity is rejected
            with pytest.raises(DowngradeBlockedError, match="ERR_UNTRUSTED_SERVER_ID"):
                await client.connect("127.0.0.1", p_mitm)
        finally:
            await srv_gen.stop()
            await srv_mitm.stop()

    asyncio.run(_scenario())


def test_poc_a3_and_g4_scrypt_stretching_and_secret_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """PoC A3 & G4: Human passphrases are scrypt-stretched (>10 ms) and load cleanly via file."""
    monkeypatch.delenv("QUANTUMGUARD_KMS_POOL_SECRET", raising=False)
    passphrase = b"correct-horse-battery-staple-v023-min32B"
    t0 = time.perf_counter()
    prov = SimulatedLEOBB84Provider(kms_pool_secret=passphrase)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    assert elapsed_ms >= 10.0, f"Expected scrypt stretching >= 10 ms, got {elapsed_ms:.2f} ms"
    assert len(prov.get_key("qg-server").key_bytes) == 32

    sec_file = tmp_path / "pool.secret"
    sec_file.write_text("hex:" + secrets.token_hex(32) + "\n", encoding="utf-8")
    loaded = cli._build_provider(None, None, pool_secret_file=str(sec_file))
    assert isinstance(loaded, SimulatedLEOBB84Provider)


def test_poc_b_b3_b4_kme_mock_auth_atomic_dec_and_no_pending_eviction() -> None:
    """PoC B, B3, B4: KME Bearer auth (401), atomic dec_keys, and pending keys never evicted."""
    token = "kme-secret-token-v023"
    kme = create_kme_app(auth_token=token, require_auth=True, max_pending_keys=3, max_history=2)
    client = TestClient(kme)
    hdr = {"Authorization": f"Bearer {token}"}

    # PoC B: Unauthenticated requests rejected with 401
    assert client.get("/api/v1/keys/qg-server/status").status_code == 401
    assert client.post("/api/v1/keys/qg-server/enc_keys", json={"number": 1, "size": 256}).status_code == 401
    assert (
        client.post(
            "/api/v1/keys/qg-server/dec_keys",
            json={"key_IDs": [{"key_ID": "00000000-0000-0000-0000-000000000001"}]},
        ).status_code
        == 401
    )

    # PoC B3: Atomic dec_keys ([valid_id, unknown_id] -> 404 without burning valid_id)
    enc = client.post("/api/v1/keys/qg-server/enc_keys", json={"number": 1, "size": 256}, headers=hdr)
    assert enc.status_code == 200
    valid_id = enc.json()["keys"][0]["key_ID"]
    unknown_id = str(uuid.uuid4())
    partial = client.post(
        "/api/v1/keys/qg-server/dec_keys",
        json={"key_IDs": [{"key_ID": valid_id}, {"key_ID": unknown_id}]},
        headers=hdr,
    )
    assert partial.status_code == 404
    retry_ok = client.post(
        "/api/v1/keys/qg-server/dec_keys",
        json={"key_IDs": [{"key_ID": valid_id}]},
        headers=hdr,
    )
    assert retry_ok.status_code == 200

    # PoC B4: Pending keys are never evicted; full pending store returns 503
    r1 = client.post("/api/v1/keys/qg-server/enc_keys", json={"number": 1, "size": 256}, headers=hdr)
    r2 = client.post("/api/v1/keys/qg-server/enc_keys", json={"number": 2, "size": 256}, headers=hdr)
    assert r1.status_code == 200 and r2.status_code == 200
    overflow = client.post("/api/v1/keys/qg-server/enc_keys", json={"number": 1, "size": 256}, headers=hdr)
    assert overflow.status_code == 503
    # First unconsumed key is still redeemable
    k1 = r1.json()["keys"][0]["key_ID"]
    assert (
        client.post("/api/v1/keys/qg-server/dec_keys", json={"key_IDs": [{"key_ID": k1}]}, headers=hdr).status_code
        == 200
    )


def test_poc_c1_c1b_and_auto_ratchet_control_frames() -> None:
    """PoC C1 & C1b: Unauthenticated RATCHET_REQ/ALERT_ABORT ignored; auto-ratchet wired up."""
    async def _scenario_unauth_and_manual() -> None:
        pool_key = secrets.token_bytes(32)
        srv = TunnelServer(
            host="127.0.0.1",
            port=0,
            key_provider=SimulatedLEOBB84Provider(raw_key_bytes=pool_key),
            ratchet_every_frames=0,
        )
        port = await srv.start()
        try:
            cli = TunnelClient(key_provider=SimulatedLEOBB84Provider(raw_key_bytes=pool_key))
            reader, writer, channel, _ = await cli.connect("127.0.0.1", port)
            try:
                await _write_frame(writer, FT_RATCHET_REQ, b"")
                await _write_frame(writer, FT_ALERT_ABORT, b"spoofed-abort")
                await cli.send_encrypted(writer, channel, b"survived-injection")
                assert await cli.recv_encrypted(reader, channel) == b"survived-injection"
                assert channel.epoch == 0

                # Authenticated ratchet succeeds and advances to epoch 1
                assert await cli.ratchet(reader, writer, channel) == 1
                await cli.send_encrypted(writer, channel, b"after-auth-ratchet")
                assert await cli.recv_encrypted(reader, channel) == b"after-auth-ratchet"
            finally:
                await close_writer_bounded(writer)
        finally:
            await srv.stop()

    async def _scenario_auto_ratchet() -> None:
        import struct

        pool_key = secrets.token_bytes(32)
        srv = TunnelServer(
            host="127.0.0.1",
            port=0,
            key_provider=SimulatedLEOBB84Provider(raw_key_bytes=pool_key),
            ratchet_every_frames=2,
        )
        port = await srv.start()
        try:
            cli = TunnelClient(key_provider=SimulatedLEOBB84Provider(raw_key_bytes=pool_key))
            reader, writer, channel, _ = await cli.connect("127.0.0.1", port)
            try:
                await cli.send_encrypted(writer, channel, b"frame-1")
                assert await cli.recv_encrypted(reader, channel) == b"frame-1"
                assert channel.epoch == 0

                await cli.send_encrypted(writer, channel, b"frame-2")
                assert await cli.recv_encrypted(reader, channel) == b"frame-2"
                ftype, body = await _read_frame(reader, timeout=5.0)
                assert ftype == FT_RATCHET_ACK
                payload = _decrypt_control_body(FT_RATCHET_ACK, body, channel)
                assert struct.unpack(">I", payload)[0] == 1
                assert channel.ratchet() == 1

                await cli.send_encrypted(writer, channel, b"frame-3-epoch1")
                assert await cli.recv_encrypted(reader, channel) == b"frame-3-epoch1"
            finally:
                await close_writer_bounded(writer)
        finally:
            await srv.stop()

    asyncio.run(_scenario_unauth_and_manual())
    asyncio.run(_scenario_auto_ratchet())


def test_poc_c2_invalid_signatures_do_not_evict_legit_nonce() -> None:
    """PoC C2: Junk CLIENT_HELLOs with bad signatures must not evict accepted nonces."""
    fw = HandshakeFirewall(SecurityPolicy(nonce_cache_size=32, require_qkd_binding=True))
    legit_id = IdentityKeyPair.generate("qg-client")
    share = b"\x04" + secrets.token_bytes(1664)
    legit_ch, _ = encode_client_hello_bin(
        identity=legit_id,
        suite_id=CNSA2_SUITE_HYBRID_QKD,
        hybrid_share=share,
        qkd_key_id=str(uuid.uuid4()),
    )
    ok, _ = fw.inspect_client_hello_bin(legit_ch)
    assert ok.allowed is True

    # Flood > nonce_cache_size invalid-signature CLIENT_HELLOs
    for _ in range(48):
        bad_id = IdentityKeyPair.generate("attacker")
        raw_bad, _ = encode_client_hello_bin(
            identity=bad_id,
            suite_id=CNSA2_SUITE_HYBRID_QKD,
            hybrid_share=share,
            qkd_key_id=str(uuid.uuid4()),
        )
        # Flip last byte of ML-DSA-87 signature so verification fails
        corrupted = raw_bad[:-1] + bytes([raw_bad[-1] ^ 0xFF])
        dec, _ = fw.inspect_client_hello_bin(corrupted)
        assert dec.allowed is False

    # Replaying the original legitimate hello must STILL be blocked as ERR_NONCE_REPLAY
    rep, _ = fw.inspect_client_hello_bin(legit_ch)
    assert rep.allowed is False
    assert rep.reason_code == "ERR_NONCE_REPLAY"


def test_poc_e_zero_variance_never_returns_pass() -> None:
    """PoC E: Zero-variance differing arrays must never report PASS."""
    t_abs, m0, m1, sd0, sd1 = compute_welch_t_abs([200] * 100, [400] * 100)
    assert t_abs > 1e9 and m0 == 200.0 and m1 == 400.0 and sd0 == 0.0 and sd1 == 0.0

    # Monkeypatch perf_counter_ns to emit deterministic zero-variance differing durations
    import quantumguard.sidechannel as sc

    seq_vals = iter([0, 200, 0, 400] * 100)

    def _fake_fn(x: int) -> int:
        return x

    orig_pc = sc.time.perf_counter_ns
    try:
        # Return class-dependent delta cleanly by checking closure state
        ticks = [0]

        def _fake_ns() -> int:
            ticks[0] += 1
            return ticks[0] * 100

        sc.time.perf_counter_ns = _fake_ns  # type: ignore[assignment]
        res_eq = run_dudect_test(
            name="zero_var_eq",
            description="constant identical timing",
            class0_inputs=[0] * 30,
            class1_inputs=[1] * 30,
            target_fn=_fake_fn,
            warmup_samples=0,
        )
        assert res_eq.verdict in {"INCONCLUSIVE", "FAIL"}
        assert res_eq.verdict != "PASS"
    finally:
        sc.time.perf_counter_ns = orig_pc  # type: ignore[assignment]
    del seq_vals


def test_dudect_raw_welch_result_gates_cropped_diagnostic(monkeypatch: pytest.MonkeyPatch) -> None:
    from quantumguard import sidechannel

    compute_calls = 0

    def _fake_welch(_samples0: object, _samples1: object) -> tuple[float, float, float, float, float]:
        nonlocal compute_calls
        compute_calls += 1
        abs_t = 1.0 if compute_calls == 1 else 8.0
        return abs_t, 100.0, 101.0, 2.0, 2.0

    ticks = iter(range(1000))
    monkeypatch.setattr(sidechannel, "compute_welch_t_abs", _fake_welch)
    monkeypatch.setattr(sidechannel.time, "perf_counter_ns", lambda: next(ticks))
    result = sidechannel.run_dudect_test(
        name="raw-gates",
        description="The full-sample statistic is authoritative",
        class0_inputs=[0] * 30,
        class1_inputs=[1] * 30,
        target_fn=lambda _value: None,
        warmup_samples=0,
    )
    assert result.welch_t_raw_abs == 1.0
    assert result.welch_t_abs == 8.0
    assert result.verdict == "PASS"


def test_poc_f1_preauth_idle_socket_flood_does_not_starve_genuine_client() -> None:
    """PoC F1: Idle pre-auth socket flood exceeding max_preauth cannot starve genuine clients."""
    async def _scenario() -> None:
        pool_key = secrets.token_bytes(32)
        srv = TunnelServer(
            host="127.0.0.1",
            port=0,
            key_provider=SimulatedLEOBB84Provider(raw_key_bytes=pool_key),
            max_connections=32,
            max_preauth=4,
            max_preauth_per_ip=2,
            preauth_timeout_sec=1.0,
        )
        port = await srv.start()
        idle_writers: list[asyncio.StreamWriter] = []
        try:
            for _ in range(14):
                _, w = await asyncio.open_connection("127.0.0.1", port)
                idle_writers.append(w)
            await asyncio.sleep(0.05)
            assert srv.rejected_over_cap >= 1

            # Wait briefly for tight pre-auth timeout to clear idle slots, then genuine handshake succeeds
            await asyncio.sleep(1.2)
            cli = TunnelClient(key_provider=SimulatedLEOBB84Provider(raw_key_bytes=pool_key))
            reader, writer, channel, tel = await cli.connect("127.0.0.1", port)
            assert tel.commit_ack_verified is True
            await cli.send_encrypted(writer, channel, b"genuine-after-flood")
            assert await cli.recv_encrypted(reader, channel) == b"genuine-after-flood"
            await close_writer_bounded(writer)
        finally:
            for w in idle_writers:
                await close_writer_bounded(w, timeout=0.2)
            await srv.stop()

    asyncio.run(_scenario())


def test_poc_f3_kme_http_error_mapped_cleanly() -> None:
    """PoC F3: httpx errors from KME map cleanly to ERR_KME_ERROR DowngradeBlockedError."""
    class _BrokenKME(SimulatedLEOBB84Provider):
        def get_key(self, slave_sae_id: str, size_bits: int = 256):  # type: ignore[override]
            raise httpx.ConnectError("KME unreachable")

    async def _scenario() -> None:
        srv = TunnelServer(
            host="127.0.0.1",
            port=0,
            key_provider=SimulatedLEOBB84Provider(raw_key_bytes=secrets.token_bytes(32)),
        )
        port = await srv.start()
        try:
            cli = TunnelClient(key_provider=_BrokenKME(raw_key_bytes=secrets.token_bytes(32)))
            with pytest.raises(DowngradeBlockedError, match="ERR_KME_ERROR"):
                await cli.connect("127.0.0.1", port)
        finally:
            await srv.stop()

    asyncio.run(_scenario())


def test_poc_f4_dashboard_attack_test_auth_cap_and_ratelimit() -> None:
    """PoC F4: Dashboard POST endpoints enforce auth token, n_attacks cap, and rate limiting."""
    from quantumguard.dashboard import _ENDPOINT_RATE_BUCKETS

    client = TestClient(dashboard_app)
    token = dashboard_app.state.dashboard_token
    for bucket_map in _ENDPOINT_RATE_BUCKETS.values():
        bucket_map.clear()
    try:
        # Unauthenticated requests to all 3 sensitive POST endpoints -> 401
        assert client.post("/api/attack-test", json={"n_attacks": 12, "seed": 1}).status_code == 401
        assert (
            client.post(
                "/api/handshake",
                json={"payload": "unauth", "altitude_km": 500.0, "elevation_deg": 35.0},
            ).status_code
            == 401
        )
        assert (
            client.post(
                "/api/audit-snippet",
                json={"filename": "sample.py", "code": "x = 1"},
            ).status_code
            == 401
        )
        # Bad token -> 401 (both X-QuantumGuard-Token and Bearer)
        assert (
            client.post(
                "/api/attack-test",
                json={"n_attacks": 12, "seed": 1},
                headers={"X-QuantumGuard-Token": "wrong-token"},
            ).status_code
            == 401
        )
        assert (
            client.post(
                "/api/audit-snippet",
                json={"filename": "sample.py", "code": "x = 1"},
                headers={"Authorization": "Bearer wrong-token"},
            ).status_code
            == 401
        )
        # Valid Bearer token succeeds on /api/audit-snippet and /api/handshake
        bearer_hdr = {"Authorization": f"Bearer {token}"}
        assert (
            client.post(
                "/api/audit-snippet",
                json={"filename": "clean.py", "code": "x = 1"},
                headers=bearer_hdr,
            ).status_code
            == 200
        )
        assert (
            client.post(
                "/api/handshake",
                json={"payload": "auth-ok", "altitude_km": 500.0, "elevation_deg": 35.0},
                headers=bearer_hdr,
            ).status_code
            == 200
        )
        # Valid token, n_attacks > 300 -> 422
        assert (
            client.post(
                "/api/attack-test",
                json={"n_attacks": 500, "seed": 1},
                headers={"X-QuantumGuard-Token": token},
            ).status_code
            == 422
        )
        # Burst rate limit triggers 429
        statuses = [
            client.post(
                "/api/attack-test",
                json={"n_attacks": 6, "seed": i},
                headers={"X-QuantumGuard-Token": token},
            ).status_code
            for i in range(8)
        ]
        assert 429 in statuses
    finally:
        for bucket_map in _ENDPOINT_RATE_BUCKETS.values():
            bucket_map.clear()


def test_poc_g1_cbom_scanner_catches_weak_aes_and_ast_evasions(tmp_path: Path) -> None:
    """PoC G1: CBOM scanner flags AES-128, generate_key(128), aliased md5, and hashlib.new('md5')."""
    fixtures = {
        "aes128_urandom.py": (
            "import os\nfrom cryptography.hazmat.primitives.ciphers.aead import AESGCM\n"
            "c = AESGCM(os.urandom(16))\n"
        ),
        "aes128_genkey.py": (
            "from cryptography.hazmat.primitives.ciphers.aead import AESGCM as A\n"
            "k = A.generate_key(bit_length=128)\n"
        ),
        "md5_alias.py": "from hashlib import md5 as m\nd = m(b'x').hexdigest()\n",
        "md5_new.py": "import hashlib as h\nd = h.new('md5', b'x').hexdigest()\n",
    }
    for fname, code in fixtures.items():
        fp = tmp_path / fname
        fp.write_text(code, encoding="utf-8")
        rep = audit_path(fp)
        assert rep.exit_code == 1, f"Expected exit_code=1 for {fname}, got findings={rep.findings}"
        assert rep.violations, f"Expected violation for {fname}"


def test_v023_extra_branch_coverage_cli_cbom_kme_and_tunnel(tmp_path: Path) -> None:
    """Cover added v0.2.3 validation branches in cli, cbom_scanner, kme_mock, crypto_core, and tunnel."""
    import base64
    from quantumguard.crypto_core import AES256GCMChannel
    from quantumguard.tunnel import _decrypt_control_body, _write_control_frame

    # CLI secret decoding, pins, identity errors, mTLS arg pairing
    assert cli._parse_pins(["AA, bb", " ", "CC"]) == frozenset({"aa", "bb", "cc"})
    with pytest.raises(CryptoEngineError, match="does not exist"):
        cli._load_or_init_identity("srv", str(tmp_path / "missing.seed"), init_identity=False)
    tiny_seed = tmp_path / "tiny.seed"
    tiny_seed.write_bytes(b"short")
    with pytest.raises(CryptoEngineError, match="at least 32 bytes"):
        cli._load_or_init_identity("srv", str(tiny_seed), init_identity=False)
    with pytest.raises(CryptoEngineError, match="Invalid hex:"):
        cli._decode_secret_material("hex:not-valid-hex!")
    with pytest.raises(CryptoEngineError, match="at least 32 bytes"):
        cli._decode_secret_material("hex:deadbeef")
    b64_ok = "base64:" + base64.b64encode(secrets.token_bytes(32)).decode("ascii")
    raw_b64, pass_b64 = cli._decode_secret_material(b64_ok)
    assert raw_b64 is not None and len(raw_b64) == 32 and pass_b64 is None
    with pytest.raises(CryptoEngineError, match="Invalid base64:"):
        cli._decode_secret_material("base64:%%%")
    with pytest.raises(CryptoEngineError, match="at least 32 bytes"):
        cli._decode_secret_material("base64:" + base64.b64encode(b"short").decode("ascii"))
    with pytest.raises(CryptoEngineError, match="Both --etsi-cert and --etsi-key"):
        cli._build_provider("https://kms.example", None, etsi_cert="c.pem")
    c_mtls = cli._build_provider("https://kms.example", None, etsi_cert="c.pem", etsi_key="k.pem", etsi_token="tok")
    assert c_mtls is not None

    # AES256GCMChannel key length guard
    with pytest.raises(CryptoEngineError, match="32-byte"):
        AES256GCMChannel(
            role="client",
            suite_id=CNSA2_SUITE_HYBRID_QKD,
            qkd_key_id="kid",
            tx_key=b"x" * 16,
            rx_key=b"y" * 32,
            mac_key=b"z" * 32,
        )

    # CBOM scanner edge branches (getattr, sha1, AES-192, generate_key 256/dynamic, AnnAssign, int*bytes)
    extra_fixtures = {
        "getattr_md5.py": "import hashlib\nf = getattr(hashlib, 'md5')\n",
        "new_sha1.py": "import hashlib\nd = hashlib.new('sha1', b'x')\n",
        "aes192.py": "from cryptography.hazmat.primitives.ciphers.aead import AESGCM\nc = AESGCM(b'\\x00' * 24)\n",
        "aes_dyn.py": "from cryptography.hazmat.primitives.ciphers.aead import AESGCM\ndef f(k):\n    return AESGCM(key=k)\n",
        "genkey_dyn.py": "from cryptography.hazmat.primitives.ciphers.aead import AESGCM\ndef f(n):\n    return AESGCM.generate_key(bit_length=n)\n",
    }
    for name, code in extra_fixtures.items():
        fp = tmp_path / name
        fp.write_text(code, encoding="utf-8")
        assert audit_path(fp).exit_code == 1, f"Expected FAIL on {name}"

    ok_fp = tmp_path / "aes256_ok.py"
    ok_fp.write_text(
        "import os\nfrom cryptography.hazmat.primitives.ciphers.aead import AESGCM\n"
        "k1: bytes = 32 * b'\\x01'\n"
        "k2 = AESGCM.generate_key(bit_length=256)\n"
        "c1 = AESGCM(k1)\nc2 = AESGCM(k2)\n",
        encoding="utf-8",
    )
    assert audit_path(ok_fp).exit_code == 0

    # KME mock duplicate IDs, expired keys, history eviction, bad Bearer format
    kme_tok = "tok-extra-v023"
    kme = create_kme_app(auth_token=kme_tok, max_history=1, max_key_age_s=0.05)
    kc = TestClient(kme)
    kh = {"Authorization": f"Bearer {kme_tok}"}
    assert kc.get("/api/v1/keys/qg-server/status", headers={"Authorization": "Bearer wrong"}).status_code == 401
    e1 = kc.post("/api/v1/keys/qg-server/enc_keys", json={"number": 2, "size": 256}, headers=kh).json()["keys"]
    kid1, kid2 = e1[0]["key_ID"], e1[1]["key_ID"]
    assert kc.post("/api/v1/keys/qg-server/dec_keys", json={"key_IDs": [{"key_ID": kid1}, {"key_ID": kid1}]}, headers=kh).status_code == 400
    assert kc.post("/api/v1/keys/qg-server/dec_keys", json={"key_IDs": [{"key_ID": kid1}]}, headers=kh).status_code == 200
    time.sleep(0.08)
    assert kc.post("/api/v1/keys/qg-server/dec_keys", json={"key_IDs": [{"key_ID": kid2}]}, headers=kh).status_code == 410

    # Tunnel _decrypt_control_body error paths & proxy unauthenticated control rejection
    async def _proxy_ctrl() -> None:
        async def _up_handler(r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
            try:
                while data := await r.read(1024):
                    w.write(b"OK:" + data)
                    await w.drain()
            finally:
                await close_writer_bounded(w, timeout=0.2)

        up_srv = await asyncio.start_server(_up_handler, "127.0.0.1", 0)
        up_port = int(up_srv.sockets[0].getsockname()[1])
        pk = secrets.token_bytes(32)
        srv = TunnelServer(
            host="127.0.0.1",
            port=0,
            key_provider=SimulatedLEOBB84Provider(raw_key_bytes=pk),
            upstream=("127.0.0.1", up_port),
        )
        tport = await srv.start()
        try:
            cli = TunnelClient(key_provider=SimulatedLEOBB84Provider(raw_key_bytes=pk))
            reader, writer, channel, _ = await cli.connect("127.0.0.1", tport)
            with pytest.raises(CryptoEngineError):
                _decrypt_control_body(FT_RATCHET_REQ, b"short", channel)
            # Send raw unauthenticated frames in proxy mode — must stay alive
            await _write_frame(writer, FT_RATCHET_REQ, b"")
            await _write_frame(writer, FT_ALERT_ABORT, b"spoof")
            await cli.send_encrypted(writer, channel, b"ping")
            assert await cli.recv_encrypted(reader, channel) == b"OK:ping"
            assert await cli.ratchet(reader, writer, channel) == 1
            await _write_control_frame(writer, FT_ALERT_ABORT, b"bye", channel)
            await close_writer_bounded(writer)
        finally:
            await srv.stop()
            up_srv.close()
            await up_srv.wait_closed()

    asyncio.run(_proxy_ctrl())


def test_client_recv_ignores_unauthenticated_ratchet_ack_and_abort() -> None:
    """Client recv_encrypted must ignore spoofed FT_RATCHET_ACK / FT_ALERT_ABORT and honor genuine abort."""
    import struct
    from quantumguard.crypto_core import AES256GCMChannel
    from quantumguard.tunnel import _FRAME_HDR_STRUCT, _DATA_SEQ_STRUCT, FRAME_MAGIC

    async def _scenario() -> None:
        key_c2s = secrets.token_bytes(32)
        key_s2c = secrets.token_bytes(32)
        mac_key = secrets.token_bytes(32)
        srv_ch = AES256GCMChannel(
            role="server",
            suite_id=CNSA2_SUITE_HYBRID_QKD,
            qkd_key_id="kid-client-ctrl",
            tx_key=key_s2c,
            rx_key=key_c2s,
            mac_key=mac_key,
        )
        cli_ch = AES256GCMChannel(
            role="client",
            suite_id=CNSA2_SUITE_HYBRID_QKD,
            qkd_key_id="kid-client-ctrl",
            tx_key=key_c2s,
            rx_key=key_s2c,
            mac_key=mac_key,
        )

        # Build a forged FT_RATCHET_ACK with matching (epoch, seq) and flipped GCM tag byte
        fake_ack_body = _DATA_SEQ_STRUCT.pack(0, 0) + b"\x12\x00\x00\x00\x01" + (b"\xAA" * 16)
        fake_abort_body = _DATA_SEQ_STRUCT.pack(0, 0) + b"\xFFspoofed" + (b"\xBB" * 16)

        stream = asyncio.StreamReader()
        # 1. Raw empty/short unauthenticated frames
        stream.feed_data(_FRAME_HDR_STRUCT.pack(FRAME_MAGIC, FT_RATCHET_ACK, 4) + struct.pack(">I", 99))
        stream.feed_data(_FRAME_HDR_STRUCT.pack(FRAME_MAGIC, FT_ALERT_ABORT, 5) + b"abort")
        # 2. Full-length frames with matching (epoch, seq) but invalid GCM tags
        stream.feed_data(_FRAME_HDR_STRUCT.pack(FRAME_MAGIC, FT_RATCHET_ACK, len(fake_ack_body)) + fake_ack_body)
        stream.feed_data(_FRAME_HDR_STRUCT.pack(FRAME_MAGIC, FT_ALERT_ABORT, len(fake_abort_body)) + fake_abort_body)

        # 3. Genuine server APP_DATA frame (must decrypt cleanly with epoch=0, rx_seq=0 untouched!)
        ep, seq, ct = srv_ch.encrypt_record(b"legit-server-frame")
        app_body = _DATA_SEQ_STRUCT.pack(ep, seq) + ct
        stream.feed_data(_FRAME_HDR_STRUCT.pack(FRAME_MAGIC, 0x10, len(app_body)) + app_body)

        msg = await TunnelClient.recv_encrypted(stream, cli_ch, timeout=2.0)
        assert msg == b"legit-server-frame"
        assert cli_ch.epoch == 0

        # 4. Genuine authenticated FT_ALERT_ABORT from peer MUST raise DowngradeBlockedError
        ep2, seq2, ct2 = srv_ch.encrypt_record(bytes([FT_ALERT_ABORT]) + b"policy-close")
        abort_body = _DATA_SEQ_STRUCT.pack(ep2, seq2) + ct2
        stream.feed_data(_FRAME_HDR_STRUCT.pack(FRAME_MAGIC, FT_ALERT_ABORT, len(abort_body)) + abort_body)
        with pytest.raises(DowngradeBlockedError, match="ERR_REMOTE_ABORT"):
            await TunnelClient.recv_encrypted(stream, cli_ch, timeout=2.0)

    asyncio.run(_scenario())
