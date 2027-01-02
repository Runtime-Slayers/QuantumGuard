"""Unit & HTTP integration tests for QuantumGuard FIPS 203/204 & ETSI 014 crypto core."""

from __future__ import annotations

import base64
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import ssl
import threading
import time
import uuid

from cryptography.exceptions import InvalidTag
import pytest

from quantumguard.crypto_core import (
    AES256GCMChannel,
    CNSA2_SUITE_HYBRID_QKD,
    CNSA2_SUITE_PQC_ONLY,
    CryptoEngineError,
    Etsi014Client,
    HybridEphemeralInitiator,
    IdentityKeyPair,
    MLDSA87_PK_BYTES,
    MLDSA87_SIG_BYTES,
    MLKEM1024_CT_BYTES,
    MLKEM1024_EK_BYTES,
    MLKEM1024_SS_BYTES,
    P384_POINT_BYTES,
    RFC10024_SECP384_MLKEM1024_SHARE_BYTES,
    SimulatedLEOBB84Provider,
    WegmanCarterMAC,
    compute_leo_decoy_bb84_telemetry,
    derive_hybrid_session_keys,
    generate_uuidv7,
    responder_encapsulate_hybrid,
    verify_fips_sizes,
)


def test_fips_203_204_exact_sizes() -> None:
    report = verify_fips_sizes()
    assert report.mlkem_roundtrip_ok is True
    assert report.mldsa_roundtrip_ok is True
    assert report.mlkem1024_ek_bytes == MLKEM1024_EK_BYTES == 1568
    assert report.mlkem1024_ct_bytes == MLKEM1024_CT_BYTES == 1568
    assert report.mlkem1024_ss_bytes == MLKEM1024_SS_BYTES == 32
    assert report.mldsa87_pk_bytes == MLDSA87_PK_BYTES == 2592
    assert report.mldsa87_sig_bytes == MLDSA87_SIG_BYTES == 4627
    assert report.p384_point_bytes == P384_POINT_BYTES == 97
    assert report.hybrid_share_bytes == RFC10024_SECP384_MLKEM1024_SHARE_BYTES == 1665


def test_identity_keypair_sign_verify_and_seed() -> None:
    seed = os.urandom(32)
    kp1 = IdentityKeyPair.from_seed("node-alpha", seed)
    kp2 = IdentityKeyPair.from_seed("node-alpha", seed)
    assert kp1.public_bytes == kp2.public_bytes
    assert len(kp1.public_bytes) == 2592
    assert len(kp1.fingerprint()) == 24

    msg = b"QuantumGuard-MLDSA87-Transcript"
    sig = kp1.sign(msg)
    assert len(sig) == 4627
    IdentityKeyPair.verify_with_public_bytes(kp2.public_bytes, sig, msg)

    with pytest.raises(CryptoEngineError):
        IdentityKeyPair.verify_with_public_bytes(kp2.public_bytes, sig, msg + b"x")


def test_hybrid_ephemeral_kem_roundtrip() -> None:
    init = HybridEphemeralInitiator.generate()
    c_share = init.client_share
    assert len(c_share) == 1665

    s_share, s_p384, s_mlkem = responder_encapsulate_hybrid(c_share)
    assert len(s_share) == 97 + 1568 == 1665
    c_p384, c_mlkem = init.complete(s_share)
    assert c_p384 == s_p384
    assert c_mlkem == s_mlkem
    assert len(c_p384) == 48
    assert len(c_mlkem) == 32


def test_simulated_leo_bb84_provider_and_replay_block() -> None:
    loss_db, qber, skr = compute_leo_decoy_bb84_telemetry(altitude_km=500.0, elevation_deg=45.0)
    assert 20.0 <= loss_db <= 55.0
    assert 0.0 < qber < 0.11
    assert skr > 0.0

    pool_secret = b"Test-Synchronized-KMS-Pool-32Bytes!!"
    kms_alice = SimulatedLEOBB84Provider(kms_pool_secret=pool_secret, max_consumed_ids=2, max_key_age_s=60.0)
    kms_bob = SimulatedLEOBB84Provider(kms_pool_secret=pool_secret, max_consumed_ids=2, max_key_age_s=60.0)

    t0 = time.perf_counter()
    k_enc = kms_alice.get_key("bob-sae", size_bits=256)
    assert len(k_enc.key_bytes) == 32
    k_dec = kms_bob.get_key_with_ids("bob-sae", k_enc.key_id)
    assert (time.perf_counter() - t0) < 0.05  # sub-millisecond pooled execution (well under budget)
    assert k_dec.key_bytes == k_enc.key_bytes

    # Consuming the same QKD key_ID twice must be rejected
    with pytest.raises(CryptoEngineError, match="already consumed"):
        kms_bob.get_key_with_ids("bob-sae", k_enc.key_id)

    # Evict LRU cache with 3 more keys and verify expired UUIDv7 key is still rejected via TTL + floor
    old_kid = str(generate_uuidv7(timestamp_ms=(time.time_ns() // 1_000_000) - 120_000))
    evicted_window_kid = str(generate_uuidv7(timestamp_ms=(time.time_ns() // 1_000_000) - 5_000))
    for _ in range(3):
        fresh = kms_alice.get_key("bob-sae", size_bits=256)
        kms_bob.get_key_with_ids("bob-sae", fresh.key_id)
    with pytest.raises(CryptoEngineError, match="expired"):
        kms_bob.get_key_with_ids("bob-sae", old_kid)
    with pytest.raises(CryptoEngineError, match="eviction floor"):
        kms_bob.get_key_with_ids("bob-sae", evicted_window_kid)

    with pytest.raises(CryptoEngineError, match="Malformed"):
        kms_bob.get_key_with_ids("bob-sae", "not-a-uuid")


def test_etsi_014_http_client_integration() -> None:
    key_id = str(uuid.uuid4())
    raw_qkd = os.urandom(32)
    b64_qkd = base64.b64encode(raw_qkd).decode("ascii")

    class _MockEtsiHandler(BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: object) -> None:
            return

        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(length) or b"{}")
            if self.path.endswith("/enc_keys"):
                resp = {
                    "keys": [{"key_ID": key_id, "key": b64_qkd}],
                    "qber": 0.018,
                    "skr_bps": 4200.0,
                    "channel_loss_db": 33.4,
                }
            elif self.path.endswith("/dec_keys"):
                req_id = body["key_IDs"][0]["key_ID"]
                resp = {"keys": [{"key_ID": req_id, "key": b64_qkd}]}
            else:
                self.send_response(404)
                self.end_headers()
                return
            payload = json.dumps(resp).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

    srv = ThreadingHTTPServer(("127.0.0.1", 0), _MockEtsiHandler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        client = Etsi014Client(f"http://127.0.0.1:{port}")
        enc_key = client.get_key("peer-sae", size_bits=256)
        dec_key = client.get_key_with_ids("peer-sae", enc_key.key_id)
        assert enc_key.key_id == key_id
        assert enc_key.key_bytes == raw_qkd
        assert dec_key.key_bytes == raw_qkd
        assert enc_key.provider_type == "ETSI-GS-QKD-014-REST"
    finally:
        srv.shutdown()
        srv.server_close()
        t.join(timeout=2.0)


def test_etsi_014_client_custom_ca_bundle(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    ca_file = tmp_path / "custom-ca.pem"
    ca_file.touch()
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    requested_ca_locations: list[dict[str, str]] = []

    def create_default_context(**kwargs: str) -> ssl.SSLContext:
        requested_ca_locations.append(kwargs)
        return context

    monkeypatch.setattr(ssl, "create_default_context", create_default_context)
    client = Etsi014Client("https://kms.example", verify_tls=str(ca_file))
    http_client = client._client()
    try:
        assert requested_ca_locations == [{"cafile": str(ca_file)}]
        assert context.verify_mode == ssl.CERT_REQUIRED
        assert context.check_hostname is True
    finally:
        http_client.close()


def test_etsi_014_client_custom_ca_directory(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    ca_directory = tmp_path / "custom-ca-dir"
    ca_directory.mkdir()
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    requested_ca_locations: list[dict[str, str]] = []

    def create_default_context(**kwargs: str) -> ssl.SSLContext:
        requested_ca_locations.append(kwargs)
        return context

    monkeypatch.setattr(ssl, "create_default_context", create_default_context)
    client = Etsi014Client("https://kms.example", verify_tls=str(ca_directory))
    http_client = client._client()
    try:
        assert requested_ca_locations == [{"capath": str(ca_directory)}]
        assert context.verify_mode == ssl.CERT_REQUIRED
        assert context.check_hostname is True
    finally:
        http_client.close()


def test_etsi_014_client_preserves_httpx_default_trust_store(monkeypatch: pytest.MonkeyPatch) -> None:
    client_options: dict[str, object] = {}

    def create_client(**kwargs: object) -> None:
        client_options.update(kwargs)

    monkeypatch.setattr("quantumguard.crypto_core.httpx.Client", create_client)
    client = Etsi014Client("https://kms.example")

    assert client._client() is None
    assert client_options["verify"] is True


def test_etsi_014_insecure_http_opt_in_does_not_disable_tls_verification(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    client_options: dict[str, object] = {}

    def create_client(**kwargs: object) -> None:
        client_options.update(kwargs)

    monkeypatch.setattr("quantumguard.crypto_core.httpx.Client", create_client)
    client = Etsi014Client(
        "http://kms.example", verify_tls=False, allow_insecure_http=True
    )

    assert client._client() is None
    assert client_options["verify"] is True
    with pytest.raises(CryptoEngineError, match="disabled TLS certificate verification"):
        Etsi014Client(
            "https://kms.example", verify_tls=False, allow_insecure_http=True
        )


def test_etsi_014_client_fails_closed_if_tls_setting_changes() -> None:
    client = Etsi014Client("https://kms.example")
    client.verify_tls = False

    with pytest.raises(CryptoEngineError, match="must remain enabled"):
        client._client()


def test_dependent_key_binding_and_aead_ratchet() -> None:
    p384 = os.urandom(48)
    mlk = os.urandom(32)
    qkd = os.urandom(32)
    tx = b"transcript-v1"
    kid = str(uuid.uuid4())

    m1 = derive_hybrid_session_keys(p384, mlk, qkd, tx, CNSA2_SUITE_HYBRID_QKD, kid)
    m2 = derive_hybrid_session_keys(p384, mlk, qkd, tx, CNSA2_SUITE_HYBRID_QKD, str(uuid.uuid4()))
    m3 = derive_hybrid_session_keys(p384, mlk, qkd, tx + b"!", CNSA2_SUITE_HYBRID_QKD, kid)
    m4 = derive_hybrid_session_keys(p384, mlk, b"", tx, CNSA2_SUITE_PQC_ONLY, "NONE")

    assert m1.c2s_key != m2.c2s_key
    assert m1.c2s_key != m3.c2s_key
    assert m1.c2s_key != m4.c2s_key
    assert m1.c2s_key != m1.s2c_key

    ch_c = AES256GCMChannel.from_session_material("client", m1)
    ch_s = AES256GCMChannel.from_session_material("server", m1)

    epoch, seq, ct = ch_c.encrypt_record(b"classified-telemetry")
    assert ch_s.decrypt_record(epoch, seq, ct) == b"classified-telemetry"

    # Replay same sequence number rejected
    with pytest.raises(CryptoEngineError, match="Sequence replay"):
        ch_s.decrypt_record(epoch, seq, ct)

    # Tampered ciphertext rejected
    epoch2, seq2, ct2 = ch_c.encrypt_record(b"frame-2")
    tampered = ct2[:-1] + bytes([ct2[-1] ^ 0xFF])
    with pytest.raises(InvalidTag):
        ch_s.decrypt_record(epoch2, seq2, tampered)
    # Restore clean decrypt on seq2 before ratchet
    assert ch_s.decrypt_record(epoch2, seq2, ct2) == b"frame-2"

    # Ratchet synchronizes forward epoch and invalidates old epoch frames
    assert ch_c.ratchet() == 1
    assert ch_s.ratchet() == 1
    e3, s3, ct3 = ch_c.encrypt_record(b"post-ratchet-secret")
    assert e3 == 1 and s3 == 0
    assert ch_s.decrypt_record(e3, s3, ct3) == b"post-ratchet-secret"
    with pytest.raises(CryptoEngineError, match=r"Epoch mismatch|Grace-epoch sequence replay"):
        ch_s.decrypt_record(0, 0, ct)


def test_wegman_carter_mac() -> None:
    mac = WegmanCarterMAC(os.urandom(32))
    tag0 = mac.tag(b"control-ack", seq=0)
    assert len(tag0) == 16
    assert mac.verify(b"control-ack", seq=1, mac_tag=tag0) is False
    assert mac.verify(b"tampered", seq=0, mac_tag=tag0) is False
    # Failed verify probes must NOT block subsequent legitimate verification for seq=0
    assert mac.verify(b"control-ack", seq=0, mac_tag=tag0) is True
    # Replayed successful verify for seq=0 must be rejected
    assert mac.verify(b"control-ack", seq=0, mac_tag=tag0) is False


def test_wegman_carter_mac_hardening_guards() -> None:
    # Degenerate zero polynomial key H=0 rejected
    with pytest.raises(CryptoEngineError, match="degenerate zero polynomial key"):
        WegmanCarterMAC(b"\x00" * 16 + os.urandom(16))

    mac = WegmanCarterMAC(b"\x01" + os.urandom(31))
    # Out-of-range seq rejected in both tag() and verify()
    for bad_seq in (-1, 1 << 64):
        with pytest.raises(CryptoEngineError, match="sequence number out of range"):
            mac.tag(b"msg", seq=bad_seq)
        with pytest.raises(CryptoEngineError, match="sequence number out of range"):
            mac.verify(b"msg", seq=bad_seq, mac_tag=b"\x00" * 16)

    # Reusing seq in tag() on the same instance raises CryptoEngineError
    good_tag = mac.tag(b"launch-order-1", seq=42)
    with pytest.raises(CryptoEngineError, match="OTP sequence number reused"):
        mac.tag(b"launch-order-2", seq=42)

    # Failed verify does not DoS valid verify; second valid verify is blocked as replay
    bad_tag = bytes([good_tag[0] ^ 0xFF]) + good_tag[1:]
    assert mac.verify(b"launch-order-1", seq=42, mac_tag=bad_tag) is False
    assert mac.verify(b"launch-order-1", seq=42, mac_tag=good_tag) is True
    assert mac.verify(b"launch-order-1", seq=42, mac_tag=good_tag) is False


def test_wegman_carter_mac_key_scoped_and_concurrent_guards() -> None:
    import concurrent.futures

    shared_key = b"\x02" + os.urandom(31)
    mac_a = WegmanCarterMAC(shared_key)
    mac_b = WegmanCarterMAC(shared_key)

    # Instance A signs seq=0; Instance B (same key) can verify once, cannot re-sign or replay
    t0 = mac_a.tag(b"frame-a", seq=0)
    with pytest.raises(CryptoEngineError, match="OTP sequence number reused"):
        mac_b.tag(b"frame-b", seq=0)
    assert mac_b.verify(b"frame-a", seq=0, mac_tag=t0) is True
    assert mac_a.verify(b"frame-a", seq=0, mac_tag=t0) is False

    # AES256GCMChannel.new_control_mac() caches per-epoch instance and rotates on ratchet()
    ch = AES256GCMChannel(
        role="client",
        suite_id=CNSA2_SUITE_HYBRID_QKD,
        qkd_key_id="kid-cache",
        tx_key=os.urandom(32),
        rx_key=os.urandom(32),
        mac_key=b"\x03" + os.urandom(31),
    )
    m1 = ch.new_control_mac()
    m2 = ch.new_control_mac()
    assert m1 is m2
    ctag = m1.tag(b"ctrl-0", seq=0)
    with pytest.raises(CryptoEngineError, match="OTP sequence number reused"):
        m2.tag(b"ctrl-0-dup", seq=0)
    assert m2.verify(b"ctrl-0", seq=0, mac_tag=ctag) is True
    assert m1.verify(b"ctrl-0", seq=0, mac_tag=ctag) is False

    ch.ratchet()
    m3 = ch.new_control_mac()
    assert m3 is not m1
    assert len(m3.tag(b"ctrl-new-epoch", seq=0)) == 16

    # Concurrent tag() and verify() on same seq: exactly one winner each
    def try_tag(_: int) -> bool:
        try:
            mac_a.tag(b"race", seq=77)
            return True
        except CryptoEngineError:
            return False

    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
        tag_wins = sum(ex.map(try_tag, range(16)))
    assert tag_wins == 1

    race_mac = WegmanCarterMAC(b"\x04" + os.urandom(31))
    race_tag = race_mac.tag(b"race-v", seq=9)
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
        verify_wins = sum(ex.map(lambda _: race_mac.verify(b"race-v", seq=9, mac_tag=race_tag), range(16)))
    assert verify_wins == 1
