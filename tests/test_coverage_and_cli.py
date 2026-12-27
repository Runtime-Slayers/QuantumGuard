# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Runtime-Slayers Contributors
"""Real unit & CLI tests covering cli.py, guard.py, crypto_core.py, tunnel.py, and sidechannel.py branches."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import secrets
import struct
import threading
import time
import uuid
from pathlib import Path
from unittest.mock import patch

import httpx
import pytest

from quantumguard import cli
from quantumguard.crypto_core import (
    AES256GCMChannel,
    CNSA2_SUITE_HYBRID_QKD,
    CNSA2_SUITE_PQC_ONLY,
    CryptoEngineError,
    Etsi014Client,
    HybridEphemeralInitiator,
    IdentityKeyPair,
    PROTOCOL_VERSION,
    RFC10024_SECP384_MLKEM1024_GROUP_ID,
    SimulatedLEOBB84Provider,
    WegmanCarterMAC,
    _h2,
    derive_hybrid_session_keys,
    generate_uuidv7,
    responder_encapsulate_hybrid,
    zeroize_bytes,
)
from quantumguard.guard import (
    BIN_PROTO_TAG,
    DowngradeBlockedError,
    HandshakeFirewall,
    SecurityPolicy,
    _send_raw_attack_frame,
    canonical_bytes,
    decode_client_hello_bin,
    decode_server_hello_bin,
    encode_client_hello_bin,
    encode_server_hello_bin,
)
from quantumguard.sidechannel import (
    compute_welch_t_abs,
    crop_pooled_percentiles,
    run_dudect_test,
    run_tec_91011_suite,
)
from quantumguard.tunnel import (
    FRAME_MAGIC,
    FT_ALERT_ABORT,
    FT_APP_DATA,
    FT_CLIENT_FINISH,
    FT_CLIENT_HELLO,
    FT_RATCHET_ACK,
    MAX_FRAME_BYTES,
    TunnelClient,
    TunnelServer,
    _decrypt_app_data_body,
    _write_app_data_frame,
    _write_frame,
    decode_wire_frame_bytes,
    parse_json_frame_dict,
)


def test_cli_helpers_and_subcommands(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    assert cli._parse_host_port("127.0.0.1:8443") == ("127.0.0.1", 8443)
    with pytest.raises(ValueError, match="Expected host:port"):
        cli._parse_host_port("no-port-here")

    # _build_provider paths (fail-closed defaults in v0.2.3)
    assert isinstance(cli._build_provider("https://kms.example", None), Etsi014Client)
    assert isinstance(cli._build_provider("http://127.0.0.1:9999", None, insecure_dev=True), Etsi014Client)
    with pytest.raises(CryptoEngineError, match="Refusing non-HTTPS"):
        cli._build_provider("http://127.0.0.1:9999", None)
    p_sec = cli._build_provider(None, "s" * 32)
    assert isinstance(p_sec, SimulatedLEOBB84Provider)
    monkeypatch.setenv("QUANTUMGUARD_KMS_POOL_SECRET", "e" * 32)
    assert isinstance(cli._build_provider(None, None), SimulatedLEOBB84Provider)
    monkeypatch.delenv("QUANTUMGUARD_KMS_POOL_SECRET", raising=False)
    with pytest.raises(CryptoEngineError, match="Refusing to start without key material"):
        cli._build_provider(None, None)
    with pytest.warns(RuntimeWarning):
        assert isinstance(cli._build_provider(None, None, insecure_dev=True), SimulatedLEOBB84Provider)

    # audit subcommand (clean + vulnerable + JSON output)
    out_cbom = tmp_path / "cbom.json"
    pkg_dir = Path(__file__).resolve().parent.parent / "quantumguard"
    assert cli.main(["audit", str(pkg_dir), "--output", str(out_cbom)]) == 0
    assert out_cbom.exists()
    bad_file = tmp_path / "bad.py"
    bad_file.write_text("import hashlib\nd = hashlib.md5(b'x').hexdigest()\n", encoding="utf-8")
    assert cli.main(["audit", str(bad_file)]) == 1

    # bench & attack-test subcommands (small fast params)
    assert cli.main(["bench", "--handshakes", "2", "--payload-mb", "1", "--chunk-kb", "64"]) == 0
    assert cli.main(["attack-test", "--spawn-local", "--count", "12", "--seed", "3"]) == 0

    # sidechannel-check (JSON + table)
    assert cli.main(["sidechannel-check", "--samples", "2000", "--warmup", "50", "--json"]) == 0
    assert cli.main(["sidechannel-check", "--samples", "2000", "--warmup", "50"]) == 0

    # demo & kme-mock dispatch with uvicorn.run mocked
    with patch("uvicorn.run") as mock_run:
        assert cli.main(["demo", "--host", "127.0.0.1", "--port", "9091"]) == 0
        assert cli.main(["kme-mock", "--host", "127.0.0.1", "--port", "9092"]) == 0
        assert mock_run.call_count == 2

    # serve & connect bridge dispatch with serve_forever mocked
    with patch.object(TunnelServer, "serve_forever", side_effect=KeyboardInterrupt):
        assert cli.main(["serve", "--listen", "127.0.0.1:0", "--pool-secret", "p" * 32]) == 0
    with patch("quantumguard.cli.run_local_proxy_bridge") as mock_bridge:
        async def _fake_bridge(*_a: object, **_k: object) -> object:
            class _Srv:
                async def __aenter__(self) -> "_Srv":
                    return self
                async def __aexit__(self, *_x: object) -> None:
                    return None
                async def serve_forever(self) -> None:
                    raise KeyboardInterrupt
            return _Srv()
        mock_bridge.side_effect = _fake_bridge
        assert cli.main(["connect", "--peer", "127.0.0.1:9999", "--listen", "127.0.0.1:0", "--pool-secret", "p" * 32, "--allow-unpinned"]) == 0


def test_cli_connect_oneshot_against_live_server() -> None:
    secret = "k" * 40
    srv_ready = threading.Event()
    port_holder: list[int] = []
    stop_ev: list[asyncio.Event] = []
    loop_holder: list[asyncio.AbstractEventLoop] = []

    def _serve() -> None:
        async def _main() -> None:
            loop_holder.append(asyncio.get_running_loop())
            ev = asyncio.Event()
            stop_ev.append(ev)
            prov = SimulatedLEOBB84Provider(kms_pool_secret=secret.encode("utf-8"))
            srv = TunnelServer(host="127.0.0.1", port=0, key_provider=prov)
            port_holder.append(await srv.start())
            srv_ready.set()
            await ev.wait()
            await srv.stop()

        asyncio.run(_main())

    th = threading.Thread(target=_serve, daemon=True)
    th.start()
    assert srv_ready.wait(timeout=5.0)
    try:
        rc = cli.main(["connect", "--peer", f"127.0.0.1:{port_holder[0]}", "--pool-secret", secret, "--allow-unpinned", "--message", "cli-ok"])
        assert rc == 0
    finally:
        loop_holder[0].call_soon_threadsafe(stop_ev[0].set)
        th.join(timeout=5.0)


def test_crypto_core_validation_and_edge_branches() -> None:
    zeroize_bytes(None)
    zeroize_bytes(bytearray())
    ro = memoryview(b"readonly-bytes")
    with pytest.raises(TypeError):
        zeroize_bytes(ro)
    assert _h2(0.0) == 0.0 and _h2(1.0) == 0.0

    with pytest.raises(CryptoEngineError):
        IdentityKeyPair.from_seed("x", b"short")
    with pytest.raises(CryptoEngineError):
        IdentityKeyPair.verify_with_public_bytes(b"short", b"x" * 4627, b"m")
    with pytest.raises(CryptoEngineError):
        IdentityKeyPair.verify_with_public_bytes(b"x" * 2592, b"short", b"m")

    with pytest.raises(CryptoEngineError):
        SimulatedLEOBB84Provider()
    with pytest.raises(CryptoEngineError):
        SimulatedLEOBB84Provider(kms_pool_secret=b"short")
    with pytest.raises(CryptoEngineError):
        SimulatedLEOBB84Provider(kms_pool_secret=b"s" * 32, max_consumed_ids=0)
    with pytest.raises(CryptoEngineError):
        SimulatedLEOBB84Provider(kms_pool_secret=b"s" * 32, max_key_age_s=0.0)
    with pytest.raises(CryptoEngineError):
        SimulatedLEOBB84Provider(kms_pool_secret=b"s" * 32, pool_batch_size=0)

    prov = SimulatedLEOBB84Provider(kms_pool_secret=b"s" * 32, max_consumed_ids=2, pool_batch_size=2)
    k1 = prov.get_key("srv", 256)
    with pytest.raises(CryptoEngineError):
        prov.get_key("srv", 128)
    with pytest.raises(CryptoEngineError):
        prov.get_key_with_ids("srv", "not-a-uuid")
    prov.get_key_with_ids("srv", k1.key_id)
    # Trigger LRU eviction floor
    k2 = prov.get_key("srv", 256)
    k3 = prov.get_key("srv", 256)
    prov.get_key_with_ids("srv", k2.key_id)
    prov.get_key_with_ids("srv", k3.key_id)
    old_uuidv7 = str(generate_uuidv7(timestamp_ms=(time.time_ns() // 1_000_000) - 600_000))
    with pytest.raises(CryptoEngineError, match="expired"):
        prov.get_key_with_ids("srv", old_uuidv7)

    # Etsi014Client edge validation
    with pytest.raises(CryptoEngineError, match="unencrypted HTTP"):
        Etsi014Client("http://example.com:8443")
    with pytest.raises(CryptoEngineError, match="disabled TLS certificate verification"):
        Etsi014Client("https://example.com:8443", verify_tls=False)
    with pytest.raises(CryptoEngineError, match="Unsupported"):
        Etsi014Client("ftp://127.0.0.1:21")
    with pytest.raises(CryptoEngineError):
        Etsi014Client._extract_valid_key("not-dict")
    with pytest.raises(CryptoEngineError):
        Etsi014Client._extract_valid_key({"keys": []})
    with pytest.raises(CryptoEngineError):
        Etsi014Client._extract_valid_key({"keys": [{"key_ID": 123, "key": "abc"}]})
    with pytest.raises(CryptoEngineError):
        Etsi014Client._extract_valid_key({"keys": [{"key_ID": "bad", "key": "!!!"}]})
    with pytest.raises(CryptoEngineError):
        Etsi014Client._extract_valid_key({"keys": [{"key_ID": str(uuid.uuid4()), "key": base64.b64encode(b"short").decode()}]})
    with pytest.raises(CryptoEngineError):
        Etsi014Client._extract_valid_key(
            {"keys": [{"key_ID": str(uuid.uuid4()), "key": base64.b64encode(b"x" * 32).decode()}]},
            expected_id=str(uuid.uuid4()),
        )
    client = Etsi014Client("http://127.0.0.1:8443")
    with pytest.raises(CryptoEngineError):
        client.get_key_with_ids("srv", "not-a-uuid")
    assert isinstance(client._client(), httpx.Client)

    # WegmanCarterMAC & hybrid share & HKDF & AES256GCMChannel guards
    with pytest.raises(CryptoEngineError):
        WegmanCarterMAC(b"short")
    eph = HybridEphemeralInitiator.generate()
    with pytest.raises(CryptoEngineError):
        eph.complete(b"short")
    with pytest.raises(CryptoEngineError):
        responder_encapsulate_hybrid(b"short")
    with pytest.raises(CryptoEngineError):
        derive_hybrid_session_keys(b"x" * 16, b"y" * 32, b"z" * 32, b"t", CNSA2_SUITE_HYBRID_QKD, "id")
    with pytest.raises(CryptoEngineError):
        derive_hybrid_session_keys(b"x" * 48, b"y" * 16, b"z" * 32, b"t", CNSA2_SUITE_HYBRID_QKD, "id")
    with pytest.raises(CryptoEngineError):
        derive_hybrid_session_keys(b"x" * 48, b"y" * 32, b"short", b"t", CNSA2_SUITE_HYBRID_QKD, "id")
    mat = derive_hybrid_session_keys(b"x" * 48, b"y" * 32, b"", b"t", CNSA2_SUITE_PQC_ONLY, "")
    with pytest.raises(CryptoEngineError):
        AES256GCMChannel.from_session_material("bogus", mat)
    ch = AES256GCMChannel.from_session_material("client", mat)
    assert isinstance(ch.new_control_mac(), WegmanCarterMAC)
    ch.epoch = 1 << 32
    with pytest.raises(CryptoEngineError):
        ch.encrypt_record(b"x")
    ch.epoch = 0
    ch.tx_seq = 1 << 64
    with pytest.raises(CryptoEngineError):
        ch.encrypt_record(b"x")
    ch.epoch = (1 << 32) - 1
    with pytest.raises(CryptoEngineError):
        ch.ratchet()


def test_guard_negative_validation_branches() -> None:
    cli_id = IdentityKeyPair.generate("cli")
    srv_id = IdentityKeyPair.generate("srv")
    eph = HybridEphemeralInitiator.generate()
    kid = str(generate_uuidv7())
    with pytest.raises(CryptoEngineError):
        encode_client_hello_bin(cli_id, "x" * 300, eph.client_share, kid)
    with pytest.raises(CryptoEngineError):
        encode_client_hello_bin(cli_id, CNSA2_SUITE_HYBRID_QKD, eph.client_share, kid, client_nonce=b"short")

    ch_raw, ch_dec = encode_client_hello_bin(cli_id, CNSA2_SUITE_HYBRID_QKD, eph.client_share, kid)
    assert decode_client_hello_bin(ch_raw).suite_id == CNSA2_SUITE_HYBRID_QKD
    with pytest.raises(DowngradeBlockedError, match="Trailing"):
        decode_client_hello_bin(ch_raw + b"\x00")
    sh_raw, _ = encode_server_hello_bin(srv_id, ch_raw, CNSA2_SUITE_HYBRID_QKD, eph.client_share, kid, 0.01, 30.0, ch_dec.client_nonce)
    assert decode_server_hello_bin(sh_raw).qkd_key_id == kid
    with pytest.raises(DowngradeBlockedError, match="Trailing"):
        decode_server_hello_bin(sh_raw + b"\x00")

    # Pinned identity firewall checks + negative branches
    pin_fw = HandshakeFirewall(SecurityPolicy(trusted_peer_fingerprints=frozenset({"0" * 24})))
    dec_untrusted, _ = pin_fw.inspect_client_hello_bin(ch_raw)
    assert not dec_untrusted.allowed and dec_untrusted.reason_code == "ERR_UNTRUSTED_IDENTITY"
    dec_srv_untrusted, _ = pin_fw.inspect_server_hello_bin(sh_raw, ch_dec)
    assert not dec_srv_untrusted.allowed and dec_srv_untrusted.reason_code == "ERR_UNTRUSTED_SERVER_ID"

    # Version, QKD stripped, stale timestamp, zero UUID, bad MLDSA size
    fw = HandshakeFirewall(SecurityPolicy(require_qkd_binding=True))
    bad_ver, _ = encode_client_hello_bin(cli_id, CNSA2_SUITE_HYBRID_QKD, eph.client_share, kid, version_tag=b"QG1X")
    assert fw.inspect_client_hello_bin(bad_ver)[0].reason_code == "ERR_VERSION_DOWNGRADE"
    pqc_only, _ = encode_client_hello_bin(cli_id, CNSA2_SUITE_PQC_ONLY, eph.client_share, "")
    assert fw.inspect_client_hello_bin(pqc_only)[0].reason_code == "ERR_QKD_STRIPPED"
    stale_ts, _ = encode_client_hello_bin(cli_id, CNSA2_SUITE_HYBRID_QKD, eph.client_share, kid, timestamp=1.0)
    assert fw.inspect_client_hello_bin(stale_ts)[0].reason_code == "ERR_STALE_TIMESTAMP"
    zero_kid, _ = encode_client_hello_bin(cli_id, CNSA2_SUITE_HYBRID_QKD, eph.client_share, "00000000-0000-0000-0000-000000000000")
    assert fw.inspect_client_hello_bin(zero_kid)[0].reason_code == "ERR_MISSING_QKD_KEY_ID"

    # JSON ServerHello firewall checks
    base_ch_json = {
        "version": PROTOCOL_VERSION,
        "suite_id": CNSA2_SUITE_HYBRID_QKD,
        "kem_group_id": RFC10024_SECP384_MLKEM1024_GROUP_ID,
        "hybrid_share_b64": base64.b64encode(eph.client_share).decode(),
        "qkd_key_id": str(generate_uuidv7()),
        "client_nonce_hex": secrets.token_hex(32),
        "timestamp": time.time(),
        "client_mldsa_pk_b64": base64.b64encode(cli_id.public_bytes).decode(),
    }
    base_ch_json["client_sig_b64"] = base64.b64encode(cli_id.sign(b"QG2-CH|" + canonical_bytes(base_ch_json))).decode()
    assert fw.inspect_client_hello(base_ch_json).allowed
    assert fw.inspect_server_hello({"version": "OLD"}, base_ch_json).reason_code in {"ERR_SERVER_VERSION_DOWNGRADE", "ERR_SERVER_SIG_OR_FORMAT"}
    assert fw.inspect_client_hello({**base_ch_json, "qkd_key_id": "not-uuid", "client_nonce_hex": secrets.token_hex(32)}).reason_code == "ERR_BAD_QKD_KEY_ID"

    # Unreachable host in _send_raw_attack_frame
    acc, code = asyncio.run(_send_raw_attack_frame("127.0.0.1", 1, FT_CLIENT_HELLO, b"x", timeout=0.2))
    assert not acc and code.startswith("CONN_ERR:")
    assert hashlib.sha384(BIN_PROTO_TAG).digest()


def test_tec_wc_timing_probe_excludes_replay_state(monkeypatch: pytest.MonkeyPatch) -> None:
    from quantumguard import sidechannel

    probe_calls = {"wegman_carter_mac_verify": 0}

    def _fail_if_verify_is_called(*_args: object, **_kwargs: object) -> bool:
        pytest.fail("the timing probe must exclude the replay-state wrapper")

    monkeypatch.setattr(WegmanCarterMAC, "verify", _fail_if_verify_is_called)

    def _capture_probe(**kwargs) -> sidechannel.DudectPathResult:
        name = kwargs["name"]
        description = kwargs["description"]
        class0_inputs = kwargs["class0_inputs"]
        class1_inputs = kwargs["class1_inputs"]
        target_fn = kwargs["target_fn"]
        threshold = kwargs["threshold"]
        verdict = "PASS"
        welch_t_abs = 2.0
        if name == "wegman_carter_mac_verify":
            probe_calls[name] += 1
            verdict = "WARN/INVESTIGATE"
            welch_t_abs = 8.0
            if probe_calls[name] == 1:
                assert class0_inputs[0][0] is not class0_inputs[1][0]
                assert class1_inputs[0][0] is not class1_inputs[1][0]
                assert target_fn(class0_inputs[0]) is False
                assert target_fn(class1_inputs[0]) is False
        return sidechannel.DudectPathResult(
            name=name,
            description=description,
            samples_per_class=len(class0_inputs),
            cropped_n0=len(class0_inputs),
            cropped_n1=len(class1_inputs),
            mean_ns_class0=1.0,
            mean_ns_class1=1.0,
            stdev_ns_class0=1.0,
            stdev_ns_class1=1.0,
            welch_t_abs=welch_t_abs,
            welch_t_raw_abs=welch_t_abs,
            threshold=threshold,
            verdict=verdict,
        )

    monkeypatch.setattr(sidechannel, "run_dudect_test", _capture_probe)
    report = run_tec_91011_suite(samples_per_class=2000, warmup_samples=0)
    assert report.all_passed
    assert report.results[0].strict_gate is False
    assert report.results[0].verdict == "WARN/INVESTIGATE"
    assert probe_calls["wegman_carter_mac_verify"] == 3
    monkeypatch.setattr(cli, "run_tec_91011_suite", lambda **_kwargs: report)
    assert cli.main(["sidechannel-check", "--samples", "2000", "--strict"]) == 0


def test_tunnel_and_sidechannel_edge_branches() -> None:
    with pytest.raises(CryptoEngineError):
        parse_json_frame_dict(b'{"a": NaN}')
    with pytest.raises(CryptoEngineError):
        decode_wire_frame_bytes(b"short")
    with pytest.raises(CryptoEngineError):
        decode_wire_frame_bytes(FRAME_MAGIC + struct.pack(">BI", FT_APP_DATA, 10) + b"123")
    with pytest.raises(CryptoEngineError):
        _decrypt_app_data_body(b"short", None)  # type: ignore[arg-type]

    async def _wire_checks() -> None:
        class _W:
            def writelines(self, _p: object) -> None:
                pass
            async def drain(self) -> None:
                pass
        with pytest.raises(CryptoEngineError):
            await _write_frame(_W(), FT_APP_DATA, b"x" * (MAX_FRAME_BYTES + 1))  # type: ignore[arg-type]
        with pytest.raises(CryptoEngineError):
            await _write_app_data_frame(_W(), 0, 0, b"x" * (MAX_FRAME_BYTES + 1))  # type: ignore[arg-type]

        # Test server rejecting unexpected frame type, bad CLIENT_FINISH len/HMAC/WC MAC
        prov = SimulatedLEOBB84Provider(kms_pool_secret=secrets.token_bytes(32))
        srv = TunnelServer(host="127.0.0.1", port=0, key_provider=prov)
        port = await srv.start()
        try:
            r, w = await asyncio.open_connection("127.0.0.1", port)
            w.write(FRAME_MAGIC + struct.pack(">BI", FT_RATCHET_ACK, 0))
            await w.drain()
            hdr = await asyncio.wait_for(r.readexactly(9), timeout=2.0)
            assert hdr[4] == FT_ALERT_ABORT
            w.close()
            await w.wait_closed()

            # Valid CH -> short CLIENT_FINISH
            cli_id = IdentityKeyPair.generate("cli-fin")
            eph = HybridEphemeralInitiator.generate()
            k = prov.get_key("qg-server", 256)
            ch_b, _ = encode_client_hello_bin(cli_id, CNSA2_SUITE_HYBRID_QKD, eph.client_share, k.key_id)
            r2, w2 = await asyncio.open_connection("127.0.0.1", port)
            w2.write(FRAME_MAGIC + struct.pack(">BI", FT_CLIENT_HELLO, len(ch_b)) + ch_b)
            await w2.drain()
            sh_hdr = await asyncio.wait_for(r2.readexactly(9), timeout=2.0)
            _, sh_len = struct.unpack(">BI", sh_hdr[4:9])
            _ = await asyncio.wait_for(r2.readexactly(sh_len), timeout=2.0)
            w2.write(FRAME_MAGIC + struct.pack(">BI", FT_CLIENT_FINISH, 4) + b"abcd")
            await w2.drain()
            ab_hdr = await asyncio.wait_for(r2.readexactly(9), timeout=2.0)
            assert ab_hdr[4] == FT_ALERT_ABORT
            w2.close()
            await w2.wait_closed()

            # Verify live client handles server alert abort cleanly
            bad_cli = TunnelClient(key_provider=SimulatedLEOBB84Provider(kms_pool_secret=secrets.token_bytes(32)))
            with pytest.raises(CryptoEngineError):
                await bad_cli.connect("127.0.0.1", port)
        finally:
            await srv.stop()

    asyncio.run(_wire_checks())

    # sidechannel validation edges + to_dict()
    with pytest.raises(ValueError):
        compute_welch_t_abs([1], [2, 3])
    with pytest.raises(ValueError):
        crop_pooled_percentiles([1, 2], [3, 4], crop_low=0.9, crop_high=0.1)
    assert crop_pooled_percentiles([], []) == ([], [])
    with pytest.raises(ValueError):
        run_dudect_test(name="x", description="x", class0_inputs=[1], class1_inputs=[1, 2], target_fn=lambda x: x)
    with pytest.raises(ValueError):
        run_dudect_test(name="x", description="x", class0_inputs=[1] * 5, class1_inputs=[1] * 5, target_fn=lambda x: x)
    with pytest.raises(ValueError):
        run_tec_91011_suite(samples_per_class=100)
    rep = run_tec_91011_suite(samples_per_class=2000, warmup_samples=50)
    assert rep.to_dict()["samples_per_class"] == 2000

    # Extra real branch coverage: empty writable memoryview, non-dict JSON, bad magic/oversize,
    # truncated binary hellos, nonce/qkd eviction, and degenerate percentile crop fallback
    zeroize_bytes(memoryview(bytearray()))
    with pytest.raises(CryptoEngineError, match="object"):
        parse_json_frame_dict(b"[1, 2, 3]")
    with pytest.raises(CryptoEngineError, match="magic"):
        decode_wire_frame_bytes(b"BAD!" + struct.pack(">BI", FT_APP_DATA, 0))
    with pytest.raises(CryptoEngineError, match="Oversized"):
        decode_wire_frame_bytes(FRAME_MAGIC + struct.pack(">BI", FT_APP_DATA, MAX_FRAME_BYTES + 1))
    with pytest.raises(DowngradeBlockedError):
        decode_client_hello_bin(b"tiny")
    with pytest.raises(DowngradeBlockedError):
        decode_server_hello_bin(b"tiny")
    fw_ev = HandshakeFirewall(SecurityPolicy(nonce_cache_size=1))
    assert fw_ev._register_nonce("aa" * 32) is True
    assert fw_ev._register_nonce("bb" * 32) is True
    assert fw_ev._register_nonce("aa" * 32) is True  # evicted oldest
    assert fw_ev._register_qkd_id("id-1") is True
    assert fw_ev._register_qkd_id("id-2") is True
    assert fw_ev._register_qkd_id("id-1") is True  # evicted oldest
    # _record_block rollover > 1000
    for idx in range(1002):
        fw_ev._record_block(fw_ev.inspect_client_hello({"suite_id": idx}))
    assert len(fw_ev.blocked_events) <= 1000
    # Degenerate crop window hits raw fallback branch
    d_res = run_dudect_test(
        name="tiny_crop",
        description="Degenerate crop fallback check",
        class0_inputs=[0] * 20,
        class1_inputs=[1] * 20,
        target_fn=lambda x: x,
        warmup_samples=0,
        crop_low=0.0,
        crop_high=0.01,
    )
    assert d_res.cropped_n0 >= 2 and d_res.cropped_n1 >= 2
