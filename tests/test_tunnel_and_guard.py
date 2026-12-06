"""Live TCP tunnel, proxy bridge & 1,000-attack Red-Team firewall tests."""

from __future__ import annotations

import asyncio
import base64
import secrets
import struct
import time
import uuid

import pytest

from quantumguard.crypto_core import (
    CNSA2_SUITE_HYBRID_QKD,
    HybridEphemeralInitiator,
    IdentityKeyPair,
    PROTOCOL_VERSION,
    RFC10024_SECP384_MLKEM1024_GROUP_ID,
    SimulatedLEOBB84Provider,
)
from quantumguard.guard import (
    DowngradeBlockedError,
    HandshakeFirewall,
    SecurityPolicy,
    canonical_bytes,
    run_attack_suite_async,
)
from quantumguard.tunnel import (
    FT_CLIENT_HELLO,
    TunnelClient,
    TunnelServer,
    run_local_proxy_bridge,
)


async def _close_server_bounded(srv: asyncio.AbstractServer) -> None:
    srv.close()
    if hasattr(srv, "close_clients"):
        srv.close_clients()
    try:
        await asyncio.wait_for(srv.wait_closed(), timeout=2.0)
    except TimeoutError:
        if hasattr(srv, "abort_clients"):
            srv.abort_clients()


def test_live_encrypted_tunnel_echo_and_ratchet() -> None:
    async def _scenario() -> None:
        pool_secret = b"Live-Tunnel-Synchronized-KMS-32B"
        srv_id = IdentityKeyPair.generate("qg-server")
        cli_id = IdentityKeyPair.generate("qg-client")
        srv = TunnelServer(
            host="127.0.0.1",
            port=0,
            identity=srv_id,
            key_provider=SimulatedLEOBB84Provider(kms_pool_secret=pool_secret),
            ratchet_every_frames=3,
        )
        port = await srv.start()
        try:
            client = TunnelClient(
                identity=cli_id,
                key_provider=SimulatedLEOBB84Provider(kms_pool_secret=pool_secret),
            )
            reader, writer, channel, telemetry = await client.connect("127.0.0.1", port, target_sae_id="qg-server")
            assert telemetry.commit_ack_verified is True
            assert telemetry.handshake_ms > 0.0
            assert telemetry.wire_bytes_total > 10_000
            assert telemetry.session_fingerprint == srv.last_telemetry.session_fingerprint  # type: ignore[union-attr]

            for idx in range(5):
                msg = f"payload-frame-{idx}-cnsa2".encode("utf-8")
                await client.send_encrypted(writer, channel, msg)
                echoed = await client.recv_encrypted(reader, channel)
                assert echoed == msg

            # Explicit client-initiated ratchet synchronize check
            new_epoch = await client.ratchet(reader, writer, channel)
            assert new_epoch == 1
            await client.send_encrypted(writer, channel, b"post-ratchet-ping")
            assert await client.recv_encrypted(reader, channel) == b"post-ratchet-ping"

            writer.close()
            await writer.wait_closed()
            assert srv.completed_handshakes == 1
        finally:
            await srv.stop()

    asyncio.run(_scenario())


def test_live_tcp_proxy_bridge_end_to_end() -> None:
    async def _scenario() -> None:
        async def _upstream_handler(r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
            try:
                while data := await r.read(4096):
                    w.write(b"UPSTREAM:" + data)
                    await w.drain()
            finally:
                w.close()

        upstream_srv = await asyncio.start_server(_upstream_handler, "127.0.0.1", 0)
        up_port = upstream_srv.sockets[0].getsockname()[1]

        pool = b"Proxy-Bridge-Shared-QKD-Secret-1"
        tunnel_srv = TunnelServer(
            host="127.0.0.1",
            port=0,
            identity=IdentityKeyPair.generate("qg-server"),
            key_provider=SimulatedLEOBB84Provider(kms_pool_secret=pool),
            upstream=("127.0.0.1", up_port),
        )
        t_port = await tunnel_srv.start()

        proxy_client = TunnelClient(
            identity=IdentityKeyPair.generate("qg-proxy-client"),
            key_provider=SimulatedLEOBB84Provider(kms_pool_secret=pool),
        )
        proxy_srv = await run_local_proxy_bridge("127.0.0.1", 0, "127.0.0.1", t_port, proxy_client)
        proxy_port = proxy_srv.sockets[0].getsockname()[1]

        try:
            r, w = await asyncio.open_connection("127.0.0.1", proxy_port)
            w.write(b"sensor-frame-42")
            await w.drain()
            reply = await asyncio.wait_for(r.readexactly(len(b"UPSTREAM:sensor-frame-42")), timeout=5.0)
            assert reply == b"UPSTREAM:sensor-frame-42"
            w.close()
            await w.wait_closed()
        finally:
            await _close_server_bounded(proxy_srv)
            await tunnel_srv.stop()
            await _close_server_bounded(upstream_srv)

    asyncio.run(_scenario())


def test_live_1000_attack_redteam_suite_zero_bypasses() -> None:
    async def _scenario() -> None:
        pool = b"RedTeam-Target-KMS-Pool-Secret32"
        srv = TunnelServer(
            host="127.0.0.1",
            port=0,
            identity=IdentityKeyPair.generate("qg-target"),
            key_provider=SimulatedLEOBB84Provider(kms_pool_secret=pool),
        )
        port = await srv.start()
        try:
            report = await run_attack_suite_async("127.0.0.1", port, n_attacks=1000, seed=42)
            assert report.total_attacks == 1000
            assert report.blocked_attacks == 1000
            assert report.bypassed_attacks == 0
            assert report.passed is True
            # No attack may complete commit barrier
            assert srv.completed_handshakes == 0
        finally:
            await srv.stop()

    asyncio.run(_scenario())


def test_asymmetric_abort_and_server_hello_downgrade_firewall() -> None:
    # 1. Firewall rejects ServerHello attempting QKD key_ID swap or downgraded suite
    fw = HandshakeFirewall(SecurityPolicy(require_qkd_binding=True, strict_cnsa2_only=True))
    cli_id = IdentityKeyPair.generate("cli")
    srv_id = IdentityKeyPair.generate("srv")
    eph = HybridEphemeralInitiator.generate()
    ch = {
        "version": PROTOCOL_VERSION,
        "suite_id": CNSA2_SUITE_HYBRID_QKD,
        "kem_group_id": RFC10024_SECP384_MLKEM1024_GROUP_ID,
        "hybrid_share_b64": base64.b64encode(eph.client_share).decode("ascii"),
        "qkd_key_id": str(uuid.uuid4()),
        "client_nonce_hex": secrets.token_hex(32),
        "timestamp": time.time(),
        "client_mldsa_pk_b64": base64.b64encode(cli_id.public_bytes).decode("ascii"),
    }
    ch["client_sig_b64"] = base64.b64encode(cli_id.sign(b"QG2-CH|" + canonical_bytes(ch))).decode("ascii")
    assert fw.inspect_client_hello(ch).allowed is True

    # Malicious server returns mismatched qkd_key_id
    bad_sh = {
        "version": PROTOCOL_VERSION,
        "suite_id": CNSA2_SUITE_HYBRID_QKD,
        "kem_group_id": RFC10024_SECP384_MLKEM1024_GROUP_ID,
        "hybrid_share_b64": base64.b64encode(b"\x04" + b"\x01" * 1664).decode("ascii"),
        "qkd_key_id": str(uuid.uuid4()),
        "client_nonce_hex": ch["client_nonce_hex"],
        "server_nonce_hex": secrets.token_hex(32),
        "server_mldsa_pk_b64": base64.b64encode(srv_id.public_bytes).decode("ascii"),
    }
    bad_sh["server_sig_b64"] = base64.b64encode(
        srv_id.sign(b"QG2-SH|" + canonical_bytes(ch) + b"|" + canonical_bytes(bad_sh))
    ).decode("ascii")
    verdict = fw.inspect_server_hello(bad_sh, ch)
    assert verdict.allowed is False
    assert verdict.reason_code == "ERR_DEPENDENT_KEY_SWAP"

    # 2. Client rejects premature connection close before SERVER_COMMIT_ACK
    async def _abort_server_scenario() -> None:
        async def _rogue_handler(r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
            hdr = await r.readexactly(9)
            ftype, length = struct.unpack(">BI", hdr[4:9])
            assert ftype == FT_CLIENT_HELLO
            _ = await r.readexactly(length)
            # Send alert or abruptly drop without SERVER_COMMIT_ACK
            w.close()
            await w.wait_closed()

        rogue = await asyncio.start_server(_rogue_handler, "127.0.0.1", 0)
        r_port = rogue.sockets[0].getsockname()[1]
        try:
            client = TunnelClient(
                identity=cli_id,
                key_provider=SimulatedLEOBB84Provider(kms_pool_secret=b"Test-Rogue-Abort-KMS-Secret-32B!"),
            )
            with pytest.raises((DowngradeBlockedError, asyncio.IncompleteReadError, ConnectionError)):
                await client.connect("127.0.0.1", r_port, timeout=2.0)
        finally:
            await _close_server_bounded(rogue)

    asyncio.run(_abort_server_scenario())
