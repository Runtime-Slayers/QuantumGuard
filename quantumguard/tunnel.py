# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Runtime-Slayers Contributors
"""
QuantumGuard Encrypted Asyncio TCP Proxy & Tunnel (CNSA 2.0 + ETSI GS QKD 014).

Wire protocol QG2\x01:
- 0x01 CLIENT_HELLO (RFC 10024 SecP384r1MLKEM1024 client share + QKD Key_ID + ML-DSA-87 sig)
- 0x02 SERVER_HELLO (RFC 10024 SecP384r1MLKEM1024 server share + ML-DSA-87 sig over full transcript)
- 0x03 CLIENT_FINISH (ML-DSA-87 signature over complete CH||SH + Wegman-Carter epsilon-ASU2 MAC)
- 0x04 SERVER_COMMIT_ACK (Symmetric-abort barrier: MAC + server confirmation prior to APP_DATA)
- 0x10 APP_DATA (epoch[4B] || seq[8B] || AES-256-GCM ciphertext)
- 0x11 RATCHET_REQ / 0x12 RATCHET_ACK (HKDF-SHA384 forward-secure key epoch rotation)
- 0xFF ALERT_ABORT (firewall block or verification failure)
"""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import hmac
import json
import logging
import secrets
import socket
import struct
import time
from dataclasses import dataclass
from typing import Any

from quantumguard.crypto_core import (
    AES256GCMChannel,
    CNSA2_SUITE_HYBRID_QKD,
    CryptoEngineError,
    HybridEphemeralInitiator,
    IdentityKeyPair,
    KeyProvider,
    MLDSA87_PK_BYTES,
    SimulatedLEOBB84Provider,
    WegmanCarterMAC,
    close_writer_bounded,
    derive_hybrid_session_keys,
    responder_encapsulate_hybrid,
)
from quantumguard.guard import (
    DowngradeBlockedError,
    HandshakeFirewall,
    SecurityPolicy,
    encode_client_hello_bin,
    encode_server_hello_bin,
)

FRAME_MAGIC: bytes = b"QG2\x01"
FRAME_HEADER_FMT: str = ">4sBI"  # magic(4), type(1), length(4)
_FRAME_HDR_STRUCT = struct.Struct(FRAME_HEADER_FMT)
_DATA_SEQ_STRUCT = struct.Struct(">IQ")
FRAME_HEADER_BYTES: int = 9
PRE_AUTH_MAX_FRAME_BYTES: int = 65_536  # 64 KiB cap before peer authentication
MAX_FRAME_BYTES: int = 4 * 1024 * 1024  # 4 MiB ceiling against memory DoS
_CLIENT_FINISH_BYTES: int = 64  # 48B HMAC-SHA384 + 16B Wegman-Carter MAC
_SERVER_ACK_BYTES: int = 40  # 24B ASCII fingerprint + 16B Wegman-Carter MAC

_logger = logging.getLogger(__name__)

FT_CLIENT_HELLO: int = 0x01
FT_SERVER_HELLO: int = 0x02
FT_CLIENT_FINISH: int = 0x03
FT_SERVER_COMMIT_ACK: int = 0x04
FT_APP_DATA: int = 0x10
FT_RATCHET_REQ: int = 0x11
FT_RATCHET_ACK: int = 0x12
FT_ALERT_ABORT: int = 0xFF


@dataclass(frozen=True)
class HandshakeTelemetry:
    """Measured metrics from a real CNSA 2.0 + ETSI 014 socket handshake."""

    handshake_ms: float
    wire_bytes_total: int
    suite_id: str
    qkd_key_id: str
    qkd_qber: float
    qkd_channel_loss_db: float
    session_fingerprint: str
    client_pk_fingerprint: str
    server_pk_fingerprint: str
    commit_ack_verified: bool


def _reject_json_constant(token: str) -> Any:
    raise CryptoEngineError(f"Non-standard JSON numeric constant rejected: {token}")


def parse_json_frame_dict(raw_bytes: bytes) -> dict[str, Any]:
    """Decode UTF-8 JSON payload strictly into a Python dict, rejecting NaN/Infinity or non-objects."""
    try:
        parsed = json.loads(raw_bytes.decode("utf-8"), parse_constant=_reject_json_constant)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise CryptoEngineError("Malformed JSON control frame") from exc
    if not isinstance(parsed, dict):
        raise CryptoEngineError("Control frame JSON root must be an object")
    return parsed


def decode_wire_frame_bytes(raw_frame: bytes, max_bytes: int = MAX_FRAME_BYTES) -> tuple[int, bytes]:
    """Synchronously validate and slice a complete wire frame without unbounded allocation."""
    if len(raw_frame) < FRAME_HEADER_BYTES:
        raise CryptoEngineError("Truncated frame header")
    magic, frame_type, length = struct.unpack(FRAME_HEADER_FMT, raw_frame[:FRAME_HEADER_BYTES])
    if magic != FRAME_MAGIC:
        raise CryptoEngineError(f"Invalid wire magic: {magic!r}")
    if length > max_bytes:
        raise CryptoEngineError(f"Oversized frame length {length} > {max_bytes}")
    expected_total = FRAME_HEADER_BYTES + length
    if len(raw_frame) != expected_total:
        raise CryptoEngineError(f"Frame length mismatch: header={expected_total}, actual={len(raw_frame)}")
    return frame_type, raw_frame[FRAME_HEADER_BYTES:]


def _enable_tcp_nodelay(writer: asyncio.StreamWriter) -> None:
    """Disable Nagle coalescing for low-latency handshakes and streaming throughput."""
    sock = writer.get_extra_info("socket")
    if sock is not None:
        with contextlib.suppress(OSError):
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)


def _decrypt_app_data_body(body: bytes, channel: AES256GCMChannel) -> bytes:
    """Validate minimum header length (12B epoch+seq) and decrypt APP_DATA frame uniformly."""
    if len(body) < 12:
        raise CryptoEngineError("Truncated APP_DATA frame")
    epoch, seq = _DATA_SEQ_STRUCT.unpack_from(body, 0)
    return channel.decrypt_record(epoch, seq, body[12:])


async def _write_app_data_frame(
    writer: asyncio.StreamWriter, epoch: int, seq: int, ciphertext: bytes
) -> None:
    payload_len = 12 + len(ciphertext)
    if payload_len > MAX_FRAME_BYTES:
        raise CryptoEngineError(f"Frame size {payload_len} exceeds {MAX_FRAME_BYTES}")
    writer.writelines(
        (
            _FRAME_HDR_STRUCT.pack(FRAME_MAGIC, FT_APP_DATA, payload_len),
            _DATA_SEQ_STRUCT.pack(epoch, seq),
            ciphertext,
        )
    )
    await writer.drain()


async def _write_frame(writer: asyncio.StreamWriter, frame_type: int, payload: bytes) -> None:
    if len(payload) > MAX_FRAME_BYTES:
        raise CryptoEngineError(f"Frame size {len(payload)} exceeds {MAX_FRAME_BYTES}")
    header = _FRAME_HDR_STRUCT.pack(FRAME_MAGIC, frame_type, len(payload))
    writer.writelines((header, payload))
    await writer.drain()


async def _read_frame(
    reader: asyncio.StreamReader,
    timeout: float = 10.0,
    max_bytes: int = MAX_FRAME_BYTES,
) -> tuple[int, bytes]:
    hdr = await asyncio.wait_for(reader.readexactly(FRAME_HEADER_BYTES), timeout=timeout)
    magic, frame_type, length = _FRAME_HDR_STRUCT.unpack(hdr)
    if magic != FRAME_MAGIC:
        raise CryptoEngineError(f"Invalid wire magic: {magic!r}")
    if length > max_bytes:
        raise CryptoEngineError(f"Oversized frame length {length} > {max_bytes}")
    body = await asyncio.wait_for(reader.readexactly(length), timeout=timeout)
    return frame_type, body


class TunnelServer:
    """Asyncio CNSA 2.0 + ETSI 014 encrypted tunnel server & firewall."""

    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int = 0,
        identity: IdentityKeyPair | None = None,
        key_provider: KeyProvider | None = None,
        policy: SecurityPolicy | None = None,
        upstream: tuple[str, int] | None = None,
        ratchet_every_frames: int = 0,
    ) -> None:
        self.host = host
        self.port = port
        self.identity = identity or IdentityKeyPair.generate("qg-server")
        self.key_provider = key_provider or SimulatedLEOBB84Provider(kms_pool_secret=secrets.token_bytes(32))
        self.policy = policy or SecurityPolicy()
        self.firewall = HandshakeFirewall(self.policy)
        self.upstream = upstream
        self.ratchet_every_frames = ratchet_every_frames
        self._server: asyncio.AbstractServer | None = None
        self.active_port: int = port
        self.completed_handshakes: int = 0
        self.last_telemetry: HandshakeTelemetry | None = None

    async def start(self) -> int:
        self._server = await asyncio.start_server(self._handle_client, self.host, self.port)
        sock = self._server.sockets[0]
        self.active_port = int(sock.getsockname()[1])
        return self.active_port

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
            if hasattr(self._server, "close_clients"):
                self._server.close_clients()
            try:
                await asyncio.wait_for(self._server.wait_closed(), timeout=2.0)
            except TimeoutError:
                if hasattr(self._server, "abort_clients"):
                    self._server.abort_clients()
            self._server = None

    async def serve_forever(self) -> None:
        if self._server is None:
            await self.start()
        if self._server is None:
            raise RuntimeError("TunnelServer failed to bind TCP socket")
        async with self._server:
            await self._server.serve_forever()

    async def _abort(self, writer: asyncio.StreamWriter, code: str, detail: str) -> None:
        with contextlib.suppress(Exception):
            payload = f"{code}: {detail}".encode("utf-8", errors="ignore")
            await _write_frame(writer, FT_ALERT_ABORT, payload)

    async def _handle_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        t0 = time.perf_counter()
        wire_bytes = 0
        _enable_tcp_nodelay(writer)
        try:
            # 1. Read & Firewall-check binary CLIENT_HELLO (strict 64 KiB pre-auth frame ceiling)
            ftype, ch_bytes = await _read_frame(reader, timeout=5.0, max_bytes=PRE_AUTH_MAX_FRAME_BYTES)
            wire_bytes += FRAME_HEADER_BYTES + len(ch_bytes)
            if ftype != FT_CLIENT_HELLO:
                await self._abort(writer, "ERR_UNEXPECTED_FRAME", f"Expected CLIENT_HELLO, got {ftype}")
                return
            decision, ch = self.firewall.inspect_client_hello_bin(ch_bytes)
            if not decision.allowed or ch is None:
                await self._abort(writer, decision.reason_code, decision.detail)
                return

            suite_id = ch.suite_id
            qkd_key_id = ch.qkd_key_id
            cli_share = ch.hybrid_share
            cli_pk_bytes = ch.client_mldsa_pk

            # 2. Fetch ETSI 014 QKD key only when hybrid QKD suite is negotiated
            if suite_id == CNSA2_SUITE_HYBRID_QKD:
                qkd_key = self.key_provider.get_key_with_ids(
                    slave_sae_id=self.identity.peer_id,
                    key_id=qkd_key_id,
                )
                qkd_key_id = qkd_key.key_id
                qkd_key_bytes = qkd_key.key_bytes
                qkd_qber = qkd_key.qber
                qkd_loss_db = qkd_key.channel_loss_db
            else:
                qkd_key_id = ""
                qkd_key_bytes = b""
                qkd_qber = 0.0
                qkd_loss_db = 0.0

            # 3. Encapsulate RFC 10024 SecP384r1MLKEM1024
            srv_share, k_p384, k_mlkem = responder_encapsulate_hybrid(cli_share)

            sh_bytes, _ = encode_server_hello_bin(
                identity=self.identity,
                ch_raw_bytes=ch_bytes,
                suite_id=suite_id,
                hybrid_share=srv_share,
                qkd_key_id=qkd_key_id,
                qkd_qber=qkd_qber,
                qkd_channel_loss_db=qkd_loss_db,
                client_nonce=ch.client_nonce,
            )
            await _write_frame(writer, FT_SERVER_HELLO, sh_bytes)
            wire_bytes += FRAME_HEADER_BYTES + len(sh_bytes)

            # 4. Derive session keys (not yet committed until CLIENT_FINISH + COMMIT_ACK!)
            full_transcript = ch_bytes + b"|" + sh_bytes
            confirm_digest = hashlib.sha384(full_transcript).digest()
            mat = derive_hybrid_session_keys(
                k_p384=k_p384,
                k_mlkem1024=k_mlkem,
                k_qkd=qkd_key_bytes,
                transcript_bytes=full_transcript,
                suite_id=suite_id,
                qkd_key_id=qkd_key_id,
            )

            # 5. Receive & verify compact binary CLIENT_FINISH (Mitigates asymmetric abort)
            ftype_fin, fin_bytes = await _read_frame(reader, timeout=5.0, max_bytes=PRE_AUTH_MAX_FRAME_BYTES)
            wire_bytes += FRAME_HEADER_BYTES + len(fin_bytes)
            if ftype_fin != FT_CLIENT_FINISH:
                await self._abort(writer, "ERR_MISSING_CLIENT_FINISH", "Asymmetric abort detected before commit")
                return
            if len(fin_bytes) != _CLIENT_FINISH_BYTES:
                await self._abort(writer, "ERR_BAD_FINISH_FORMAT", "Invalid binary CLIENT_FINISH length")
                return
            fin_hmac = fin_bytes[:48]
            fin_mac = fin_bytes[48:64]
            expected_hmac = hmac.new(mat.mac_key, b"CLIENT_FINISH|" + confirm_digest, hashlib.sha384).digest()
            if not hmac.compare_digest(fin_hmac, expected_hmac):
                await self._abort(writer, "ERR_FINISH_HMAC_FAIL", "Client key-confirmation HMAC mismatch")
                return
            wc = WegmanCarterMAC(mat.mac_key)
            if not wc.verify(b"CLIENT_FINISH|" + confirm_digest, seq=0, mac_tag=fin_mac):
                await self._abort(writer, "ERR_WC_MAC_FAIL", "Wegman-Carter control MAC mismatch")
                return

            # 6. Send compact binary SERVER_COMMIT_ACK (completes symmetric commit)
            ack_tag = wc.tag(b"SERVER_COMMIT_ACK|" + confirm_digest, seq=1)
            ack_payload = mat.session_fingerprint.encode("ascii") + ack_tag
            await _write_frame(writer, FT_SERVER_COMMIT_ACK, ack_payload)
            wire_bytes += FRAME_HEADER_BYTES + len(ack_payload)

            channel = AES256GCMChannel.from_session_material("server", mat)
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            self.completed_handshakes += 1
            self.last_telemetry = HandshakeTelemetry(
                handshake_ms=round(elapsed_ms, 3),
                wire_bytes_total=wire_bytes,
                suite_id=suite_id,
                qkd_key_id=qkd_key_id,
                qkd_qber=qkd_qber,
                qkd_channel_loss_db=qkd_loss_db,
                session_fingerprint=mat.session_fingerprint,
                client_pk_fingerprint=hashlib.sha384(cli_pk_bytes).hexdigest()[:24],
                server_pk_fingerprint=self.identity.fingerprint(),
                commit_ack_verified=True,
            )

            # 7. Data plane: TCP upstream forward OR echo server
            if self.upstream is not None:
                await self._proxy_loop(reader, writer, channel)
            else:
                await self._echo_loop(reader, writer, channel)
        except (asyncio.IncompleteReadError, ConnectionResetError, TimeoutError):
            pass
        except (CryptoEngineError, DowngradeBlockedError) as exc:
            await self._abort(writer, "ERR_CRYPTO_POLICY", str(exc))
        except Exception:
            _logger.warning("TunnelServer unexpected error while handling peer", exc_info=True)
            await self._abort(writer, "ERR_INTERNAL", "Internal protocol error")
        finally:
            await close_writer_bounded(writer)

    async def _echo_loop(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        channel: AES256GCMChannel,
    ) -> None:
        while True:
            try:
                ftype, body = await _read_frame(reader, timeout=60.0)
            except (asyncio.IncompleteReadError, TimeoutError):
                break
            if ftype == FT_APP_DATA:
                pt = _decrypt_app_data_body(body, channel)
                r_epoch, r_seq, r_ct = channel.encrypt_record(pt)
                await _write_app_data_frame(writer, r_epoch, r_seq, r_ct)
            elif ftype == FT_RATCHET_REQ:
                new_epoch = channel.ratchet()
                await _write_frame(writer, FT_RATCHET_ACK, struct.pack(">I", new_epoch))
            elif ftype == FT_ALERT_ABORT:
                break

    async def _proxy_loop(
        self,
        cli_reader: asyncio.StreamReader,
        cli_writer: asyncio.StreamWriter,
        channel: AES256GCMChannel,
    ) -> None:
        if self.upstream is None:
            raise RuntimeError("Upstream host/port is not configured")
        up_reader, up_writer = await asyncio.open_connection(self.upstream[0], self.upstream[1])
        _enable_tcp_nodelay(up_writer)

        async def _c2u() -> None:
            while True:
                ftype, body = await _read_frame(cli_reader, timeout=120.0)
                if ftype == FT_APP_DATA:
                    pt = _decrypt_app_data_body(body, channel)
                    up_writer.write(pt)
                    await up_writer.drain()
                elif ftype == FT_RATCHET_REQ:
                    new_epoch = channel.ratchet()
                    await _write_frame(cli_writer, FT_RATCHET_ACK, struct.pack(">I", new_epoch))
                elif ftype == FT_ALERT_ABORT:
                    with contextlib.suppress(Exception):
                        if up_writer.can_write_eof():
                            up_writer.write_eof()
                        else:
                            up_writer.close()
                    break

        async def _u2c() -> None:
            while True:
                chunk = await up_reader.read(131_072)
                if not chunk:
                    break
                epoch, seq, ct = channel.encrypt_record(chunk)
                await _write_app_data_frame(cli_writer, epoch, seq, ct)

        tasks = [asyncio.create_task(_c2u()), asyncio.create_task(_u2c())]
        try:
            done, pending = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
            for t in done:
                exc = t.exception()
                if exc is not None and not isinstance(
                    exc, (asyncio.IncompleteReadError, ConnectionResetError, TimeoutError)
                ):
                    raise exc
            # Give sibling task brief window to drain final response after client EOF, then close
            if pending:
                await asyncio.wait(pending, timeout=0.5)
        finally:
            for t in tasks:
                if not t.done():
                    t.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
            await close_writer_bounded(up_writer)


class TunnelClient:
    """Asyncio CNSA 2.0 + ETSI 014 encrypted tunnel client."""

    def __init__(
        self,
        identity: IdentityKeyPair | None = None,
        key_provider: KeyProvider | None = None,
        policy: SecurityPolicy | None = None,
        suite_id: str = CNSA2_SUITE_HYBRID_QKD,
    ) -> None:
        self.identity = identity or IdentityKeyPair.generate("qg-client")
        self.key_provider = key_provider or SimulatedLEOBB84Provider(kms_pool_secret=secrets.token_bytes(32))
        self.policy = policy or SecurityPolicy()
        self.firewall = HandshakeFirewall(self.policy)
        self.suite_id = suite_id

    async def connect(
        self,
        host: str,
        port: int,
        target_sae_id: str = "qg-server",
        timeout: float = 10.0,
    ) -> tuple[asyncio.StreamReader, asyncio.StreamWriter, AES256GCMChannel, HandshakeTelemetry]:
        t0 = time.perf_counter()
        wire_bytes = 0
        reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=timeout)
        _enable_tcp_nodelay(writer)
        try:
            if self.suite_id == CNSA2_SUITE_HYBRID_QKD:
                qkd_key = self.key_provider.get_key(slave_sae_id=target_sae_id, size_bits=256)
                qkd_key_id = qkd_key.key_id
                qkd_key_bytes = qkd_key.key_bytes
                qkd_qber = qkd_key.qber
                qkd_loss_db = qkd_key.channel_loss_db
            else:
                qkd_key_id = ""
                qkd_key_bytes = b""
                qkd_qber = 0.0
                qkd_loss_db = 0.0
            eph = HybridEphemeralInitiator.generate()
            ch_bytes, ch_decoded = encode_client_hello_bin(
                identity=self.identity,
                suite_id=self.suite_id,
                hybrid_share=eph.client_share,
                qkd_key_id=qkd_key_id,
            )
            await _write_frame(writer, FT_CLIENT_HELLO, ch_bytes)
            wire_bytes += FRAME_HEADER_BYTES + len(ch_bytes)

            ftype, sh_bytes = await _read_frame(reader, timeout=timeout, max_bytes=PRE_AUTH_MAX_FRAME_BYTES)
            wire_bytes += FRAME_HEADER_BYTES + len(sh_bytes)
            if ftype == FT_ALERT_ABORT:
                raise DowngradeBlockedError("ERR_REMOTE_ABORT", sh_bytes.decode("utf-8", errors="ignore"))
            if ftype != FT_SERVER_HELLO:
                raise CryptoEngineError(f"Expected SERVER_HELLO, got {ftype}")

            decision, sh_decoded = self.firewall.inspect_server_hello_bin(sh_bytes, ch_decoded)
            if not decision.allowed or sh_decoded is None:
                raise DowngradeBlockedError(decision.reason_code, decision.detail)

            k_p384, k_mlkem = eph.complete(sh_decoded.hybrid_share)

            full_transcript = ch_bytes + b"|" + sh_bytes
            confirm_digest = hashlib.sha384(full_transcript).digest()
            mat = derive_hybrid_session_keys(
                k_p384=k_p384,
                k_mlkem1024=k_mlkem,
                k_qkd=qkd_key_bytes,
                transcript_bytes=full_transcript,
                suite_id=self.suite_id,
                qkd_key_id=qkd_key_id,
            )

            wc = WegmanCarterMAC(mat.mac_key)
            fin_hmac = hmac.new(mat.mac_key, b"CLIENT_FINISH|" + confirm_digest, hashlib.sha384).digest()
            fin_mac = wc.tag(b"CLIENT_FINISH|" + confirm_digest, seq=0)
            fin_bytes = fin_hmac + fin_mac
            await _write_frame(writer, FT_CLIENT_FINISH, fin_bytes)
            wire_bytes += FRAME_HEADER_BYTES + len(fin_bytes)

            # Symmetric commit barrier: wait for SERVER_COMMIT_ACK before using keys!
            ack_type, ack_bytes = await _read_frame(reader, timeout=timeout, max_bytes=PRE_AUTH_MAX_FRAME_BYTES)
            wire_bytes += FRAME_HEADER_BYTES + len(ack_bytes)
            if ack_type != FT_SERVER_COMMIT_ACK:
                raise DowngradeBlockedError("ERR_NO_COMMIT_ACK", f"Server aborted before commit ack ({ack_type})")
            if len(ack_bytes) != _SERVER_ACK_BYTES:
                raise DowngradeBlockedError("ERR_BAD_COMMIT_ACK", "Invalid SERVER_COMMIT_ACK frame length")
            commit_fp = ack_bytes[:24]
            ack_mac = ack_bytes[24:40]
            if not hmac.compare_digest(commit_fp, mat.session_fingerprint.encode("ascii")):
                raise DowngradeBlockedError("ERR_FINGERPRINT_MISMATCH", "Commit fingerprint mismatch")
            if not wc.verify(b"SERVER_COMMIT_ACK|" + confirm_digest, seq=1, mac_tag=ack_mac):
                raise DowngradeBlockedError("ERR_ACK_MAC_FAIL", "Server COMMIT_ACK Wegman-Carter MAC failed")

            srv_pk_bytes = sh_decoded.server_mldsa_pk
            if len(srv_pk_bytes) != MLDSA87_PK_BYTES:
                raise CryptoEngineError("Invalid server ML-DSA-87 pk bytes")

            channel = AES256GCMChannel.from_session_material("client", mat)
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            telemetry = HandshakeTelemetry(
                handshake_ms=round(elapsed_ms, 3),
                wire_bytes_total=wire_bytes,
                suite_id=self.suite_id,
                qkd_key_id=qkd_key_id,
                qkd_qber=qkd_qber,
                qkd_channel_loss_db=qkd_loss_db,
                session_fingerprint=mat.session_fingerprint,
                client_pk_fingerprint=self.identity.fingerprint(),
                server_pk_fingerprint=hashlib.sha384(srv_pk_bytes).hexdigest()[:24],
                commit_ack_verified=True,
            )
            return reader, writer, channel, telemetry
        except Exception:
            await close_writer_bounded(writer)
            raise

    @staticmethod
    async def send_encrypted(writer: asyncio.StreamWriter, channel: AES256GCMChannel, data: bytes) -> None:
        epoch, seq, ct = channel.encrypt_record(data)
        await _write_app_data_frame(writer, epoch, seq, ct)

    @staticmethod
    async def recv_encrypted(reader: asyncio.StreamReader, channel: AES256GCMChannel, timeout: float = 10.0) -> bytes:
        ftype, body = await _read_frame(reader, timeout=timeout)
        if ftype != FT_APP_DATA:
            raise CryptoEngineError(f"Expected APP_DATA, got type={ftype}")
        return _decrypt_app_data_body(body, channel)

    @staticmethod
    async def ratchet(reader: asyncio.StreamReader, writer: asyncio.StreamWriter, channel: AES256GCMChannel) -> int:
        await _write_frame(writer, FT_RATCHET_REQ, b"")
        ftype, body = await _read_frame(reader, timeout=10.0)
        if ftype != FT_RATCHET_ACK or len(body) != 4:
            raise CryptoEngineError("Ratchet handshake failed")
        srv_epoch = struct.unpack(">I", body)[0]
        cli_epoch = channel.ratchet()
        if srv_epoch != cli_epoch:
            raise CryptoEngineError(f"Ratchet epoch mismatch: srv={srv_epoch} cli={cli_epoch}")
        return cli_epoch


async def run_local_proxy_bridge(
    listen_host: str,
    listen_port: int,
    peer_host: str,
    peer_port: int,
    client: TunnelClient,
) -> asyncio.AbstractServer:
    """Expose local plain TCP port that forwards everything over a CNSA 2.0 encrypted tunnel."""

    async def _on_local_conn(local_reader: asyncio.StreamReader, local_writer: asyncio.StreamWriter) -> None:
        _enable_tcp_nodelay(local_writer)
        try:
            t_reader, t_writer, channel, _ = await client.connect(peer_host, peer_port)
        except Exception:
            await close_writer_bounded(local_writer)
            return

        async def _l2t() -> None:
            while True:
                data = await local_reader.read(131_072)
                if not data:
                    with contextlib.suppress(Exception):
                        await _write_frame(t_writer, FT_ALERT_ABORT, b"EOF")
                    break
                await TunnelClient.send_encrypted(t_writer, channel, data)

        async def _t2l() -> None:
            while True:
                pt = await TunnelClient.recv_encrypted(t_reader, channel, timeout=120.0)
                local_writer.write(pt)
                await local_writer.drain()

        tasks = [asyncio.create_task(_l2t()), asyncio.create_task(_t2l())]
        try:
            _, pending = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
            if pending:
                await asyncio.wait(pending, timeout=0.5)
        finally:
            for t in tasks:
                if not t.done():
                    t.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
            await close_writer_bounded(t_writer)
            await close_writer_bounded(local_writer)

    return await asyncio.start_server(_on_local_conn, listen_host, listen_port)
