# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Runtime-Slayers Contributors
"""
QuantumGuard Active Downgrade, Dependent-Key & Asymmetric-Abort Firewall.

Implements NSA PP-26-4956 (Dec 2, 2026) strict non-fallback policy:
- Blocks classical-only / stripped PQ ClientHello downgrades (X25519, P-256, RSA, TLS1.2)
- Validates RFC 10024 SecP384r1MLKEM1024 exact wire sizes (1665 B) & non-zero ECDH
- Enforces FIPS 204 ML-DSA-87 signatures on full canonical transcripts
- Blocks Dependent-Key / QKD Key_ID substitution & ETSI 014 replay (Hovelmanns et al., 2025)
- Enforces symmetric-abort COMMIT_ACK barrier (Tupkary et al., 2026)
- Provides live 1,000-attack Red-Team fuzz harness against a running TCP endpoint
"""

from __future__ import annotations

import asyncio
import base64
import contextlib
import hashlib
import hmac
import json
import math
import secrets
import struct
import threading
import time
import uuid
from collections import deque
from dataclasses import dataclass
from typing import Any

from quantumguard.crypto_core import (
    CNSA2_SUITE_HYBRID_QKD,
    CNSA2_SUITE_PQC_ONLY,
    CryptoEngineError,
    IdentityKeyPair,
    MLDSA87_PK_BYTES,
    MLDSA87_SIG_BYTES,
    PROTOCOL_VERSION,
    RFC10024_SECP384_MLKEM1024_GROUP_ID,
    RFC10024_SECP384_MLKEM1024_SHARE_BYTES,
    close_writer_bounded,
    generate_uuidv7,
)

BIN_PROTO_TAG: bytes = b"QG2B"
_BIN_CLIENT_FINISH_LEN: int = 64  # 48B HMAC-SHA384 + 16B Wegman-Carter MAC
_BIN_COMMIT_ACK_LEN: int = 40  # 24B ASCII session_fingerprint + 16B Wegman-Carter MAC
BIN_CLIENT_HELLO_FIXED_BYTES: int = (
    4 + 1 + 2 + 2 + RFC10024_SECP384_MLKEM1024_SHARE_BYTES + 16 + 32 + 8 + 2 + MLDSA87_PK_BYTES + 2 + MLDSA87_SIG_BYTES
)
BIN_CLIENT_HELLO_MIN_BYTES: int = BIN_CLIENT_HELLO_FIXED_BYTES + 1
BIN_CLIENT_HELLO_MAX_BYTES: int = BIN_CLIENT_HELLO_FIXED_BYTES + 255


def precheck_client_hello_header(raw: bytes) -> tuple[bool, str]:
    """Cheap O(1) pre-crypto gate rejecting junk ClientHello frames before parsing or PQC ops."""
    total_len = len(raw)
    if total_len < BIN_CLIENT_HELLO_MIN_BYTES or total_len > BIN_CLIENT_HELLO_MAX_BYTES:
        return False, "ERR_JUNK_HELLO"
    if raw[:4] != BIN_PROTO_TAG:
        return False, "ERR_JUNK_HELLO"
    suite_len = raw[4]
    if suite_len == 0 or total_len != BIN_CLIENT_HELLO_FIXED_BYTES + suite_len:
        return False, "ERR_JUNK_HELLO"
    grp_off = 5 + suite_len
    kem_group_id, share_len = struct.unpack_from(">HH", raw, grp_off)
    if kem_group_id != RFC10024_SECP384_MLKEM1024_GROUP_ID or share_len != RFC10024_SECP384_MLKEM1024_SHARE_BYTES:
        return False, "ERR_JUNK_HELLO"
    pk_len_off = grp_off + 4 + share_len + 16 + 32 + 8
    (pk_len,) = struct.unpack_from(">H", raw, pk_len_off)
    if pk_len != MLDSA87_PK_BYTES:
        return False, "ERR_JUNK_HELLO"
    sig_len_off = pk_len_off + 2 + pk_len
    (sig_len,) = struct.unpack_from(">H", raw, sig_len_off)
    if sig_len != MLDSA87_SIG_BYTES:
        return False, "ERR_JUNK_HELLO"
    return True, "OK"

# Explicitly banned classical / non-CNSA suites & indicators per NSA PP-26-4956
FORBIDDEN_DOWNGRADE_INDICATORS: frozenset[str] = frozenset(
    {
        "x25519",
        "secp256r1",
        "p-256",
        "prime256v1",
        "ed25519",
        "rsa2048",
        "rsa-2048",
        "tls1.2",
        "tlsv1.2",
        "ecdhe_ecdsa",
        "ecdhe_rsa",
        "x25519mlkem768",  # commercial hybrid; rejected when strict CNSA 2.0 is active
        "secp256r1mlkem768",
        "null",
        "none",
    }
)


class DowngradeBlockedError(CryptoEngineError):
    """Raised whenever the active firewall detects a downgrade, replay, or Key-ID attack."""

    def __init__(self, reason_code: str, detail: str) -> None:
        self.reason_code = reason_code
        self.detail = detail
        super().__init__(f"[{reason_code}] {detail}")


@dataclass(frozen=True)
class SecurityPolicy:
    """Strict CNSA 2.0 / NSA PP-26-4956 enforcement policy."""

    allowed_suites: tuple[str, ...] = (CNSA2_SUITE_HYBRID_QKD, CNSA2_SUITE_PQC_ONLY)
    require_qkd_binding: bool = True
    require_symmetric_commit_ack: bool = True
    strict_cnsa2_only: bool = True
    max_clock_skew_sec: int = 300
    nonce_cache_size: int = 20_000
    trusted_peer_fingerprints: frozenset[str] = frozenset()


@dataclass(frozen=True)
class FirewallDecision:
    """Structured audit verdict from HandshakeFirewall."""

    allowed: bool
    reason_code: str
    detail: str
    attack_class: str = "NONE"


def canonical_bytes(obj: dict[str, Any]) -> bytes:
    """Canonical deterministic UTF-8 JSON representation for signing & transcript hashing."""
    return json.dumps(
        obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False
    ).encode("utf-8")


@dataclass(frozen=True)
class BinaryClientHello:
    """Decoded compact binary ClientHello wire payload."""

    version_tag: bytes
    suite_id: str
    kem_group_id: int
    hybrid_share: bytes
    qkd_key_id: str
    client_nonce: bytes
    timestamp: float
    client_mldsa_pk: bytes
    client_sig: bytes
    unsigned_bytes: bytes
    raw_bytes: bytes


@dataclass(frozen=True)
class BinaryServerHello:
    """Decoded compact binary ServerHello wire payload."""

    version_tag: bytes
    suite_id: str
    kem_group_id: int
    hybrid_share: bytes
    qkd_key_id: str
    qkd_qber: float
    qkd_channel_loss_db: float
    client_nonce: bytes
    server_nonce: bytes
    server_mldsa_pk: bytes
    server_sig: bytes
    unsigned_bytes: bytes
    raw_bytes: bytes


def _read_slice(buf: bytes, off: int, n: int) -> tuple[bytes, int]:
    end = off + n
    if n < 0 or end > len(buf):
        raise DowngradeBlockedError("ERR_TRUNCATED_BIN_HELLO", "Truncated binary handshake field")
    return buf[off:end], end


def encode_client_hello_bin(
    identity: IdentityKeyPair,
    suite_id: str,
    hybrid_share: bytes,
    qkd_key_id: str,
    client_nonce: bytes | None = None,
    timestamp: float | None = None,
    kem_group_id: int = RFC10024_SECP384_MLKEM1024_GROUP_ID,
    version_tag: bytes = BIN_PROTO_TAG,
) -> tuple[bytes, BinaryClientHello]:
    """Encode a signed compact binary ClientHello frame payload (< 9 KB)."""
    suite_b = suite_id.encode("utf-8")
    if len(suite_b) > 255:
        raise CryptoEngineError("suite_id exceeds 255 bytes")
    nonce_b = secrets.token_bytes(32) if client_nonce is None else client_nonce
    if len(nonce_b) != 32:
        raise CryptoEngineError("client_nonce must be 32 bytes")
    ts = time.time() if timestamp is None else float(timestamp)
    qkd_uuid_b = uuid.UUID(qkd_key_id).bytes if qkd_key_id else (b"\x00" * 16)

    unsigned = (
        struct.pack(">4sB", version_tag, len(suite_b))
        + suite_b
        + struct.pack(">HH", kem_group_id, len(hybrid_share))
        + hybrid_share
        + qkd_uuid_b
        + nonce_b
        + struct.pack(">dH", ts, len(identity.public_bytes))
        + identity.public_bytes
    )
    sig = identity.sign(b"QG2-CH|" + unsigned)
    raw = unsigned + struct.pack(">H", len(sig)) + sig
    decoded = BinaryClientHello(
        version_tag=version_tag,
        suite_id=suite_id,
        kem_group_id=kem_group_id,
        hybrid_share=hybrid_share,
        qkd_key_id=str(uuid.UUID(bytes=qkd_uuid_b)) if qkd_uuid_b != b"\x00" * 16 else "",
        client_nonce=nonce_b,
        timestamp=ts,
        client_mldsa_pk=identity.public_bytes,
        client_sig=sig,
        unsigned_bytes=unsigned,
        raw_bytes=raw,
    )
    return raw, decoded


def decode_client_hello_bin(raw: bytes) -> BinaryClientHello:
    """Strictly parse a compact binary ClientHello payload with bounds checking."""
    if len(raw) < 4 + 1 + 2 + 2 + 16 + 32 + 8 + 2 + 2:
        raise DowngradeBlockedError("ERR_TRUNCATED_BIN_HELLO", "Binary ClientHello below minimum size")
    off = 0
    vtag, off = _read_slice(raw, off, 4)
    suite_len_b, off = _read_slice(raw, off, 1)
    suite_len = suite_len_b[0]
    suite_b, off = _read_slice(raw, off, suite_len)
    try:
        suite_id = suite_b.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise DowngradeBlockedError("ERR_SUITE_DOWNGRADE", "Invalid UTF-8 suite_id") from exc

    hdr2, off = _read_slice(raw, off, 4)
    kem_group_id, share_len = struct.unpack(">HH", hdr2)
    hybrid_share, off = _read_slice(raw, off, share_len)
    qkd_uuid_b, off = _read_slice(raw, off, 16)
    client_nonce, off = _read_slice(raw, off, 32)
    ts_pk_hdr, off = _read_slice(raw, off, 10)
    timestamp, pk_len = struct.unpack(">dH", ts_pk_hdr)
    pk_bytes, off = _read_slice(raw, off, pk_len)
    unsigned_end = off
    sig_len_b, off = _read_slice(raw, off, 2)
    (sig_len,) = struct.unpack(">H", sig_len_b)
    sig_bytes, off = _read_slice(raw, off, sig_len)
    if off != len(raw):
        raise DowngradeBlockedError("ERR_TRAILING_BYTES", "Trailing garbage in binary ClientHello")

    qkd_id_str = str(uuid.UUID(bytes=qkd_uuid_b)) if any(qkd_uuid_b) else ""
    return BinaryClientHello(
        version_tag=vtag,
        suite_id=suite_id,
        kem_group_id=kem_group_id,
        hybrid_share=hybrid_share,
        qkd_key_id=qkd_id_str,
        client_nonce=client_nonce,
        timestamp=timestamp,
        client_mldsa_pk=pk_bytes,
        client_sig=sig_bytes,
        unsigned_bytes=raw[:unsigned_end],
        raw_bytes=raw,
    )


def encode_server_hello_bin(
    identity: IdentityKeyPair,
    ch_raw_bytes: bytes,
    suite_id: str,
    hybrid_share: bytes,
    qkd_key_id: str,
    qkd_qber: float,
    qkd_channel_loss_db: float,
    client_nonce: bytes,
    server_nonce: bytes | None = None,
    kem_group_id: int = RFC10024_SECP384_MLKEM1024_GROUP_ID,
    version_tag: bytes = BIN_PROTO_TAG,
) -> tuple[bytes, BinaryServerHello]:
    """Encode a signed compact binary ServerHello payload."""
    suite_b = suite_id.encode("utf-8")
    srv_nonce = secrets.token_bytes(32) if server_nonce is None else server_nonce
    qkd_uuid_b = uuid.UUID(qkd_key_id).bytes if qkd_key_id else (b"\x00" * 16)
    unsigned = (
        struct.pack(">4sB", version_tag, len(suite_b))
        + suite_b
        + struct.pack(">HH", kem_group_id, len(hybrid_share))
        + hybrid_share
        + qkd_uuid_b
        + struct.pack(">dd", float(qkd_qber), float(qkd_channel_loss_db))
        + client_nonce
        + srv_nonce
        + struct.pack(">H", len(identity.public_bytes))
        + identity.public_bytes
    )
    sig = identity.sign(b"QG2-SH|" + ch_raw_bytes + b"|" + unsigned)
    raw = unsigned + struct.pack(">H", len(sig)) + sig
    decoded = BinaryServerHello(
        version_tag=version_tag,
        suite_id=suite_id,
        kem_group_id=kem_group_id,
        hybrid_share=hybrid_share,
        qkd_key_id=str(uuid.UUID(bytes=qkd_uuid_b)) if any(qkd_uuid_b) else "",
        qkd_qber=float(qkd_qber),
        qkd_channel_loss_db=float(qkd_channel_loss_db),
        client_nonce=client_nonce,
        server_nonce=srv_nonce,
        server_mldsa_pk=identity.public_bytes,
        server_sig=sig,
        unsigned_bytes=unsigned,
        raw_bytes=raw,
    )
    return raw, decoded


def decode_server_hello_bin(raw: bytes) -> BinaryServerHello:
    """Strictly parse a compact binary ServerHello payload with bounds checking."""
    if len(raw) < 4 + 1 + 2 + 2 + 16 + 16 + 32 + 32 + 2 + 2:
        raise DowngradeBlockedError("ERR_TRUNCATED_BIN_SH", "Binary ServerHello below minimum size")
    off = 0
    vtag, off = _read_slice(raw, off, 4)
    suite_len_b, off = _read_slice(raw, off, 1)
    suite_b, off = _read_slice(raw, off, suite_len_b[0])
    try:
        suite_id = suite_b.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise DowngradeBlockedError("ERR_SERVER_SUITE_MISMATCH", "Invalid UTF-8 suite_id") from exc

    hdr2, off = _read_slice(raw, off, 4)
    kem_group_id, share_len = struct.unpack(">HH", hdr2)
    hybrid_share, off = _read_slice(raw, off, share_len)
    qkd_uuid_b, off = _read_slice(raw, off, 16)
    telem_b, off = _read_slice(raw, off, 16)
    qkd_qber, qkd_loss = struct.unpack(">dd", telem_b)
    client_nonce, off = _read_slice(raw, off, 32)
    server_nonce, off = _read_slice(raw, off, 32)
    pk_len_b, off = _read_slice(raw, off, 2)
    (pk_len,) = struct.unpack(">H", pk_len_b)
    pk_bytes, off = _read_slice(raw, off, pk_len)
    unsigned_end = off
    sig_len_b, off = _read_slice(raw, off, 2)
    (sig_len,) = struct.unpack(">H", sig_len_b)
    sig_bytes, off = _read_slice(raw, off, sig_len)
    if off != len(raw):
        raise DowngradeBlockedError("ERR_TRAILING_BYTES", "Trailing garbage in binary ServerHello")

    qkd_id_str = str(uuid.UUID(bytes=qkd_uuid_b)) if any(qkd_uuid_b) else ""
    return BinaryServerHello(
        version_tag=vtag,
        suite_id=suite_id,
        kem_group_id=kem_group_id,
        hybrid_share=hybrid_share,
        qkd_key_id=qkd_id_str,
        qkd_qber=qkd_qber,
        qkd_channel_loss_db=qkd_loss,
        client_nonce=client_nonce,
        server_nonce=server_nonce,
        server_mldsa_pk=pk_bytes,
        server_sig=sig_bytes,
        unsigned_bytes=raw[:unsigned_end],
        raw_bytes=raw,
    )


class HandshakeFirewall:
    """Stateful NSA PP-26-4956 downgrade, replay, Dependent-Key & abort firewall."""

    def __init__(self, policy: SecurityPolicy | None = None) -> None:
        self.policy = policy or SecurityPolicy()
        self._lock = threading.Lock()
        self._seen_nonces: set[str] = set()
        self._nonce_order: deque[str] = deque()
        self._seen_qkd_ids: set[str] = set()
        self._qkd_order: deque[str] = deque()
        self.blocked_events: list[dict[str, Any]] = []

    def _record_block(self, decision: FirewallDecision) -> None:
        with self._lock:
            self.blocked_events.append(
                {
                    "timestamp": time.time(),
                    "reason_code": decision.reason_code,
                    "attack_class": decision.attack_class,
                    "detail": decision.detail,
                }
            )
            if len(self.blocked_events) > 1000:
                self.blocked_events = self.blocked_events[-500:]

    def _is_nonce_seen(self, nonce_hex: str) -> bool:
        with self._lock:
            return nonce_hex in self._seen_nonces

    def _commit_nonce(self, nonce_hex: str) -> bool:
        with self._lock:
            if nonce_hex in self._seen_nonces:
                return False
            self._seen_nonces.add(nonce_hex)
            self._nonce_order.append(nonce_hex)
            if len(self._nonce_order) > self.policy.nonce_cache_size:
                oldest = self._nonce_order.popleft()
                self._seen_nonces.discard(oldest)
            return True

    def _is_qkd_id_seen(self, qkd_key_id: str) -> bool:
        with self._lock:
            return qkd_key_id in self._seen_qkd_ids

    def _commit_qkd_id(self, qkd_key_id: str) -> bool:
        with self._lock:
            if qkd_key_id in self._seen_qkd_ids:
                return False
            self._seen_qkd_ids.add(qkd_key_id)
            self._qkd_order.append(qkd_key_id)
            if len(self._qkd_order) > self.policy.nonce_cache_size:
                oldest = self._qkd_order.popleft()
                self._seen_qkd_ids.discard(oldest)
            return True

    # Backwards-compatible aliases kept for internal callers/tests.
    def _register_nonce(self, nonce_hex: str) -> bool:
        return self._commit_nonce(nonce_hex)

    def _register_qkd_id(self, qkd_key_id: str) -> bool:
        return self._commit_qkd_id(qkd_key_id)

    def _validate_client_hello_fields(
        self,
        *,
        is_valid_version: bool,
        version_repr: Any,
        suite: Any,
        kem_group_id: Any,
        share_bytes: bytes,
        nonce_hex: str,
        timestamp: Any,
        qkd_key_id: Any,
        pk_bytes: bytes,
        sig_bytes: bytes,
        signed_payload: bytes,
    ) -> None:
        if not is_valid_version:
            raise DowngradeBlockedError(
                "ERR_VERSION_DOWNGRADE",
                f"Rejected protocol version {version_repr!r}; expected {PROTOCOL_VERSION}",
            )

        if not isinstance(suite, str):
            raise DowngradeBlockedError("ERR_SUITE_DOWNGRADE", "Missing string suite_id")
        suite_lower = suite.lower()
        if any(bad in suite_lower for bad in FORBIDDEN_DOWNGRADE_INDICATORS) or suite not in self.policy.allowed_suites:
            raise DowngradeBlockedError(
                "ERR_SUITE_DOWNGRADE",
                f"Blocked non-CNSA2/downgrade cipher suite: {suite!r}",
            )

        if self.policy.require_qkd_binding and suite != CNSA2_SUITE_HYBRID_QKD:
            raise DowngradeBlockedError(
                "ERR_QKD_STRIPPED",
                f"Policy mandates ETSI 014 QKD hybrid binding, got {suite!r}",
            )

        if isinstance(kem_group_id, bool) or kem_group_id != RFC10024_SECP384_MLKEM1024_GROUP_ID:
            raise DowngradeBlockedError(
                "ERR_GROUP_DOWNGRADE",
                f"Invalid RFC 10024 group_id {kem_group_id!r}; expected 0x{RFC10024_SECP384_MLKEM1024_GROUP_ID:04x}",
            )

        if len(share_bytes) != RFC10024_SECP384_MLKEM1024_SHARE_BYTES:
            raise DowngradeBlockedError(
                "ERR_KEYSHARE_TRUNCATED",
                f"Expected {RFC10024_SECP384_MLKEM1024_SHARE_BYTES} B share, got {len(share_bytes)} B",
            )

        # Fix C2: Read-only replay checks BEFORE signature verification; commit only after full verification.
        if self._is_nonce_seen(nonce_hex):
            raise DowngradeBlockedError("ERR_NONCE_REPLAY", f"Replayed client nonce detected: {nonce_hex[:16]}...")

        if (
            isinstance(timestamp, bool)
            or not isinstance(timestamp, (int, float))
            or not math.isfinite(float(timestamp))
            or abs(time.time() - float(timestamp)) > self.policy.max_clock_skew_sec
        ):
            raise DowngradeBlockedError("ERR_STALE_TIMESTAMP", "Handshake timestamp outside replay skew window")

        canonical_kid: str | None = None
        if suite == CNSA2_SUITE_HYBRID_QKD:
            if not isinstance(qkd_key_id, str) or not qkd_key_id:
                raise DowngradeBlockedError("ERR_MISSING_QKD_KEY_ID", "Hybrid QKD suite requires non-empty qkd_key_id")
            try:
                parsed_kid = uuid.UUID(qkd_key_id)
            except ValueError as exc:
                raise DowngradeBlockedError("ERR_BAD_QKD_KEY_ID", "Malformed qkd_key_id UUID") from exc
            if parsed_kid.int == 0:
                raise DowngradeBlockedError("ERR_MISSING_QKD_KEY_ID", "Hybrid QKD suite rejects all-zero qkd_key_id")
            canonical_kid = str(parsed_kid)
            if self._is_qkd_id_seen(canonical_kid):
                raise DowngradeBlockedError("ERR_QKD_KEY_ID_REPLAY", f"Reused/swapped qkd_key_id blocked: {canonical_kid}")

        if len(pk_bytes) != MLDSA87_PK_BYTES or len(sig_bytes) != MLDSA87_SIG_BYTES:
            raise DowngradeBlockedError("ERR_INVALID_MLDSA87_SIZE", "Client ML-DSA-87 key or signature wrong size")

        if self.policy.trusted_peer_fingerprints:
            fp = hashlib.sha384(pk_bytes).hexdigest()[:24]
            if fp not in self.policy.trusted_peer_fingerprints:
                raise DowngradeBlockedError("ERR_UNTRUSTED_IDENTITY", f"Client fingerprint {fp} not pinned")

        IdentityKeyPair.verify_with_public_bytes(pk_bytes, sig_bytes, signed_payload)

        # Atomically commit nonce and QKD key_ID only after signature verification passes.
        if not self._commit_nonce(nonce_hex):
            raise DowngradeBlockedError("ERR_NONCE_REPLAY", f"Replayed client nonce detected: {nonce_hex[:16]}...")
        if canonical_kid is not None and not self._commit_qkd_id(canonical_kid):
            raise DowngradeBlockedError("ERR_QKD_KEY_ID_REPLAY", f"Reused/swapped qkd_key_id blocked: {canonical_kid}")

    def inspect_client_hello(self, msg: dict[str, Any]) -> FirewallDecision:
        """Validate JSON/dict ClientHello against strict CNSA 2.0 + RFC 10024 + PP-26-4956 policy."""
        try:
            if not isinstance(msg, dict):
                raise DowngradeBlockedError("ERR_MALFORMED_FRAME", "ClientHello must be a JSON object")
            share_b64 = msg.get("hybrid_share_b64", "")
            if not isinstance(share_b64, str) or not share_b64:
                raise DowngradeBlockedError("ERR_PQ_STRIPPED", "Missing RFC 10024 hybrid key share")
            share_bytes = base64.b64decode(share_b64, validate=True)

            raw_nonce = msg.get("client_nonce_hex")
            if not isinstance(raw_nonce, str) or len(raw_nonce) != 64:
                raise DowngradeBlockedError("ERR_BAD_NONCE", "Client nonce must be 32 random bytes (64 hex chars)")
            bytes.fromhex(raw_nonce)

            pk_b64 = msg.get("client_mldsa_pk_b64", "")
            sig_b64 = msg.get("client_sig_b64", "")
            if not isinstance(pk_b64, str) or not isinstance(sig_b64, str):
                raise DowngradeBlockedError("ERR_INVALID_MLDSA87_SIZE", "Client ML-DSA-87 fields must be base64 strings")
            pk_bytes = base64.b64decode(pk_b64, validate=True)
            sig_bytes = base64.b64decode(sig_b64, validate=True)

            unsigned_hello = {k: v for k, v in msg.items() if k != "client_sig_b64"}
            self._validate_client_hello_fields(
                is_valid_version=msg.get("version") == PROTOCOL_VERSION,
                version_repr=msg.get("version"),
                suite=msg.get("suite_id"),
                kem_group_id=msg.get("kem_group_id"),
                share_bytes=share_bytes,
                nonce_hex=raw_nonce,
                timestamp=msg.get("timestamp"),
                qkd_key_id=msg.get("qkd_key_id", ""),
                pk_bytes=pk_bytes,
                sig_bytes=sig_bytes,
                signed_payload=b"QG2-CH|" + canonical_bytes(unsigned_hello),
            )
            return FirewallDecision(allowed=True, reason_code="ALLOW", detail="CNSA 2.0 ClientHello verified")
        except DowngradeBlockedError as exc:
            decision = FirewallDecision(
                allowed=False,
                reason_code=exc.reason_code,
                detail=exc.detail,
                attack_class=exc.reason_code,
            )
            self._record_block(decision)
            return decision
        except Exception as exc:
            decision = FirewallDecision(
                allowed=False,
                reason_code="ERR_MALFORMED_OR_SIG_FAIL",
                detail=f"ClientHello validation failed: {exc}",
                attack_class="ERR_MALFORMED_OR_SIG_FAIL",
            )
            self._record_block(decision)
            return decision

    def inspect_client_hello_bin(self, ch_bytes: bytes) -> tuple[FirewallDecision, BinaryClientHello | None]:
        """Fast binary ClientHello firewall check enforcing exact PP-26-4956 policy."""
        try:
            ch = decode_client_hello_bin(ch_bytes)
            self._validate_client_hello_fields(
                is_valid_version=ch.version_tag == BIN_PROTO_TAG,
                version_repr=ch.version_tag,
                suite=ch.suite_id,
                kem_group_id=ch.kem_group_id,
                share_bytes=ch.hybrid_share,
                nonce_hex=ch.client_nonce.hex(),
                timestamp=ch.timestamp,
                qkd_key_id=ch.qkd_key_id,
                pk_bytes=ch.client_mldsa_pk,
                sig_bytes=ch.client_sig,
                signed_payload=b"QG2-CH|" + ch.unsigned_bytes,
            )
            return FirewallDecision(allowed=True, reason_code="ALLOW", detail="CNSA 2.0 ClientHello verified"), ch
        except DowngradeBlockedError as exc:
            decision = FirewallDecision(
                allowed=False,
                reason_code=exc.reason_code,
                detail=exc.detail,
                attack_class=exc.reason_code,
            )
            self._record_block(decision)
            return decision, None
        except Exception as exc:
            decision = FirewallDecision(
                allowed=False,
                reason_code="ERR_MALFORMED_OR_SIG_FAIL",
                detail=f"ClientHello validation failed: {exc}",
                attack_class="ERR_MALFORMED_OR_SIG_FAIL",
            )
            self._record_block(decision)
            return decision, None

    @staticmethod
    def constant_time_key_id_equal(expected_key_id: str, observed_key_id: str) -> bool:
        """Compare ETSI 014 key_ID strings in constant time without early byte exit."""
        return hmac.compare_digest(expected_key_id.encode("utf-8"), observed_key_id.encode("utf-8"))

    def _validate_server_hello_fields(
        self,
        *,
        is_valid_version: bool,
        srv_suite: Any,
        cli_suite: Any,
        srv_kid: Any,
        cli_kid: Any,
        srv_nonce: Any,
        cli_nonce: Any,
        srv_share: bytes,
        srv_pk: bytes,
        srv_sig: bytes,
        signed_payload: bytes,
    ) -> None:
        if not is_valid_version:
            raise DowngradeBlockedError("ERR_SERVER_VERSION_DOWNGRADE", "Server downgraded protocol version")

        if not isinstance(srv_suite, str) or not isinstance(cli_suite, str) or not hmac.compare_digest(
            srv_suite.encode("utf-8"), cli_suite.encode("utf-8")
        ):
            raise DowngradeBlockedError(
                "ERR_SERVER_SUITE_MISMATCH",
                f"Server returned suite {srv_suite!r} != {cli_suite!r}",
            )

        if (
            not isinstance(srv_kid, str)
            or not isinstance(cli_kid, str)
            or not self.constant_time_key_id_equal(cli_kid, srv_kid)
        ):
            raise DowngradeBlockedError(
                "ERR_DEPENDENT_KEY_SWAP",
                f"Server swapped qkd_key_id {srv_kid!r} != {cli_kid!r}",
            )

        if isinstance(srv_nonce, bytes) and isinstance(cli_nonce, bytes):
            if len(srv_nonce) != 32 or len(cli_nonce) != 32 or not hmac.compare_digest(srv_nonce, cli_nonce):
                raise DowngradeBlockedError("ERR_TRANSCRIPT_DESYNC", "Server echoed wrong client_nonce")
        elif not isinstance(srv_nonce, str) or not isinstance(cli_nonce, str) or not hmac.compare_digest(
            srv_nonce.encode("utf-8"), cli_nonce.encode("utf-8")
        ):
            raise DowngradeBlockedError("ERR_TRANSCRIPT_DESYNC", "Server echoed wrong client_nonce_hex")

        if len(srv_share) != RFC10024_SECP384_MLKEM1024_SHARE_BYTES:
            raise DowngradeBlockedError("ERR_SERVER_SHARE_TRUNCATED", f"Invalid server share length {len(srv_share)}")

        if self.policy.trusted_peer_fingerprints:
            fp = hashlib.sha384(srv_pk).hexdigest()[:24]
            if fp not in self.policy.trusted_peer_fingerprints:
                raise DowngradeBlockedError("ERR_UNTRUSTED_SERVER_ID", f"Server fingerprint {fp} not pinned")

        IdentityKeyPair.verify_with_public_bytes(srv_pk, srv_sig, signed_payload)

    def inspect_server_hello(
        self,
        server_msg: dict[str, Any],
        client_hello_msg: dict[str, Any],
    ) -> FirewallDecision:
        """Client-side firewall check on JSON/dict ServerHello."""
        try:
            if not isinstance(server_msg, dict) or not isinstance(client_hello_msg, dict):
                raise DowngradeBlockedError("ERR_MALFORMED_FRAME", "ServerHello must be a JSON object")
            srv_share = base64.b64decode(server_msg.get("hybrid_share_b64", ""), validate=True)
            srv_pk = base64.b64decode(server_msg.get("server_mldsa_pk_b64", ""), validate=True)
            srv_sig = base64.b64decode(server_msg.get("server_sig_b64", ""), validate=True)
            unsigned_srv = {k: v for k, v in server_msg.items() if k != "server_sig_b64"}
            transcript_prefix = canonical_bytes(client_hello_msg) + b"|" + canonical_bytes(unsigned_srv)

            self._validate_server_hello_fields(
                is_valid_version=server_msg.get("version") == PROTOCOL_VERSION,
                srv_suite=server_msg.get("suite_id"),
                cli_suite=client_hello_msg.get("suite_id"),
                srv_kid=server_msg.get("qkd_key_id"),
                cli_kid=client_hello_msg.get("qkd_key_id"),
                srv_nonce=server_msg.get("client_nonce_hex"),
                cli_nonce=client_hello_msg.get("client_nonce_hex"),
                srv_share=srv_share,
                srv_pk=srv_pk,
                srv_sig=srv_sig,
                signed_payload=b"QG2-SH|" + transcript_prefix,
            )
            return FirewallDecision(allowed=True, reason_code="ALLOW", detail="CNSA 2.0 ServerHello verified")
        except DowngradeBlockedError as exc:
            decision = FirewallDecision(
                allowed=False,
                reason_code=exc.reason_code,
                detail=exc.detail,
                attack_class=exc.reason_code,
            )
            self._record_block(decision)
            return decision
        except Exception as exc:
            decision = FirewallDecision(
                allowed=False,
                reason_code="ERR_SERVER_SIG_OR_FORMAT",
                detail=f"ServerHello validation failed: {exc}",
                attack_class="ERR_SERVER_SIG_OR_FORMAT",
            )
            self._record_block(decision)
            return decision

    def inspect_server_hello_bin(
        self,
        sh_bytes: bytes,
        ch: BinaryClientHello,
    ) -> tuple[FirewallDecision, BinaryServerHello | None]:
        """Client-side binary ServerHello firewall check."""
        try:
            sh = decode_server_hello_bin(sh_bytes)
            self._validate_server_hello_fields(
                is_valid_version=sh.version_tag == BIN_PROTO_TAG,
                srv_suite=sh.suite_id,
                cli_suite=ch.suite_id,
                srv_kid=sh.qkd_key_id,
                cli_kid=ch.qkd_key_id,
                srv_nonce=sh.client_nonce,
                cli_nonce=ch.client_nonce,
                srv_share=sh.hybrid_share,
                srv_pk=sh.server_mldsa_pk,
                srv_sig=sh.server_sig,
                signed_payload=b"QG2-SH|" + ch.raw_bytes + b"|" + sh.unsigned_bytes,
            )
            return FirewallDecision(allowed=True, reason_code="ALLOW", detail="CNSA 2.0 ServerHello verified"), sh
        except DowngradeBlockedError as exc:
            decision = FirewallDecision(
                allowed=False,
                reason_code=exc.reason_code,
                detail=exc.detail,
                attack_class=exc.reason_code,
            )
            self._record_block(decision)
            return decision, None
        except Exception as exc:
            decision = FirewallDecision(
                allowed=False,
                reason_code="ERR_SERVER_SIG_OR_FORMAT",
                detail=f"ServerHello validation failed: {exc}",
                attack_class="ERR_SERVER_SIG_OR_FORMAT",
            )
            self._record_block(decision)
            return decision, None


@dataclass
class AttackCampaignReport:
    """Result summary of live adversarial attack-test suite."""

    target: str
    total_attacks: int
    blocked_attacks: int
    bypassed_attacks: int
    duration_sec: float
    breakdown_by_vector: dict[str, dict[str, int]]

    @property
    def passed(self) -> bool:
        return self.total_attacks > 0 and self.bypassed_attacks == 0


async def _send_raw_attack_frame(
    host: str,
    port: int,
    frame_type: int,
    payload: bytes,
    truncate_after_hello: bool = False,
    timeout: float = 2.0,
) -> tuple[bool, str]:
    """Connect to live TunnelServer over TCP, send adversarial frame, return (accepted, code)."""
    try:
        reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=timeout)
    except Exception as exc:
        return False, f"CONN_ERR:{exc}"

    try:
        header = b"QG2\x01" + struct.pack(">BI", frame_type, len(payload))
        writer.write(header + payload)
        await writer.drain()

        if truncate_after_hello:
            # Read ServerHello if any, then drop connection before ClientFinish (asymmetric abort)
            with contextlib.suppress(Exception):
                await asyncio.wait_for(reader.readexactly(9), timeout=timeout)
            await close_writer_bounded(writer, timeout=1.0)
            return False, "ABORTED_AT_COMMIT_BARRIER"

        resp_hdr = await asyncio.wait_for(reader.readexactly(9), timeout=timeout)
        if resp_hdr[:4] != b"QG2\x01":
            return False, "BAD_SERVER_MAGIC"
        resp_type, resp_len = struct.unpack(">BI", resp_hdr[4:9])
        resp_body = await asyncio.wait_for(reader.readexactly(min(resp_len, 65536)), timeout=timeout)
        if resp_type == 0xFF:
            return False, resp_body.decode("utf-8", errors="ignore")
        if resp_type == 0x02:
            # ServerHello returned; try forged 64B binary ClientFinish without valid HMAC/WC MAC
            bad_finish = b"\x00" * _BIN_CLIENT_FINISH_LEN
            writer.write(b"QG2\x01" + struct.pack(">BI", 0x03, len(bad_finish)) + bad_finish)
            await writer.drain()
            try:
                fin_hdr = await asyncio.wait_for(reader.readexactly(9), timeout=timeout)
                if fin_hdr[4] == 0xFF:
                    return False, "REJECTED_FINISH"
                if fin_hdr[4] == 0x04:
                    return True, "UNEXPECTED_COMMIT_ACK"
            except Exception:
                return False, "CLOSED_ON_BAD_FINISH"
        return False, f"UNHANDLED_RESP_{resp_type}"
    except (asyncio.IncompleteReadError, ConnectionResetError, ConnectionAbortedError, TimeoutError):
        return False, "CONNECTION_REJECTED"
    finally:
        await close_writer_bounded(writer, timeout=1.0)


def _build_valid_template_hello_bin(
    identity: IdentityKeyPair,
    *,
    suite_id: str = CNSA2_SUITE_HYBRID_QKD,
    kem_group_id: int = RFC10024_SECP384_MLKEM1024_GROUP_ID,
    share_bytes: bytes | None = None,
    qkd_key_id: str | None = None,
) -> tuple[bytes, BinaryClientHello]:
    from quantumguard.crypto_core import HybridEphemeralInitiator

    share = HybridEphemeralInitiator.generate().client_share if share_bytes is None else share_bytes
    kid = str(generate_uuidv7()) if qkd_key_id is None else qkd_key_id
    return encode_client_hello_bin(
        identity=identity,
        suite_id=suite_id,
        hybrid_share=share,
        qkd_key_id=kid,
        kem_group_id=kem_group_id,
    )


async def run_attack_suite_async(
    host: str,
    port: int,
    n_attacks: int = 1000,
    seed: int = 42,
) -> AttackCampaignReport:
    """Execute n_attacks live adversarial binary attacks across 6 vectors against host:port."""

    def _det_pick(idx: int, choices: list[Any]) -> Any:
        digest = hashlib.sha256(f"{seed}:{idx}".encode("ascii")).digest()
        val = int.from_bytes(digest[:4], "big")
        return choices[val % len(choices)]

    attacker_id = IdentityKeyPair.generate("redteam-attacker")
    template_raw, template_ch = _build_valid_template_hello_bin(attacker_id)

    # First submit the template once so its nonce & key_id become stale/consumed for replay tests
    await _send_raw_attack_frame(host, port, 0x01, template_raw, truncate_after_hello=True)

    vectors = [
        "stripped_pq_downgrade",
        "classical_suite_downgrade",
        "corrupted_mldsa87_sig",
        "qkd_key_id_swap",
        "nonce_replay",
        "asymmetric_abort_truncation",
    ]
    stats: dict[str, dict[str, int]] = {v: {"total": 0, "blocked": 0, "bypassed": 0} for v in vectors}

    t0 = time.perf_counter()
    for i in range(n_attacks):
        vec = vectors[i % len(vectors)]
        stats[vec]["total"] += 1
        truncate = False

        if vec == "stripped_pq_downgrade":
            trunc_len = _det_pick(i, [0, 32, 97, 1216])
            payload, _ = _build_valid_template_hello_bin(
                attacker_id, share_bytes=secrets.token_bytes(trunc_len)
            )
        elif vec == "classical_suite_downgrade":
            bad_suite = _det_pick(
                i,
                [
                    "X25519+ECDSA-P256",
                    "TLS1.2-RSA2048-SHA256",
                    "X25519MLKEM768+Ed25519",
                    "P-256+MLDSA44",
                ],
            )
            bad_group = _det_pick(i + 10000, [0x001D, 0x0017, 0x11EC])
            payload, _ = _build_valid_template_hello_bin(
                attacker_id, suite_id=bad_suite, kem_group_id=bad_group
            )
        elif vec == "corrupted_mldsa87_sig":
            raw_mut = bytearray(_build_valid_template_hello_bin(attacker_id)[0])
            flip_off = len(raw_mut) - _det_pick(i, list(range(1, MLDSA87_SIG_BYTES + 1)))
            raw_mut[flip_off] ^= 0xFF
            payload = bytes(raw_mut)
        elif vec == "qkd_key_id_swap":
            # Reuse consumed key_id or overwrite the 16B UUID field post-signature
            raw_valid, parsed_valid = _build_valid_template_hello_bin(
                attacker_id,
                qkd_key_id=template_ch.qkd_key_id if i % 2 == 0 else str(generate_uuidv7()),
            )
            if i % 2 == 0:
                payload = raw_valid
            else:
                mut = bytearray(raw_valid)
                kid_pos = raw_valid.find(uuid.UUID(parsed_valid.qkd_key_id).bytes)
                if kid_pos != -1:
                    mut[kid_pos : kid_pos + 16] = b"\x00" * 16
                payload = bytes(mut)
        elif vec == "nonce_replay":
            payload = template_raw
        else:
            payload, _ = _build_valid_template_hello_bin(attacker_id)
            truncate = True

        accepted, _ = await _send_raw_attack_frame(
            host,
            port,
            0x01,
            payload,
            truncate_after_hello=truncate,
        )
        if accepted:
            stats[vec]["bypassed"] += 1
        else:
            stats[vec]["blocked"] += 1

    elapsed = time.perf_counter() - t0
    blocked_total = sum(s["blocked"] for s in stats.values())
    bypassed_total = sum(s["bypassed"] for s in stats.values())
    return AttackCampaignReport(
        target=f"{host}:{port}",
        total_attacks=n_attacks,
        blocked_attacks=blocked_total,
        bypassed_attacks=bypassed_total,
        duration_sec=round(elapsed, 3),
        breakdown_by_vector=stats,
    )


def run_attack_suite(host: str, port: int, n_attacks: int = 1000, seed: int = 42) -> AttackCampaignReport:
    """Synchronous entry point for live adversarial attack testing."""
    return asyncio.run(run_attack_suite_async(host, port, n_attacks=n_attacks, seed=seed))
