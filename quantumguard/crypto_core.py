# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Runtime-Slayers Contributors
"""
QuantumGuard CNSA 2.0 + ETSI GS QKD 014 Cryptographic Engine.

Implements:
- Real FIPS 203 ML-KEM-1024 (ek=1568 B, ct=1568 B, ss=32 B)
- Real FIPS 204 ML-DSA-87 (pk=2592 B, sig=4627 B)
- RFC 10024 SecP384r1MLKEM1024 hybrid key share (1665 B client / 1665 B server)
- Pluggable ETSI GS QKD 014 KeyProvider (Deterministic LEO Decoy-BB84 & REST HTTP)
- Strict transcript-bound HKDF-SHA384 preventing Dependent-Key attacks
- AES-256-GCM AEAD transport with monotonic epoch/sequence nonces & key ratcheting
- GF(2^128) epsilon-ASU2 Wegman-Carter polynomial MAC for classical control frames
"""

from __future__ import annotations

import abc
import asyncio
import base64
import binascii
from collections import OrderedDict, deque
import contextlib
import hashlib
import hmac
import math
import os
import secrets
import ssl
import struct
import threading
import time
import urllib.parse
import uuid
import warnings
from dataclasses import dataclass, field
from typing import Any

import httpx
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, mldsa, mlkem
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

# Exact NIST FIPS 203 / FIPS 204 / RFC 10024 constants
MLKEM1024_EK_BYTES: int = 1568
MLKEM1024_CT_BYTES: int = 1568
MLKEM1024_SS_BYTES: int = 32
MLDSA87_PK_BYTES: int = 2592
MLDSA87_SIG_BYTES: int = 4627
P384_POINT_BYTES: int = 97  # Uncompressed X9.62 point: 0x04 || X(48) || Y(48)
P384_SS_BYTES: int = 48
RFC10024_SECP384_MLKEM1024_SHARE_BYTES: int = P384_POINT_BYTES + MLKEM1024_EK_BYTES  # 1665 B
RFC10024_SECP384_MLKEM1024_GROUP_ID: int = 0x11ED

CNSA2_SUITE_HYBRID_QKD: str = "SecP384r1MLKEM1024+MLDSA87+ETSI014"
CNSA2_SUITE_PQC_ONLY: str = "SecP384r1MLKEM1024+MLDSA87"
PROTOCOL_VERSION: str = "QG2.0"

_GF128_REDUCTION_POLY: int = (1 << 128) | (1 << 7) | (1 << 2) | (1 << 1) | 1


class CryptoEngineError(Exception):
    """Raised when a cryptographic invariant, signature, or key-exchange check fails."""


def zeroize_bytes(buf: bytearray | memoryview | None) -> None:
    """Overwrite a mutable byte buffer in place with zero bytes.

    Note: Python ``bytes`` objects are immutable; cryptographic routines using
    CPython bindings should extract temporary secrets into mutable ``bytearray``
    buffers when caller-controlled overwrite before GC is desired.
    """
    if buf is None:
        return
    if isinstance(buf, bytearray):
        n = len(buf)
        if n > 0:
            buf[:] = b"\x00" * n
        return
    if isinstance(buf, memoryview):
        if buf.readonly:
            raise TypeError("zeroize_bytes requires a writable memoryview")
        flat = buf.cast("B")
        n = len(flat)
        if n > 0:
            flat[:] = b"\x00" * n
        return
    raise TypeError(
        "zeroize_bytes requires mutable bytearray or writable memoryview; Python bytes are immutable"
    )


@dataclass(frozen=True)
class FipsVerificationReport:
    """Measured byte-exact verification sizes from the active PQC backend."""

    backend: str
    mlkem1024_ek_bytes: int
    mlkem1024_ct_bytes: int
    mlkem1024_ss_bytes: int
    mldsa87_pk_bytes: int
    mldsa87_sig_bytes: int
    p384_point_bytes: int
    hybrid_share_bytes: int
    mlkem_roundtrip_ok: bool
    mldsa_roundtrip_ok: bool


def verify_fips_sizes() -> FipsVerificationReport:
    """Execute live FIPS 203/204/RFC 10024 round-trips and assert exact sizes.

    Complexity: O(1) keygen/encaps/sign operations.
    """
    sk_kem = mlkem.MLKEM1024PrivateKey.generate()
    pk_kem = sk_kem.public_key()
    ek_raw = pk_kem.public_bytes_raw()
    ss_enc, ct = pk_kem.encapsulate()
    ss_dec = sk_kem.decapsulate(ct)

    sk_dsa = mldsa.MLDSA87PrivateKey.generate()
    pk_dsa = sk_dsa.public_key()
    pk_raw = pk_dsa.public_bytes_raw()
    msg = b"QuantumGuard-FIPS203-FIPS204-SelfTest"
    sig = sk_dsa.sign(msg)
    pk_dsa.verify(sig, msg)

    sk_ec = ec.generate_private_key(ec.SECP384R1())
    ec_raw = sk_ec.public_key().public_bytes(
        serialization.Encoding.X962,
        serialization.PublicFormat.UncompressedPoint,
    )

    report = FipsVerificationReport(
        backend="cryptography-openssl4-pqc",
        mlkem1024_ek_bytes=len(ek_raw),
        mlkem1024_ct_bytes=len(ct),
        mlkem1024_ss_bytes=len(ss_enc),
        mldsa87_pk_bytes=len(pk_raw),
        mldsa87_sig_bytes=len(sig),
        p384_point_bytes=len(ec_raw),
        hybrid_share_bytes=len(ec_raw) + len(ek_raw),
        mlkem_roundtrip_ok=hmac.compare_digest(ss_enc, ss_dec),
        mldsa_roundtrip_ok=True,
    )

    if (
        report.mlkem1024_ek_bytes != MLKEM1024_EK_BYTES
        or report.mlkem1024_ct_bytes != MLKEM1024_CT_BYTES
        or report.mlkem1024_ss_bytes != MLKEM1024_SS_BYTES
        or report.mldsa87_pk_bytes != MLDSA87_PK_BYTES
        or report.mldsa87_sig_bytes != MLDSA87_SIG_BYTES
        or report.p384_point_bytes != P384_POINT_BYTES
        or report.hybrid_share_bytes != RFC10024_SECP384_MLKEM1024_SHARE_BYTES
        or not report.mlkem_roundtrip_ok
    ):
        raise CryptoEngineError(f"FIPS 203/204 self-test failed: {report}")

    return report


@dataclass
class IdentityKeyPair:
    """Long-term CNSA 2.0 identity keypair using FIPS 204 ML-DSA-87."""

    peer_id: str
    private_key: mldsa.MLDSA87PrivateKey
    public_key: mldsa.MLDSA87PublicKey
    public_bytes: bytes

    @classmethod
    def generate(cls, peer_id: str) -> "IdentityKeyPair":
        priv = mldsa.MLDSA87PrivateKey.generate()
        pub = priv.public_key()
        pub_bytes = pub.public_bytes_raw()
        if len(pub_bytes) != MLDSA87_PK_BYTES:
            raise CryptoEngineError(f"Unexpected ML-DSA-87 public key length: {len(pub_bytes)}")
        return cls(peer_id=peer_id, private_key=priv, public_key=pub, public_bytes=pub_bytes)

    @classmethod
    def from_seed(cls, peer_id: str, seed: bytes) -> "IdentityKeyPair":
        if len(seed) != 32:
            raise CryptoEngineError("ML-DSA-87 seed must be exactly 32 bytes")
        priv = mldsa.MLDSA87PrivateKey.from_seed_bytes(seed)
        pub = priv.public_key()
        return cls(
            peer_id=peer_id,
            private_key=priv,
            public_key=pub,
            public_bytes=pub.public_bytes_raw(),
        )

    def sign(self, message: bytes) -> bytes:
        sig = self.private_key.sign(message)
        if len(sig) != MLDSA87_SIG_BYTES:
            raise CryptoEngineError(f"Unexpected ML-DSA-87 signature length: {len(sig)}")
        return sig

    @staticmethod
    def verify_with_public_bytes(pub_bytes: bytes, signature: bytes, message: bytes) -> None:
        if len(pub_bytes) != MLDSA87_PK_BYTES:
            raise CryptoEngineError(f"Invalid ML-DSA-87 public key size: {len(pub_bytes)}")
        if len(signature) != MLDSA87_SIG_BYTES:
            raise CryptoEngineError(f"Invalid ML-DSA-87 signature size: {len(signature)}")
        pub = mldsa.MLDSA87PublicKey.from_public_bytes(pub_bytes)
        try:
            pub.verify(signature, message)
        except InvalidSignature as exc:
            raise CryptoEngineError("ML-DSA-87 signature verification failed") from exc

    def fingerprint(self) -> str:
        return hashlib.sha384(self.public_bytes).hexdigest()[:24]


@dataclass(frozen=True)
class Etsi014Key:
    """ETSI GS QKD 014 key payload with physical link telemetry."""

    key_id: str
    key_bytes: bytes
    qber: float
    skr_bps: float
    channel_loss_db: float
    provider_type: str


class KeyProvider(abc.ABC):
    """Abstract ETSI GS QKD 014 key-delivery interface."""

    @abc.abstractmethod
    def get_key(self, slave_sae_id: str, size_bits: int = 256) -> Etsi014Key:
        """Initiator call equivalent to ETSI GS QKD 014 GET/POST enc_keys."""

    @abc.abstractmethod
    def get_key_with_ids(self, slave_sae_id: str, key_id: str) -> Etsi014Key:
        """Responder call equivalent to ETSI GS QKD 014 GET/POST dec_keys."""


def _h2(p: float) -> float:
    if p <= 0.0 or p >= 1.0:
        return 0.0
    return -p * math.log2(p) - (1.0 - p) * math.log2(1.0 - p)


def compute_leo_decoy_bb84_telemetry(
    altitude_km: float = 500.0,
    elevation_deg: float = 30.0,
    wavelength_nm: float = 850.0,
    source_rate_hz: float = 625e6,
    divergence_urad: float = 10.0,
    rx_aperture_m: float = 1.0,
) -> tuple[float, float, float]:
    """Compute realistic LEO downlink loss (dB), QBER, and finite-key SKR (bps).

    Calibrated to Micius/Jinan-1 collimated Gaussian beam diffraction (not isotropic RF FSPL).
    """
    earth_r_km = 6371.0
    el_rad = math.radians(elevation_deg)
    slant_km = math.sqrt((earth_r_km + altitude_km) ** 2 - (earth_r_km * math.cos(el_rad)) ** 2) - earth_r_km * math.sin(el_rad)
    w_z = 0.5 * (divergence_urad * 1e-6) * (slant_km * 1000.0)
    eta_geom = 1.0 - math.exp(-2.0 * ((0.5 * rx_aperture_m) / max(w_z, 1e-6)) ** 2)
    geom_loss_db = -10.0 * math.log10(max(eta_geom, 1e-12))
    atm_loss_db = 2.0 / max(math.sin(el_rad), 0.1)
    sys_loss_db = 8.0 + (0.0 if wavelength_nm <= 900 else 2.0)  # tx/rx optics + SNSPD efficiency
    total_loss_db = geom_loss_db + atm_loss_db + sys_loss_db

    eta_total = 10.0 ** (-total_loss_db / 10.0)
    mu_sig = 0.5
    sifted_rate = 0.5 * source_rate_hz * mu_sig * math.exp(-mu_sig) * eta_total
    qber = 0.011 + 0.008 / max(math.sin(el_rad), 0.15)
    f_ec = 1.16
    if qber >= 0.11:
        skr_bps = 0.0
    else:
        secret_fraction = max(0.0, 1.0 - f_ec * _h2(qber) - _h2(qber))
        skr_bps = 0.72 * sifted_rate * secret_fraction  # finite-key overhead factor
    return round(total_loss_db, 2), round(qber, 5), round(skr_bps, 2)


def generate_uuidv7(timestamp_ms: int | None = None) -> uuid.UUID:
    """Generate an RFC 9562 time-ordered UUIDv7 carrying a 48-bit Unix millisecond timestamp."""
    ts_ms = (time.time_ns() // 1_000_000) if timestamp_ms is None else timestamp_ms
    ts_ms &= (1 << 48) - 1
    rand_bytes = secrets.token_bytes(10)
    rand_a = int.from_bytes(rand_bytes[:2], "big") & 0x0FFF
    rand_b = int.from_bytes(rand_bytes[2:], "big") & 0x3FFFFFFFFFFFFFFF
    raw_int = (ts_ms << 80) | (0x7 << 76) | (rand_a << 64) | (0x2 << 62) | rand_b
    return uuid.UUID(int=raw_int)


def extract_uuidv7_timestamp_ms(parsed: uuid.UUID) -> int | None:
    """Extract embedded Unix millisecond timestamp from a UUIDv7, or None for other variants."""
    if parsed.version != 7:
        return None
    return (parsed.int >> 80) & ((1 << 48) - 1)


class SimulatedLEOBB84Provider(KeyProvider):
    """Pre-generated finite-key LEO Decoy-BB84 ETSI GS QKD 014 provider with TTL enforcement.

    Pre-populates per-SAE finite key batches in memory using HKDF-SHA384 so both
    ``get_key()`` and ``get_key_with_ids()`` execute in sub-millisecond time while preserving
    fail-closed ``kms_pool_secret`` checks, one-time ``key_ID`` burn, and ``max_key_age_s`` TTL
    rejection even after LRU eviction.
    """

    def __init__(
        self,
        kms_pool_secret: bytes | None = None,
        altitude_km: float = 500.0,
        elevation_deg: float = 35.0,
        *,
        raw_key_bytes: bytes | None = None,
        allow_insecure_dev_default: bool = False,
        max_consumed_ids: int = 100_000,
        max_key_age_s: float = 300.0,
        pool_batch_size: int = 128,
    ) -> None:
        if raw_key_bytes is not None:
            if len(raw_key_bytes) < 32:
                raise CryptoEngineError("raw_key_bytes must be at least 32 bytes")
            pool_material = raw_key_bytes
        elif kms_pool_secret is None:
            if not allow_insecure_dev_default:
                raise CryptoEngineError(
                    "SimulatedLEOBB84Provider requires explicit kms_pool_secret (>= 32 bytes); "
                    "pass allow_insecure_dev_default=True only for isolated local demos."
                )
            warnings.warn(
                "SimulatedLEOBB84Provider using non-secret local dev pool key; do NOT use in production.",
                RuntimeWarning,
                stacklevel=2,
            )
            pool_material = hashlib.sha384(b"quantumguard-local-dev-pool-only").digest()
        else:
            if len(kms_pool_secret) < 32:
                raise CryptoEngineError("kms_pool_secret must be at least 32 bytes")
            # Memory-hard scrypt stretching slows offline dictionary guessing on human secrets.
            pool_material = hashlib.scrypt(
                kms_pool_secret,
                salt=b"QuantumGuard-KMS-Pool-scrypt-v1",
                n=2**15,
                r=8,
                p=1,
                maxmem=64 * 1024 * 1024,
                dklen=48,
            )
        if max_consumed_ids < 1:
            raise CryptoEngineError("max_consumed_ids must be positive")
        if max_key_age_s <= 0.0:
            raise CryptoEngineError("max_key_age_s must be positive")
        if pool_batch_size < 1:
            raise CryptoEngineError("pool_batch_size must be positive")

        self._pool_material = pool_material
        self._salt_digest = hashlib.sha384(pool_material).digest()
        self._altitude_km = altitude_km
        self._elevation_deg = elevation_deg
        self._max_consumed_ids = max_consumed_ids
        self._max_key_age_s = max_key_age_s
        self._pool_batch_size = pool_batch_size
        self._issued_lock = threading.Lock()
        self._consumed_key_ids: set[str] = set()
        self._consumed_order: deque[tuple[str, int]] = deque()
        self._evicted_floor_ms: int = 0
        self._pregenerated_pools: dict[tuple[str, int], deque[tuple[str, bytes, int]]] = {}
        self._cached_issued_keys: dict[str, tuple[str, bytes, int]] = {}
        self._loss_db, self._qber, self._skr_bps = compute_leo_decoy_bb84_telemetry(
            altitude_km=altitude_km,
            elevation_deg=elevation_deg,
        )

    def _derive_pool_key(self, slave_sae_id: str, key_id: str, size_bytes: int) -> bytes:
        return HKDF(
            algorithm=hashes.SHA384(),
            length=size_bytes,
            salt=self._salt_digest,
            info=f"ETSI-GS-QKD-014|LEO-BB84|{slave_sae_id}|{key_id}".encode("utf-8"),
        ).derive(self._pool_material)

    def _refill_pool_locked(self, slave_sae_id: str, size_bytes: int) -> deque[tuple[str, bytes, int]]:
        bucket_key = (slave_sae_id, size_bytes)
        pool = self._pregenerated_pools.get(bucket_key)
        if pool is None:
            pool = deque()
            self._pregenerated_pools[bucket_key] = pool
        now_ms = time.time_ns() // 1_000_000
        for _ in range(self._pool_batch_size):
            key_id = str(generate_uuidv7(timestamp_ms=now_ms))
            key_bytes = self._derive_pool_key(slave_sae_id, key_id, size_bytes)
            pool.append((key_id, key_bytes, now_ms))
        return pool

    def get_key(self, slave_sae_id: str, size_bits: int = 256) -> Etsi014Key:
        if size_bits % 8 != 0 or size_bits < 256:
            raise CryptoEngineError("ETSI 014 key size must be a multiple of 8 bits and >= 256")
        if self._qber >= 0.11 or self._skr_bps <= 0.0:
            raise CryptoEngineError(f"QKD channel unsafe: QBER={self._qber:.4f}")
        size_bytes = size_bits // 8
        now_ms = time.time_ns() // 1_000_000
        max_pool_age_ms = int(self._max_key_age_s * 500.0)
        with self._issued_lock:
            pool = self._pregenerated_pools.get((slave_sae_id, size_bytes))
            while pool and (now_ms - pool[0][2]) > max_pool_age_ms:
                pool.popleft()
            if not pool:
                pool = self._refill_pool_locked(slave_sae_id, size_bytes)
            key_id, key_bytes, ts_ms = pool.popleft()
            if len(self._cached_issued_keys) >= self._max_consumed_ids:
                self._cached_issued_keys.clear()
            self._cached_issued_keys[key_id] = (slave_sae_id, key_bytes, ts_ms)
        return Etsi014Key(
            key_id=key_id,
            key_bytes=key_bytes,
            qber=self._qber,
            skr_bps=self._skr_bps,
            channel_loss_db=self._loss_db,
            provider_type="SimulatedLEOBB84(Micius-regime)",
        )

    def get_key_with_ids(self, slave_sae_id: str, key_id: str) -> Etsi014Key:
        try:
            parsed = uuid.UUID(key_id)
        except ValueError as exc:
            raise CryptoEngineError(f"Malformed ETSI 014 key_ID: {key_id}") from exc
        canonical_id = str(parsed)
        now_ms = time.time_ns() // 1_000_000
        embedded_ms = extract_uuidv7_timestamp_ms(parsed)
        ttl_ms = int(self._max_key_age_s * 1000.0)
        if embedded_ms is not None:
            if (now_ms - embedded_ms) > ttl_ms or (embedded_ms - now_ms) > 30_000:
                raise CryptoEngineError(f"ETSI 014 key_ID expired or outside TTL window: {canonical_id}")

        key_ts_ms = embedded_ms if embedded_ms is not None else now_ms
        with self._issued_lock:
            if canonical_id in self._consumed_key_ids:
                raise CryptoEngineError(f"ETSI 014 key_ID already consumed (replay/swap blocked): {canonical_id}")
            if embedded_ms is not None and embedded_ms < self._evicted_floor_ms:
                raise CryptoEngineError(f"ETSI 014 key_ID expired behind LRU eviction floor: {canonical_id}")
            if len(self._consumed_key_ids) >= self._max_consumed_ids and self._consumed_order:
                evicted_id, evicted_ms = self._consumed_order.popleft()
                self._consumed_key_ids.discard(evicted_id)
                if evicted_ms > self._evicted_floor_ms:
                    self._evicted_floor_ms = evicted_ms
            self._consumed_key_ids.add(canonical_id)
            self._consumed_order.append((canonical_id, key_ts_ms))
            cached = self._cached_issued_keys.pop(canonical_id, None)

        if cached is not None and cached[0] == slave_sae_id and len(cached[1]) == 32:
            key_bytes = cached[1]
        else:
            key_bytes = self._derive_pool_key(slave_sae_id, canonical_id, 32)
        return Etsi014Key(
            key_id=canonical_id,
            key_bytes=key_bytes,
            qber=self._qber,
            skr_bps=self._skr_bps,
            channel_loss_db=self._loss_db,
            provider_type="SimulatedLEOBB84(Micius-regime)",
        )


class Etsi014Client(KeyProvider):
    """Real HTTP/REST client conforming to ETSI GS QKD 014 v1.1.1 endpoints."""

    def __init__(
        self,
        base_url: str,
        timeout_sec: float = 5.0,
        verify_tls: bool | str = True,
        client_cert: tuple[str, str] | None = None,
        bearer_token: str | None = None,
        allow_insecure_http: bool = False,
    ) -> None:
        parsed_url = urllib.parse.urlparse(base_url)
        host = (parsed_url.hostname or "").lower()
        is_loopback = host in {"127.0.0.1", "localhost", "::1"}
        if parsed_url.scheme == "http" and not (is_loopback or allow_insecure_http):
            raise CryptoEngineError(
                f"Refusing unencrypted HTTP ETSI 014 KMS endpoint {base_url!r}; require HTTPS or loopback"
            )
        if parsed_url.scheme not in {"http", "https"}:
            raise CryptoEngineError(f"Unsupported ETSI 014 URL scheme: {parsed_url.scheme!r}")
        if verify_tls is False and parsed_url.scheme == "https":
            raise CryptoEngineError(
                f"Refusing disabled TLS certificate verification for ETSI 014 KMS endpoint {base_url!r}"
            )
        if verify_tls is False and not allow_insecure_http:
            raise CryptoEngineError(
                "Refusing disabled TLS verification without allow_insecure_http=True"
            )
        self.base_url = base_url.rstrip("/")
        self.timeout_sec = timeout_sec
        self.verify_tls = verify_tls
        self.client_cert = client_cert
        self.bearer_token = bearer_token
        self._allow_insecure_http = allow_insecure_http

    def _client(self) -> httpx.Client:
        if isinstance(self.verify_tls, str):
            ca_location = "capath" if os.path.isdir(self.verify_tls) else "cafile"
            ssl_ctx: ssl.SSLContext | bool = ssl.create_default_context(
                **{ca_location: self.verify_tls}
            )
        elif self.verify_tls is True or self._allow_insecure_http:
            ssl_ctx = True
        else:
            raise CryptoEngineError("TLS certificate verification must remain enabled for ETSI 014 HTTPS calls")
        headers: dict[str, str] = {}
        if self.bearer_token:
            headers["Authorization"] = f"Bearer {self.bearer_token}"
        return httpx.Client(
            base_url=self.base_url,
            timeout=self.timeout_sec,
            verify=ssl_ctx,
            cert=self.client_cert,
            headers=headers or None,
        )

    @staticmethod
    def _extract_valid_key(payload: Any, expected_id: str | None = None) -> tuple[str, bytes, dict[str, Any]]:
        if not isinstance(payload, dict):
            raise CryptoEngineError("ETSI 014 response payload must be a JSON object")
        keys = payload.get("keys")
        if not isinstance(keys, list) or not keys or not isinstance(keys[0], dict):
            raise CryptoEngineError("ETSI 014 response missing non-empty keys list")
        item = keys[0]
        raw_id = item.get("key_ID")
        raw_b64 = item.get("key")
        if not isinstance(raw_id, str) or not isinstance(raw_b64, str):
            raise CryptoEngineError("ETSI 014 key entry missing string key_ID or key")
        try:
            canonical_id = str(uuid.UUID(raw_id))
            raw = base64.b64decode(raw_b64, validate=True)
        except (ValueError, binascii.Error) as exc:
            raise CryptoEngineError("Malformed ETSI 014 key_ID or Base64 key material") from exc
        if len(raw) < 32:
            raise CryptoEngineError(f"ETSI 014 key too short: {len(raw)} B (require >= 32 B)")
        if expected_id is not None and not hmac.compare_digest(
            canonical_id.encode("ascii"), expected_id.encode("ascii")
        ):
            raise CryptoEngineError("ETSI 014 dec_keys returned mismatched key_ID")
        return canonical_id, raw, payload

    def get_key(self, slave_sae_id: str, size_bits: int = 256) -> Etsi014Key:
        with self._client() as client:
            resp = client.post(
                f"/api/v1/keys/{slave_sae_id}/enc_keys",
                json={"number": 1, "size": size_bits},
            )
            resp.raise_for_status()
            payload: Any = resp.json()
        key_id, raw, meta = self._extract_valid_key(payload)
        return Etsi014Key(
            key_id=key_id,
            key_bytes=raw,
            qber=float(meta.get("qber", 0.015)),
            skr_bps=float(meta.get("skr_bps", 1000.0)),
            channel_loss_db=float(meta.get("channel_loss_db", 38.0)),
            provider_type="ETSI-GS-QKD-014-REST",
        )

    def get_key_with_ids(self, slave_sae_id: str, key_id: str) -> Etsi014Key:
        try:
            canonical_req_id = str(uuid.UUID(key_id))
        except ValueError as exc:
            raise CryptoEngineError(f"Malformed ETSI 014 key_ID: {key_id}") from exc
        with self._client() as client:
            resp = client.post(
                f"/api/v1/keys/{slave_sae_id}/dec_keys",
                json={"key_IDs": [{"key_ID": canonical_req_id}]},
            )
            resp.raise_for_status()
            payload: Any = resp.json()
        ret_id, raw, meta = self._extract_valid_key(payload, expected_id=canonical_req_id)
        return Etsi014Key(
            key_id=ret_id,
            key_bytes=raw,
            qber=float(meta.get("qber", 0.015)),
            skr_bps=float(meta.get("skr_bps", 1000.0)),
            channel_loss_db=float(meta.get("channel_loss_db", 38.0)),
            provider_type="ETSI-GS-QKD-014-REST",
        )


def _gf128_mul(x: int, y: int) -> int:
    """Reference pure-Python carry-less multiplication in GF(2^128) mod x^128 + x^7 + x^2 + x + 1.

    Note: CPython arbitrary-precision integer arithmetic is NOT guaranteed constant-time;
    this function is provided as a readable reference for control-plane framing.
    """
    z = 0
    v = x
    for i in range(128):
        bit_mask = -((y >> (127 - i)) & 1)
        z ^= v & bit_mask
        lsb_mask = -(v & 1)
        v = (v >> 1) ^ (0xE1000000000000000000000000000000 & lsb_mask)
    return z


@dataclass
class _KeySeqState:
    """Thread-safe per-key sequence tracker shared across WegmanCarterMAC instances."""

    lock: threading.Lock = field(default_factory=threading.Lock)
    signed_seqs: set[int] = field(default_factory=set)
    verified_seqs: set[int] = field(default_factory=set)


_WC_MAX_TRACKED_KEYS = 4096
_WC_REGISTRY_LOCK = threading.Lock()
_WC_KEY_SEQ_REGISTRY: OrderedDict[bytes, _KeySeqState] = OrderedDict()


def _get_wc_seq_state(key_bytes: bytes) -> _KeySeqState:
    key_id = hashlib.sha384(b"QuantumGuard-WC-SeqState|" + key_bytes[:32]).digest()
    with _WC_REGISTRY_LOCK:
        state = _WC_KEY_SEQ_REGISTRY.get(key_id)
        if state is None:
            if len(_WC_KEY_SEQ_REGISTRY) >= _WC_MAX_TRACKED_KEYS:
                _WC_KEY_SEQ_REGISTRY.popitem(last=False)
            state = _KeySeqState()
            _WC_KEY_SEQ_REGISTRY[key_id] = state
        else:
            _WC_KEY_SEQ_REGISTRY.move_to_end(key_id)
        return state


class WegmanCarterMAC:
    """GF(2^128) epsilon-ASU2 polynomial MAC masked by a computational HKDF-SHA384 PRF pad.

    Evaluates Poly(H, M) XOR HKDF-SHA384(pad_seed, seq) following Wegman & Carter (1981)
    and the GF(2^128) polynomial convention of NIST SP 800-38D. The classical information-theoretic
    bound (eps <= L/2^128) applies only to a truly uniform one-time pad; with HKDF-SHA384, pad
    unpredictability relies on the PRF assumption and strict single-use seq enforcement scoped
    to the key lifecycle.
    """

    def __init__(self, key_bytes: bytes) -> None:
        if len(key_bytes) < 32:
            raise CryptoEngineError("WegmanCarterMAC requires at least 32 key bytes")
        self._h_key = int.from_bytes(key_bytes[:16], "big")
        if self._h_key == 0:
            raise CryptoEngineError("WegmanCarterMAC rejected degenerate zero polynomial key H=0")
        self._pad_seed = key_bytes[16:32]
        state = _get_wc_seq_state(key_bytes)
        self._lock = state.lock
        self._signed_seqs = state.signed_seqs
        self._verified_seqs = state.verified_seqs

    def _one_time_pad(self, seq: int) -> int:
        pad = HKDF(
            algorithm=hashes.SHA384(),
            length=16,
            salt=struct.pack(">Q", seq),
            info=b"QuantumGuard-WC-ASU2-OTP",
        ).derive(self._pad_seed)
        return int.from_bytes(pad, "big")

    def _compute_tag(self, data: bytes, seq: int) -> bytes:
        if seq < 0 or seq >= (1 << 64):
            raise CryptoEngineError(f"WegmanCarterMAC sequence number out of range: {seq}")
        acc = 0
        padded = data + (b"\x00" * ((16 - len(data) % 16) % 16))
        for off in range(0, len(padded), 16):
            blk = int.from_bytes(padded[off : off + 16], "big")
            acc = _gf128_mul(acc ^ blk, self._h_key)
        len_blk = (len(data) * 8) & ((1 << 128) - 1)
        acc = _gf128_mul(acc ^ len_blk, self._h_key)
        final_tag = acc ^ self._one_time_pad(seq)
        return final_tag.to_bytes(16, "big")

    def tag(self, data: bytes, seq: int) -> bytes:
        with self._lock:
            if seq in self._signed_seqs:
                raise CryptoEngineError(f"WegmanCarterMAC OTP sequence number reused: {seq}")
            mac_tag = self._compute_tag(data, seq)
            self._signed_seqs.add(seq)
            return mac_tag

    def verify(self, data: bytes, seq: int, mac_tag: bytes) -> bool:
        with self._lock:
            if seq in self._verified_seqs:
                return False
            expected = self._compute_tag(data, seq)
            matched = hmac.compare_digest(expected, mac_tag)
            if matched:
                self._verified_seqs.add(seq)
            return matched


@dataclass
class HybridEphemeralInitiator:
    """Initiator ephemeral state for RFC 10024 SecP384r1MLKEM1024."""

    ec_priv: ec.EllipticCurvePrivateKey
    kem_priv: mlkem.MLKEM1024PrivateKey
    client_share: bytes  # 1665 bytes: P-384 (97 B) || ML-KEM-1024 ek (1568 B)

    @classmethod
    def generate(cls) -> "HybridEphemeralInitiator":
        ec_priv = ec.generate_private_key(ec.SECP384R1())
        ec_pub_bytes = ec_priv.public_key().public_bytes(
            serialization.Encoding.X962,
            serialization.PublicFormat.UncompressedPoint,
        )
        kem_priv = mlkem.MLKEM1024PrivateKey.generate()
        kem_ek_bytes = kem_priv.public_key().public_bytes_raw()
        share = ec_pub_bytes + kem_ek_bytes
        if len(share) != RFC10024_SECP384_MLKEM1024_SHARE_BYTES:
            raise CryptoEngineError("Invalid RFC 10024 client share length")
        return cls(ec_priv=ec_priv, kem_priv=kem_priv, client_share=share)

    def complete(self, server_share: bytes) -> tuple[bytes, bytes]:
        if len(server_share) != RFC10024_SECP384_MLKEM1024_SHARE_BYTES:
            raise CryptoEngineError(f"Invalid RFC 10024 server share size: {len(server_share)}")
        srv_ec_bytes = server_share[:P384_POINT_BYTES]
        srv_ct_bytes = server_share[P384_POINT_BYTES:]
        srv_ec_pub = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP384R1(), srv_ec_bytes)
        k_p384 = self.ec_priv.exchange(ec.ECDH(), srv_ec_pub)
        if hmac.compare_digest(k_p384, b"\x00" * len(k_p384)):
            raise CryptoEngineError("Rejected all-zero P-384 ECDH shared secret")
        k_mlkem = self.kem_priv.decapsulate(srv_ct_bytes)
        return k_p384, k_mlkem


def responder_encapsulate_hybrid(client_share: bytes) -> tuple[bytes, bytes, bytes]:
    """Responder step for RFC 10024 SecP384r1MLKEM1024.

    Returns (server_share_1665B, k_p384_48B, k_mlkem1024_32B).
    """
    if len(client_share) != RFC10024_SECP384_MLKEM1024_SHARE_BYTES:
        raise CryptoEngineError(f"Invalid RFC 10024 client share size: {len(client_share)}")
    cli_ec_bytes = client_share[:P384_POINT_BYTES]
    cli_ek_bytes = client_share[P384_POINT_BYTES:]

    cli_ec_pub = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP384R1(), cli_ec_bytes)
    srv_ec_priv = ec.generate_private_key(ec.SECP384R1())
    srv_ec_bytes = srv_ec_priv.public_key().public_bytes(
        serialization.Encoding.X962,
        serialization.PublicFormat.UncompressedPoint,
    )
    k_p384 = srv_ec_priv.exchange(ec.ECDH(), cli_ec_pub)
    if hmac.compare_digest(k_p384, b"\x00" * len(k_p384)):
        raise CryptoEngineError("Rejected all-zero P-384 ECDH shared secret")

    try:
        cli_kem_pub = mlkem.MLKEM1024PublicKey.from_public_bytes(cli_ek_bytes)
        k_mlkem, kem_ct = cli_kem_pub.encapsulate()
    except ValueError as exc:
        raise CryptoEngineError(f"Invalid ML-KEM-1024 encapsulation key: {exc}") from exc

    server_share = srv_ec_bytes + kem_ct
    if len(server_share) != RFC10024_SECP384_MLKEM1024_SHARE_BYTES:
        raise CryptoEngineError("Invalid RFC 10024 server share size")
    return server_share, k_p384, k_mlkem


@dataclass(frozen=True)
class SessionKeyMaterial:
    """Domain-separated CNSA 2.0 session keys bound to transcript and QKD Key_ID."""

    c2s_key: bytes
    s2c_key: bytes
    mac_key: bytes
    session_fingerprint: str
    suite_id: str
    qkd_key_id: str


def derive_hybrid_session_keys(
    k_p384: bytes,
    k_mlkem1024: bytes,
    k_qkd: bytes,
    transcript_bytes: bytes,
    suite_id: str,
    qkd_key_id: str,
) -> SessionKeyMaterial:
    """Derive direction-separated AEAD + Wegman-Carter keys using HKDF-SHA384.

    Provides transcript-bound hybrid key derivation (RFC 10024; NIST SP 800-56C / FIPS 203)
    by binding K_QKD || K_MLKEM1024 || K_P384 to SHA384(transcript) || suite_id || qkd_key_id.
    """
    if len(k_p384) != P384_SS_BYTES:
        raise CryptoEngineError("P-384 shared secret must be 48 bytes")
    if len(k_mlkem1024) != MLKEM1024_SS_BYTES:
        raise CryptoEngineError("ML-KEM-1024 shared secret must be 32 bytes")
    if suite_id == CNSA2_SUITE_HYBRID_QKD and len(k_qkd) < 32:
        raise CryptoEngineError("ETSI 014 QKD key must be >= 32 bytes for hybrid QKD suite")

    transcript_hash = hashlib.sha384(transcript_bytes).digest()
    ikm_buf = bytearray(len(k_qkd) + len(k_mlkem1024) + len(k_p384))
    off = len(k_qkd)
    ikm_buf[:off] = k_qkd
    ikm_buf[off : off + len(k_mlkem1024)] = k_mlkem1024
    ikm_buf[off + len(k_mlkem1024) :] = k_p384
    info = f"QuantumGuard-CNSA2-v1|{suite_id}|{qkd_key_id}".encode("utf-8")
    try:
        okm = HKDF(
            algorithm=hashes.SHA384(),
            length=96,
            salt=transcript_hash,
            info=info,
        ).derive(bytes(ikm_buf))
    finally:
        zeroize_bytes(ikm_buf)

    fp = hashlib.sha384(okm + transcript_hash).hexdigest()[:24]
    return SessionKeyMaterial(
        c2s_key=okm[:32],
        s2c_key=okm[32:64],
        mac_key=okm[64:96],
        session_fingerprint=fp,
        suite_id=suite_id,
        qkd_key_id=qkd_key_id,
    )


@dataclass
class AES256GCMChannel:
    """Bidirectional AES-256-GCM record channel with strict anti-replay & graceful epoch re-keying."""

    role: str
    suite_id: str
    qkd_key_id: str
    tx_key: bytes
    rx_key: bytes
    mac_key: bytes
    epoch: int = 0
    tx_seq: int = 0
    rx_seq: int = 0
    grace_window_sec: float = 5.0
    max_grace_rx_frames: int = 64
    _tx_lock: threading.Lock = field(default_factory=threading.Lock, repr=False)
    _rx_lock: threading.Lock = field(default_factory=threading.Lock, repr=False)
    _tx_cipher: AESGCM = field(init=False, repr=False)
    _rx_cipher: AESGCM = field(init=False, repr=False)
    _tx_aad_prefix: bytes = field(init=False, repr=False)
    _rx_aad_prefix: bytes = field(init=False, repr=False)
    _control_mac: WegmanCarterMAC | None = field(default=None, init=False, repr=False)
    _prev_epoch: int | None = field(default=None, init=False, repr=False)
    _prev_rx_cipher: AESGCM | None = field(default=None, init=False, repr=False)
    _prev_rx_seq: int = field(default=0, init=False, repr=False)
    _prev_rx_aad_prefix: bytes = field(default=b"", init=False, repr=False)
    _prev_expires_at: float = field(default=0.0, init=False, repr=False)
    _prev_frames_left: int = field(default=0, init=False, repr=False)
    _closed: bool = field(default=False, init=False, repr=False)

    def __post_init__(self) -> None:
        if len(self.tx_key) != 32 or len(self.rx_key) != 32:
            raise CryptoEngineError("AES-256-GCM requires 32-byte (256-bit) tx_key and rx_key")
        self._tx_cipher = AESGCM(self.tx_key)
        self._rx_cipher = AESGCM(self.rx_key)
        tx_dir = "c2s" if self.role == "client" else "s2c"
        rx_dir = "s2c" if self.role == "client" else "c2s"
        self._tx_aad_prefix = f"{self.suite_id}|{self.qkd_key_id}|{tx_dir}|".encode("utf-8")
        self._rx_aad_prefix = f"{self.suite_id}|{self.qkd_key_id}|{rx_dir}|".encode("utf-8")

    @classmethod
    def from_session_material(cls, role: str, mat: SessionKeyMaterial) -> "AES256GCMChannel":
        if role == "client":
            tx, rx = mat.c2s_key, mat.s2c_key
        elif role == "server":
            tx, rx = mat.s2c_key, mat.c2s_key
        else:
            raise CryptoEngineError(f"Invalid role: {role}")
        return cls(
            role=role,
            suite_id=mat.suite_id,
            qkd_key_id=mat.qkd_key_id,
            tx_key=tx,
            rx_key=rx,
            mac_key=mat.mac_key,
        )

    def _aad(self, direction: str, epoch: int, seq: int) -> bytes:
        return f"{self.suite_id}|{self.qkd_key_id}|{direction}|{epoch}|{seq}".encode("utf-8")

    def _clear_grace_epoch_locked(self) -> None:
        self._prev_epoch = None
        self._prev_rx_cipher = None
        self._prev_rx_seq = 0
        self._prev_rx_aad_prefix = b""
        self._prev_expires_at = 0.0
        self._prev_frames_left = 0

    def clear_grace_epoch(self) -> None:
        """Deterministically drop any retained previous-epoch decrypt state."""
        with self._rx_lock:
            self._clear_grace_epoch_locked()

    def close(self) -> None:
        """Deterministically tear down active and previous-epoch cipher state."""
        with self._tx_lock, self._rx_lock:
            self._closed = True
            self._clear_grace_epoch_locked()
            self._control_mac = None
            self.tx_key = b""
            self.rx_key = b""
            self.mac_key = b""

    def encrypt_record(self, plaintext: bytes) -> tuple[int, int, bytes]:
        """Encrypt payload with deterministic 96-bit (epoch || seq) nonce using cached AESGCM."""
        with self._tx_lock:
            if self._closed:
                raise CryptoEngineError("AES-256-GCM channel is closed")
            if self.epoch < 0 or self.epoch >= (1 << 32):
                raise CryptoEngineError("AES-256-GCM epoch range exhausted")
            if self.tx_seq < 0 or self.tx_seq >= (1 << 64):
                raise CryptoEngineError("AES-256-GCM sequence space exhausted; ratchet required")
            seq = self.tx_seq
            epoch = self.epoch
            self.tx_seq += 1
            nonce = struct.pack(">IQ", epoch, seq)
            aad = self._tx_aad_prefix + nonce
            ct = self._tx_cipher.encrypt(nonce, plaintext, aad)
            return epoch, seq, ct

    def decrypt_record(self, epoch: int, seq: int, ciphertext: bytes) -> bytes:
        """Decrypt payload enforcing strict monotonic sequence numbers & bounded epoch grace window."""
        with self._rx_lock:
            if self._closed:
                raise CryptoEngineError("AES-256-GCM channel is closed")
            if epoch < 0 or epoch >= (1 << 32) or seq < 0 or seq >= (1 << 64):
                raise CryptoEngineError("Out-of-range epoch or sequence value")
            now = time.monotonic()
            if self._prev_epoch is not None and (now > self._prev_expires_at or self._prev_frames_left <= 0):
                self._clear_grace_epoch_locked()
            if epoch == self.epoch:
                if seq != self.rx_seq:
                    raise CryptoEngineError(f"Sequence replay/out-of-order: got {seq}, expected {self.rx_seq}")
                nonce = struct.pack(">IQ", epoch, seq)
                aad = self._rx_aad_prefix + nonce
                pt = self._rx_cipher.decrypt(nonce, ciphertext, aad)
                self.rx_seq += 1
                return pt
            if (
                self._prev_epoch is not None
                and self._prev_rx_cipher is not None
                and epoch == self._prev_epoch
                and now <= self._prev_expires_at
                and self._prev_frames_left > 0
            ):
                if seq != self._prev_rx_seq:
                    raise CryptoEngineError(
                        f"Grace-epoch sequence replay/out-of-order: got {seq}, expected {self._prev_rx_seq}"
                    )
                nonce = struct.pack(">IQ", epoch, seq)
                aad = self._prev_rx_aad_prefix + nonce
                pt = self._prev_rx_cipher.decrypt(nonce, ciphertext, aad)
                self._prev_rx_seq += 1
                self._prev_frames_left -= 1
                if self._prev_frames_left <= 0:
                    self._clear_grace_epoch_locked()
                return pt
            raise CryptoEngineError(f"Epoch mismatch: got {epoch}, expected {self.epoch}")

    def ratchet(self) -> int:
        """Advance key epoch using HKDF-SHA384 with a bounded RX grace window for in-flight frames."""
        with self._tx_lock, self._rx_lock:
            if self._closed:
                raise CryptoEngineError("AES-256-GCM channel is closed")
            next_epoch = self.epoch + 1
            if next_epoch >= (1 << 32):
                raise CryptoEngineError("Ratchet epoch limit reached; full session re-handshake required")
            salt = struct.pack(">I", next_epoch)
            tx_dir = "c2s" if self.role == "client" else "s2c"
            rx_dir = "s2c" if self.role == "client" else "c2s"
            next_tx = HKDF(
                algorithm=hashes.SHA384(),
                length=32,
                salt=salt,
                info=f"QuantumGuard-Ratchet|{self.suite_id}|{tx_dir}".encode("utf-8"),
            ).derive(self.tx_key + self.mac_key)
            next_rx = HKDF(
                algorithm=hashes.SHA384(),
                length=32,
                salt=salt,
                info=f"QuantumGuard-Ratchet|{self.suite_id}|{rx_dir}".encode("utf-8"),
            ).derive(self.rx_key + self.mac_key)
            next_mac = HKDF(
                algorithm=hashes.SHA384(),
                length=32,
                salt=salt,
                info=f"QuantumGuard-Ratchet|{self.suite_id}|mac".encode("utf-8"),
            ).derive(self.mac_key)
            if self.grace_window_sec > 0.0 and self.max_grace_rx_frames > 0:
                self._prev_epoch = self.epoch
                self._prev_rx_cipher = self._rx_cipher
                self._prev_rx_seq = self.rx_seq
                self._prev_rx_aad_prefix = self._rx_aad_prefix
                self._prev_expires_at = time.monotonic() + self.grace_window_sec
                self._prev_frames_left = self.max_grace_rx_frames
            else:
                self._clear_grace_epoch_locked()
            self.tx_key = next_tx
            self.rx_key = next_rx
            self.mac_key = next_mac
            self._tx_cipher = AESGCM(next_tx)
            self._rx_cipher = AESGCM(next_rx)
            self._control_mac = None
            self.epoch = next_epoch
            self.tx_seq = 0
            self.rx_seq = 0
            return self.epoch

    def new_control_mac(self) -> WegmanCarterMAC:
        with self._tx_lock:
            if self._control_mac is None:
                self._control_mac = WegmanCarterMAC(self.mac_key)
            return self._control_mac


def generate_random_nonce(nbytes: int = 32) -> bytes:
    return secrets.token_bytes(nbytes)


async def close_writer_bounded(writer: Any, timeout: float = 2.0) -> None:
    """Close an asyncio StreamWriter and await closure cleanly with a finite POSIX timeout."""
    with contextlib.suppress(Exception):
        writer.close()
        await asyncio.wait_for(writer.wait_closed(), timeout=timeout)
