"""
ETSI GS QKD 014 v1.1.1 Compliant Mock Key Management Entity (KME) Server.

Exposes:
- GET  /api/v1/keys/{slave_sae_id}/status
- POST /api/v1/keys/{slave_sae_id}/enc_keys
- POST /api/v1/keys/{master_sae_id}/dec_keys

Enforces one-time key_ID burn (HTTP 410 Gone on replay/expiration, HTTP 404 on unknown),
strict Pydantic v2 validation, 256 KiB raw HTTP body cap, and defensive response headers.
"""

from __future__ import annotations

import base64
from collections import deque
import re
import secrets
import threading
import time
import uuid
from typing import Annotated, Any, Awaitable, Callable

from fastapi import Body, FastAPI, HTTPException, Request, Response
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field, field_validator

from quantumguard.crypto_core import compute_leo_decoy_bb84_telemetry, generate_uuidv7
from quantumguard.dashboard import MAX_HTTP_BODY_BYTES, _attach_security_headers

_SAE_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")


def _validate_sae_id(sae_id: str) -> str:
    if not _SAE_ID_RE.match(sae_id) or ".." in sae_id:
        raise HTTPException(status_code=400, detail="Invalid SAE identifier")
    return sae_id


class EncKeysRequest(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")

    number: int = Field(default=1, ge=1, le=10)
    size: int = Field(default=256, ge=256, le=4096)

    @field_validator("size")
    @classmethod
    def _multiple_of_8(cls, value: int) -> int:
        if value % 8 != 0:
            raise ValueError("Key size in bits must be divisible by 8")
        return value


class KeyIDEntry(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")

    key_ID: str = Field(min_length=32, max_length=64)

    @field_validator("key_ID")
    @classmethod
    def _valid_uuid(cls, value: str) -> str:
        return str(uuid.UUID(value))


class DecKeysRequest(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")

    key_IDs: list[KeyIDEntry] = Field(min_length=1, max_length=10)


class MockKMEStore:
    """Thread-safe pre-buffered ETSI GS QKD 014 key pool with single-use burn and TTL."""

    def __init__(
        self,
        *,
        max_stored_keys: int = 10_000,
        max_history: int = 100_000,
        max_key_age_s: float = 300.0,
        altitude_km: float = 500.0,
        elevation_deg: float = 35.0,
    ) -> None:
        self._lock = threading.Lock()
        self._max_stored = max_stored_keys
        self._max_history = max_history
        self._max_key_age_s = max_key_age_s
        self._pool: deque[tuple[str, bytes]] = deque()
        self._records: dict[str, tuple[bytes, float, bool]] = {}
        self._record_order: deque[str] = deque()
        self._loss_db, self._qber, self._skr_bps = compute_leo_decoy_bb84_telemetry(
            altitude_km=altitude_km,
            elevation_deg=elevation_deg,
        )
        self._refill_locked(target=256)

    def _refill_locked(self, target: int = 256) -> None:
        while len(self._pool) < min(target, self._max_stored):
            kid = str(generate_uuidv7())
            raw = secrets.token_bytes(32)
            self._pool.append((kid, raw))

    def status(self, slave_sae_id: str) -> dict[str, Any]:
        with self._lock:
            stored = len(self._pool)
        return {
            "source_KME_ID": "QuantumGuard-KME-Local-01",
            "target_KME_ID": "QuantumGuard-KME-Peer-02",
            "master_SAE_ID": "qg-master",
            "slave_SAE_ID": slave_sae_id,
            "key_size": 256,
            "stored_key_count": stored,
            "max_key_count": self._max_stored,
            "max_key_per_request": 10,
            "max_key_size": 4096,
            "min_key_size": 256,
            "max_SAE_ID_count": 0,
            "qber": self._qber,
            "skr_bps": self._skr_bps,
            "channel_loss_db": self._loss_db,
        }

    def issue_enc_keys(self, number: int, size_bits: int) -> dict[str, Any]:
        n_bytes = size_bits // 8
        now = time.monotonic()
        issued: list[dict[str, str]] = []
        with self._lock:
            if len(self._pool) < number:
                self._refill_locked(target=max(256, number))
            for _ in range(number):
                if n_bytes == 32 and self._pool:
                    kid, raw = self._pool.popleft()
                else:
                    kid = str(generate_uuidv7())
                    raw = secrets.token_bytes(n_bytes)
                if len(self._records) >= self._max_history and self._record_order:
                    evicted = self._record_order.popleft()
                    self._records.pop(evicted, None)
                self._records[kid] = (raw, now, False)
                self._record_order.append(kid)
                issued.append({"key_ID": kid, "key": base64.b64encode(raw).decode("ascii")})
        return {
            "keys": issued,
            "qber": self._qber,
            "skr_bps": self._skr_bps,
            "channel_loss_db": self._loss_db,
        }

    def redeem_dec_keys(self, key_ids: list[str]) -> dict[str, Any]:
        now = time.monotonic()
        results: list[dict[str, str]] = []
        with self._lock:
            for kid in key_ids:
                rec = self._records.get(kid)
                if rec is None:
                    raise HTTPException(status_code=404, detail=f"QKD key_ID not found: {kid}")
                raw, issued_at, consumed = rec
                if consumed:
                    raise HTTPException(status_code=410, detail=f"QKD key_ID already consumed (replay blocked): {kid}")
                if (now - issued_at) > self._max_key_age_s:
                    self._records[kid] = (raw, issued_at, True)
                    raise HTTPException(status_code=410, detail=f"QKD key_ID expired: {kid}")
                self._records[kid] = (raw, issued_at, True)
                results.append({"key_ID": kid, "key": base64.b64encode(raw).decode("ascii")})
        return {
            "keys": results,
            "qber": self._qber,
            "skr_bps": self._skr_bps,
            "channel_loss_db": self._loss_db,
        }


def create_kme_app(
    *,
    max_key_age_s: float = 300.0,
    altitude_km: float = 500.0,
    elevation_deg: float = 35.0,
) -> FastAPI:
    """Create a hardened FastAPI ETSI GS QKD 014 mock KME instance."""
    kme_app = FastAPI(
        title="QuantumGuard ETSI GS QKD 014 Mock KME",
        version="0.2.0",
        description="ETSI GS QKD 014 v1.1.1 REST Key Management Entity Mock Server",
    )
    store = MockKMEStore(
        max_key_age_s=max_key_age_s,
        altitude_km=altitude_km,
        elevation_deg=elevation_deg,
    )

    @kme_app.middleware("http")
    async def kme_security_middleware(
        request: Request,
        call_next: Callable[[Request], Awaitable[Response]],
    ) -> Response:
        cl_header = request.headers.get("content-length")
        if cl_header is not None:
            try:
                cl_val = int(cl_header)
            except ValueError:
                return _attach_security_headers(
                    JSONResponse({"detail": "Invalid Content-Length header"}, status_code=400)
                )
            if cl_val < 0:
                return _attach_security_headers(
                    JSONResponse({"detail": "Negative Content-Length header"}, status_code=400)
                )
            if cl_val > MAX_HTTP_BODY_BYTES:
                return _attach_security_headers(
                    JSONResponse({"detail": "Request payload exceeds 256 KiB limit"}, status_code=413)
                )

        if request.method in {"POST", "PUT", "PATCH"}:
            raw_body = await request.body()
            if len(raw_body) > MAX_HTTP_BODY_BYTES:
                return _attach_security_headers(
                    JSONResponse({"detail": "Request payload exceeds 256 KiB limit"}, status_code=413)
                )

        response = await call_next(request)
        return _attach_security_headers(response)

    @kme_app.get(
        "/api/v1/keys/{slave_sae_id}/status",
        responses={400: {"description": "Invalid SAE ID"}, 413: {"description": "Payload too large"}},
    )
    async def get_status(slave_sae_id: str) -> dict[str, Any]:
        safe_sae = _validate_sae_id(slave_sae_id)
        return store.status(safe_sae)

    @kme_app.post(
        "/api/v1/keys/{slave_sae_id}/enc_keys",
        responses={400: {"description": "Invalid SAE ID"}, 413: {"description": "Payload too large"}},
    )
    async def post_enc_keys(
        slave_sae_id: str,
        req: Annotated[EncKeysRequest | None, Body()] = None,
    ) -> dict[str, Any]:
        _validate_sae_id(slave_sae_id)
        parsed = req if req is not None else EncKeysRequest()
        return store.issue_enc_keys(number=parsed.number, size_bits=parsed.size)

    @kme_app.post(
        "/api/v1/keys/{master_sae_id}/dec_keys",
        responses={
            400: {"description": "Invalid SAE ID"},
            404: {"description": "Key ID not found"},
            410: {"description": "Key ID already consumed or expired"},
            413: {"description": "Payload too large"},
        },
    )
    async def post_dec_keys(master_sae_id: str, req: DecKeysRequest) -> dict[str, Any]:
        _validate_sae_id(master_sae_id)
        return store.redeem_dec_keys([item.key_ID for item in req.key_IDs])

    return kme_app


kme_app = create_kme_app()
