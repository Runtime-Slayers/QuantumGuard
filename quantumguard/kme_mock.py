# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Runtime-Slayers Contributors
"""
ETSI GS QKD 014 v1.1.1 Compliant Mock Key Management Entity (KME) Server.

Exposes:
- GET  /api/v1/keys/{slave_sae_id}/status
- POST /api/v1/keys/{slave_sae_id}/enc_keys
- POST /api/v1/keys/{master_sae_id}/dec_keys

Enforces Bearer authentication (HTTP 401), atomic one-time key_ID burn
(HTTP 410 Gone on replay/expiration, HTTP 404 on unknown), separate pending vs.
consumed stores (never evicting unconsumed keys), strict Pydantic v2 validation,
256 KiB raw HTTP body cap, and defensive response headers.
"""

from __future__ import annotations

import asyncio
import base64
from collections import deque
from contextlib import asynccontextmanager
import hmac
import logging
import os
import re
import secrets
import threading
import time
import uuid
from typing import Annotated, Any

from fastapi import Body, FastAPI, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field, field_validator

from quantumguard.crypto_core import compute_leo_decoy_bb84_telemetry, generate_uuidv7
from quantumguard.dashboard import SecurityHardeningASGIMiddleware
from quantumguard.tunnel import install_emfile_exception_handler, make_throttled_logger

_logger = logging.getLogger(__name__)
_kme_log_throttled = make_throttled_logger(_logger, interval_sec=5.0)


@asynccontextmanager
async def _kme_lifespan(_app: FastAPI):
    loop = asyncio.get_running_loop()
    prev_handler = install_emfile_exception_handler(loop, _kme_log_throttled)
    try:
        yield
    finally:
        if not loop.is_closed():
            loop.set_exception_handler(prev_handler)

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
    """Thread-safe pre-buffered ETSI GS QKD 014 key pool with atomic single-use burn and TTL."""

    def __init__(
        self,
        *,
        max_stored_keys: int = 10_000,
        max_pending_keys: int = 10_000,
        max_history: int = 100_000,
        max_key_age_s: float = 300.0,
        altitude_km: float = 500.0,
        elevation_deg: float = 35.0,
    ) -> None:
        self._lock = threading.Lock()
        self._max_stored = max_stored_keys
        self._max_pending = max_pending_keys
        self._max_history = max_history
        self._max_key_age_s = max_key_age_s
        self._pool: deque[tuple[str, bytes]] = deque()
        # Separate active undelivered keys from consumed history so churn never evicts pending keys (B4).
        self._pending: dict[str, tuple[bytes, float]] = {}
        self._consumed_history: dict[str, float] = {}
        self._consumed_order: deque[str] = deque()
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

    def _mark_consumed_locked(self, kid: str, ts: float) -> None:
        self._pending.pop(kid, None)
        if kid not in self._consumed_history:
            if len(self._consumed_history) >= self._max_history and self._consumed_order:
                evicted = self._consumed_order.popleft()
                self._consumed_history.pop(evicted, None)
            self._consumed_order.append(kid)
        self._consumed_history[kid] = ts

    def _prune_expired_pending_locked(self, now: float) -> None:
        expired = [kid for kid, (_, issued_at) in self._pending.items() if (now - issued_at) > self._max_key_age_s]
        for kid in expired:
            self._mark_consumed_locked(kid, now)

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
            self._prune_expired_pending_locked(now)
            if len(self._pending) + number > self._max_pending:
                raise HTTPException(
                    status_code=503,
                    detail="Mock KME pending key store full; retry after pending keys are consumed or expire",
                )
            if len(self._pool) < number:
                self._refill_locked(target=max(256, number))
            for _ in range(number):
                if n_bytes == 32 and self._pool:
                    kid, raw = self._pool.popleft()
                else:
                    kid = str(generate_uuidv7())
                    raw = secrets.token_bytes(n_bytes)
                self._pending[kid] = (raw, now)
                issued.append({"key_ID": kid, "key": base64.b64encode(raw).decode("ascii")})
        return {
            "keys": issued,
            "qber": self._qber,
            "skr_bps": self._skr_bps,
            "channel_loss_db": self._loss_db,
        }

    def redeem_dec_keys(self, key_ids: list[str]) -> dict[str, Any]:
        now = time.monotonic()
        with self._lock:
            # Fix B3: Reject duplicates and validate ALL IDs before mutating any state.
            if len(set(key_ids)) != len(key_ids):
                raise HTTPException(status_code=400, detail="Duplicate key_ID in dec_keys request")
            staged: list[tuple[str, bytes]] = []
            expired_ids: list[str] = []
            for kid in key_ids:
                if kid in self._consumed_history:
                    raise HTTPException(
                        status_code=410,
                        detail=f"QKD key_ID already consumed (replay blocked): {kid}",
                    )
                rec = self._pending.get(kid)
                if rec is None:
                    raise HTTPException(status_code=404, detail=f"QKD key_ID not found: {kid}")
                raw, issued_at = rec
                if (now - issued_at) > self._max_key_age_s:
                    expired_ids.append(kid)
                else:
                    staged.append((kid, raw))
            if expired_ids:
                for ekid in expired_ids:
                    self._mark_consumed_locked(ekid, now)
                raise HTTPException(status_code=410, detail=f"QKD key_ID expired: {expired_ids[0]}")
            results: list[dict[str, str]] = []
            for kid, raw in staged:
                self._mark_consumed_locked(kid, now)
                results.append({"key_ID": kid, "key": base64.b64encode(raw).decode("ascii")})
        return {
            "keys": results,
            "qber": self._qber,
            "skr_bps": self._skr_bps,
            "channel_loss_db": self._loss_db,
        }


def create_kme_app(
    *,
    auth_token: str | None = None,
    require_auth: bool = True,
    max_pending_keys: int = 10_000,
    max_history: int = 100_000,
    max_key_age_s: float = 300.0,
    altitude_km: float = 500.0,
    elevation_deg: float = 35.0,
) -> FastAPI:
    """Create a hardened FastAPI ETSI GS QKD 014 mock KME instance."""
    kme_app = FastAPI(
        title="QuantumGuard ETSI GS QKD 014 Mock KME",
        version="0.2.4",
        description="ETSI GS QKD 014 v1.1.1 REST Key Management Entity Mock Server",
        lifespan=_kme_lifespan,
    )
    resolved_token = auth_token or os.environ.get("QUANTUMGUARD_KME_TOKEN")
    if require_auth and not resolved_token:
        resolved_token = secrets.token_urlsafe(32)
    kme_app.state.auth_token = resolved_token
    store = MockKMEStore(
        max_pending_keys=max_pending_keys,
        max_history=max_history,
        max_key_age_s=max_key_age_s,
        altitude_km=altitude_km,
        elevation_deg=elevation_deg,
    )
    kme_app.state.store = store

    def _require_bearer_auth(request: Request) -> None:
        if not require_auth:
            return
        expected = kme_app.state.auth_token
        auth_hdr = request.headers.get("authorization", "")
        if not auth_hdr.startswith("Bearer "):
            raise HTTPException(status_code=401, detail="Missing Bearer authentication token")
        provided = auth_hdr[len("Bearer ") :].strip()
        if not expected or not hmac.compare_digest(provided.encode("utf-8"), expected.encode("utf-8")):
            raise HTTPException(status_code=401, detail="Invalid Bearer authentication token")

    kme_app.add_middleware(SecurityHardeningASGIMiddleware)

    @kme_app.get(
        "/api/v1/keys/{slave_sae_id}/status",
        responses={400: {"description": "Invalid SAE ID"}, 401: {"description": "Unauthorized"}, 413: {"description": "Payload too large"}},
    )
    async def get_status(slave_sae_id: str, request: Request) -> dict[str, Any]:
        _require_bearer_auth(request)
        safe_sae = _validate_sae_id(slave_sae_id)
        return store.status(safe_sae)

    @kme_app.post(
        "/api/v1/keys/{slave_sae_id}/enc_keys",
        responses={400: {"description": "Invalid SAE ID"}, 401: {"description": "Unauthorized"}, 413: {"description": "Payload too large"}, 503: {"description": "Pending store full"}},
    )
    async def post_enc_keys(
        slave_sae_id: str,
        request: Request,
        req: Annotated[EncKeysRequest | None, Body()] = None,
    ) -> dict[str, Any]:
        _require_bearer_auth(request)
        _validate_sae_id(slave_sae_id)
        parsed = req if req is not None else EncKeysRequest()
        return store.issue_enc_keys(number=parsed.number, size_bits=parsed.size)

    @kme_app.post(
        "/api/v1/keys/{master_sae_id}/dec_keys",
        responses={
            400: {"description": "Invalid SAE ID"},
            401: {"description": "Unauthorized"},
            404: {"description": "Key ID not found"},
            410: {"description": "Key ID already consumed or expired"},
            413: {"description": "Payload too large"},
        },
    )
    async def post_dec_keys(master_sae_id: str, request: Request, req: DecKeysRequest) -> dict[str, Any]:
        _require_bearer_auth(request)
        _validate_sae_id(master_sae_id)
        return store.redeem_dec_keys([item.key_ID for item in req.key_IDs])

    return kme_app


kme_app = create_kme_app()
