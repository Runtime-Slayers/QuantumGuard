# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Runtime-Slayers Contributors
"""Public PQC TLS 1.3 / CNSA 2.0 red-team & scanner demo server (quantumguard-cnsa2).

Endpoints:
- GET /health           : Liveness check for Render / Fly.io / container probes
- GET /pqc-status       : Live OpenSSL/cryptography backend, FIPS 203/204 self-test & CBOM summary
- POST /challenge-verify: NSA PP-26-4956 downgrade/replay firewall verdict (rate-limited)
- GET /                 : Lightweight index pointing to scanner & API routes
"""

from __future__ import annotations

import math
import platform
import ssl
import threading
import time
from collections import deque
from pathlib import Path
from typing import Any

import cryptography
from cryptography.hazmat.bindings.openssl import binding
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict

from quantumguard import __version__
from quantumguard.cbom_scanner import audit_path
from quantumguard.crypto_core import (
    CNSA2_SUITE_HYBRID_QKD,
    RFC10024_SECP384_MLKEM1024_GROUP_ID,
    verify_fips_sizes,
)
from quantumguard.dashboard import SecurityHardeningASGIMiddleware
from quantumguard.guard import HandshakeFirewall, SecurityPolicy

RATE_LIMIT_MAX: int = 30
RATE_LIMIT_WINDOW_S: float = 60.0
_MAX_RATE_TRACKED_IPS: int = 10_000


class ChallengeRequest(BaseModel):
    """Strict schema for public ClientHello downgrade/replay challenge probes."""

    model_config = ConfigDict(strict=True, extra="forbid")
    client_hello: dict[str, Any]


class _SlidingWindowRateLimiter:
    """Thread-safe per-IP sliding-window rate limiter with bounded memory."""

    def __init__(self, max_requests: int = RATE_LIMIT_MAX, window_s: float = RATE_LIMIT_WINDOW_S) -> None:
        self._max_requests = max_requests
        self._window_s = window_s
        self._lock = threading.Lock()
        self._buckets: dict[str, deque[float]] = {}

    def allow(self, client_ip: str) -> tuple[bool, int]:
        now = time.monotonic()
        cutoff = now - self._window_s
        with self._lock:
            if len(self._buckets) >= _MAX_RATE_TRACKED_IPS and client_ip not in self._buckets:
                oldest_ip = next(iter(self._buckets))
                self._buckets.pop(oldest_ip, None)
            q = self._buckets.setdefault(client_ip, deque())
            while q and q[0] <= cutoff:
                q.popleft()
            if len(q) >= self._max_requests:
                retry_after = max(1, math.ceil(self._window_s - (now - q[0])))
                return False, retry_after
            q.append(now)
            return True, 0


def _get_cryptography_openssl_version() -> str:
    lib, ffi = binding.Binding.lib, binding.Binding.ffi
    raw = lib.OpenSSL_version(0)
    return ffi.string(raw).decode("utf-8", errors="replace")


def create_demo_app(
    *,
    rate_limit_max: int = RATE_LIMIT_MAX,
    rate_limit_window_s: float = RATE_LIMIT_WINDOW_S,
) -> FastAPI:
    """Create the hardened FastAPI app for public PQC checking & downgrade challenges."""
    demo_app = FastAPI(
        title="QuantumGuard Public PQC Demo & Red-Team Server",
        version=__version__,
        description="CNSA 2.0 hybrid PQC status and NSA PP-26-4956 downgrade challenge endpoint.",
    )
    demo_app.add_middleware(SecurityHardeningASGIMiddleware)

    limiter = _SlidingWindowRateLimiter(max_requests=rate_limit_max, window_s=rate_limit_window_s)
    firewall = HandshakeFirewall(SecurityPolicy())
    pkg_dir = Path(__file__).resolve().parent.parent / "quantumguard"

    # Compute deterministic startup CBOM snapshot once to avoid disk scans per request
    cbom_cache: dict[str, Any] = {}
    if pkg_dir.exists():
        cbom_rep = audit_path(pkg_dir)
        cbom_cache = {
            "scanned_files": cbom_rep.scanned_files,
            "compliant_assets": len(cbom_rep.compliant_assets),
            "violations": len(cbom_rep.violations),
            "status": "PASS" if cbom_rep.exit_code == 0 else "FAIL",
        }
    else:
        cbom_cache = {"status": "PACKAGE_DIR_UNAVAILABLE"}

    fips_rep = verify_fips_sizes()

    @demo_app.get("/")
    def index() -> dict[str, Any]:
        return {
            "service": "quantumguard-pqc-demo",
            "version": __version__,
            "suite_id": CNSA2_SUITE_HYBRID_QKD,
            "endpoints": ["/health", "/pqc-status", "/challenge-verify", "/docs"],
            "repository": "https://github.com/Runtime-Slayers/QuantumGuard",
        }

    @demo_app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok", "service": "quantumguard-pqc-demo", "version": __version__}

    @demo_app.get("/pqc-status")
    def pqc_status(request: Request) -> JSONResponse:
        client_ip = request.client.host if request.client else "unknown"
        ok, retry_after = limiter.allow(f"status:{client_ip}")
        if not ok:
            return JSONResponse(
                status_code=429,
                content={"detail": "Rate limit exceeded"},
                headers={"Retry-After": str(retry_after)},
            )
        return JSONResponse(
            content={
                "service": "quantumguard-pqc-demo",
                "version": __version__,
                "python_version": platform.python_version(),
                "stdlib_openssl": ssl.OPENSSL_VERSION,
                "cryptography_version": cryptography.__version__,
                "cryptography_openssl": _get_cryptography_openssl_version(),
                "suite_id": CNSA2_SUITE_HYBRID_QKD,
                "rfc10024_group_id": f"0x{RFC10024_SECP384_MLKEM1024_GROUP_ID:04X}",
                "cnsa2_enforced": True,
                "fips_selftest": {
                    "mlkem1024_ek_bytes": fips_rep.mlkem1024_ek_bytes,
                    "mlkem1024_ct_bytes": fips_rep.mlkem1024_ct_bytes,
                    "mlkem1024_ss_bytes": fips_rep.mlkem1024_ss_bytes,
                    "mldsa87_pk_bytes": fips_rep.mldsa87_pk_bytes,
                    "mldsa87_sig_bytes": fips_rep.mldsa87_sig_bytes,
                    "hybrid_share_bytes": fips_rep.hybrid_share_bytes,
                    "mlkem_roundtrip_ok": fips_rep.mlkem_roundtrip_ok,
                    "mldsa_roundtrip_ok": fips_rep.mldsa_roundtrip_ok,
                },
                "cbom_self_audit": cbom_cache,
            }
        )

    @demo_app.post("/challenge-verify")
    def challenge_verify(req: ChallengeRequest, request: Request) -> JSONResponse:
        client_ip = request.client.host if request.client else "unknown"
        ok, retry_after = limiter.allow(f"challenge:{client_ip}")
        if not ok:
            return JSONResponse(
                status_code=429,
                content={"detail": "Rate limit exceeded"},
                headers={"Retry-After": str(retry_after)},
            )
        decision = firewall.inspect_client_hello(req.client_hello)
        return JSONResponse(
            content={
                "allowed": decision.allowed,
                "reason_code": decision.reason_code,
                "detail": decision.detail,
                "attack_class": decision.attack_class,
                "policy": "NSA-PP-26-4956-strict-CNSA-2.0",
            }
        )

    return demo_app


app = create_demo_app()
