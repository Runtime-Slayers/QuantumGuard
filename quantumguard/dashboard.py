# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Runtime-Slayers Contributors
"""
QuantumGuard Interactive FastAPI Security Console & Demo Server.

Allows engineers, reviewers, and auditors to:
1. Run a live CNSA 2.0 (SecP384r1MLKEM1024 + ML-DSA-87 + ETSI 014) socket handshake
2. Trigger live downgrade, Key-ID swap, replay, and asymmetric-abort attacks
3. Audit Python/C/JS/Config snippets for CycloneDX CBOM & CNSA 2.0 compliance
"""

from __future__ import annotations

import asyncio
from collections import deque
from collections.abc import Callable
from contextlib import asynccontextmanager
import hmac
import logging
import os
import re
import secrets
import tempfile
import threading
import time
import unicodedata
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel, ConfigDict, Field, StrictStr, field_validator

from quantumguard.cbom_scanner import audit_path, generate_cyclonedx_cbom
from quantumguard.crypto_core import SimulatedLEOBB84Provider, close_writer_bounded, verify_fips_sizes
from quantumguard.guard import run_attack_suite_async
from quantumguard.tunnel import (
    TunnelClient,
    TunnelServer,
    install_emfile_exception_handler,
    make_throttled_logger,
)

_logger = logging.getLogger(__name__)
_dashboard_log_throttled = make_throttled_logger(_logger, interval_sec=5.0)


@asynccontextmanager
async def _dashboard_lifespan(_app: FastAPI):
    loop = asyncio.get_running_loop()
    prev_handler = install_emfile_exception_handler(loop, _dashboard_log_throttled)
    try:
        yield
    finally:
        if not loop.is_closed():
            loop.set_exception_handler(prev_handler)


app = FastAPI(
    title="QuantumGuard CNSA 2.0 + ETSI 014 Console",
    version="0.2.3",
    description="Live CNSA 2.0 Hybrid PQC + ETSI GS QKD 014 Transport, Downgrade Firewall & CBOM Gate",
    lifespan=_dashboard_lifespan,
)

_DASHBOARD_TOKEN: str = os.environ.get("QUANTUMGUARD_DASHBOARD_TOKEN") or secrets.token_urlsafe(32)
app.state.dashboard_token = _DASHBOARD_TOKEN
_ATTACK_TEST_SEMAPHORE = asyncio.Semaphore(1)
_DASHBOARD_OP_SEMAPHORE = asyncio.Semaphore(4)
_ATTACK_RATE_LOCK = threading.Lock()
_ATTACK_RATE_BUCKETS: dict[str, deque[float]] = {}
_ENDPOINT_RATE_BUCKETS: dict[str, dict[str, deque[float]]] = {
    "attack-test": _ATTACK_RATE_BUCKETS,
}
_ATTACK_RATE_LIMIT_PER_MIN = 6
_HANDSHAKE_RATE_LIMIT_PER_MIN = 30
_AUDIT_RATE_LIMIT_PER_MIN = 30
_ATTACK_MAX_N = 300


def _require_dashboard_auth_and_rate_limit(
    request: Request,
    *,
    bucket_name: str,
    limit_per_min: int,
) -> None:
    """Enforce constant-time dashboard token auth and per-IP sliding-window rate limiting."""
    expected = app.state.dashboard_token
    provided = request.headers.get("x-quantumguard-token", "").strip()
    if not provided:
        auth_hdr = request.headers.get("authorization", "")
        if auth_hdr.startswith("Bearer "):
            provided = auth_hdr[len("Bearer ") :].strip()
    if not expected or not provided or not hmac.compare_digest(
        provided.encode("utf-8"), expected.encode("utf-8")
    ):
        raise HTTPException(status_code=401, detail="Missing or invalid dashboard auth token")

    client_ip = request.client.host if request.client else "unknown"
    now = time.monotonic()
    with _ATTACK_RATE_LOCK:
        per_endpoint = _ENDPOINT_RATE_BUCKETS.setdefault(bucket_name, {})
        bucket = per_endpoint.setdefault(client_ip, deque())
        while bucket and (now - bucket[0]) > 60.0:
            bucket.popleft()
        if len(bucket) >= limit_per_min:
            raise HTTPException(status_code=429, detail=f"Rate limit exceeded for /api/{bucket_name}")
        bucket.append(now)

MAX_HTTP_BODY_BYTES: int = 256 * 1024  # 256 KiB ceiling prior to JSON decoding

_WINDOWS_RESERVED_STEMS: frozenset[str] = frozenset(
    {
        "CON", "PRN", "AUX", "NUL",
        "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
        "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
    }
)
_ALLOWED_FILENAME_RE = re.compile(
    r"^(?:Dockerfile|[A-Za-z0-9][A-Za-z0-9._-]{0,58}\.(?:py|c|cpp|h|js|ts|yml|yaml|conf))$"
)


def validate_snippet_filename(raw_name: str) -> str:
    """Strictly validate snippet filename against traversal, NUL bytes & Windows reserved stems."""
    normalized = unicodedata.normalize("NFC", raw_name)
    if not normalized or "\x00" in normalized or "/" in normalized or "\\" in normalized or ".." in normalized:
        raise ValueError("Invalid filename characters or path traversal")
    if not _ALLOWED_FILENAME_RE.match(normalized):
        raise ValueError("Filename must be Dockerfile or <name>.(py|c|cpp|h|js|ts|yml|yaml|conf)")
    stem = normalized.split(".", 1)[0].upper()
    if stem in _WINDOWS_RESERVED_STEMS:
        raise ValueError("Reserved OS device filename rejected")
    return normalized


def _attach_security_headers(response: Response) -> Response:
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Cache-Control"] = "no-store"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; script-src 'self' 'unsafe-inline'; "
        "style-src 'self' 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'"
    )
    return response


class SecurityHardeningASGIMiddleware:
    """Pure ASGI middleware enforcing auth-before-body, 256 KiB limits, read timeouts & defensive headers."""

    _SECURITY_HEADER_PAIRS: tuple[tuple[bytes, bytes], ...] = (
        (b"x-content-type-options", b"nosniff"),
        (b"x-frame-options", b"DENY"),
        (b"referrer-policy", b"no-referrer"),
        (b"cache-control", b"no-store"),
        (
            b"content-security-policy",
            (
                b"default-src 'self'; script-src 'self' 'unsafe-inline'; "
                b"style-src 'self' 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'"
            ),
        ),
    )

    def __init__(
        self,
        asgi_app: Any,
        *,
        protected_mutating_paths: frozenset[str] = frozenset(),
        token_getter: Callable[[], str | None] | None = None,
        body_read_timeout_sec: float = 5.0,
    ) -> None:
        self.asgi_app = asgi_app
        self._protected_mutating_paths = protected_mutating_paths
        self._token_getter = token_getter
        self._body_read_timeout_sec = max(0.05, body_read_timeout_sec)

    @staticmethod
    def _extract_token(raw_headers: list[tuple[bytes, bytes]]) -> str:
        provided = ""
        auth_hdr = ""
        for hk, hv in raw_headers:
            kl = hk.lower()
            if kl == b"x-quantumguard-token":
                provided = hv.decode("latin-1").strip()
            elif kl == b"authorization":
                auth_hdr = hv.decode("latin-1")
        if not provided and auth_hdr.startswith("Bearer "):
            provided = auth_hdr[len("Bearer ") :].strip()
        return provided

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope.get("type") != "http":
            await self.asgi_app(scope, receive, send)
            return

        async def _send_json_error(status: int, detail: str) -> None:
            resp = _attach_security_headers(JSONResponse({"detail": detail}, status_code=status))
            await resp(scope, receive, send)

        raw_headers = scope.get("headers") or []
        cl_header: str | None = None
        for hk, hv in raw_headers:
            if hk.lower() == b"content-length":
                cl_header = hv.decode("latin-1")
                break
        if cl_header is not None:
            try:
                cl_val = int(cl_header)
            except ValueError:
                await _send_json_error(400, "Invalid Content-Length header")
                return
            if cl_val < 0:
                await _send_json_error(400, "Negative Content-Length header")
                return
            if cl_val > MAX_HTTP_BODY_BYTES:
                await _send_json_error(413, "Request payload exceeds 256 KiB limit")
                return

        app_receive = receive
        method = scope.get("method")
        path = scope.get("path", "")
        if method in {"POST", "PUT", "PATCH"}:
            # Fix N2: Authenticate protected mutating routes BEFORE reading/buffering any request body.
            if self._token_getter is not None and path in self._protected_mutating_paths:
                expected = self._token_getter() or ""
                provided = self._extract_token(raw_headers)
                if not expected or not provided or not hmac.compare_digest(
                    provided.encode("utf-8"), expected.encode("utf-8")
                ):
                    await _send_json_error(401, "Missing or invalid dashboard auth token")
                    return

            chunks: list[bytes] = []
            total_len = 0
            while True:
                try:
                    msg = await asyncio.wait_for(receive(), timeout=self._body_read_timeout_sec)
                except TimeoutError:
                    await _send_json_error(408, "Request body read timed out")
                    return
                if msg["type"] == "http.disconnect":
                    await _send_json_error(400, "Client disconnected while reading request body")
                    return
                if msg["type"] == "http.request":
                    chunk = msg.get("body", b"")
                    total_len += len(chunk)
                    if total_len > MAX_HTTP_BODY_BYTES:
                        await _send_json_error(413, "Request payload exceeds 256 KiB limit")
                        return
                    if chunk:
                        chunks.append(chunk)
                    if not msg.get("more_body", False):
                        break
            cached_body = b"".join(chunks)
            body_sent = False

            async def _replay_receive() -> dict[str, Any]:
                nonlocal body_sent
                if not body_sent:
                    body_sent = True
                    return {"type": "http.request", "body": cached_body, "more_body": False}
                return await receive()

            app_receive = _replay_receive

        async def _send_with_headers(message: dict[str, Any]) -> None:
            if message.get("type") == "http.response.start":
                headers = list(message.get("headers") or [])
                existing = {k.lower() for k, _ in headers}
                for hk, hv in self._SECURITY_HEADER_PAIRS:
                    if hk not in existing:
                        headers.append((hk, hv))
                message = {**message, "headers": headers}
            await send(message)

        await self.asgi_app(scope, app_receive, _send_with_headers)


app.add_middleware(
    SecurityHardeningASGIMiddleware,
    protected_mutating_paths=frozenset({"/api/handshake", "/api/attack-test", "/api/audit-snippet"}),
    token_getter=lambda: app.state.dashboard_token,
)


class HandshakeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    payload: StrictStr = Field(
        default="Telemetry: CNSA 2.0 + ETSI GS QKD 014 verified payload",
        max_length=8192,
    )
    altitude_km: float = Field(default=500.0, ge=200.0, le=2000.0)
    elevation_deg: float = Field(default=35.0, ge=10.0, le=90.0)

    @field_validator("altitude_km", "elevation_deg", mode="before")
    @classmethod
    def _strict_numeric_no_bool_or_str(cls, value: Any) -> Any:
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise ValueError("Expected numeric value (not bool or string)")
        return value


class AttackRequest(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")

    n_attacks: int = Field(default=120, ge=6, le=_ATTACK_MAX_N)
    seed: int = Field(default=42)


class SnippetAuditRequest(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")

    filename: str = Field(default="sample.py", min_length=1, max_length=64)
    code: str = Field(max_length=100_000)

    @field_validator("filename")
    @classmethod
    def _check_filename(cls, value: str) -> str:
        return validate_snippet_filename(value)


_DASHBOARD_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>QuantumGuard — CNSA 2.0 + ETSI 014 Console</title>
<style>
  :root { --bg: #0b101b; --card: #121a2b; --border: #23314d; --text: #e6edf7; --muted: #93a4c3; --accent: #38bdf8; --ok: #22c55e; --bad: #ef4444; }
  * { box-sizing: border-box; }
  body { margin: 0; font-family: ui-sans-serif, system-ui, -apple-system, sans-serif; background: var(--bg); color: var(--text); padding: 24px; }
  .wrap { max-width: 1120px; margin: 0 auto; }
  h1 { margin: 0 0 6px; font-size: 1.7rem; color: var(--accent); }
  .sub { color: var(--muted); margin-bottom: 22px; font-size: 0.95rem; }
  .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(330px, 1fr)); gap: 18px; }
  .card { background: var(--card); border: 1px solid var(--border); border-radius: 10px; padding: 18px; }
  h2 { margin: 0 0 10px; font-size: 1.08rem; }
  label { display: block; font-size: 0.85rem; color: var(--muted); margin: 8px 0 4px; }
  input, textarea, select { width: 100%; background: #090e17; color: var(--text); border: 1px solid var(--border); border-radius: 6px; padding: 8px 10px; font-family: ui-monospace, monospace; font-size: 0.86rem; }
  button { margin-top: 12px; background: var(--accent); color: #05111e; font-weight: 700; border: 0; border-radius: 6px; padding: 9px 14px; cursor: pointer; }
  button.danger { background: #f97316; }
  pre { background: #070b13; border: 1px solid var(--border); border-radius: 6px; padding: 10px; overflow-x: auto; font-size: 0.8rem; max-height: 300px; white-space: pre-wrap; word-break: break-word; }
  .pill { display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 0.78rem; font-weight: 700; margin-bottom: 8px; }
  .ok { background: rgba(34,197,94,0.16); color: var(--ok); border: 1px solid var(--ok); }
  .bad { background: rgba(239,68,68,0.16); color: var(--bad); border: 1px solid var(--bad); }
</style>
</head>
<body>
<div class="wrap">
  <h1>QuantumGuard CNSA 2.0 + ETSI GS QKD 014 Console</h1>
  <div class="sub">Real FIPS 203 ML-KEM-1024 + ECDH P-384 (RFC 10024, 1665 B) + FIPS 204 ML-DSA-87 + Downgrade Firewall + CycloneDX CBOM Gate</div>
  <div class="card" style="margin-bottom:18px;">
    <h2>Dashboard Authentication (X-QuantumGuard-Token)</h2>
    <label for="authToken">Paste the token printed in your CLI startup output (stored only in browser sessionStorage; never embedded in HTML)</label>
    <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;">
      <input id="authToken" type="password" autocomplete="off" placeholder="Paste CLI startup auth token..." style="flex:1;min-width:220px;" />
      <button type="button" style="margin-top:0;" onclick="saveToken()">Save</button>
      <button type="button" class="danger" style="margin-top:0;" onclick="clearToken()">Clear</button>
    </div>
    <div id="authStatus" style="margin-top:8px;"></div>
  </div>
  <div class="grid">
    <div class="card">
      <h2>1. Live Encrypted Handshake &amp; Echo</h2>
      <label>Payload Message (AES-256-GCM)</label>
      <input id="hsPayload" value="ISRO TDS-01 QKD + CNSA 2.0 Telemetry Frame" />
      <label>LEO Altitude (km) / Elevation (deg)</label>
      <div style="display:flex;gap:8px;">
        <input id="altKm" type="number" value="500" />
        <input id="elDeg" type="number" value="35" />
      </div>
      <button onclick="runHandshake()">Execute Live Socket Handshake</button>
      <div id="hsStatus"></div>
      <pre id="hsOut">Click to run live TCP ML-KEM-1024 + P-384 + ML-DSA-87 handshake...</pre>
    </div>

    <div class="card">
      <h2>2. Active Downgrade &amp; Replay Firewall</h2>
      <label>Adversarial Attack Count (6 live vectors)</label>
      <input id="atkCount" type="number" value="120" min="6" max="2000" />
      <button class="danger" onclick="runAttacks()">Launch Live Red-Team Fuzz</button>
      <div id="atkStatus"></div>
      <pre id="atkOut">Fires stripped-PQ, classical-suite, sig-tamper, Key-ID swap, replay &amp; asymmetric-abort probes...</pre>
    </div>

    <div class="card">
      <h2>3. Automated CBOM CI Scanner</h2>
      <label>Filename (.py, .c, .js, .conf, Dockerfile)</label>
      <input id="cbomFile" value="legacy_auth.py" />
      <label>Source Snippet</label>
      <textarea id="cbomCode" rows="5">from cryptography.hazmat.primitives.asymmetric import rsa, ec
k1 = rsa.generate_private_key(public_exponent=65537, key_size=2048)
k2 = ec.generate_private_key(ec.SECP256R1())</textarea>
      <button onclick="runAudit()">Scan &amp; Generate CycloneDX CBOM</button>
      <div id="cbomStatus"></div>
      <pre id="cbomOut">Click to AST-scan snippet against CNSA 2.0 / EO 14412 / India CII...</pre>
    </div>
  </div>
</div>
<script>
const TOKEN_STORAGE_KEY = "qg_dashboard_token";

function getSavedToken() {
  try {
    return sessionStorage.getItem(TOKEN_STORAGE_KEY) || "";
  } catch (_err) {
    return "";
  }
}

function updateAuthBadge() {
  const hasToken = Boolean(getSavedToken());
  setBadge("authStatus", hasToken, hasToken ? "TOKEN SAVED IN SESSIONSTORAGE" : "NO TOKEN SET — API CALLS REQUIRE CLI STARTUP TOKEN");
}

function saveToken() {
  const val = document.getElementById("authToken").value.trim();
  try {
    if (val) {
      sessionStorage.setItem(TOKEN_STORAGE_KEY, val);
    } else {
      sessionStorage.removeItem(TOKEN_STORAGE_KEY);
    }
  } catch (_err) {}
  updateAuthBadge();
}

function clearToken() {
  document.getElementById("authToken").value = "";
  try {
    sessionStorage.removeItem(TOKEN_STORAGE_KEY);
  } catch (_err) {}
  updateAuthBadge();
}

function authHeaders() {
  const headers = {"Content-Type": "application/json"};
  const tok = getSavedToken();
  if (tok) {
    headers["X-QuantumGuard-Token"] = tok;
  }
  return headers;
}

function handleUnauthorized(statusId, outEl) {
  setBadge(statusId, false, "401 UNAUTHORIZED — PASTE CLI STARTUP TOKEN ABOVE");
  outEl.textContent = "Authentication required (HTTP 401). Copy the Dashboard auth token printed by `quantumguard demo` at startup, paste it into the Dashboard Authentication field above, click Save, and retry.";
}

function setBadge(elId, ok, text) {
  const el = document.getElementById(elId);
  el.textContent = "";
  const span = document.createElement("span");
  span.className = "pill " + (ok ? "ok" : "bad");
  span.textContent = text;
  el.appendChild(span);
}

async function runHandshake() {
  const out = document.getElementById("hsOut");
  out.textContent = "Running real TCP socket handshake...";
  const res = await fetch("/api/handshake", {
    method: "POST",
    headers: authHeaders(),
    body: JSON.stringify({
      payload: document.getElementById("hsPayload").value,
      altitude_km: parseFloat(document.getElementById("altKm").value),
      elevation_deg: parseFloat(document.getElementById("elDeg").value)
    })
  });
  if (res.status === 401) {
    handleUnauthorized("hsStatus", out);
    return;
  }
  const data = await res.json();
  setBadge("hsStatus", res.ok && data.echo_verified, data.echo_verified ? "HANDSHAKE & AES-256-GCM VERIFIED" : "FAILED");
  out.textContent = JSON.stringify(data, null, 2);
}

async function runAttacks() {
  const out = document.getElementById("atkOut");
  out.textContent = "Launching live adversarial probes...";
  const res = await fetch("/api/attack-test", {
    method: "POST",
    headers: authHeaders(),
    body: JSON.stringify({ n_attacks: parseInt(document.getElementById("atkCount").value, 10) })
  });
  if (res.status === 401) {
    handleUnauthorized("atkStatus", out);
    return;
  }
  const data = await res.json();
  setBadge("atkStatus", res.ok && data.bypassed_attacks === 0, res.ok && data.bypassed_attacks === 0 ? "0 BYPASSES — ALL ATTACKS BLOCKED" : "BYPASS OR ERROR");
  out.textContent = JSON.stringify(data, null, 2);
}

async function runAudit() {
  const out = document.getElementById("cbomOut");
  out.textContent = "Running AST + regex CBOM scan...";
  const res = await fetch("/api/audit-snippet", {
    method: "POST",
    headers: authHeaders(),
    body: JSON.stringify({
      filename: document.getElementById("cbomFile").value,
      code: document.getElementById("cbomCode").value
    })
  });
  if (res.status === 401) {
    handleUnauthorized("cbomStatus", out);
    return;
  }
  const data = await res.json();
  const verdict = data.quantumguard_policy_verdict || {};
  setBadge("cbomStatus", res.ok && verdict.status === "PASS", "POLICY VERDICT: " + (verdict.status || "ERROR"));
  out.textContent = JSON.stringify(data, null, 2);
}

document.addEventListener("DOMContentLoaded", () => {
  document.getElementById("authToken").value = getSavedToken();
  updateAuthBadge();
});
</script>
</body>
</html>
"""


@app.get("/", response_class=HTMLResponse)
async def index() -> str:
    return _DASHBOARD_HTML


@app.get("/api/fips-selftest")
async def api_fips_selftest() -> dict[str, Any]:
    report = verify_fips_sizes()
    return {
        "backend": report.backend,
        "mlkem1024_ek_bytes": report.mlkem1024_ek_bytes,
        "mlkem1024_ct_bytes": report.mlkem1024_ct_bytes,
        "mlkem1024_ss_bytes": report.mlkem1024_ss_bytes,
        "mldsa87_pk_bytes": report.mldsa87_pk_bytes,
        "mldsa87_sig_bytes": report.mldsa87_sig_bytes,
        "p384_point_bytes": report.p384_point_bytes,
        "hybrid_share_bytes": report.hybrid_share_bytes,
        "roundtrip_ok": report.mlkem_roundtrip_ok and report.mldsa_roundtrip_ok,
    }


@app.post("/api/handshake")
async def api_handshake(req: HandshakeRequest, request: Request) -> dict[str, Any]:
    _require_dashboard_auth_and_rate_limit(
        request,
        bucket_name="handshake",
        limit_per_min=_HANDSHAKE_RATE_LIMIT_PER_MIN,
    )
    async with _DASHBOARD_OP_SEMAPHORE:
        provider = SimulatedLEOBB84Provider(
            kms_pool_secret=secrets.token_bytes(32),
            altitude_km=req.altitude_km,
            elevation_deg=req.elevation_deg,
        )
        server = TunnelServer(host="127.0.0.1", port=0, key_provider=provider)
        port = await server.start()
        try:
            client = TunnelClient(key_provider=provider)
            reader, writer, channel, telemetry = await client.connect("127.0.0.1", port)
            try:
                raw = req.payload.encode("utf-8")
                await client.send_encrypted(writer, channel, raw)
                echoed = await client.recv_encrypted(reader, channel)
                epoch_after = await client.ratchet(reader, writer, channel)
            finally:
                await close_writer_bounded(writer)
            return {
                "echo_verified": echoed == raw,
                "ratchet_epoch_verified": epoch_after == 1,
                "telemetry": telemetry.__dict__,
            }
        finally:
            await server.stop()


@app.post("/api/attack-test")
async def api_attack_test(req: AttackRequest, request: Request) -> dict[str, Any]:
    # Fix F4: Require dashboard token, per-IP rate limit, and single-concurrency cap.
    _require_dashboard_auth_and_rate_limit(
        request,
        bucket_name="attack-test",
        limit_per_min=_ATTACK_RATE_LIMIT_PER_MIN,
    )

    async with _ATTACK_TEST_SEMAPHORE:
        provider = SimulatedLEOBB84Provider(kms_pool_secret=secrets.token_bytes(32))
        server = TunnelServer(host="127.0.0.1", port=0, key_provider=provider)
        port = await server.start()
        try:
            report = await run_attack_suite_async("127.0.0.1", port, n_attacks=req.n_attacks, seed=req.seed)
            return {
                "target": report.target,
                "total_attacks": report.total_attacks,
                "blocked_attacks": report.blocked_attacks,
                "bypassed_attacks": report.bypassed_attacks,
                "duration_sec": report.duration_sec,
                "breakdown_by_vector": report.breakdown_by_vector,
            }
        finally:
            await server.stop()


@app.post("/api/audit-snippet")
async def api_audit_snippet(req: SnippetAuditRequest, request: Request) -> dict[str, Any]:
    _require_dashboard_auth_and_rate_limit(
        request,
        bucket_name="audit-snippet",
        limit_per_min=_AUDIT_RATE_LIMIT_PER_MIN,
    )
    try:
        safe_name = validate_snippet_filename(req.filename)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    async with _DASHBOARD_OP_SEMAPHORE:
        with tempfile.TemporaryDirectory() as tmpdir:
            fpath = Path(tmpdir) / safe_name
            fpath.write_text(req.code, encoding="utf-8")
            report = audit_path(tmpdir)
            return generate_cyclonedx_cbom(report)
