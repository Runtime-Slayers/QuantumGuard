# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Runtime-Slayers Contributors
"""Targeted regression tests for v0.2.3 re-audit findings N1, N2, N3, N4, N8, and N11."""

from __future__ import annotations

import asyncio
import errno
import logging
from pathlib import Path
from unittest.mock import patch

import pytest
import yaml
from fastapi.testclient import TestClient

from quantumguard import cli
from quantumguard.cbom_scanner import audit_path
from quantumguard.crypto_core import SimulatedLEOBB84Provider, close_writer_bounded
from quantumguard.dashboard import SecurityHardeningASGIMiddleware, app as dashboard_app
from quantumguard.tunnel import (
    FT_ALERT_ABORT,
    TunnelClient,
    TunnelServer,
    _read_frame,
    install_emfile_exception_handler,
    make_throttled_logger,
)

REPO_ROOT = Path(__file__).resolve().parent.parent


def test_n1_preauth_cap_sends_server_busy_logs_throttled_and_releases_slots(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """N1: Default timeout <= 1.0s, cap sends ERR_SERVER_BUSY, logs throttled, slots release cleanly."""
    assert TunnelServer().preauth_timeout_sec <= 1.0

    async def _run() -> None:
        provider = SimulatedLEOBB84Provider(kms_pool_secret=b"n1-pool-secret-" + b"x" * 17)
        server = TunnelServer(
            host="127.0.0.1",
            port=0,
            key_provider=provider,
            max_preauth=1,
            max_preauth_per_ip=1,
            preauth_timeout_sec=0.2,
        )
        port = await server.start()
        try:
            with caplog.at_level(logging.WARNING, logger="quantumguard.tunnel"):
                # Occupy the single pre-auth slot with an idle socket sending 0 bytes.
                idle_r, idle_w = await asyncio.open_connection("127.0.0.1", port)
                try:
                    await asyncio.sleep(0.03)
                    # Burst 3 connections over cap; each should get ERR_SERVER_BUSY.
                    for _ in range(3):
                        r2, w2 = await asyncio.open_connection("127.0.0.1", port)
                        try:
                            ftype, payload = await _read_frame(r2, timeout=1.0)
                            assert ftype == FT_ALERT_ABORT
                            assert b"ERR_SERVER_BUSY" in payload
                        finally:
                            await close_writer_bounded(w2)
                    assert server.rejected_over_cap == 3
                    busy_logs = [
                        rec for rec in caplog.records if "ERR_SERVER_BUSY" in rec.getMessage()
                    ]
                    assert len(busy_logs) == 1, f"Expected 1 throttled log, got {len(busy_logs)}"
                finally:
                    await close_writer_bounded(idle_w)
                    _ = idle_r

                # Wait past pre-auth timeout; slot must be released and valid handshake must succeed.
                await asyncio.sleep(0.28)
                assert server._active_preauth == 0
                assert server._preauth_by_ip == {}

                client = TunnelClient(key_provider=provider)
                reader, writer, _chan, tel = await client.connect("127.0.0.1", port)
                try:
                    assert tel.commit_ack_verified is True
                    _ = reader
                finally:
                    await close_writer_bounded(writer)
        finally:
            await server.stop()

    asyncio.run(_run())


def test_n2_auth_checked_before_body_read_and_stalled_body_times_out_408() -> None:
    """N2: Unauthenticated POST returns immediate 401 without calling receive(); stalled authed body returns 408."""

    async def _run() -> None:
        inner_called = False

        async def _dummy_inner(scope, receive, send) -> None:  # type: ignore[no-untyped-def]
            nonlocal inner_called
            inner_called = True
            await send({"type": "http.response.start", "status": 200, "headers": []})
            await send({"type": "http.response.body", "body": b"ok"})

        mw = SecurityHardeningASGIMiddleware(
            _dummy_inner,
            protected_mutating_paths=frozenset({"/api/handshake"}),
            token_getter=lambda: "secret-tok-n2",
            body_read_timeout_sec=0.1,
        )

        # 1. Unauthenticated POST with hanging receive() -> immediate 401, receive never awaited.
        receive_called = False
        sent_unauth: list[dict[str, object]] = []

        async def _hanging_receive() -> dict[str, object]:
            nonlocal receive_called
            receive_called = True
            await asyncio.sleep(10.0)
            return {"type": "http.request", "body": b"", "more_body": False}

        async def _capture_unauth(msg: dict[str, object]) -> None:
            sent_unauth.append(msg)

        scope_unauth = {
            "type": "http",
            "method": "POST",
            "path": "/api/handshake",
            "headers": [(b"content-type", b"application/json")],
        }
        await asyncio.wait_for(mw(scope_unauth, _hanging_receive, _capture_unauth), timeout=0.5)
        assert receive_called is False
        assert inner_called is False
        assert sent_unauth[0]["status"] == 401

        # 2. Authenticated POST with stalled body -> 408 Request Timeout.
        sent_timeout: list[dict[str, object]] = []

        async def _capture_timeout(msg: dict[str, object]) -> None:
            sent_timeout.append(msg)

        scope_auth = {
            "type": "http",
            "method": "POST",
            "path": "/api/handshake",
            "headers": [
                (b"content-type", b"application/json"),
                (b"x-quantumguard-token", b"secret-tok-n2"),
            ],
        }
        await asyncio.wait_for(mw(scope_auth, _hanging_receive, _capture_timeout), timeout=0.5)
        assert receive_called is True
        assert inner_called is False
        assert sent_timeout[0]["status"] == 408

    asyncio.run(_run())

    # 3. Verify cli.py configures conservative uvicorn timeouts & concurrency limits.
    with patch("uvicorn.run") as mock_run:
        assert cli.main(["demo", "--host", "127.0.0.1", "--port", "9091"]) == 0
        assert cli.main(["kme-mock", "--host", "127.0.0.1", "--port", "9092"]) == 0
        assert mock_run.call_count == 2
        for call in mock_run.call_args_list:
            assert call.kwargs.get("timeout_keep_alive") == 5
            assert call.kwargs.get("limit_concurrency") == 64


def test_n3_cbom_scope_isolation_aliases_dynamic_and_legacy_ciphers(tmp_path: Path) -> None:
    """N3: Scope/class isolation, guard scoping, alias/dynamic evasions, ECB, Fernet & PyCryptodome."""
    sample = tmp_path / "evasion_sample.py"
    sample.write_text(
        """import hashlib
import importlib
from cryptography.hazmat.primitives.ciphers import modes as md
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.fernet import Fernet
from Crypto.Cipher import AES, DES, DES3, ARC4, Blowfish

def func_a():
    key = __import__("os").urandom(32)
    return key

def func_b(key):
    return AESGCM(key)

def guarded_fn(gkey):
    if len(gkey) != 32:
        raise ValueError("bad key")
    return AESGCM(gkey)

def unguarded_fn(gkey):
    return AESGCM(gkey)

class ClassA:
    def __init__(self):
        self.key = __import__("os").urandom(32)

class ClassB:
    def enc(self):
        return AESGCM(self.key)

def aliases_and_dynamic():
    h = hashlib.md5
    _ = h(b"hello")
    m = importlib.import_module("hashlib")
    fn = getattr(m, "sha1")
    _ = fn(b"world")
    _ = importlib.import_module("Crypto.Cipher.RC4")
    _ = md.ECB()
    _ = AES.new(b"k" * 32, AES.MODE_ECB)
    _ = DES.new(b"12345678", DES.MODE_ECB)
    _ = DES3.new(b"1" * 24, DES3.MODE_ECB)
    _ = ARC4.new(b"secret")
    _ = Blowfish.new(b"secret", Blowfish.MODE_ECB)
    _ = Fernet(b"a" * 44)
""",
        encoding="utf-8",
    )

    report = audit_path(sample)
    rules_by_line = {}
    for f in report.findings:
        rules_by_line.setdefault(f.line_number, set()).add(f.rule_id)

    # func_b(key) at line 13 must NOT inherit func_a's key
    assert "QG-SYM-UNVERIFIED" in rules_by_line.get(13, set())
    # guarded_fn at line 18 is verified as AES-256-GCM; unguarded_fn at line 21 is NOT
    assert "QG-SYM-256" in rules_by_line.get(18, set())
    assert "QG-SYM-UNVERIFIED" in rules_by_line.get(21, set())
    # ClassB.self.key at line 29 must NOT inherit ClassA.self.key
    assert "QG-SYM-UNVERIFIED" in rules_by_line.get(29, set())

    all_rules = {f.rule_id for f in report.findings}
    all_algs = {f.algorithm for f in report.findings}
    assert "QG-HASH-001" in all_rules
    assert "MD5" in all_algs
    assert "SHA-1" in all_algs
    assert "QG-SYM-ECB" in all_rules
    assert "QG-SYM-WEAK" in all_rules
    assert "QG-SYM-FERNET" in all_rules


def test_n4_emfile_exception_handler_throttles_and_restores(caplog: pytest.LogCaptureFixture) -> None:
    """N4: 50 EMFILE errors emit at most 1 throttled log; unrelated exceptions forward; stop restores."""

    async def _run() -> None:
        loop = asyncio.get_running_loop()
        orig_handler = loop.get_exception_handler()
        forwarded: list[dict[str, object]] = []

        def _prev(_loop: asyncio.AbstractEventLoop, ctx: dict[str, object]) -> None:
            forwarded.append(ctx)

        loop.set_exception_handler(_prev)
        throttled = make_throttled_logger(logging.getLogger("quantumguard.test_n4"), interval_sec=5.0)
        try:
            with caplog.at_level(logging.WARNING, logger="quantumguard.test_n4"):
                prev = install_emfile_exception_handler(loop, throttled)
                assert prev is _prev
                # 50 direct + chained EMFILE/ENFILE errors
                for i in range(50):
                    exc: BaseException = OSError(errno.EMFILE if i % 2 == 0 else errno.ENFILE, "Too many open files")
                    if i == 10:
                        wrapper = RuntimeError("accept failed")
                        wrapper.__cause__ = exc
                        exc = wrapper
                    loop.call_exception_handler({"message": "accept", "exception": exc})

                fd_logs = [rec for rec in caplog.records if "FD exhaustion" in rec.getMessage()]
                assert len(fd_logs) == 1, f"Expected 1 throttled FD log, got {len(fd_logs)}"
                assert len(forwarded) == 0

                # Unrelated exception must forward cleanly to previous handler.
                loop.call_exception_handler({"message": "other", "exception": ValueError("boom")})
                assert len(forwarded) == 1
        finally:
            loop.set_exception_handler(orig_handler)

        # TunnelServer start/stop restores previous exception handler.
        sentinel = lambda _l, _c: None  # noqa: E731
        loop.set_exception_handler(sentinel)
        try:
            srv = TunnelServer(host="127.0.0.1", port=0)
            await srv.start()
            assert loop.get_exception_handler() is not sentinel
            await srv.stop()
            assert loop.get_exception_handler() is sentinel
        finally:
            loop.set_exception_handler(orig_handler)

    asyncio.run(_run())


def test_n8_dashboard_html_never_embeds_token_and_uses_session_storage() -> None:
    """N8: HTML must never contain active dashboard token and must support sessionStorage token input."""
    client = TestClient(dashboard_app)
    resp = client.get("/")
    assert resp.status_code == 200
    html = resp.text
    assert dashboard_app.state.dashboard_token not in html
    assert 'id="authToken"' in html
    assert 'type="password"' in html
    assert "sessionStorage" in html
    assert "X-QuantumGuard-Token" in html
    assert "saveToken()" in html
    assert "clearToken()" in html


def test_n11_publish_workflow_reproducible_build_and_sha256_verification() -> None:
    """N11: publish-pypi.yml sets SOURCE_DATE_EPOCH + PYTHONHASHSEED=0 and verifies wheel SHA-256."""
    wf_path = REPO_ROOT / ".github" / "workflows" / "publish-pypi.yml"
    data = yaml.safe_load(wf_path.read_text(encoding="utf-8"))
    jobs = data["jobs"]

    build_steps = "\n".join(str(s.get("run", "")) for s in jobs["build-dist"]["steps"])
    assert "SOURCE_DATE_EPOCH=" in build_steps
    assert "PYTHONHASHSEED=0" in build_steps

    verify_steps = "\n".join(str(s.get("run", "")) for s in jobs["verify-signed-release"]["steps"])
    assert "gh release download" in verify_steps
    assert "SHA256SUMS.txt" in verify_steps

    pub_steps = jobs["publish-pypi"]["steps"]
    pub_runs = [str(s.get("run", "")) for s in pub_steps]
    verify_idx = next(i for i, txt in enumerate(pub_runs) if "SHA256SUMS.txt" in txt and "sha256" in txt)
    upload_idx = next(
        i for i, s in enumerate(pub_steps) if "pypa/gh-action-pypi-publish" in str(s.get("uses", ""))
    )
    assert verify_idx < upload_idx
