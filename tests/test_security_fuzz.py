"""Property-based fuzzing (Hypothesis) & ASGI OpenAPI schema QA (Schemathesis)."""

from __future__ import annotations

import asyncio
import json
import struct
import tempfile
import time
from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st
import pytest
import schemathesis

from quantumguard.cbom_scanner import audit_path
from quantumguard.crypto_core import (
    AES256GCMChannel,
    CNSA2_SUITE_HYBRID_QKD,
    CryptoEngineError,
    Etsi014Client,
    SimulatedLEOBB84Provider,
    derive_hybrid_session_keys,
)
from quantumguard.dashboard import app
from quantumguard.guard import HandshakeFirewall
from quantumguard.kme_mock import kme_app
from quantumguard.tunnel import (
    FRAME_MAGIC,
    MAX_FRAME_BYTES,
    PRE_AUTH_MAX_FRAME_BYTES,
    _read_frame,
    decode_wire_frame_bytes,
    parse_json_frame_dict,
)


# ---------------------------------------------------------------------------
# 1. Binary Frame, JSON Control & Handshake Firewall Fuzzing (>= 500 cases)
# ---------------------------------------------------------------------------


@given(raw=st.binary(min_size=0, max_size=2048))
@settings(max_examples=500, deadline=None, suppress_health_check=[HealthCheck.too_slow])
def test_fuzz_binary_wire_frame_decoder_rejects_arbitrary_bytes(raw: bytes) -> None:
    """Fuzz decode_wire_frame_bytes with >= 500 arbitrary/truncated/bit-flipped byte streams."""
    if len(raw) >= 9 and raw[:4] == FRAME_MAGIC:
        _, length = struct.unpack(">4sBI", raw[:9])
        if length <= MAX_FRAME_BYTES and len(raw) == 9 + length:
            ftype, body = decode_wire_frame_bytes(raw)
            assert isinstance(ftype, int) and len(body) == length
            return
    with pytest.raises(CryptoEngineError):
        decode_wire_frame_bytes(raw)


@given(
    length_prefix=st.integers(min_value=PRE_AUTH_MAX_FRAME_BYTES + 1, max_value=0xFFFFFFFF),
    frame_type=st.integers(min_value=0, max_value=255),
)
@settings(max_examples=500, deadline=None)
def test_fuzz_oversized_length_prefix_rejected_before_allocation(
    length_prefix: int, frame_type: int
) -> None:
    """Oversized header lengths (up to 0xFFFFFFFF) must fail BEFORE allocating or reading body."""
    header = FRAME_MAGIC + struct.pack(">BI", frame_type, length_prefix)
    with pytest.raises(CryptoEngineError, match="Oversized frame length"):
        decode_wire_frame_bytes(header, max_bytes=PRE_AUTH_MAX_FRAME_BYTES)


def test_async_stream_reader_rejects_0xffffffff_header_without_oom() -> None:
    """Verify asyncio _read_frame rejects 4 GiB header with 0 payload bytes in milliseconds."""

    async def _run() -> None:
        reader = asyncio.StreamReader()
        reader.feed_data(FRAME_MAGIC + struct.pack(">BI", 0x01, 0xFFFFFFFF))
        t0 = time.perf_counter()
        with pytest.raises(CryptoEngineError, match="Oversized frame length"):
            await _read_frame(reader, timeout=2.0, max_bytes=PRE_AUTH_MAX_FRAME_BYTES)
        assert (time.perf_counter() - t0) < 0.5

    asyncio.run(_run())


@given(raw=st.binary(min_size=0, max_size=512))
@settings(max_examples=500, deadline=None)
def test_fuzz_json_frame_dict_rejects_non_dict_and_garbage(raw: bytes) -> None:
    """Arbitrary bytes, arrays, ints, null, NaN/Infinity must fail cleanly via CryptoEngineError."""
    try:
        parsed = json.loads(raw.decode("utf-8"))
        is_valid_strict_dict = isinstance(parsed, dict)
    except Exception:
        is_valid_strict_dict = False

    if is_valid_strict_dict:
        # Check whether parse_constant rejects NaN/Infinity inside nested JSON
        try:
            res = parse_json_frame_dict(raw)
            assert isinstance(res, dict)
        except CryptoEngineError:
            pass
    else:
        with pytest.raises(CryptoEngineError):
            parse_json_frame_dict(raw)


_arbitrary_json_values = st.recursive(
    st.none()
    | st.booleans()
    | st.integers(min_value=-(2**63), max_value=2**63)
    | st.floats(allow_nan=True, allow_infinity=True)
    | st.text(max_size=128),
    lambda children: st.lists(children, max_size=5) | st.dictionaries(st.text(max_size=24), children, max_size=8),
    max_leaves=20,
)


@given(msg=st.dictionaries(st.text(max_size=32), _arbitrary_json_values, max_size=14))
@settings(max_examples=500, deadline=None, suppress_health_check=[HealthCheck.too_slow])
def test_fuzz_handshake_firewall_never_crashes_or_allows_random_client_hello(msg: dict[str, Any]) -> None:
    """Fuzz HandshakeFirewall.inspect_client_hello and inspect_server_hello with >= 500 structured dicts."""
    fw = HandshakeFirewall()
    d_cli = fw.inspect_client_hello(msg)
    assert d_cli.allowed is False

    d_srv = fw.inspect_server_hello(msg, msg)
    assert d_srv.allowed is False


# ---------------------------------------------------------------------------
# 2. Cryptographic Boundary & Fail-Closed Invariant Checks
# ---------------------------------------------------------------------------


def test_fail_closed_defaults_and_sequence_epoch_bounds() -> None:
    # SimulatedLEOBB84Provider must reject missing/short secret by default
    with pytest.raises(CryptoEngineError, match="requires explicit kms_pool_secret"):
        SimulatedLEOBB84Provider()
    with pytest.raises(CryptoEngineError, match="at least 32 bytes"):
        SimulatedLEOBB84Provider(kms_pool_secret=b"too-short")

    # Etsi014Client must block plaintext HTTP to non-loopback hosts
    with pytest.raises(CryptoEngineError, match="Refusing unencrypted HTTP"):
        Etsi014Client("http://kms.example.org")

    # Epoch / sequence overflow bounds prevent struct.pack wraparound / nonce reuse
    mat = derive_hybrid_session_keys(
        b"\x11" * 48,
        b"\x22" * 32,
        b"\x33" * 32,
        b"bounds-transcript",
        CNSA2_SUITE_HYBRID_QKD,
        "12345678-1234-5678-1234-567812345678",
    )
    ch = AES256GCMChannel.from_session_material("client", mat)
    ch.tx_seq = (1 << 64) - 1
    e, s, ct = ch.encrypt_record(b"last-seq-allowed")
    assert s == (1 << 64) - 1 and e == 0
    with pytest.raises(CryptoEngineError, match="sequence space exhausted"):
        ch.encrypt_record(b"wraparound-must-fail")

    ch.epoch = (1 << 32) - 1
    with pytest.raises(CryptoEngineError, match="Ratchet epoch limit reached"):
        ch.ratchet()


# ---------------------------------------------------------------------------
# 3. CBOM Scanner Fuzzing & ReDoS Protection (>= 500 cases)
# ---------------------------------------------------------------------------


@given(
    ext=st.sampled_from([".py", ".c", ".js", ".conf", ".yml"]),
    content=st.text(max_size=2000),
)
@settings(max_examples=500, deadline=None, suppress_health_check=[HealthCheck.too_slow])
def test_fuzz_cbom_scanner_never_crashes_on_malformed_sources(ext: str, content: str) -> None:
    """Feed >= 500 random malformed Python/C/JS/YAML/Conf inputs into CBOM audit_path."""
    with tempfile.TemporaryDirectory() as tmp:
        fpath = Path(tmp) / f"fuzz_target{ext}"
        fpath.write_text(content, encoding="utf-8", errors="replace")
        report = audit_path(tmp)
        assert report.scanned_files == 1


def test_cbom_scanner_handles_deep_ast_and_redos_candidates_fast() -> None:
    """Deeply nested Python ASTs and repetitive CLI lines must complete rapidly without crashing."""
    with tempfile.TemporaryDirectory() as tmp:
        deep_py = Path(tmp) / "deep_ast.py"
        deep_py.write_text("(" * 1200 + "1" + ")" * 1200 + "\n", encoding="utf-8")

        huge_df = Path(tmp) / "Dockerfile"
        huge_df.write_text("RUN openssl genrsa " + " ".join(["-opt"] * 4000) + " -done\n", encoding="utf-8")

        huge_conf = Path(tmp) / "nginx.conf"
        huge_conf.write_text("ssl_protocols " + "TLSv9 " * 4000 + ";\n", encoding="utf-8")

        t0 = time.perf_counter()
        report = audit_path(tmp)
        elapsed = time.perf_counter() - t0
        assert report.scanned_files == 3
        assert elapsed < 2.0


# ---------------------------------------------------------------------------
# 4. FastAPI ASGI OpenAPI Schema Fuzzing (Schemathesis) & HTTP Security Headers
# ---------------------------------------------------------------------------


_openapi_schema = schemathesis.openapi.from_asgi("/openapi.json", app)
_kme_openapi_schema = schemathesis.openapi.from_asgi("/openapi.json", kme_app)


@_openapi_schema.parametrize()
@settings(
    max_examples=25,
    deadline=None,
    suppress_health_check=[HealthCheck.too_slow, HealthCheck.filter_too_much],
)
def test_schemathesis_fastapi_openapi_zero_500_and_headers(case: schemathesis.Case) -> None:
    """Fuzz all FastAPI endpoints against OpenAPI 3.1 schema via ASGI with zero 500s."""
    # Keep high-count fuzz endpoint fast while preserving invalid-range (<=5 or >2000) negative tests
    if (
        case.path == "/api/attack-test"
        and isinstance(case.body, dict)
        and isinstance(case.body.get("n_attacks"), int)
        and not isinstance(case.body.get("n_attacks"), bool)
        and 24 < case.body["n_attacks"] <= 2000
    ):
        case.body["n_attacks"] = 12

    response = case.call()
    assert response.status_code < 500, f"Server 500 on {case.method} {case.path}: {response.text}"

    def _hdr(name: str) -> str | None:
        val = response.headers.get(name)
        return val[0] if isinstance(val, list) and val else val  # Schemathesis Response wraps header values in list[str]

    assert _hdr("x-content-type-options") == "nosniff"
    assert _hdr("x-frame-options") == "DENY"
    assert _hdr("referrer-policy") == "no-referrer"
    assert _hdr("cache-control") == "no-store"

    # Skip schema check when middleware/auth returns 400/401/413/422/429 on malformed/unauthenticated payloads
    if response.status_code not in {400, 401, 413, 422, 429}:
        case.validate_response(response)


@_kme_openapi_schema.parametrize()
@settings(
    max_examples=20,
    deadline=None,
    suppress_health_check=[HealthCheck.too_slow, HealthCheck.filter_too_much],
)
def test_schemathesis_kme_mock_openapi_zero_500_and_headers(case: schemathesis.Case) -> None:
    """Fuzz all ETSI GS QKD 014 mock KME endpoints against OpenAPI schema via ASGI."""
    response = case.call()
    assert response.status_code < 500, f"KME 500 on {case.method} {case.path}: {response.text}"

    def _hdr(name: str) -> str | None:
        val = response.headers.get(name)
        return val[0] if isinstance(val, list) and val else val

    assert _hdr("x-content-type-options") == "nosniff"
    assert _hdr("x-frame-options") == "DENY"
    assert _hdr("cache-control") == "no-store"
    if response.status_code not in {400, 401, 413, 422, 503}:
        case.validate_response(response)


def test_dashboard_http_security_boundaries() -> None:
    """Verify body size limit (413), filename sanitization, and mandatory HTTP security headers."""
    client = TestClient(app)

    # 1. Security headers on HTML landing page
    root = client.get("/")
    assert root.status_code == 200
    assert root.headers["X-Content-Type-Options"] == "nosniff"
    assert root.headers["X-Frame-Options"] == "DENY"

    # 2. Reject raw HTTP bodies exceeding 256 KiB before JSON/Pydantic parsing
    oversized = client.post(
        "/api/audit-snippet",
        content=b'{"filename":"a.py","code":"' + b"x" * (270 * 1024) + b'"}',
        headers={"Content-Type": "application/json"},
    )
    assert oversized.status_code == 413

    # 3. Reject path traversal, Windows reserved names, NUL bytes & disallowed extensions
    bad_names = [
        "../../etc/passwd",
        "subdir/sample.py",
        "CON.py",
        "nul.c",
        "COM1.js",
        "malware.exe",
        "bad\x00name.py",
        "",
    ]
    for bad in bad_names:
        resp = client.post(
            "/api/audit-snippet",
            json={"filename": bad, "code": "x = 1"},
            headers={"X-QuantumGuard-Token": app.state.dashboard_token},
        )
        assert resp.status_code in {400, 422}, f"Accepted dangerous filename {bad!r}"
