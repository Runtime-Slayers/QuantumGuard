# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Runtime-Slayers Contributors
"""Regression & unit tests for v0.2.4: N5, N6, N7, audit-tls, ClusterFuzzLite & Scorecard hygiene."""

from __future__ import annotations

import asyncio
import datetime
import json
import re
import ssl
import struct
import tomllib
from pathlib import Path
from unittest.mock import patch

import pytest
import yaml
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from quantumguard import __version__, cli
from quantumguard.cbom_scanner import _QG_VERSION
from quantumguard.crypto_core import (
    AES256GCMChannel,
    CNSA2_SUITE_HYBRID_QKD,
    CryptoEngineError,
    SimulatedLEOBB84Provider,
    close_writer_bounded,
)
from quantumguard.dashboard import app as dashboard_app
from quantumguard.guard import (
    BIN_CLIENT_HELLO_MAX_BYTES,
    HandshakeFirewall,
    precheck_client_hello_header,
)
from quantumguard.kme_mock import create_kme_app
from quantumguard.tls_auditor import (
    audit_tls_endpoint,
    generate_tls_sarif_report,
    parse_host_port_tls,
    render_tls_html_report,
)
from quantumguard.tunnel import (
    FRAME_MAGIC,
    FT_ALERT_ABORT,
    FT_CLIENT_HELLO,
    TunnelClient,
    TunnelServer,
    _decrypt_control_body,
    _read_frame,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
_SHA40_RE = re.compile(r"^[0-9a-f]{40}$")


def _make_self_signed_der(
    curve: ec.EllipticCurve,
    *,
    cn: str = "test.local",
    days_before: int = -1,
    days_after: int = 90,
) -> bytes:
    key = ec.generate_private_key(curve)
    now = datetime.datetime.now(datetime.timezone.utc)
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now + datetime.timedelta(days=days_before))
        .not_valid_after(now + datetime.timedelta(days=days_after))
        .sign(key, hashes.SHA384())
    )
    return cert.public_bytes(serialization.Encoding.DER)


def test_n5_precrypto_junk_hello_gate_and_rate_limit() -> None:
    """N5: Junk CLIENT_HELLO rejected O(1) before firewall/PQC; per-IP rate limit blocks bursts."""
    assert precheck_client_hello_header(b"")[0] is False
    assert precheck_client_hello_header(b"XXXX" + b"\x00" * 9000)[0] is False
    assert precheck_client_hello_header(b"QG2B" + b"\x00" * (BIN_CLIENT_HELLO_MAX_BYTES + 10))[0] is False

    async def _run() -> None:
        provider = SimulatedLEOBB84Provider(kms_pool_secret=b"n5-secret-" + b"z" * 22)
        srv = TunnelServer(
            host="127.0.0.1",
            port=0,
            key_provider=provider,
            max_preauth_rate_per_ip=2,
            preauth_rate_window_sec=1.0,
        )
        port = await srv.start()
        try:
            with patch.object(HandshakeFirewall, "inspect_client_hello_bin") as mock_fw:
                # 1st connection: junk CLIENT_HELLO must be dropped before firewall/ML-DSA-87.
                r1, w1 = await asyncio.open_connection("127.0.0.1", port)
                try:
                    junk = b"JUNK_HELLO_PAYLOAD"
                    w1.write(FRAME_MAGIC + struct.pack(">BI", FT_CLIENT_HELLO, len(junk)) + junk)
                    await w1.drain()
                    ftype, body = await _read_frame(r1, timeout=1.0)
                    assert ftype == FT_ALERT_ABORT
                    assert b"ERR_JUNK_HELLO" in body
                    assert b"JUNK_HELLO_PAYLOAD" not in body
                    assert mock_fw.call_count == 0
                    assert srv.rejected_junk_hellos == 1
                finally:
                    await close_writer_bounded(w1)

                # 2nd connection uses up the 2/s rate allowance.
                r2, w2 = await asyncio.open_connection("127.0.0.1", port)
                try:
                    w2.write(FRAME_MAGIC + struct.pack(">BI", FT_CLIENT_HELLO, 4) + b"1234")
                    await w2.drain()
                    ftype2, body2 = await _read_frame(r2, timeout=1.0)
                    assert ftype2 == FT_ALERT_ABORT
                    assert b"ERR_JUNK_HELLO" in body2
                finally:
                    await close_writer_bounded(w2)

                # 3rd rapid connection hits per-IP rate limit.
                r3, w3 = await asyncio.open_connection("127.0.0.1", port)
                try:
                    ftype3, body3 = await _read_frame(r3, timeout=1.0)
                    assert ftype3 == FT_ALERT_ABORT
                    assert b"ERR_RATE_LIMITED" in body3
                    assert srv.rejected_rate_limited >= 1
                finally:
                    await close_writer_bounded(w3)
        finally:
            await srv.stop()

    asyncio.run(_run())


def test_n6_graceful_rekey_overlap_window_and_deterministic_teardown() -> None:
    """N6: In-flight epoch-0 frames decrypt during grace window without replay; close() locks channel."""
    k_c2s = b"\x11" * 32
    k_s2c = b"\x22" * 32
    mac_k = b"\x33" * 32
    cli_ch = AES256GCMChannel(
        role="client",
        suite_id=CNSA2_SUITE_HYBRID_QKD,
        qkd_key_id="00000000-0000-7000-8000-000000000001",
        tx_key=k_c2s,
        rx_key=k_s2c,
        mac_key=mac_k,
        grace_window_sec=2.0,
        max_grace_rx_frames=2,
    )
    srv_ch = AES256GCMChannel(
        role="server",
        suite_id=CNSA2_SUITE_HYBRID_QKD,
        qkd_key_id="00000000-0000-7000-8000-000000000001",
        tx_key=k_s2c,
        rx_key=k_c2s,
        mac_key=mac_k,
        grace_window_sec=2.0,
        max_grace_rx_frames=2,
    )

    # Encrypt two frames on epoch 0 before server rotates to epoch 1.
    ep0_a, seq0_a, ct0_a = cli_ch.encrypt_record(b"inflight-a")
    ep0_b, seq0_b, ct0_b = cli_ch.encrypt_record(b"inflight-b")
    ep0_c, seq0_c, ct0_c = cli_ch.encrypt_record(b"inflight-over-cap")

    assert srv_ch.ratchet() == 1
    assert cli_ch.ratchet() == 1

    # In-flight epoch-0 frames succeed in strict sequence order within max_grace_rx_frames=2.
    assert srv_ch.decrypt_record(ep0_a, seq0_a, ct0_a) == b"inflight-a"
    # Replay of epoch-0 seq=0 must fail.
    with pytest.raises(CryptoEngineError):
        srv_ch.decrypt_record(ep0_a, seq0_a, ct0_a)
    assert srv_ch.decrypt_record(ep0_b, seq0_b, ct0_b) == b"inflight-b"
    # 3rd frame exceeds grace frame cap and must be rejected.
    with pytest.raises(CryptoEngineError):
        srv_ch.decrypt_record(ep0_c, seq0_c, ct0_c)

    # Active epoch-1 frame works normally.
    ep1, seq1, ct1 = cli_ch.encrypt_record(b"epoch-1-msg")
    assert ep1 == 1 and seq1 == 0
    assert srv_ch.decrypt_record(ep1, seq1, ct1) == b"epoch-1-msg"

    # Deterministic teardown blocks all subsequent operations.
    srv_ch.close()
    assert srv_ch.tx_key == b"" and srv_ch.rx_key == b"" and srv_ch.mac_key == b""
    with pytest.raises(CryptoEngineError, match="closed"):
        srv_ch.decrypt_record(ep1, seq1, ct1)
    with pytest.raises(CryptoEngineError, match="closed"):
        srv_ch.encrypt_record(b"after-close")
    with pytest.raises(CryptoEngineError, match="closed"):
        srv_ch.ratchet()


def test_n7_sealed_post_handshake_alerts_and_no_oracle_leak() -> None:
    """N7: Pre-handshake alerts redact exception text; post-handshake alerts are AEAD-sealed."""

    async def _run() -> None:
        provider = SimulatedLEOBB84Provider(kms_pool_secret=b"n7-secret-" + b"a" * 22)
        srv = TunnelServer(host="127.0.0.1", port=0, key_provider=provider)
        port = await srv.start()
        try:
            # 1. Sealed post-handshake alert directly via TunnelServer._abort(writer, ..., channel=...).
            client = TunnelClient(key_provider=provider)
            reader, writer, cli_ch, _ = await client.connect("127.0.0.1", port)
            try:
                # Mirror server channel state to verify sealed frame format & decryption.
                srv_ch = AES256GCMChannel(
                    role="server",
                    suite_id=cli_ch.suite_id,
                    qkd_key_id=cli_ch.qkd_key_id,
                    tx_key=cli_ch.rx_key,
                    rx_key=cli_ch.tx_key,
                    mac_key=cli_ch.mac_key,
                )
                r_pair, w_pair = await asyncio.open_connection("127.0.0.1", port)
                try:
                    # Direct test of _abort redaction & sealing using an in-memory writer pair.
                    frames_sent: list[tuple[int, bytes]] = []

                    class _CapWriter:
                        def writelines(self, chunks) -> None:  # type: ignore[no-untyped-def]
                            raw = b"".join(chunks)
                            ftype = raw[4]
                            length = struct.unpack(">I", raw[5:9])[0]
                            frames_sent.append((ftype, raw[9 : 9 + length]))

                        async def drain(self) -> None:
                            return None

                    cap_w = _CapWriter()
                    # Pre-handshake abort must redact SECRET_ORACLE_DETAIL.
                    await srv._abort(cap_w, "ERR_CRYPTO_POLICY", "SECRET_ORACLE_DETAIL")  # type: ignore[arg-type]
                    pre_type, pre_body = frames_sent[-1]
                    assert pre_type == FT_ALERT_ABORT
                    assert b"ERR_CRYPTO_POLICY" in pre_body
                    assert b"SECRET_ORACLE_DETAIL" not in pre_body

                    # Post-handshake abort must be AEAD-sealed and redact SECRET_ORACLE_DETAIL.
                    await srv._abort(cap_w, "ERR_INTERNAL", "SECRET_ORACLE_DETAIL", channel=srv_ch)  # type: ignore[arg-type]
                    post_type, post_body = frames_sent[-1]
                    assert post_type == FT_ALERT_ABORT
                    assert b"ERR_INTERNAL" not in post_body
                    assert b"SECRET_ORACLE_DETAIL" not in post_body
                    dec = _decrypt_control_body(FT_ALERT_ABORT, post_body, cli_ch)
                    assert dec == b"ERR_INTERNAL"
                finally:
                    await close_writer_bounded(w_pair)
                    _ = r_pair
            finally:
                await close_writer_bounded(writer)
                _ = reader
        finally:
            await srv.stop()

    asyncio.run(_run())


def test_audit_tls_legacy_p256_sarif_html_and_cli(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """audit-tls parses targets, flags legacy P-256 (Mar 15 2027), emits JSON/SARIF/HTML offline."""
    assert parse_host_port_tls("example.com") == ("example.com", 443)
    assert parse_host_port_tls("example.com:8443") == ("example.com", 8443)
    assert parse_host_port_tls("[::1]:9443") == ("::1", 9443)
    assert parse_host_port_tls("https://example.com/status") == ("example.com", 443)
    with pytest.raises(ValueError):
        parse_host_port_tls("")
    with pytest.raises(ValueError):
        parse_host_port_tls("example.com:99999")

    p256_der = _make_self_signed_der(ec.SECP256R1(), cn="<script>alert(1)</script>")
    p384_exp_der = _make_self_signed_der(ec.SECP384R1(), cn="expired.local", days_before=-10, days_after=-1)

    def _mock_p256(_h: str, _p: int, _t: float):  # type: ignore[no-untyped-def]
        return ("TLSv1.2", "ECDHE-ECDSA-AES128-GCM-SHA256", "TLSv1.2", 128, [p256_der])

    rep = audit_tls_endpoint("legacy.example:443", inspector=_mock_p256)
    assert rep.negotiated_tls_version == "TLSv1.2"
    assert rep.legacy_p256_ca_risk is True
    assert rep.cnsa2_nss_ready is False
    assert rep.nist_commercial_ready is False
    rids = {f.rule_id for f in rep.findings}
    assert {"QG-TLS-AUDIT-001", "QG-TLS-AUDIT-002", "QG-TLS-AUDIT-003", "QG-TLS-AUDIT-004"}.issubset(rids)
    assert any("March 15, 2027" in f.message for f in rep.findings)

    sarif = generate_tls_sarif_report(rep)
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) == len(rep.findings)

    html_doc = render_tls_html_report(rep)
    assert "<script>alert(1)</script>" not in html_doc
    assert "&lt;script" in html_doc and "&lt;/script" in html_doc
    assert "http://" not in html_doc and "https://" not in html_doc

    # Expired P-384 cert flagged by QG-TLS-AUDIT-005
    rep_exp = audit_tls_endpoint(
        "exp.example",
        inspector=lambda _h, _p, _t: ("TLSv1.3", "TLS_AES_256_GCM_SHA384", "TLSv1.3", 256, [p384_exp_der]),
    )
    assert any(f.rule_id == "QG-TLS-AUDIT-005" for f in rep_exp.findings)
    assert rep_exp.legacy_p256_ca_risk is False

    # CLI integration with mocked inspector (JSON + SARIF + HTML)
    sarif_out = tmp_path / "tls.sarif"
    html_out = tmp_path / "tls.html"
    with patch("quantumguard.tls_auditor._default_tls_inspector", side_effect=_mock_p256):
        rc = cli.main(
            ["audit-tls", "legacy.example:443", "--json", "--sarif-out", str(sarif_out), "--html-out", str(html_out)]
        )
    assert rc == 1
    out_json = json.loads(capsys.readouterr().out)
    assert out_json["legacy_p256_ca_risk"] is True
    assert sarif_out.is_file() and html_out.is_file()

    # Clean error handling on unreachable host
    with patch("quantumguard.tls_auditor._default_tls_inspector", side_effect=ssl.SSLError("boom")):
        rc_err = cli.main(["audit-tls", "down.example:443"])
    assert rc_err == 2


def test_v024_version_parity_scorecard_dockerfiles_and_clusterfuzzlite() -> None:
    """Confirm v0.2.4 version parity, pinned ClusterFuzzLite, hash-only Dockerfiles & sdist verification."""
    pyproject = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    assert pyproject["project"]["version"] == "0.2.4"
    assert __version__ == "0.2.4"
    assert _QG_VERSION == "0.2.4"
    assert dashboard_app.version == "0.2.4"
    assert create_kme_app().version == "0.2.4"
    assert "Runtime-Slayers/QuantumGuard@v0.2.4" in (REPO_ROOT / "README.md").read_text(encoding="utf-8")

    # Dockerfiles must pin base image digest and have no unhashed pip install commands.
    for df_rel in ("Dockerfile", "demo_server/Dockerfile", ".clusterfuzzlite/Dockerfile"):
        txt = (REPO_ROOT / df_rel).read_text(encoding="utf-8")
        from_lines = [line for line in txt.splitlines() if line.strip().startswith("FROM ")]
        assert from_lines and all("@sha256:" in line for line in from_lines), f"Unpinned FROM in {df_rel}"
        for line in txt.splitlines():
            if "pip install" in line:
                assert "--require-hashes" in line, f"Unhashed pip install in {df_rel}: {line}"

    # ClusterFuzzLite workflow and files must exist and pin all actions to 40-char SHAs.
    cfl_wf = yaml.safe_load(
        (REPO_ROOT / ".github" / "workflows" / "clusterfuzzlite.yml").read_text(encoding="utf-8")
    )
    assert cfl_wf["permissions"] == {"contents": "read"}
    for step in cfl_wf["jobs"]["fuzzing"]["steps"]:
        ref = step["uses"].split("@", 1)[1]
        assert _SHA40_RE.match(ref), f"Unpinned action in clusterfuzzlite.yml: {step['uses']}"
    for name in ("Dockerfile", "project.yaml", "build.sh", "fuzz_quantumguard.py"):
        assert (REPO_ROOT / ".clusterfuzzlite" / name).is_file()

    # publish-pypi.yml must download & verify BOTH .whl and .tar.gz against SHA256SUMS.txt.
    pub_txt = (REPO_ROOT / ".github" / "workflows" / "publish-pypi.yml").read_text(encoding="utf-8")
    assert '--pattern "*.whl"' in pub_txt
    assert '--pattern "*.tar.gz"' in pub_txt
    assert "signed-release-dists" in pub_txt
    assert 'Path("dist").glob("*.tar.gz")' in pub_txt
