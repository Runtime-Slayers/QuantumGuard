"""Tests for CBOM CycloneDX scanner, FastAPI security console, and Sat-QKD benchmark."""

from __future__ import annotations

import asyncio
from pathlib import Path
import socket
import threading
import time

from fastapi.testclient import TestClient
import httpx
import uvicorn

from benchmarks.satqkd_erasure_bench import build_bb_144_12_12, run_benchmark_suite
from quantumguard.cbom_scanner import audit_path, generate_cyclonedx_cbom, write_cbom_json
from quantumguard.crypto_core import Etsi014Client
from quantumguard.dashboard import app
from quantumguard.kme_mock import create_kme_app
from quantumguard.tunnel import TunnelClient, TunnelServer


def test_cbom_scanner_detects_vulnerable_multi_language_fixtures(tmp_path: Path) -> None:
    (tmp_path / "legacy.py").write_text(
        "\n".join(
            [
                "import hashlib, ssl",
                "from cryptography.hazmat.primitives.asymmetric import rsa, ec, x25519",
                "k1 = rsa.generate_private_key(public_exponent=65537, key_size=2048)",
                "k2 = ec.generate_private_key(ec.SECP256R1())",
                "k3 = x25519.X25519PrivateKey.generate()",
                "d = hashlib.md5(b'abc').hexdigest()",
                "proto = ssl.PROTOCOL_TLSv1_2",
            ]
        ),
        encoding="utf-8",
    )
    (tmp_path / "legacy.c").write_text(
        "void f() { RSA *r = RSA_generate_key(2048, 65537, NULL, NULL); EVP_sha1(); }\n",
        encoding="utf-8",
    )
    (tmp_path / "nginx.conf").write_text(
        "server { ssl_protocols TLSv1.2 TLSv1.3; }\n",
        encoding="utf-8",
    )
    (tmp_path / "app.ts").write_text(
        "import { createHash } from 'crypto'; export const h = createHash('md5');\n",
        encoding="utf-8",
    )
    (tmp_path / "Dockerfile").write_text(
        "FROM alpine:3.20\nRUN openssl genrsa -out srv.key 2048\n",
        encoding="utf-8",
    )

    report = audit_path(tmp_path)
    assert report.scanned_files == 5
    assert report.exit_code == 1
    assert len(report.violations) >= 9

    cbom = generate_cyclonedx_cbom(report)
    assert cbom["bomFormat"] == "CycloneDX"
    assert cbom["specVersion"] == "1.6"
    assert cbom["quantumguard_policy_verdict"]["status"] == "FAIL"
    assert cbom["quantumguard_policy_verdict"]["violation_count"] == len(report.violations)

    out_json = tmp_path / "cbom.json"
    write_cbom_json(report, out_json)
    assert out_json.exists() and out_json.stat().st_size > 200


def test_cbom_self_audit_passes_on_quantumguard_package() -> None:
    pkg_dir = Path(__file__).resolve().parent.parent / "quantumguard"
    report = audit_path(pkg_dir)
    assert report.scanned_files >= 7
    assert report.violations == []
    assert report.exit_code == 0
    assert len(report.compliant_assets) >= 4
    algs = {a.algorithm for a in report.compliant_assets}
    assert "ML-KEM-1024" in algs
    assert "ML-DSA-87" in algs


def test_cbom_hybrid_ecdh_p384_without_mlkem_fails(tmp_path: Path) -> None:
    (tmp_path / "p384_only.py").write_text(
        "from cryptography.hazmat.primitives.asymmetric import ec\nk = ec.generate_private_key(ec.SECP384R1())\n",
        encoding="utf-8",
    )
    report = audit_path(tmp_path)
    assert report.exit_code == 1
    assert report.violations[0].algorithm == "ECDH-P384-STANDALONE"


def test_fastapi_dashboard_endpoints() -> None:
    with TestClient(app) as client:
        home = client.get("/")
        assert home.status_code == 200
        assert "QuantumGuard CNSA 2.0" in home.text

        fips = client.get("/api/fips-selftest")
        assert fips.status_code == 200
        fj = fips.json()
        assert fj["mlkem1024_ek_bytes"] == 1568
        assert fj["mldsa87_sig_bytes"] == 4627
        assert fj["hybrid_share_bytes"] == 1665
        assert fj["roundtrip_ok"] is True

        auth_headers = {"X-QuantumGuard-Token": app.state.dashboard_token}

        hs = client.post(
            "/api/handshake",
            json={"payload": "TestConsoleFrame", "altitude_km": 500.0, "elevation_deg": 40.0},
            headers=auth_headers,
        )
        assert hs.status_code == 200
        hsj = hs.json()
        assert hsj["echo_verified"] is True
        assert hsj["ratchet_epoch_verified"] is True
        assert hsj["telemetry"]["commit_ack_verified"] is True

        atk = client.post(
            "/api/attack-test",
            json={"n_attacks": 60, "seed": 7},
            headers=auth_headers,
        )
        assert atk.status_code == 200
        ak = atk.json()
        assert ak["total_attacks"] == 60
        assert ak["blocked_attacks"] == 60
        assert ak["bypassed_attacks"] == 0

        bad_audit = client.post(
            "/api/audit-snippet",
            json={
                "filename": "vuln.py",
                "code": "from cryptography.hazmat.primitives.asymmetric import rsa\nrsa.generate_private_key(65537, 2048)\n",
            },
            headers=auth_headers,
        )
        assert bad_audit.status_code == 200
        assert bad_audit.json()["quantumguard_policy_verdict"]["status"] == "FAIL"

        good_audit = client.post(
            "/api/audit-snippet",
            json={
                "filename": "clean.py",
                "code": "from cryptography.hazmat.primitives.asymmetric import mlkem\nmlkem.MLKEM1024PrivateKey.generate()\n",
            },
            headers=auth_headers,
        )
        assert good_audit.status_code == 200
        assert good_audit.json()["quantumguard_policy_verdict"]["status"] == "PASS"


def test_satqkd_erasure_benchmark_fast_mode() -> None:
    hx, hz, lz = build_bb_144_12_12()
    assert hx.shape == (72, 144)
    assert hz.shape == (72, 144)
    assert lz.shape == (12, 144)

    res = run_benchmark_suite(fast=True, seed=42)
    assert res["noise_model"] == "code_capacity_memory_hold_erasure"
    assert len(res["leo_decoy_bb84_link_budget"]) == 6
    assert any(pt["secret_key_rate_bps"] > 0 for pt in res["leo_decoy_bb84_link_budget"])
    qec_pts = res["qec_erasure_crossover"]
    assert len(qec_pts) > 10
    for pt in qec_pts:
        assert 0.0 <= pt["ci_low"] <= pt["block_ler"] <= pt["ci_high"] <= 1.0
        assert 0.0 <= pt["per_logical_qubit_ler"] <= pt["block_ler"] + 1e-12
        assert pt["noise_model"] in {"circuit_level_pauli_stim", "code_capacity_memory_hold_erasure"}


def test_kme_mock_live_http_handshake_and_replay_protection() -> None:
    """Verify full CNSA 2.0 + ETSI GS QKD 014 handshake over HTTP against kme-mock and HTTP 410/404."""
    kme_token = "test-kme-bearer-token-v023"
    kme = create_kme_app(auth_token=kme_token)
    kme_headers = {"Authorization": f"Bearer {kme_token}"}
    kme_client_asgi = TestClient(kme)

    # 1. Verify status, enc_keys, dec_keys, HTTP 410 replay rejection & HTTP 404 unknown rejection
    status_resp = kme_client_asgi.get("/api/v1/keys/qg-server/status", headers=kme_headers)
    assert status_resp.status_code == 200
    assert status_resp.json()["slave_SAE_ID"] == "qg-server"
    assert status_resp.headers["X-Content-Type-Options"] == "nosniff"

    enc_resp = kme_client_asgi.post(
        "/api/v1/keys/qg-server/enc_keys", json={"number": 1, "size": 256}, headers=kme_headers
    )
    assert enc_resp.status_code == 200
    kid = enc_resp.json()["keys"][0]["key_ID"]

    dec_ok = kme_client_asgi.post(
        "/api/v1/keys/qg-server/dec_keys", json={"key_IDs": [{"key_ID": kid}]}, headers=kme_headers
    )
    assert dec_ok.status_code == 200
    assert dec_ok.json()["keys"][0]["key"] == enc_resp.json()["keys"][0]["key"]

    dec_replay = kme_client_asgi.post(
        "/api/v1/keys/qg-server/dec_keys", json={"key_IDs": [{"key_ID": kid}]}, headers=kme_headers
    )
    assert dec_replay.status_code == 410

    dec_missing = kme_client_asgi.post(
        "/api/v1/keys/qg-server/dec_keys",
        json={"key_IDs": [{"key_ID": "00000000-0000-0000-0000-000000000001"}]},
        headers=kme_headers,
    )
    assert dec_missing.status_code == 404

    # 2. Spin up real HTTP uvicorn kme-mock and complete live TunnelClient <-> TunnelServer handshake
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    sock.listen(16)
    kme_port = sock.getsockname()[1]

    cfg = uvicorn.Config(kme, host="127.0.0.1", port=kme_port, log_level="error")
    server = uvicorn.Server(cfg)
    t = threading.Thread(target=server.run, kwargs={"sockets": [sock]}, daemon=True)
    t.start()
    deadline = time.perf_counter() + 5.0
    while not server.started and time.perf_counter() < deadline:
        time.sleep(0.02)
    assert server.started is True

    async def _run_live_kme_tunnel() -> None:
        base_url = f"http://127.0.0.1:{kme_port}"
        srv_provider = Etsi014Client(base_url=base_url, bearer_token=kme_token)
        cli_provider = Etsi014Client(base_url=base_url, bearer_token=kme_token)
        tsrv = TunnelServer(host="127.0.0.1", port=0, key_provider=srv_provider)
        tport = await tsrv.start()
        try:
            tcli = TunnelClient(key_provider=cli_provider)
            reader, writer, channel, tel = await tcli.connect("127.0.0.1", tport, target_sae_id="qg-server")
            assert tel.commit_ack_verified is True
            assert tel.wire_bytes_total < 20_000
            await tcli.send_encrypted(writer, channel, b"kme-mock-etsi014-verified")
            echo = await tcli.recv_encrypted(reader, channel)
            assert echo == b"kme-mock-etsi014-verified"
            writer.close()
            await writer.wait_closed()

            # Replaying the exact same QKD key_ID against live HTTP kme-mock must fail with HTTP 410
            with httpx.Client(base_url=base_url, timeout=5.0, headers=kme_headers) as hc:
                rep = hc.post(
                    "/api/v1/keys/qg-server/dec_keys",
                    json={"key_IDs": [{"key_ID": tel.qkd_key_id}]},
                )
                assert rep.status_code == 410
        finally:
            await tsrv.stop()

    try:
        asyncio.run(_run_live_kme_tunnel())
    finally:
        server.should_exit = True
        t.join(timeout=3.0)
        sock.close()
