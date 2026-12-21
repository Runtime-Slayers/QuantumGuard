"""Tests for the public PQC demo & red-team challenge server (`demo_server/app.py`)."""

from __future__ import annotations

from fastapi.testclient import TestClient

from demo_server.app import create_demo_app


def test_demo_server_health_and_pqc_status() -> None:
    demo = create_demo_app(rate_limit_max=10, rate_limit_window_s=60.0)
    with TestClient(demo) as client:
        h = client.get("/health")
        assert h.status_code == 200
        assert h.json()["status"] == "ok"
        assert h.headers.get("X-Content-Type-Options") == "nosniff"
        assert h.headers.get("X-Frame-Options") == "DENY"

        s = client.get("/pqc-status")
        assert s.status_code == 200
        sj = s.json()
        assert sj["cnsa2_enforced"] is True
        assert sj["rfc10024_group_id"] == "0x11ED"
        assert sj["fips_selftest"]["mlkem1024_ek_bytes"] == 1568
        assert sj["fips_selftest"]["mldsa87_sig_bytes"] == 4627
        assert sj["cbom_self_audit"]["status"] == "PASS"


def test_demo_server_blocks_downgrade_and_enforces_rate_limit() -> None:
    demo = create_demo_app(rate_limit_max=2, rate_limit_window_s=60.0)
    with TestClient(demo) as client:
        bad_hello = {
            "version": "TLS1.2",
            "suite_id": "X25519+ECDSA-P256",
            "kem_group_id": 0x001D,
            "hybrid_share_b64": "",
        }
        r1 = client.post("/challenge-verify", json={"client_hello": bad_hello})
        assert r1.status_code == 200
        j1 = r1.json()
        assert j1["allowed"] is False
        assert j1["policy"] == "NSA-PP-26-4956-strict-CNSA-2.0"

        r2 = client.post("/challenge-verify", json={"client_hello": bad_hello})
        assert r2.status_code == 200

        # 3rd request within window must trigger HTTP 429 with Retry-After header
        r3 = client.post("/challenge-verify", json={"client_hello": bad_hello})
        assert r3.status_code == 429
        assert int(r3.headers["Retry-After"]) >= 1

        # Strict schema must reject extra fields with 422
        r_extra = client.post("/challenge-verify", json={"client_hello": {}, "extra": True})
        assert r_extra.status_code == 422
