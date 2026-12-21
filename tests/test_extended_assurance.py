"""Pytest Regression Wrappers for the QuantumGuard Extended Assurance Suite (v0.2.1).

Covers:
- Suite A: High-sample dudect / TEC 91011:2026 side-channel timing sanity checks
- Suite B: Active MITM, downgrade (RSA/X25519/ML-KEM-512), boundary length, replay,
           splicing & 60-connection concurrent slowloris/asymmetric-abort resilience
- Suite C: Dec-2026 CIRG/CNSA-2.0 CBOM policy audit, hybrid attestation & SLH-DSA probe
- Suite D: Sub-ms steady-state fire-control echo transport & SatQKD QBER >= 11% gate
- Suite E: Bundled Wycheproof/ACVP SHA-256 manifest & Tamarin Prover CI model check
"""

from __future__ import annotations

import asyncio
import secrets

import pytest

from benchmarks.extended_assurance_bench import (
    _get_env_info,
    _run_suite_b_async,
    _run_suite_d_async,
    run_suite_a_sidechannel,
    run_suite_c_cbom_and_agility,
    run_suite_e_formal_and_kat,
)
from quantumguard.crypto_core import (
    CryptoEngineError,
    HybridEphemeralInitiator,
    P384_POINT_BYTES,
    SimulatedLEOBB84Provider,
    compute_leo_decoy_bb84_telemetry,
    responder_encapsulate_hybrid,
)


def test_suite_a_sidechannel_structure_and_constant_time_primitives() -> None:
    """Verify dudect extended suite produces valid Welch t/p-value stats on all 6 paths."""
    res = run_suite_a_sidechannel(samples_per_class=2000, warmup=200)
    assert res["total_paths"] == 6
    by_op = {r["operation"]: r for r in res["results"]}
    assert {
        "mlkem1024_decaps_valid_vs_1bit_flip",
        "secp384r1_mlkem1024_hybrid_complete",
        "mldsa87_sign_fixed_4kb",
        "mldsa87_sign_varlen_64b_16kb",
        "aes256gcm_verify_valid_vs_tag_byte0",
        "aes256gcm_verify_tag_byte0_vs_last",
    } == set(by_op.keys())
    for row in res["results"]:
        assert row["n_per_class"] == 2000
        assert 0.0 <= row["p_value"] <= 1.0
        assert row["mean_us_c0"] > 0.0 and row["mean_us_c1"] > 0.0
        assert row["verdict"] in {"PASS", "FAIL"}
    # Tag byte-0 vs last-byte comparison (both InvalidTag) must stay within |t| < 4.5
    assert by_op["aes256gcm_verify_tag_byte0_vs_last"]["welch_t_abs"] < 4.5


def test_suite_b_adversarial_network_and_asymmetric_abort_flood() -> None:
    """Verify 100% rejection across all 9 active MITM/downgrade/replay/flood vectors."""
    res = asyncio.run(_run_suite_b_async())
    assert res["all_passed"] is True
    assert len(res["matrix"]) == 9
    for row in res["matrix"]:
        assert row["bypassed"] == 0, f"Bypass detected in {row['attack_class']}: {row}"
        assert row["rejection_rate_pct"] == 100.0
        assert row["verdict"] == "PASS"


def test_suite_c_cirg_cbom_and_crypto_agility() -> None:
    """Verify Dec-2026 CIRG/CNSA-2.0 CBOM scanning, hybrid attestation, and SLH-DSA probe."""
    env = _get_env_info()
    res = run_suite_c_cbom_and_agility(env)
    assert res["cyclonedx_spec_version"] == "1.6"
    assert res["hybrid_fixture_status"] == "PASS"
    assert res["self_audit_status"] == "PASS"
    assert res["self_audit_violations"] == 0
    assert res["mlkem512_flagged"] is True, "CBOM scanner must flag sub-CNSA ML-KEM-512"
    assert res["hotswap_trials"] == 50
    assert "slhdsa_fips205_status" in res


def test_suite_d_transport_benchmark_and_satqkd_qber_gate() -> None:
    """Verify steady-state tunnel latency, SatQKD QBER sweep, and KME fail-closed detection."""
    res = asyncio.run(_run_suite_d_async(trials=100, warmup=20))
    assert res["handshake"]["mean_ms"] > 0.0
    assert res["handshake"]["wire_bytes_mean"] < 20_000
    for label in ("256B", "1KB", "4KB"):
        row = res["steady_state_echo"][label]
        assert row["packets_per_sec"] > 0.0
        assert row["echo_throughput_mb_s"] > 0.0
    sweep = res["satqkd_qber_sweep_1_to_11pct"]
    assert len(sweep) == 11
    assert sweep[-1]["qber_pct"] == 11
    assert sweep[-1]["qkd_safe"] is False
    assert res["kme_outage_fail_clean"] is True
    loss_low, qber_low, skr_low = compute_leo_decoy_bb84_telemetry(altitude_km=500.0, elevation_deg=5.0)
    assert loss_low > 0.0 and qber_low > 0.05
    # Verify provider rejects QBER >= 11% fail-closed if forced
    prov = SimulatedLEOBB84Provider(kms_pool_secret=secrets.token_bytes(32), elevation_deg=35.0)
    prov._qber = 0.115
    with pytest.raises(CryptoEngineError, match="QKD channel unsafe"):
        prov.get_key("srv", 256)


def test_suite_e_formal_and_kat_manifest() -> None:
    """Verify bundled Wycheproof/ACVP SHA-256 manifest and Tamarin lemma presence."""
    env = _get_env_info()
    res = run_suite_e_formal_and_kat(env)
    assert res["all_passed"] is True
    assert res["manifest_files_checked"] == 7
    assert res["manifest_mismatches"] == []
    assert len(res["spthy_lemmas_present"]) == 4


def test_corrupted_mlkem1024_ek_raises_crypto_engine_error() -> None:
    """Corrupted 1,568 B ML-KEM-1024 EK (coeff >= q=3329) wraps ValueError cleanly."""
    eph = HybridEphemeralInitiator.generate()
    bad_share = bytearray(eph.client_share)
    # Overwrite ML-KEM-1024 EK bytes with 0xFF so encoded 12-bit coefficients exceed q=3329
    bad_share[P384_POINT_BYTES:] = b"\xff" * (len(bad_share) - P384_POINT_BYTES)
    with pytest.raises(CryptoEngineError, match="Invalid ML-KEM-1024 encapsulation key"):
        responder_encapsulate_hybrid(bytes(bad_share))
