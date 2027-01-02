# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Runtime-Slayers Contributors
"""Unit tests for SARIF 2.1.0 exporter, policy tiers, PR Markdown formatter, and GitHub Action."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest
import yaml

from quantumguard import cli
from quantumguard.cbom_scanner import CryptoFinding, CBOMReport, audit_path
from quantumguard.sarif import (
    PR_COMMENT_MARKER,
    SARIF_SCHEMA_URL,
    SARIF_VERSION,
    generate_sarif_report,
    map_sarif_rule_id,
    render_pr_comment_markdown,
    validate_policy_tier,
    violations_for_tier,
    write_sarif_json,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
_SHA40_RE = re.compile(r"^[0-9a-f]{40}$")


def test_sarif_schema_required_fields_and_rule_mapping(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Validate SARIF 2.1.0 required fields, deterministic ruleIds, levels, and locations."""
    monkeypatch.setenv("GITHUB_WORKSPACE", str(tmp_path))
    monkeypatch.chdir(tmp_path.parent)
    target_dir = tmp_path / "nested sources"
    target_dir.mkdir()
    sample = target_dir / "mixed_crypto.py"
    sample.write_text(
        "\n".join(
            [
                "import hashlib, ssl",
                "from cryptography.hazmat.primitives.asymmetric import rsa, mlkem, mldsa",
                "k = rsa.generate_private_key(public_exponent=65537, key_size=2048)",
                "kem768 = mlkem.MLKEM768PrivateKey.generate()",
                "dsa65 = mldsa.MLDSA65PrivateKey.generate()",
                "kem512 = mlkem.MLKEM512PrivateKey.generate()",
                "d = hashlib.md5(b'abc')",
                "p = ssl.PROTOCOL_TLSv1_2",
            ]
        ),
        encoding="utf-8",
    )

    report = audit_path(sample)
    sarif = generate_sarif_report(report, policy_tier="cnsa2-nss")

    assert sarif["$schema"] == SARIF_SCHEMA_URL
    assert sarif["version"] == SARIF_VERSION == "2.1.0"
    assert isinstance(sarif["runs"], list) and len(sarif["runs"]) == 1

    run = sarif["runs"][0]
    driver = run["tool"]["driver"]
    assert driver["name"] == "QuantumGuard"
    assert driver["informationUri"].startswith("https://")
    assert isinstance(driver["version"], str) and driver["version"]
    assert isinstance(driver["rules"], list) and len(driver["rules"]) >= 4

    results = run["results"]
    assert len(results) == len(report.violations)
    rule_ids = {r["ruleId"] for r in results}
    assert "QG-PQC-001" in rule_ids  # RSA-2048
    assert "QG-CNSA2-002" in rule_ids  # ML-KEM-768, ML-DSA-65, ML-KEM-512
    assert "QG-SYM-003" in rule_ids  # MD5
    assert "QG-TLS-006" in rule_ids  # TLS 1.2

    driver_rule_ids = {r["id"] for r in driver["rules"]}
    assert rule_ids.issubset(driver_rule_ids)

    for res in results:
        assert res["level"] in {"error", "warning", "note"}
        assert res["message"]["text"]
        assert res["properties"]["remediation"]
        loc = res["locations"][0]["physicalLocation"]
        assert loc["artifactLocation"]["uri"] == "nested%20sources/mixed_crypto.py"
        assert loc["region"]["startLine"] >= 1

    out_path = write_sarif_json(audit_path(target_dir), tmp_path / "nested" / "results.sarif", policy_tier="cnsa2-nss")
    assert out_path.is_file()
    loaded = json.loads(out_path.read_text(encoding="utf-8"))
    assert loaded["version"] == "2.1.0"
    assert loaded["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"] == {
        "uri": "nested%20sources/mixed_crypto.py"
    }

    # Under nist-commercial, ML-KEM-768 and ML-DSA-65 (Level 3) are allowed; RSA, MD5, TLS 1.2, ML-KEM-512 remain violations.
    comm_sarif = generate_sarif_report(report, policy_tier="nist-commercial")
    comm_algs = {r["properties"]["algorithm"] for r in comm_sarif["runs"][0]["results"]}
    assert "ML-KEM-768" not in comm_algs
    assert "ML-DSA-44/65" not in comm_algs
    assert "RSA-2048" in comm_algs
    assert "MD5" in comm_algs
    assert "ML-KEM-512" in comm_algs

    with pytest.raises(ValueError, match="Invalid policy tier"):
        validate_policy_tier("legacy-unknown")


def test_map_sarif_rule_id_covers_all_categories() -> None:
    def _mk(rule_id: str, alg: str, sev: str = "HIGH", level: int = 0) -> CryptoFinding:
        return CryptoFinding("a.py", 1, alg, "prim", sev, False, False, False, level, "ev", "rem", rule_id)

    assert map_sarif_rule_id(_mk("QG-RSA-001", "RSA-2048")) == "QG-PQC-001"
    assert map_sarif_rule_id(_mk("QG-ECC-256", "X25519")) == "QG-PQC-001"
    assert map_sarif_rule_id(_mk("QG-ECC-384", "ECDH-P384-STANDALONE")) == "QG-PQC-001"
    assert map_sarif_rule_id(_mk("QG-CNSA-002", "ML-KEM-768", "MEDIUM", 3)) == "QG-CNSA2-002"
    assert map_sarif_rule_id(_mk("QG-CNSA-003", "ML-DSA-44/65", "MEDIUM", 3)) == "QG-CNSA2-002"
    assert map_sarif_rule_id(_mk("QG-SYM-FERNET", "Fernet")) == "QG-SYM-004"
    assert map_sarif_rule_id(_mk("QG-SYM-UNVERIFIED", "AES-GCM", "WARN")) == "QG-SYM-005"
    assert map_sarif_rule_id(_mk("QG-TLS-12", "TLSv1_2")) == "QG-TLS-006"
    assert map_sarif_rule_id(_mk("QG-CUSTOM-999", "Custom")) == "QG-CUSTOM-999"


def test_pr_comment_markdown_formatter_pass_fail_and_truncation() -> None:
    """PR comment Markdown includes sticky marker, table metrics, escaping, and truncation."""
    clean_report = CBOMReport(
        target_path="quantumguard",
        scanned_files=10,
        findings=[
            CryptoFinding("crypto_core.py", 12, "ML-KEM-1024", "kem", "INFO", True, True, True, 5, "ok", "ok", "QG-PQC-001")
        ],
    )
    pass_md = render_pr_comment_markdown(clean_report, policy_tier="cnsa2-nss")
    assert pass_md.startswith(PR_COMMENT_MARKER)
    assert "PASS — Compliant" in pass_md
    assert "`cnsa2-nss`" in pass_md
    assert "| **Crypto Assets Scanned** | `1` |" in pass_md
    assert "| **Violations Found** | `0` |" in pass_md

    many_findings = [
        CryptoFinding(
            f"src\\mod_{i}.py",
            i + 1,
            "RSA-2048 | legacy",
            "signature",
            "CRITICAL",
            False,
            False,
            False,
            0,
            "rsa.generate_private_key()",
            "Replace with ML-DSA-87 | ML-KEM-1024",
            "QG-RSA-001",
        )
        for i in range(12)
    ]
    fail_report = CBOMReport(target_path="src", scanned_files=12, findings=many_findings)
    fail_md = render_pr_comment_markdown(fail_report, policy_tier="cnsa2-nss", max_findings=5)
    assert fail_md.startswith(PR_COMMENT_MARKER)
    assert "FAIL — Policy Violations Detected" in fail_md
    assert "| **Violations Found** | `12` |" in fail_md
    assert "src/mod_0.py:1" in fail_md
    assert "RSA-2048 \\| legacy" in fail_md
    assert "and 7 more finding(s)" in fail_md
    assert len(violations_for_tier(fail_report, "cnsa2-nss")) == 12


def test_cli_audit_sarif_and_policy_tier_flags(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """Verify CLI --sarif-out, --summary-out, --format sarif/json, and --policy-tier."""
    target = tmp_path / "kem768.py"
    target.write_text(
        "from cryptography.hazmat.primitives.asymmetric import mlkem\nmlkem.MLKEM768PrivateKey.generate()\n",
        encoding="utf-8",
    )
    cbom_out = tmp_path / "cbom.json"
    sarif_out = tmp_path / "results.sarif"
    summary_out = tmp_path / "summary.md"

    # Strict cnsa2-nss fails on ML-KEM-768 and emits valid JSON + SARIF + Markdown
    rc_strict = cli.main(
        [
            "audit",
            str(target),
            "--output",
            str(cbom_out),
            "--sarif-out",
            str(sarif_out),
            "--summary-out",
            str(summary_out),
            "--format",
            "sarif",
            "--policy-tier",
            "cnsa2-nss",
        ]
    )
    assert rc_strict == 1
    stdout_sarif = json.loads(capsys.readouterr().out)
    assert stdout_sarif["version"] == "2.1.0"
    assert stdout_sarif["runs"][0]["results"][0]["ruleId"] == "QG-CNSA2-002"
    assert cbom_out.is_file() and sarif_out.is_file() and summary_out.is_file()
    assert PR_COMMENT_MARKER in summary_out.read_text(encoding="utf-8")

    # nist-commercial allows ML-KEM-768 (Level 3)
    rc_comm = cli.main(
        ["audit", str(target), "--format", "json", "--policy-tier", "nist-commercial", "--output", str(cbom_out)]
    )
    assert rc_comm == 0
    stdout_cbom = json.loads(capsys.readouterr().out)
    assert stdout_cbom["bomFormat"] == "CycloneDX"
    verdict = stdout_cbom["quantumguard_policy_verdict"]
    assert verdict["policy_tier"] == "nist-commercial"
    assert (verdict["status"], verdict["exit_code"], verdict["violation_count"]) == ("PASS", 0, 0)
    assert verdict["frameworks"]["NSA_CNSA_2_0_Jan2027_PP26_4956"] == "FAIL"
    assert json.loads(cbom_out.read_text())["quantumguard_policy_verdict"] == verdict


def test_commercial_policy_distinguishes_non_python_parameter_sets(tmp_path: Path) -> None:
    target = tmp_path / "crypto.conf"
    target.write_text("groups = ML-KEM-768, ML-KEM-512, ML-DSA-65, ML-DSA-44, kyber768\n", encoding="utf-8")
    report = audit_path(target)
    assert {(f.algorithm, f.nist_pqc_level) for f in report.violations} == {
        ("ML-KEM-768", 3), ("ML-KEM-512", 1), ("ML-DSA-65", 3), ("ML-DSA-44", 1), ("Kyber768", 3),
    }
    assert {f.algorithm for f in violations_for_tier(report, "nist-commercial")} == {
        "ML-KEM-512", "ML-DSA-44", "Kyber768",
    }


def test_audit_scan_errors_fail_and_are_reported(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    target = tmp_path / "broken.py"
    target.write_text("def incomplete(\n", encoding="utf-8")
    summary = tmp_path / "summary.md"
    cbom = tmp_path / "cbom.json"
    assert cli.main([
        "audit", str(target), "--format", "sarif", "--summary-out", str(summary), "--output", str(cbom),
    ]) == 1
    run = json.loads(capsys.readouterr().out)["runs"][0]
    assert run["results"] == []
    assert run["properties"]["violationCount"] == 0
    assert run["properties"]["scanErrorCount"] == 1
    assert run["properties"]["status"] == "FAIL"
    invocation = run["invocations"][0]
    assert invocation["executionSuccessful"] is False
    assert "ParseError in broken.py" in invocation["toolExecutionNotifications"][0]["message"]["text"]
    markdown = summary.read_text(encoding="utf-8")
    assert "FAIL — Scan Incomplete" in markdown
    assert "ParseError in broken.py" in markdown
    assert "PASS" not in markdown
    assert json.loads(cbom.read_text())["quantumguard_policy_verdict"]["exit_code"] == 1


def test_action_yml_and_dogfood_workflow_security() -> None:
    """Validate action.yml and dogfood workflow schema, SHA pinning, and env-var safety."""
    action = yaml.safe_load((REPO_ROOT / "action.yml").read_text(encoding="utf-8"))
    assert action["branding"] == {"icon": "shield", "color": "blue"}

    expected_inputs = {
        "target-path": ".",
        "policy-tier": "cnsa2-nss",
        "python-version": "3.12",
        "fail-on-violations": "true",
        "upload-sarif": "true",
        "post-pr-comment": "true",
        "github-token": "${{ github.token }}",
    }
    for key, default_val in expected_inputs.items():
        assert key in action["inputs"], f"Missing input {key}"
        assert str(action["inputs"][key]["default"]) == str(default_val)

    for out_key in ("assets-count", "violations-count", "cbom-path", "sarif-path", "status"):
        assert out_key in action["outputs"], f"Missing output {out_key}"

    assert action["runs"]["using"] == "composite"
    for step in action["runs"]["steps"]:
        if "uses" in step:
            ref = step["uses"].split("@", 1)[1]
            assert _SHA40_RE.match(ref), f"External action not pinned to 40-char SHA: {step['uses']}"
        if "run" in step:
            assert "${{ inputs." not in step["run"], f"Raw input interpolation in run block: {step['name']}"

    dogfood = yaml.safe_load(
        (REPO_ROOT / ".github" / "workflows" / "quantumguard-dogfood.yml").read_text(encoding="utf-8")
    )
    assert dogfood["permissions"] == {"contents": "read"}
    assert dogfood["jobs"]["quantumguard-dogfood"]["permissions"] == {
        "contents": "read",
        "security-events": "write",
        "pull-requests": "write",
    }
    steps = dogfood["jobs"]["quantumguard-dogfood"]["steps"]
    assert any(s.get("uses") == "./" for s in steps)
    for step in steps:
        uses = step.get("uses", "")
        if uses and uses != "./":
            ref = uses.split("@", 1)[1]
            assert _SHA40_RE.match(ref), f"Dogfood action not pinned to 40-char SHA: {uses}"
