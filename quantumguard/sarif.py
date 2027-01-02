# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Runtime-Slayers Contributors
"""
QuantumGuard SARIF 2.1.0 Exporter, Policy Tier Evaluator & PR Summary Formatter.

Converts a CBOMReport into:
1. GitHub Code Scanning-compatible SARIF 2.1.0 JSON (`generate_sarif_report`, `write_sarif_json`)
2. Tier-aware violation filtering (`cnsa2-nss` vs. `nist-commercial`)
3. Idempotent sticky Pull Request Markdown summary (`render_pr_comment_markdown`)
"""

from __future__ import annotations

import json
import os
from html import escape
from pathlib import Path
from typing import Any
from urllib.parse import quote

from quantumguard.cbom_scanner import (
    CBOMReport,
    CryptoFinding,
    VALID_POLICY_TIERS as VALID_POLICY_TIERS,
    _QG_VERSION,
    is_violation_for_tier as is_violation_for_tier,
    validate_policy_tier as validate_policy_tier,
    violations_for_tier,
)

SARIF_SCHEMA_URL = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_VERSION = "2.1.0"
PR_COMMENT_MARKER = "<!-- quantumguard-cbom-report -->"

# Deterministic SARIF rule IDs mapping scanner rules into concise, auditable categories.
_SCANNER_TO_SARIF_RULE: dict[str, str] = {
    # Quantum-vulnerable classical asymmetric cryptography (RSA, DSA, ECC <= 256, standalone P-384)
    "QG-RSA-001": "QG-PQC-001",
    "QG-DSA-001": "QG-PQC-001",
    "QG-ECC-256": "QG-PQC-001",
    "QG-ECC-384": "QG-PQC-001",
    "QG-EXT-RSA": "QG-PQC-001",
    "QG-EXT-ECC256": "QG-PQC-001",
    # Non-NSS / sub-CNSA-2.0 PQC parameter tiers (ML-KEM-512/768, ML-DSA-44/65)
    "QG-CNSA-001": "QG-CNSA2-002",
    "QG-CNSA-002": "QG-CNSA2-002",
    "QG-CNSA-003": "QG-CNSA2-002",
    "QG-EXT-SUBPQC": "QG-CNSA2-002",
    # Broken hashes and legacy/weak symmetric ciphers & modes
    "QG-HASH-001": "QG-SYM-003",
    "QG-SYM-WEAK": "QG-SYM-003",
    "QG-SYM-ECB": "QG-SYM-003",
    "QG-EXT-WEAKHASH": "QG-SYM-003",
    # Sub-256-bit symmetric AEAD (AES-128/192, Fernet)
    "QG-SYM-128": "QG-SYM-004",
    "QG-SYM-192": "QG-SYM-004",
    "QG-SYM-FERNET": "QG-SYM-004",
    # Statically unverified symmetric key lengths
    "QG-SYM-UNVERIFIED": "QG-SYM-005",
    # Deprecated TLS protocol versions (<= TLS 1.2)
    "QG-TLS-12": "QG-TLS-006",
    "QG-EXT-TLS12": "QG-TLS-006",
}

_SARIF_RULE_METADATA: dict[str, dict[str, Any]] = {
    "QG-PQC-001": {
        "name": "QuantumVulnerableClassicalCrypto",
        "short": "Quantum-vulnerable classical asymmetric cryptography",
        "full": (
            "Detects RSA, DSA, X25519, Ed25519, X448, Ed448, ECC curves <= 256-bit, or "
            "standalone ECDH P-384 without ML-KEM-1024 hybrid key encapsulation. These "
            "primitives are broken by Shor's algorithm and excluded under NSA PP-26-4956 / CNSA 2.0."
        ),
        "help": (
            "Migrate key exchange to SecP384r1MLKEM1024 (RFC 10024 / FIPS 203 ML-KEM-1024) "
            "and signatures to ML-DSA-87 (FIPS 204)."
        ),
        "default_level": "error",
        "tags": ["security", "cryptography", "pqc", "cnsa-2.0"],
    },
    "QG-CNSA2-002": {
        "name": "NonNssPqcParameterTier",
        "short": "PQC parameter set below NSA CNSA 2.0 Category 5 floor",
        "full": (
            "Detects post-quantum parameter sets below the NSA CNSA 2.0 / Category 5 NSS floor "
            "(such as ML-KEM-512/768 or ML-DSA-44/65). Under strict cnsa2-nss policy, all "
            "non-Category-5 parameters are violations; under nist-commercial, Level 3 "
            "(ML-KEM-768 / ML-DSA-65) is permitted."
        ),
        "help": (
            "Upgrade ML-KEM-512/768 to ML-KEM-1024 (FIPS 203) and ML-DSA-44/65 to ML-DSA-87 "
            "(FIPS 204) for strict CNSA 2.0 compliance."
        ),
        "default_level": "warning",
        "tags": ["security", "cryptography", "pqc", "cnsa-2.0", "nist"],
    },
    "QG-SYM-003": {
        "name": "BrokenHashOrLegacyCipher",
        "short": "Broken hash function or insecure legacy symmetric cipher/mode",
        "full": (
            "Detects MD5, SHA-1, DES, 3DES, RC4/ARC4, Blowfish, CAST5, or ECB mode usage. "
            "These algorithms are cryptographically broken or leak plaintext structure."
        ),
        "help": "Migrate hashes to SHA-384/SHA-512 and symmetric encryption to AES-256-GCM.",
        "default_level": "error",
        "tags": ["security", "cryptography", "cnsa-2.0"],
    },
    "QG-SYM-004": {
        "name": "Sub256BitSymmetricAead",
        "short": "Symmetric AEAD below 256-bit CNSA 2.0 floor",
        "full": (
            "Detects AES-128-GCM, AES-192-GCM, or Fernet (AES-128-CBC + HMAC-SHA256), which "
            "fall below the 256-bit symmetric floor required by CNSA 2.0 for Grover resistance."
        ),
        "help": "Upgrade symmetric keys to 256-bit (32-byte) AES-256-GCM.",
        "default_level": "error",
        "tags": ["security", "cryptography", "cnsa-2.0"],
    },
    "QG-SYM-005": {
        "name": "UnverifiedSymmetricKeyLength",
        "short": "AES-GCM key length could not be statically verified as 256 bits",
        "full": (
            "Detects AESGCM usage whose key length cannot be statically proven to be 32 bytes "
            "(256 bits) within the enclosing scope."
        ),
        "help": (
            "Ensure AES-GCM keys are explicitly generated with 32 bytes / bit_length=256 "
            "or guarded with `if len(key) != 32: raise ValueError(...)` in the same scope."
        ),
        "default_level": "warning",
        "tags": ["security", "cryptography", "cnsa-2.0"],
    },
    "QG-TLS-006": {
        "name": "DeprecatedTlsVersion",
        "short": "Deprecated TLS protocol version (<= TLS 1.2)",
        "full": (
            "Detects TLS 1.0, TLS 1.1, or TLS 1.2 configuration. NSA PP-26-4956 Action 2 "
            "mandates TLS 1.3 or higher."
        ),
        "help": "Enforce TLS 1.3 only (ssl.TLSVersion.TLSv1_3 / ssl_protocols TLSv1.3).",
        "default_level": "error",
        "tags": ["security", "cryptography", "tls", "cnsa-2.0"],
    },
}


def map_sarif_rule_id(finding: CryptoFinding) -> str:
    """Map a scanner CryptoFinding to a deterministic SARIF 2.1.0 ruleId."""
    return _SCANNER_TO_SARIF_RULE.get(finding.rule_id, finding.rule_id)


def _sarif_level(severity: str) -> str:
    sev = severity.upper()
    if sev in {"CRITICAL", "HIGH"}:
        return "error"
    if sev in {"MEDIUM", "WARN", "WARNING"}:
        return "warning"
    return "note"


def _normalize_uri(file_path: str) -> str:
    normalized = file_path.replace("\\", "/").lstrip("/")
    while normalized.startswith("./"):
        normalized = normalized[2:]
    return normalized or file_path


def _rule_entry(sarif_rule_id: str, fallback_finding: CryptoFinding) -> dict[str, Any]:
    meta = _SARIF_RULE_METADATA.get(sarif_rule_id)
    if meta is not None:
        return {
            "id": sarif_rule_id,
            "name": meta["name"],
            "shortDescription": {"text": meta["short"]},
            "fullDescription": {"text": meta["full"]},
            "help": {"text": meta["help"]},
            "defaultConfiguration": {"level": meta["default_level"]},
            "properties": {"tags": list(meta["tags"])},
        }
    return {
        "id": sarif_rule_id,
        "name": sarif_rule_id.replace("-", "_"),
        "shortDescription": {"text": f"QuantumGuard policy finding: {fallback_finding.algorithm}"},
        "fullDescription": {"text": fallback_finding.remediation},
        "help": {"text": fallback_finding.remediation},
        "defaultConfiguration": {"level": _sarif_level(fallback_finding.severity)},
        "properties": {"tags": ["security", "cryptography", "cnsa-2.0"]},
    }


def generate_sarif_report(
    report: CBOMReport,
    *,
    policy_tier: str = "cnsa2-nss",
) -> dict[str, Any]:
    """Serialize violations from a CBOMReport into a SARIF 2.1.0 JSON document."""
    tier = validate_policy_tier(policy_tier)
    violations = violations_for_tier(report, tier)

    rules_by_id: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    target = Path(report.target_path).resolve()
    scan_root = target.parent if target.is_file() else target
    checkout = Path(os.environ.get("GITHUB_WORKSPACE") or Path.cwd()).resolve()

    for finding in violations:
        sarif_rule_id = map_sarif_rule_id(finding)
        if sarif_rule_id not in rules_by_id:
            rules_by_id[sarif_rule_id] = _rule_entry(sarif_rule_id, finding)

        artifact = scan_root / finding.file_path
        uri = quote(artifact.relative_to(checkout).as_posix()) if artifact.is_relative_to(checkout) else artifact.as_uri()
        physical_location: dict[str, Any] = {"artifactLocation": {"uri": uri}}
        if finding.line_number >= 1:
            region: dict[str, Any] = {"startLine": finding.line_number}
            if finding.evidence:
                region["snippet"] = {"text": finding.evidence}
            physical_location["region"] = region

        msg = (
            f"[{finding.severity}] {finding.algorithm} violates {tier} policy: "
            f"{finding.remediation}"
        )
        results.append(
            {
                "ruleId": sarif_rule_id,
                "level": _sarif_level(finding.severity),
                "message": {"text": msg},
                "locations": [{"physicalLocation": physical_location}],
                "properties": {
                    "quantumguardScannerRuleId": finding.rule_id,
                    "algorithm": finding.algorithm,
                    "primitive": finding.primitive,
                    "severity": finding.severity,
                    "policyTier": tier,
                    "nistPqcLevel": finding.nist_pqc_level,
                    "remediation": finding.remediation,
                },
            }
        )

    return {
        "$schema": SARIF_SCHEMA_URL,
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "QuantumGuard",
                        "informationUri": "https://github.com/Runtime-Slayers/QuantumGuard",
                        "version": _QG_VERSION,
                        "rules": [rules_by_id[rid] for rid in sorted(rules_by_id)],
                    }
                },
                "properties": {
                    "policyTier": tier,
                    "scannedFiles": report.scanned_files,
                    "totalCryptoAssets": len(report.findings),
                    "violationCount": len(violations),
                    "scanErrorCount": len(report.errors),
                    "status": "FAIL" if violations or report.errors else "PASS",
                },
                "invocations": [
                    {
                        "executionSuccessful": not report.errors,
                        "toolExecutionNotifications": [
                            {"level": "error", "message": {"text": error}} for error in report.errors
                        ],
                    }
                ],
                "results": results,
            }
        ],
    }


def write_sarif_json(
    report: CBOMReport,
    output_path: str | Path,
    *,
    policy_tier: str = "cnsa2-nss",
) -> Path:
    """Write a SARIF 2.1.0 report JSON file and return its path."""
    dest = Path(output_path)
    dest.parent.mkdir(parents=True, exist_ok=True)
    payload = generate_sarif_report(report, policy_tier=policy_tier)
    dest.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return dest


def _md_escape(text: str, max_len: int = 120) -> str:
    cleaned = text.replace("\r", " ").replace("\n", " ").replace("|", "\\|").strip()
    if len(cleaned) > max_len:
        return cleaned[: max_len - 3] + "..."
    return cleaned


def render_pr_comment_markdown(
    report: CBOMReport,
    *,
    policy_tier: str = "cnsa2-nss",
    max_findings: int = 10,
) -> str:
    """Render an idempotent sticky PR comment Markdown table with marker."""
    tier = validate_policy_tier(policy_tier)
    violations = violations_for_tier(report, tier)
    status = "FAIL" if violations or report.errors else "PASS"
    if report.errors:
        badge = "FAIL — Scan Incomplete"
    else:
        badge = "FAIL — Policy Violations Detected" if violations else "PASS — Compliant"

    lines = [
        PR_COMMENT_MARKER,
        "### QuantumGuard CBOM & PQC Compliance Report",
        "",
        "| Metric | Value |",
        "| --- | --- |",
        f"| **Status** | **{badge}** |",
        f"| **Policy Tier** | `{tier}` |",
        f"| **Files Scanned** | `{report.scanned_files}` |",
        f"| **Crypto Assets Scanned** | `{len(report.findings)}` |",
        f"| **Violations Found** | `{len(violations)}` |",
    ]

    if report.errors:
        lines.extend(["", f"#### Scan Errors ({len(report.errors)})", ""])
        for error in report.errors[:10]:
            text = error.replace("\r", " ").replace("\n", " ")
            lines.append(f"- <code>{escape(text[:500])}</code>")
        if len(report.errors) > 10:
            lines.append(f"- {len(report.errors) - 10} more error(s) in the SARIF report.")

    if violations:
        sev_rank = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "WARN": 3, "WARNING": 3, "INFO": 4}
        ordered = sorted(
            violations,
            key=lambda f: (sev_rank.get(f.severity.upper(), 9), f.file_path, f.line_number),
        )
        shown = ordered[:max_findings]
        lines.extend(
            [
                "",
                "#### Top Findings & CNSA 2.0 Replacements",
                "",
                "| Rule | Severity | Location | Detected | Remediation |",
                "| --- | --- | --- | --- | --- |",
            ]
        )
        for f in shown:
            rule_id = map_sarif_rule_id(f)
            loc = f"{_normalize_uri(f.file_path)}:{f.line_number}"
            lines.append(
                f"| `{rule_id}` | `{f.severity}` | `{_md_escape(loc, 64)}` "
                f"| `{_md_escape(f.algorithm, 40)}` | {_md_escape(f.remediation, 120)} |"
            )
        remaining = len(violations) - len(shown)
        if remaining > 0:
            lines.append("")
            lines.append(f"*...and {remaining} more finding(s) in the uploaded SARIF / CycloneDX CBOM report.*")
    elif not report.errors:
        lines.extend(
            [
                "",
                f"All `{len(report.findings)}` detected cryptographic assets satisfy the `{tier}` policy.",
            ]
        )

    lines.extend(
        [
            "",
            f"*Status: `{status}` | Generated by [QuantumGuard](https://github.com/Runtime-Slayers/QuantumGuard) v{_QG_VERSION}*",
        ]
    )
    return "\n".join(lines) + "\n"
