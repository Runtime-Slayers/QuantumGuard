# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Runtime-Slayers Contributors
"""
QuantumGuard Live TLS & Legacy P-256 Certificate Auditor (`quantumguard audit-tls`).

Performs read-only TLS inspection (strict timeout, SNI, clean error handling) and
evaluates negotiated protocol, cipher strength, certificate chain expiry, and
quantum-vulnerable / legacy P-256 CA risk ahead of the March 15, 2027 browser cutoff.
Supports console table, JSON, SARIF 2.1.0, and standalone zero-CDN HTML reports.
"""

from __future__ import annotations

import html
import json
import socket
import ssl
from collections.abc import Callable
from dataclasses import asdict, dataclass, field
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa

from quantumguard.cbom_scanner import _QG_VERSION
from quantumguard.sarif import SARIF_SCHEMA_URL, SARIF_VERSION

LEGACY_P256_CUTOFF_DATE = date(2027, 3, 15)


@dataclass(frozen=True)
class CertAuditInfo:
    """Extracted metadata and key properties for a single X.509 certificate."""

    position: str  # "leaf" or "chain[i]"
    subject: str
    issuer: str
    not_before: str
    not_after: str
    days_until_expiry: int
    expired: bool
    public_key_algorithm: str
    curve_or_key_size: str
    key_bits: int
    quantum_vulnerable: bool
    legacy_p256_risk: bool


@dataclass(frozen=True)
class TLSAuditFinding:
    """Single TLS / certificate compliance finding."""

    rule_id: str
    severity: str  # CRITICAL, HIGH, MEDIUM, INFO
    message: str
    remediation: str
    violates_cnsa2_nss: bool
    violates_nist_commercial: bool


@dataclass(frozen=True)
class TLSAuditReport:
    """Complete read-only TLS audit result."""

    host: str
    port: int
    negotiated_tls_version: str
    cipher_name: str
    cipher_protocol: str
    cipher_bits: int
    certificates: list[CertAuditInfo] = field(default_factory=list)
    findings: list[TLSAuditFinding] = field(default_factory=list)
    cnsa2_nss_ready: bool = False
    nist_commercial_ready: bool = False
    legacy_p256_ca_risk: bool = False
    error: str | None = None
    audited_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def parse_host_port_tls(target: str, default_port: int = 443) -> tuple[str, int]:
    """Parse `host`, `host:port`, or `[ipv6]:port` strictly."""
    raw = target.strip()
    if not raw:
        raise ValueError("Target host cannot be empty")
    if "://" in raw:
        raw = raw.split("://", 1)[1]
    raw = raw.split("/", 1)[0]
    if raw.startswith("["):
        if "]" not in raw:
            raise ValueError(f"Invalid IPv6 host syntax: {target!r}")
        host, rest = raw[1:].split("]", 1)
        if not host:
            raise ValueError(f"Empty IPv6 host: {target!r}")
        if not rest:
            return host, default_port
        if not rest.startswith(":"):
            raise ValueError(f"Invalid port separator in {target!r}")
        port = int(rest[1:])
    elif raw.count(":") == 1:
        host, port_s = raw.rsplit(":", 1)
        if not host:
            raise ValueError(f"Empty host in {target!r}")
        port = int(port_s)
    else:
        host, port = raw, default_port
    if not (1 <= port <= 65535):
        raise ValueError(f"Port {port} out of valid range 1..65535")
    return host, port


def inspect_cert_der(der_bytes: bytes, position: str, *, now: datetime | None = None) -> CertAuditInfo:
    """Parse a DER-encoded X.509 certificate into CertAuditInfo."""
    ref_now = now or datetime.now(timezone.utc)
    cert = x509.load_der_x509_certificate(der_bytes)
    pub = cert.public_key()

    if isinstance(pub, rsa.RSAPublicKey):
        alg = "RSA"
        key_bits = int(pub.key_size)
        detail = f"RSA-{key_bits}"
        quantum_vuln = True
        p256_risk = key_bits < 3072
    elif isinstance(pub, ec.EllipticCurvePublicKey):
        alg = "ECDSA"
        curve_name = pub.curve.name
        key_bits = int(pub.key_size)
        detail = curve_name
        quantum_vuln = True
        p256_risk = curve_name.lower() in {"secp256r1", "prime256v1", "secp256k1", "secp224r1", "secp192r1"}
    elif isinstance(pub, ed25519.Ed25519PublicKey):
        alg = "Ed25519"
        key_bits = 256
        detail = "Ed25519"
        quantum_vuln = True
        p256_risk = True
    elif isinstance(pub, ed448.Ed448PublicKey):
        alg = "Ed448"
        key_bits = 448
        detail = "Ed448"
        quantum_vuln = True
        p256_risk = False
    elif isinstance(pub, dsa.DSAPublicKey):
        alg = "DSA"
        key_bits = int(pub.key_size)
        detail = f"DSA-{key_bits}"
        quantum_vuln = True
        p256_risk = True
    else:
        alg = type(pub).__name__
        key_bits = 0
        detail = alg
        quantum_vuln = False
        p256_risk = False

    not_before = cert.not_valid_before_utc
    not_after = cert.not_valid_after_utc
    days_left = (not_after - ref_now).days
    expired = not_after <= ref_now or not_before > ref_now

    return CertAuditInfo(
        position=position,
        subject=cert.subject.rfc4514_string(),
        issuer=cert.issuer.rfc4514_string(),
        not_before=not_before.isoformat(),
        not_after=not_after.isoformat(),
        days_until_expiry=days_left,
        expired=expired,
        public_key_algorithm=alg,
        curve_or_key_size=detail,
        key_bits=key_bits,
        quantum_vulnerable=quantum_vuln,
        legacy_p256_risk=p256_risk,
    )


def _default_tls_inspector(
    host: str,
    port: int,
    timeout: float,
) -> tuple[str, str, str, int, list[bytes]]:
    """Open a read-only verified TLS connection and return protocol, cipher, and DER certs."""
    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    with socket.create_connection((host, port), timeout=timeout) as sock:
        sock.settimeout(timeout)
        with ctx.wrap_socket(sock, server_hostname=host) as ssock:
            tls_version = ssock.version() or "UNKNOWN"
            cipher = ssock.cipher() or ("UNKNOWN", "UNKNOWN", 0)
            cipher_name, cipher_proto, cipher_bits = str(cipher[0]), str(cipher[1]), int(cipher[2] or 0)
            der_chain: list[bytes] = []
            if hasattr(ssock, "get_verified_chain"):
                raw_chain = ssock.get_verified_chain() or []
                for item in raw_chain:
                    if isinstance(item, (bytes, bytearray)):
                        der_chain.append(bytes(item))
            if not der_chain:
                leaf = ssock.getpeercert(binary_form=True)
                if leaf:
                    der_chain.append(bytes(leaf))
            return tls_version, cipher_name, cipher_proto, cipher_bits, der_chain


TLSInspector = Callable[[str, int, float], tuple[str, str, str, int, list[bytes]]]


def audit_tls_endpoint(
    target: str,
    *,
    timeout: float = 10.0,
    inspector: TLSInspector | None = None,
    now: datetime | None = None,
) -> TLSAuditReport:
    """Audit a live TLS endpoint (or mocked inspector) for CNSA 2.0 & legacy P-256 risk."""
    host, port = parse_host_port_tls(target)
    ref_now = now or datetime.now(timezone.utc)
    inspect_fn = inspector or _default_tls_inspector

    try:
        tls_version, cipher_name, cipher_proto, cipher_bits, der_chain = inspect_fn(host, port, timeout)
    except (OSError, ssl.SSLError, TimeoutError, ValueError) as exc:
        err_msg = f"TLS connection failed for {host}:{port}: {type(exc).__name__}: {exc}"
        finding = TLSAuditFinding(
            rule_id="QG-TLS-AUDIT-ERR",
            severity="HIGH",
            message=err_msg,
            remediation="Verify DNS, port reachability, SNI hostname, and certificate trust chain.",
            violates_cnsa2_nss=True,
            violates_nist_commercial=True,
        )
        return TLSAuditReport(
            host=host,
            port=port,
            negotiated_tls_version="UNREACHABLE",
            cipher_name="NONE",
            cipher_protocol="NONE",
            cipher_bits=0,
            certificates=[],
            findings=[finding],
            cnsa2_nss_ready=False,
            nist_commercial_ready=False,
            legacy_p256_ca_risk=False,
            error=err_msg,
            audited_at=ref_now.isoformat(),
        )

    certs: list[CertAuditInfo] = []
    for idx, der in enumerate(der_chain):
        pos = "leaf" if idx == 0 else f"chain[{idx}]"
        certs.append(inspect_cert_der(der, pos, now=ref_now))

    findings: list[TLSAuditFinding] = []
    if tls_version != "TLSv1.3":
        findings.append(
            TLSAuditFinding(
                rule_id="QG-TLS-AUDIT-001",
                severity="CRITICAL",
                message=f"Negotiated deprecated protocol {tls_version} (TLS 1.3 required).",
                remediation="Disable TLS <= 1.2 and enforce TLS 1.3 only per NSA PP-26-4956 Action 2.",
                violates_cnsa2_nss=True,
                violates_nist_commercial=True,
            )
        )

    if cipher_bits < 128:
        findings.append(
            TLSAuditFinding(
                rule_id="QG-TLS-AUDIT-002",
                severity="CRITICAL",
                message=f"Weak negotiated cipher suite {cipher_name} ({cipher_bits}-bit).",
                remediation="Configure TLS 1.3 with TLS_AES_256_GCM_SHA384.",
                violates_cnsa2_nss=True,
                violates_nist_commercial=True,
            )
        )
    elif cipher_bits < 256:
        findings.append(
            TLSAuditFinding(
                rule_id="QG-TLS-AUDIT-002",
                severity="MEDIUM",
                message=f"Cipher suite {cipher_name} uses {cipher_bits}-bit symmetric strength (< 256-bit CNSA 2.0 floor).",
                remediation="Prefer TLS_AES_256_GCM_SHA384 for strict CNSA 2.0 compliance.",
                violates_cnsa2_nss=True,
                violates_nist_commercial=False,
            )
        )

    has_legacy_p256 = False
    days_to_cutoff = (LEGACY_P256_CUTOFF_DATE - ref_now.date()).days
    for cert in certs:
        if cert.expired:
            findings.append(
                TLSAuditFinding(
                    rule_id="QG-TLS-AUDIT-005",
                    severity="CRITICAL",
                    message=f"{cert.position} certificate ({cert.subject}) is expired or not yet valid ({cert.not_after}).",
                    remediation="Rotate and reissue the certificate immediately.",
                    violates_cnsa2_nss=True,
                    violates_nist_commercial=True,
                )
            )
        elif cert.days_until_expiry <= 30:
            findings.append(
                TLSAuditFinding(
                    rule_id="QG-TLS-AUDIT-005",
                    severity="MEDIUM",
                    message=f"{cert.position} certificate expires in {cert.days_until_expiry} day(s) ({cert.not_after}).",
                    remediation="Plan automated renewal prior to expiration.",
                    violates_cnsa2_nss=False,
                    violates_nist_commercial=False,
                )
            )

        if cert.quantum_vulnerable:
            is_weak_classical = cert.legacy_p256_risk or (cert.public_key_algorithm == "RSA" and cert.key_bits < 3072)
            findings.append(
                TLSAuditFinding(
                    rule_id="QG-TLS-AUDIT-003",
                    severity="HIGH" if is_weak_classical else "MEDIUM",
                    message=(
                        f"{cert.position} certificate uses quantum-vulnerable classical key "
                        f"{cert.curve_or_key_size} ({cert.subject})."
                    ),
                    remediation="Plan migration to ML-DSA-87 (FIPS 204) certificates and hybrid ML-KEM-1024 TLS 1.3.",
                    violates_cnsa2_nss=True,
                    violates_nist_commercial=is_weak_classical,
                )
            )

        if cert.legacy_p256_risk:
            has_legacy_p256 = True
            findings.append(
                TLSAuditFinding(
                    rule_id="QG-TLS-AUDIT-004",
                    severity="HIGH",
                    message=(
                        f"Legacy P-256/RSA<3072 CA risk on {cert.position} ({cert.curve_or_key_size}) "
                        f"ahead of the March 15, 2027 browser cutoff ({days_to_cutoff} day(s) delta)."
                    ),
                    remediation=(
                        "Re-issue leaf/intermediate certificates on P-384+ (interim) and prepare PQC "
                        "ML-DSA-87 roots ahead of the March 15, 2027 cutoff."
                    ),
                    violates_cnsa2_nss=True,
                    violates_nist_commercial=True,
                )
            )

    cnsa2_ready = not any(f.violates_cnsa2_nss for f in findings)
    commercial_ready = not any(f.violates_nist_commercial for f in findings)

    return TLSAuditReport(
        host=host,
        port=port,
        negotiated_tls_version=tls_version,
        cipher_name=cipher_name,
        cipher_protocol=cipher_proto,
        cipher_bits=cipher_bits,
        certificates=certs,
        findings=findings,
        cnsa2_nss_ready=cnsa2_ready,
        nist_commercial_ready=commercial_ready,
        legacy_p256_ca_risk=has_legacy_p256,
        error=None,
        audited_at=ref_now.isoformat(),
    )


def generate_tls_sarif_report(report: TLSAuditReport) -> dict[str, Any]:
    """Convert a TLSAuditReport into SARIF 2.1.0 JSON."""
    rules: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []
    endpoint_uri = f"tls://{report.host}:{report.port}"

    for f in report.findings:
        level = "error" if f.severity in {"CRITICAL", "HIGH"} else ("warning" if f.severity == "MEDIUM" else "note")
        if f.rule_id not in rules:
            rules[f.rule_id] = {
                "id": f.rule_id,
                "name": f.rule_id.replace("-", "_"),
                "shortDescription": {"text": f.message[:120]},
                "help": {"text": f.remediation},
                "defaultConfiguration": {"level": level},
                "properties": {"tags": ["security", "tls", "pqc", "cnsa-2.0"]},
            }
        results.append(
            {
                "ruleId": f.rule_id,
                "level": level,
                "message": {"text": f"[{f.severity}] {f.message} {f.remediation}"},
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": endpoint_uri}}}],
                "properties": {
                    "host": report.host,
                    "port": report.port,
                    "severity": f.severity,
                    "violatesCnsa2Nss": f.violates_cnsa2_nss,
                    "violatesNistCommercial": f.violates_nist_commercial,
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
                        "name": "QuantumGuard TLS Auditor",
                        "informationUri": "https://github.com/Runtime-Slayers/QuantumGuard",
                        "version": _QG_VERSION,
                        "rules": [rules[rid] for rid in sorted(rules)],
                    }
                },
                "properties": {
                    "host": report.host,
                    "port": report.port,
                    "cnsa2NssReady": report.cnsa2_nss_ready,
                    "nistCommercialReady": report.nist_commercial_ready,
                    "legacyP256CaRisk": report.legacy_p256_ca_risk,
                },
                "results": results,
            }
        ],
    }


def render_tls_html_report(report: TLSAuditReport) -> str:
    """Render a standalone zero-CDN single-file HTML compliance report (XSS-escaped)."""
    esc = html.escape
    cert_rows = []
    for c in report.certificates:
        cert_rows.append(
            "<tr>"
            f"<td>{esc(c.position)}</td>"
            f"<td>{esc(c.subject)}</td>"
            f"<td>{esc(c.public_key_algorithm)} ({esc(c.curve_or_key_size)})</td>"
            f"<td>{esc(c.not_after)} ({c.days_until_expiry}d)</td>"
            f"<td>{'YES' if c.quantum_vulnerable else 'NO'}</td>"
            f"<td>{'YES' if c.legacy_p256_risk else 'NO'}</td>"
            "</tr>"
        )
    if not cert_rows:
        cert_rows.append('<tr><td colspan="6">No peer certificates retrieved.</td></tr>')

    finding_rows = []
    for f in report.findings:
        finding_rows.append(
            "<tr>"
            f"<td><code>{esc(f.rule_id)}</code></td>"
            f"<td>{esc(f.severity)}</td>"
            f"<td>{esc(f.message)}</td>"
            f"<td>{esc(f.remediation)}</td>"
            "</tr>"
        )
    if not finding_rows:
        finding_rows.append('<tr><td colspan="4">No findings detected.</td></tr>')

    return (
        "<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'/>"
        f"<title>QuantumGuard TLS Audit — {esc(report.host)}:{report.port}</title>"
        "<style>"
        "body{font-family:system-ui,-apple-system,sans-serif;background:#0b101b;color:#e6edf7;margin:0;padding:24px;}"
        ".wrap{max-width:1080px;margin:0 auto;}h1{color:#38bdf8;margin-top:0;}"
        "table{width:100%;border-collapse:collapse;margin:16px 0;background:#121a2b;}"
        "th,td{border:1px solid #23314d;padding:8px 10px;text-align:left;font-size:0.9rem;word-break:break-word;}"
        "th{background:#162238;color:#93c5fd;}code{color:#fde68a;}"
        ".ok{color:#22c55e;font-weight:700;}.bad{color:#ef4444;font-weight:700;}"
        "</style></head><body><div class='wrap'>"
        f"<h1>QuantumGuard TLS Audit: {esc(report.host)}:{report.port}</h1>"
        f"<p>Audited at: <code>{esc(report.audited_at)}</code> | QuantumGuard v{esc(_QG_VERSION)}</p>"
        "<table><tr><th>TLS Version</th><th>Cipher Suite</th><th>CNSA 2.0 (NSS)</th>"
        "<th>NIST Commercial</th><th>Legacy P-256 CA Risk (Mar 15, 2027)</th></tr>"
        f"<tr><td>{esc(report.negotiated_tls_version)}</td>"
        f"<td>{esc(report.cipher_name)} ({report.cipher_bits}-bit)</td>"
        f"<td class='{'ok' if report.cnsa2_nss_ready else 'bad'}'>{'READY' if report.cnsa2_nss_ready else 'NOT READY'}</td>"
        f"<td class='{'ok' if report.nist_commercial_ready else 'bad'}'>{'READY' if report.nist_commercial_ready else 'NOT READY'}</td>"
        f"<td class='{'bad' if report.legacy_p256_ca_risk else 'ok'}'>{'AT RISK' if report.legacy_p256_ca_risk else 'CLEAR'}</td></tr></table>"
        "<h2>Certificate Chain</h2>"
        "<table><tr><th>Role</th><th>Subject</th><th>Public Key</th><th>Expiry</th><th>Quantum-Vuln</th><th>P-256/RSA&lt;3072 Risk</th></tr>"
        + "".join(cert_rows)
        + "</table><h2>Findings &amp; Remediation</h2>"
        "<table><tr><th>Rule</th><th>Severity</th><th>Message</th><th>Remediation</th></tr>"
        + "".join(finding_rows)
        + "</table></div></body></html>\n"
    )


def write_tls_sarif_json(report: TLSAuditReport, output_path: str | Path) -> Path:
    dest = Path(output_path)
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(json.dumps(generate_tls_sarif_report(report), indent=2), encoding="utf-8")
    return dest


def write_tls_html_report(report: TLSAuditReport, output_path: str | Path) -> Path:
    dest = Path(output_path)
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(render_tls_html_report(report), encoding="utf-8")
    return dest
