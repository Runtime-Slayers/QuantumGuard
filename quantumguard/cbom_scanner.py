# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Runtime-Slayers Contributors
"""
QuantumGuard Automated Cryptographic Bill of Materials (CBOM) Scanner & CI Policy Gate.

Recursively scans Python (via AST analysis) and C/C++/JS/TS/Config/Dockerfile/YAML
files (via context-aware rules) to produce a CycloneDX v1.6 JSON CBOM mapped to:
- NSA CNSA 2.0 (Jan 1, 2027 NSS gate) & NSA Advisory PP-26-4956 (Dec 2, 2026)
- US Executive Order 14412 (Dec 31, 2030 / Dec 31, 2031)
- India DST / NQM CII Roadmap & CERT-In CBOM (FY 2027-28 / Dec 2029)
"""

from __future__ import annotations

import ast
import json
import re
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from importlib.metadata import PackageNotFoundError, version as _pkg_version
from pathlib import Path
from typing import Any

try:
    _QG_VERSION = _pkg_version("quantumguard-cnsa2")
except PackageNotFoundError:
    _QG_VERSION = "0.2.2"

SCAN_EXTENSIONS: frozenset[str] = frozenset(
    {".py", ".c", ".cpp", ".h", ".js", ".ts", ".yml", ".yaml", ".conf"}
)
SCAN_FILENAMES: frozenset[str] = frozenset({"Dockerfile"})
SKIP_DIRS: frozenset[str] = frozenset(
    {".git", "__pycache__", ".pytest_cache", ".venv", "venv", "node_modules", "build", "dist", ".eggs"}
)


@dataclass(frozen=True)
class CryptoFinding:
    """Single detected cryptographic asset or policy violation."""

    file_path: str
    line_number: int
    algorithm: str
    primitive: str
    severity: str  # CRITICAL, HIGH, MEDIUM, INFO
    compliant_cnsa2: bool
    compliant_eo14412: bool
    compliant_india_cii: bool
    nist_pqc_level: int
    evidence: str
    remediation: str
    rule_id: str


@dataclass
class CBOMReport:
    """Aggregated CBOM scan results and compliance gate verdict."""

    target_path: str
    scanned_files: int
    findings: list[CryptoFinding] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    @property
    def violations(self) -> list[CryptoFinding]:
        return [f for f in self.findings if not f.compliant_cnsa2]

    @property
    def compliant_assets(self) -> list[CryptoFinding]:
        return [f for f in self.findings if f.compliant_cnsa2]

    @property
    def exit_code(self) -> int:
        return 1 if self.violations or self.errors else 0

    def summary_counts(self) -> dict[str, int]:
        counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "INFO": 0}
        for f in self.findings:
            counts[f.severity] = counts.get(f.severity, 0) + 1
        return counts


VALID_POLICY_TIERS: frozenset[str] = frozenset({"cnsa2-nss", "nist-commercial"})


def validate_policy_tier(policy_tier: str) -> str:
    """Validate and normalize the policy tier identifier."""
    tier = policy_tier.strip().lower()
    if tier not in VALID_POLICY_TIERS:
        valid = ", ".join(sorted(VALID_POLICY_TIERS))
        raise ValueError(f"Invalid policy tier {policy_tier!r}; expected one of: {valid}")
    return tier


def is_violation_for_tier(finding: CryptoFinding, policy_tier: str = "cnsa2-nss") -> bool:
    """Return True if the finding violates the requested policy tier."""
    tier = validate_policy_tier(policy_tier)
    if finding.compliant_cnsa2:
        return False
    if tier == "nist-commercial":
        # Commercial tier allows NIST Level 3+ PQC (ML-KEM-768, ML-DSA-65).
        if finding.nist_pqc_level >= 3:
            if finding.rule_id in {"QG-CNSA-002", "QG-CNSA-003"}:
                return False
            if finding.rule_id == "QG-EXT-SUBPQC" and finding.algorithm in {"ML-KEM-768", "ML-DSA-65"}:
                return False
    return True


def violations_for_tier(report: CBOMReport, policy_tier: str = "cnsa2-nss") -> list[CryptoFinding]:
    """Return all findings that violate the specified policy tier."""
    tier = validate_policy_tier(policy_tier)
    return [f for f in report.findings if is_violation_for_tier(f, tier)]


def _attr_chain(node: ast.AST) -> str:
    parts: list[str] = []
    cur: ast.AST | None = node
    while isinstance(cur, ast.Attribute):
        parts.append(cur.attr)
        cur = cur.value
    if isinstance(cur, ast.Name):
        parts.append(cur.id)
    return ".".join(reversed(parts))


def _kw_int(call: ast.Call, kw_name: str, positional_idx: int | None = None) -> int | None:
    for kw in call.keywords:
        if kw.arg == kw_name and isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, int):
            return int(kw.value.value)
    if positional_idx is not None and len(call.args) > positional_idx:
        arg = call.args[positional_idx]
        if isinstance(arg, ast.Constant) and isinstance(arg.value, int):
            return int(arg.value)
    return None


def _kw_bool(call: ast.Call, kw_name: str) -> bool | None:
    for kw in call.keywords:
        if kw.arg == kw_name and isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, bool):
            return bool(kw.value.value)
    return None


_WEAK_ALGO_TOKENS: dict[str, tuple[str, str, str]] = {
    "md5": ("MD5", "hash", "QG-HASH-001"),
    "sha1": ("SHA-1", "hash", "QG-HASH-001"),
    "des": ("DES", "block-cipher", "QG-SYM-WEAK"),
    "des3": ("3DES", "block-cipher", "QG-SYM-WEAK"),
    "tripledes": ("3DES", "block-cipher", "QG-SYM-WEAK"),
    "3des": ("3DES", "block-cipher", "QG-SYM-WEAK"),
    "rc4": ("RC4/ARC4", "stream-cipher", "QG-SYM-WEAK"),
    "arc4": ("RC4/ARC4", "stream-cipher", "QG-SYM-WEAK"),
    "blowfish": ("Blowfish", "block-cipher", "QG-SYM-WEAK"),
    "cast5": ("CAST5", "block-cipher", "QG-SYM-WEAK"),
    "ecb": ("AES-ECB", "cipher-mode", "QG-SYM-ECB"),
    "modeecb": ("AES-ECB", "cipher-mode", "QG-SYM-ECB"),
}


def _match_weak_literal(raw_value: str) -> tuple[str, str, str] | None:
    norm = raw_value.strip().lower().replace("-", "").replace("_", "")
    if norm in _WEAK_ALGO_TOKENS:
        return _WEAK_ALGO_TOKENS[norm]
    tail = raw_value.strip().rsplit(".", 1)[-1].lower().replace("-", "").replace("_", "")
    return _WEAK_ALGO_TOKENS.get(tail)


@dataclass
class _Scope:
    kind: str  # "module", "class", "function", "lambda"
    name: str
    key_bits: dict[str, int] = field(default_factory=dict)
    guard_bits: dict[str, int] = field(default_factory=dict)
    aliases: dict[str, str] = field(default_factory=dict)


class _PythonCryptoVisitor(ast.NodeVisitor):
    """AST visitor detecting real cryptographic primitive usage in Python modules."""

    def __init__(self, rel_path: str, source_lines: list[str]) -> None:
        self.rel_path = rel_path
        self.source_lines = source_lines
        self.findings: list[CryptoFinding] = []
        self.has_mlkem1024 = False
        self.has_mldsa87 = False
        self._scopes: list[_Scope] = [_Scope("module", "<module>")]
        self._class_stack: list[str] = []
        self._class_self_bits: dict[str, dict[str, int]] = {}
        self._flagged_lines_rules: set[tuple[int, str]] = set()

    @property
    def _cur_scope(self) -> _Scope:
        return self._scopes[-1]

    @property
    def _cur_class(self) -> str | None:
        return self._class_stack[-1] if self._class_stack else None

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        self._class_stack.append(node.name)
        self._class_self_bits.setdefault(node.name, {})
        self._scopes.append(_Scope("class", node.name))
        try:
            self.generic_visit(node)
        finally:
            self._scopes.pop()
            self._class_stack.pop()

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._scopes.append(_Scope("function", node.name))
        try:
            self.generic_visit(node)
        finally:
            self._scopes.pop()

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self._scopes.append(_Scope("function", node.name))
        try:
            self.generic_visit(node)
        finally:
            self._scopes.pop()

    def visit_Lambda(self, node: ast.Lambda) -> None:
        self._scopes.append(_Scope("lambda", "<lambda>"))
        try:
            self.generic_visit(node)
        finally:
            self._scopes.pop()

    def _lookup_name_bits(self, name: str) -> int | None:
        for scope in reversed(self._scopes):
            if scope.kind == "class":
                continue
            if name in scope.key_bits:
                return scope.key_bits[name]
            if name in scope.guard_bits:
                return scope.guard_bits[name]
        return None

    def _lookup_attr_bits(self, chain: str) -> int | None:
        for scope in reversed(self._scopes):
            if scope.kind == "class":
                continue
            if chain in scope.key_bits:
                return scope.key_bits[chain]
            if chain in scope.guard_bits:
                return scope.guard_bits[chain]
        if chain.startswith("self.") and self._cur_class is not None:
            attr = chain[len("self.") :]
            return self._class_self_bits.get(self._cur_class, {}).get(attr)
        return None

    def _store_target_bits(self, tgt: ast.AST, bits: int | None) -> None:
        if isinstance(tgt, ast.Name):
            if bits is None:
                self._cur_scope.key_bits.pop(tgt.id, None)
            else:
                self._cur_scope.key_bits[tgt.id] = bits
        elif isinstance(tgt, ast.Attribute):
            chain = _attr_chain(tgt)
            if bits is None:
                self._cur_scope.key_bits.pop(chain, None)
                if chain.startswith("self.") and self._cur_class is not None:
                    self._class_self_bits.setdefault(self._cur_class, {}).pop(chain[len("self.") :], None)
            else:
                self._cur_scope.key_bits[chain] = bits
                if chain.startswith("self.") and self._cur_class is not None:
                    self._class_self_bits.setdefault(self._cur_class, {})[chain[len("self.") :]] = bits

    def _infer_alias_target(self, expr: ast.AST) -> str | None:
        if isinstance(expr, (ast.Name, ast.Attribute)):
            chain = _attr_chain(expr)
            return self._resolve(chain) if chain else None
        if isinstance(expr, ast.Call):
            resolved = self._resolve(_attr_chain(expr.func))
            if resolved == "importlib.import_module" and expr.args:
                arg0 = expr.args[0]
                if isinstance(arg0, ast.Constant) and isinstance(arg0.value, str):
                    return arg0.value
            if _attr_chain(expr.func) == "getattr" and len(expr.args) >= 2:
                base = self._infer_alias_target(expr.args[0])
                attr = expr.args[1]
                if base and isinstance(attr, ast.Constant) and isinstance(attr.value, str):
                    return f"{base}.{attr.value}"
        return None

    def _infer_key_bits(self, expr: ast.AST | None) -> int | None:
        if expr is None:
            return None
        if isinstance(expr, ast.Constant) and isinstance(expr.value, (bytes, bytearray)):
            return len(expr.value) * 8
        if isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.Mult):
            if isinstance(expr.left, ast.Constant) and isinstance(expr.left.value, (bytes, bytearray)) and isinstance(expr.right, ast.Constant) and isinstance(expr.right.value, int):
                return len(expr.left.value) * expr.right.value * 8
            if isinstance(expr.right, ast.Constant) and isinstance(expr.right.value, (bytes, bytearray)) and isinstance(expr.left, ast.Constant) and isinstance(expr.left.value, int):
                return len(expr.right.value) * expr.left.value * 8
        if isinstance(expr, ast.Name):
            return self._lookup_name_bits(expr.id)
        if isinstance(expr, ast.Attribute):
            return self._lookup_attr_bits(_attr_chain(expr))
        if isinstance(expr, ast.Subscript):
            # Support slices like okm[:32], okm[32:64]
            sl = expr.slice
            if isinstance(sl, ast.Slice):
                lo = sl.lower.value if isinstance(sl.lower, ast.Constant) and isinstance(sl.lower.value, int) else 0
                hi = sl.upper.value if isinstance(sl.upper, ast.Constant) and isinstance(sl.upper.value, int) else None
                if hi is not None and hi >= lo:
                    return (hi - lo) * 8
        if isinstance(expr, ast.Call):
            resolved = self._resolve(_attr_chain(expr.func))
            if resolved.endswith("AESGCM.generate_key"):
                bits = _kw_int(expr, "bit_length", positional_idx=0)
                return bits
            if resolved in {"os.urandom", "secrets.token_bytes"}:
                nbytes = _kw_int(expr, "n", positional_idx=0) or _kw_int(expr, "nbytes", positional_idx=0)
                return nbytes * 8 if nbytes is not None else None
            if isinstance(expr.func, ast.Attribute) and expr.func.attr == "derive" and isinstance(expr.func.value, ast.Call):
                inner_res = self._resolve(_attr_chain(expr.func.value.func))
                if inner_res.endswith("HKDF"):
                    length_b = _kw_int(expr.func.value, "length", positional_idx=1)
                    if length_b is not None:
                        return length_b * 8
            if resolved.endswith("HKDF"):
                length_b = _kw_int(expr, "length", positional_idx=1)
                if length_b is not None:
                    return length_b * 8
        return None

    def visit_Compare(self, node: ast.Compare) -> None:
        # Recognize explicit runtime length guards scoped to the current function/block.
        if (
            isinstance(node.left, ast.Call)
            and _attr_chain(node.left.func) == "len"
            and node.left.args
            and len(node.comparators) == 1
            and isinstance(node.comparators[0], ast.Constant)
            and isinstance(node.comparators[0].value, int)
            and node.comparators[0].value in (16, 24, 32)
            and len(node.ops) == 1
            and isinstance(node.ops[0], (ast.NotEq, ast.Eq))
        ):
            bits = node.comparators[0].value * 8
            arg = node.left.args[0]
            if isinstance(arg, ast.Name):
                self._cur_scope.guard_bits.setdefault(arg.id, bits)
            elif isinstance(arg, ast.Attribute):
                chain = _attr_chain(arg)
                if chain:
                    self._cur_scope.guard_bits.setdefault(chain, bits)
        self.generic_visit(node)

    def visit_Assign(self, node: ast.Assign) -> None:
        # Visit RHS first so dynamic calls/aliases inside RHS are inspected before binding.
        self.visit(node.value)
        bits = self._infer_key_bits(node.value)
        alias_target = self._infer_alias_target(node.value)
        for tgt in node.targets:
            self._store_target_bits(tgt, bits)
            if isinstance(tgt, ast.Name):
                if alias_target is not None:
                    self._cur_scope.aliases[tgt.id] = alias_target
                else:
                    self._cur_scope.aliases.pop(tgt.id, None)
            self.visit(tgt)

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        if node.value is not None:
            self.visit(node.value)
            bits = self._infer_key_bits(node.value)
            alias_target = self._infer_alias_target(node.value)
            self._store_target_bits(node.target, bits)
            if isinstance(node.target, ast.Name):
                if alias_target is not None:
                    self._cur_scope.aliases[node.target.id] = alias_target
                else:
                    self._cur_scope.aliases.pop(node.target.id, None)
        self.visit(node.target)

    def _snippet(self, lineno: int) -> str:
        if 1 <= lineno <= len(self.source_lines):
            return self.source_lines[lineno - 1].strip()[:120]
        return ""

    def _add(
        self,
        lineno: int,
        algorithm: str,
        primitive: str,
        severity: str,
        compliant: bool,
        nist_level: int,
        remediation: str,
        rule_id: str,
    ) -> None:
        dedupe_key = (lineno, rule_id)
        if dedupe_key in self._flagged_lines_rules:
            return
        self._flagged_lines_rules.add(dedupe_key)
        self.findings.append(
            CryptoFinding(
                file_path=self.rel_path,
                line_number=lineno,
                algorithm=algorithm,
                primitive=primitive,
                severity=severity,
                compliant_cnsa2=compliant,
                compliant_eo14412=compliant,
                compliant_india_cii=compliant,
                nist_pqc_level=nist_level,
                evidence=self._snippet(lineno),
                remediation=remediation,
                rule_id=rule_id,
            )
        )

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        mod = node.module or ""
        for alias in node.names:
            name = alias.asname or alias.name
            target = f"{mod}.{alias.name}" if mod else alias.name
            self._cur_scope.aliases[name] = target
            if target.endswith(("modes.ECB", ".ECB")) or alias.name == "MODE_ECB":
                self._add(
                    node.lineno,
                    "AES-ECB",
                    "cipher-mode",
                    "CRITICAL",
                    False,
                    0,
                    "ECB mode leaks plaintext structure; migrate to AES-256-GCM.",
                    "QG-SYM-ECB",
                )
        self.generic_visit(node)

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            name = alias.asname or alias.name
            self._cur_scope.aliases[name] = alias.name
        self.generic_visit(node)

    def _lookup_alias(self, name: str) -> str | None:
        for scope in reversed(self._scopes):
            if scope.kind == "class":
                continue
            if name in scope.aliases:
                return scope.aliases[name]
        return None

    def _resolve(self, chain: str) -> str:
        if not chain:
            return ""
        cur = chain
        for _ in range(6):
            head, *rest = cur.split(".")
            mapped = self._lookup_alias(head)
            if mapped is None or mapped == head or mapped.split(".")[0] == head and mapped == cur:
                break
            nxt = ".".join([mapped] + rest) if rest else mapped
            if nxt == cur:
                break
            cur = nxt
        return cur

    def visit_Call(self, node: ast.Call) -> None:
        raw_chain = _attr_chain(node.func)
        resolved = self._resolve(raw_chain)
        lineno = node.lineno

        # PQC compliant primitives (FIPS 203 / FIPS 204)
        if "MLKEM1024PrivateKey.generate" in resolved or "MLKEM1024" in raw_chain:
            self.has_mlkem1024 = True
            self._add(
                lineno,
                "ML-KEM-1024",
                "kem",
                "INFO",
                True,
                5,
                "CNSA 2.0 compliant (FIPS 203 Category 5).",
                "QG-PQC-001",
            )
        elif (
            "MLKEM512" in raw_chain
            or "ml_kem_512" in resolved.lower()
            or "kyber512" in resolved.lower()
        ):
            self._add(
                lineno,
                "ML-KEM-512",
                "kem",
                "HIGH",
                False,
                1,
                "ML-KEM-512 (NIST Level 1) is below the CNSA 2.0 / CIRG floor; upgrade to ML-KEM-1024.",
                "QG-CNSA-001",
            )
        elif "MLKEM768PrivateKey.generate" in resolved or "MLKEM768" in raw_chain:
            self._add(
                lineno,
                "ML-KEM-768",
                "kem",
                "MEDIUM",
                False,
                3,
                "Upgrade ML-KEM-768 to ML-KEM-1024 for strict CNSA 2.0 compliance (allowed only as commercial RFC 10024 expedient).",
                "QG-CNSA-002",
            )
        elif "MLDSA87PrivateKey.generate" in resolved or "MLDSA87" in raw_chain:
            self.has_mldsa87 = True
            self._add(
                lineno,
                "ML-DSA-87",
                "signature",
                "INFO",
                True,
                5,
                "CNSA 2.0 compliant (FIPS 204 Category 5).",
                "QG-PQC-002",
            )
        elif "MLDSA44" in raw_chain or "MLDSA65" in raw_chain:
            self._add(
                lineno,
                "ML-DSA-44/65",
                "signature",
                "MEDIUM",
                False,
                1 if "44" in raw_chain else 3,
                "Upgrade to ML-DSA-87 for strict CNSA 2.0 compliance.",
                "QG-CNSA-003",
            )
        # Classical asymmetric key generation / use
        elif resolved.endswith("rsa.generate_private_key") or raw_chain.endswith("RSA.generate"):
            ksize = _kw_int(node, "key_size", positional_idx=1) or _kw_int(node, "bits", positional_idx=0) or 2048
            sev = "CRITICAL" if ksize < 3072 else "HIGH"
            self._add(
                lineno,
                f"RSA-{ksize}",
                "signature/key-exchange",
                sev,
                False,
                0,
                "Replace RSA with ML-KEM-1024 (FIPS 203) / ML-DSA-87 (FIPS 204); RSA < 3072 disallowed under PP-26-4956.",
                "QG-RSA-001",
            )
        elif resolved.endswith("dsa.generate_private_key"):
            self._add(
                lineno,
                "DSA",
                "signature",
                "CRITICAL",
                False,
                0,
                "Legacy DSA is banned under CNSA 2.0 & PP-26-4956; migrate immediately to ML-DSA-87.",
                "QG-DSA-001",
            )
        elif "X25519PrivateKey" in resolved or "Ed25519PrivateKey" in resolved or "X448" in resolved or "Ed448" in resolved:
            alg = "X25519" if "X25519" in resolved else ("Ed25519" if "Ed25519" in resolved else "X448/Ed448")
            self._add(
                lineno,
                alg,
                "key-exchange/signature",
                "CRITICAL",
                False,
                0,
                f"{alg} flagged by NSA PP-26-4956 Action 1; migrate to SecP384r1MLKEM1024 / ML-DSA-87.",
                "QG-ECC-256",
            )
        elif resolved.endswith("ec.generate_private_key"):
            curve_str = ast.unparse(node.args[0]) if node.args else ""
            if any(c in curve_str for c in ("SECP256R1", "SECP256K1", "SECP192R1", "SECP224R1")):
                self._add(
                    lineno,
                    f"EC-{curve_str}",
                    "key-exchange/signature",
                    "CRITICAL",
                    False,
                    0,
                    "256-bit and smaller EC curves excluded by NSA PP-26-4956 Action 1; replace with ML-KEM-1024 / ML-DSA-87.",
                    "QG-ECC-256",
                )
            elif "SECP384R1" in curve_str:
                # Evaluated post-visit: compliant if combined in hybrid SecP384r1MLKEM1024
                self._add(
                    lineno,
                    "ECDH-P384",
                    "key-agreement",
                    "INFO",
                    True,  # adjusted in finalize() if ML-KEM-1024 is absent from module
                    0,
                    "P-384 allowed as RFC 10024 SecP384r1MLKEM1024 hybrid component or temporary PP-26-4956 stopgap.",
                    "QG-ECC-384",
                )
        # Broken hashes & symmetric ciphers (including hashlib.new / getattr evasions)
        elif (
            resolved in {"hashlib.md5", "hashlib.sha1"}
            or resolved.endswith(("hashes.MD5", "hashes.SHA1"))
            or (
                resolved == "hashlib.new"
                and node.args
                and isinstance(node.args[0], ast.Constant)
                and isinstance(node.args[0].value, str)
                and node.args[0].value.lower().replace("-", "") in {"md5", "sha1"}
            )
            or (
                raw_chain == "getattr"
                and len(node.args) >= 2
                and self._resolve(_attr_chain(node.args[0])) == "hashlib"
                and isinstance(node.args[1], ast.Constant)
                and isinstance(node.args[1].value, str)
                and node.args[1].value.lower().replace("-", "") in {"md5", "sha1"}
            )
        ):
            used_for_sec = _kw_bool(node, "usedforsecurity")
            if used_for_sec is not False:
                hint = resolved.lower()
                if node.args and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str):
                    hint += " " + node.args[0].value.lower()
                if len(node.args) >= 2 and isinstance(node.args[1], ast.Constant) and isinstance(node.args[1].value, str):
                    hint += " " + node.args[1].value.lower()
                alg = "MD5" if "md5" in hint else "SHA-1"
                self._add(
                    lineno,
                    alg,
                    "hash",
                    "CRITICAL",
                    False,
                    0,
                    f"{alg} is cryptographically broken; migrate to SHA-384 or SHA-512 per CNSA 2.0.",
                    "QG-HASH-001",
                )
        elif resolved.endswith(("hashes.SHA384", "hashes.SHA512", "hashlib.sha384", "hashlib.sha512")):
            self._add(
                lineno,
                "SHA-384/512",
                "hash",
                "INFO",
                True,
                5,
                "CNSA 2.0 compliant hash primitive.",
                "QG-HASH-384",
            )
        elif resolved.endswith("AESGCM.generate_key"):
            bits = _kw_int(node, "bit_length", positional_idx=0)
            if bits in (128, 192):
                self._add(
                    lineno,
                    f"AES-{bits}-GCM",
                    "ae",
                    "HIGH",
                    False,
                    0,
                    f"AES-{bits}-GCM is below the CNSA 2.0 256-bit symmetric floor; use AES-256-GCM (bit_length=256).",
                    f"QG-SYM-{bits}",
                )
            elif bits == 256:
                self._add(
                    lineno,
                    "AES-256-GCM",
                    "ae",
                    "INFO",
                    True,
                    5,
                    "CNSA 2.0 compliant symmetric AEAD (256-bit key).",
                    "QG-SYM-256",
                )
            else:
                self._add(
                    lineno,
                    "AES-GCM (unverified key length)",
                    "ae",
                    "WARN",
                    False,
                    0,
                    "AESGCM.generate_key bit_length could not be statically verified as 256 bits.",
                    "QG-SYM-UNVERIFIED",
                )
        elif resolved.endswith("AESGCM"):
            key_expr: ast.AST | None = node.args[0] if node.args else None
            if key_expr is None:
                for kw in node.keywords:
                    if kw.arg == "key":
                        key_expr = kw.value
                        break
            bits = self._infer_key_bits(key_expr)
            if bits in (128, 192):
                self._add(
                    lineno,
                    f"AES-{bits}-GCM",
                    "ae",
                    "HIGH",
                    False,
                    0,
                    f"AES-{bits}-GCM is below the CNSA 2.0 256-bit symmetric floor; upgrade key to 32 bytes / 256 bits.",
                    f"QG-SYM-{bits}",
                )
            elif bits == 256:
                self._add(
                    lineno,
                    "AES-256-GCM",
                    "ae",
                    "INFO",
                    True,
                    5,
                    "CNSA 2.0 compliant symmetric AEAD (256-bit key).",
                    "QG-SYM-256",
                )
            else:
                self._add(
                    lineno,
                    "AES-GCM (unverified key length)",
                    "ae",
                    "WARN",
                    False,
                    0,
                    "AESGCM key length could not be statically verified as 256 bits (32 bytes).",
                    "QG-SYM-UNVERIFIED",
                )
        # Dynamic import_module / getattr targeting weak primitives
        elif (
            resolved == "importlib.import_module"
            and node.args
            and isinstance(node.args[0], ast.Constant)
            and isinstance(node.args[0].value, str)
            and _match_weak_literal(node.args[0].value) is not None
        ):
            weak_alg, weak_prim, weak_rule = _match_weak_literal(node.args[0].value)  # type: ignore[misc]
            self._add(
                lineno,
                weak_alg,
                weak_prim,
                "CRITICAL",
                False,
                0,
                f"Dynamic import of weak primitive {weak_alg} disallowed under CNSA 2.0.",
                weak_rule,
            )
        elif (
            raw_chain == "getattr"
            and len(node.args) >= 2
            and isinstance(node.args[1], ast.Constant)
            and isinstance(node.args[1].value, str)
            and _match_weak_literal(node.args[1].value) is not None
        ):
            weak_alg, weak_prim, weak_rule = _match_weak_literal(node.args[1].value)  # type: ignore[misc]
            self._add(
                lineno,
                weak_alg,
                weak_prim,
                "CRITICAL",
                False,
                0,
                f"Dynamic getattr lookup of weak primitive {weak_alg} disallowed under CNSA 2.0.",
                weak_rule,
            )
        elif (
            resolved.endswith(("modes.ECB", "AES.MODE_ECB"))
            or raw_chain.endswith(("MODE_ECB", ".ECB"))
            or raw_chain == "ECB"
        ):
            self._add(
                lineno,
                "AES-ECB",
                "cipher-mode",
                "CRITICAL",
                False,
                0,
                "ECB mode leaks plaintext structure; migrate to AES-256-GCM.",
                "QG-SYM-ECB",
            )
        elif resolved.endswith(("fernet.Fernet", "fernet.MultiFernet")) or raw_chain in {"Fernet", "MultiFernet"}:
            self._add(
                lineno,
                "Fernet (AES-128-CBC)",
                "ae",
                "HIGH",
                False,
                0,
                "Fernet uses AES-128-CBC + HMAC-SHA256, below the CNSA 2.0 256-bit AEAD floor; migrate to AES-256-GCM.",
                "QG-SYM-FERNET",
            )
        elif (
            any(c in resolved for c in ("TripleDES", "Blowfish", "ARC4", "CAST5"))
            or resolved.endswith(("DES.new", "DES3.new", "ARC4.new", "Blowfish.new"))
            or raw_chain in {"DES", "DES3", "ARC4", "Blowfish"}
        ):
            self._add(
                lineno,
                resolved.split(".")[-1] if resolved else raw_chain,
                "block-cipher",
                "CRITICAL",
                False,
                0,
                "Legacy weak/64-bit cipher banned; migrate to AES-256-GCM.",
                "QG-SYM-WEAK",
            )

        self.generic_visit(node)

    def visit_Attribute(self, node: ast.Attribute) -> None:
        raw_chain = _attr_chain(node)
        chain = self._resolve(raw_chain)
        if any(bad in raw_chain for bad in ("PROTOCOL_TLSv1", "PROTOCOL_TLSv1_1", "PROTOCOL_TLSv1_2", "TLSVersion.TLSv1_2")):
            if "TLSv1_3" not in raw_chain:
                self._add(
                    node.lineno,
                    raw_chain,
                    "protocol",
                    "HIGH",
                    False,
                    0,
                    "NSA PP-26-4956 Action 2 mandates TLS 1.3 or higher; deprecate TLS <= 1.2.",
                    "QG-TLS-12",
                )
        elif node.attr == "MODE_ECB" or chain.endswith(("modes.ECB", "Cipher.DES", "Cipher.DES3", "Cipher.ARC4", "Cipher.Blowfish")):
            if node.attr == "MODE_ECB" or chain.endswith("modes.ECB"):
                self._add(
                    node.lineno,
                    "AES-ECB",
                    "cipher-mode",
                    "CRITICAL",
                    False,
                    0,
                    "ECB mode leaks plaintext structure; migrate to AES-256-GCM.",
                    "QG-SYM-ECB",
                )
            else:
                self._add(
                    node.lineno,
                    chain.split(".")[-1],
                    "block-cipher",
                    "CRITICAL",
                    False,
                    0,
                    "Legacy weak/64-bit cipher banned; migrate to AES-256-GCM.",
                    "QG-SYM-WEAK",
                )
        self.generic_visit(node)

    def finalize(self) -> list[CryptoFinding]:
        if not self.has_mlkem1024:
            adjusted: list[CryptoFinding] = []
            for f in self.findings:
                if f.rule_id == "QG-ECC-384":
                    adjusted.append(
                        CryptoFinding(
                            file_path=f.file_path,
                            line_number=f.line_number,
                            algorithm="ECDH-P384-STANDALONE",
                            primitive=f.primitive,
                            severity="HIGH",
                            compliant_cnsa2=False,
                            compliant_eo14412=False,
                            compliant_india_cii=False,
                            nist_pqc_level=0,
                            evidence=f.evidence,
                            remediation="Standalone P-384 is an interim PP-26-4956 stopgap only; pair with ML-KEM-1024 (SecP384r1MLKEM1024).",
                            rule_id=f.rule_id,
                        )
                    )
                else:
                    adjusted.append(f)
            return adjusted
        return self.findings


@dataclass(frozen=True)
class _RegexRule:
    rule_id: str
    pattern: re.Pattern[str]
    algorithm: str
    primitive: str
    severity: str
    compliant: bool
    nist_level: int
    remediation: str
    extensions: frozenset[str]


_NON_PY_RULES: tuple[_RegexRule, ...] = (
    _RegexRule(
        rule_id="QG-EXT-RSA",
        pattern=re.compile(r"\b(RSA_generate_key|generateKeyPairSync?\(\s*['\"]rsa['\"]|openssl\s+genrsa(?:\s+\S{1,64}){0,10}\s+(?:1024|2048)|modulusLength\s*:\s*(?:1024|2048))\b", re.IGNORECASE),
        algorithm="RSA<=2048",
        primitive="signature/key-exchange",
        severity="CRITICAL",
        compliant=False,
        nist_level=0,
        remediation="Replace RSA <= 2048 with ML-KEM-1024 / ML-DSA-87 (CNSA 2.0).",
        extensions=frozenset({".c", ".cpp", ".h", ".js", ".ts", "Dockerfile", ".yml", ".yaml", ".conf"}),
    ),
    _RegexRule(
        rule_id="QG-EXT-ECC256",
        pattern=re.compile(r"\b(NID_X9_62_prime256v1|prime256v1|secp256r1|P-256|NID_X25519|X25519|Ed25519)\b"),
        algorithm="ECC-256/X25519/Ed25519",
        primitive="key-exchange/signature",
        severity="CRITICAL",
        compliant=False,
        nist_level=0,
        remediation="Excluded by NSA PP-26-4956 Action 1; migrate to SecP384r1MLKEM1024 / ML-DSA-87.",
        extensions=frozenset({".c", ".cpp", ".h", ".js", ".ts", "Dockerfile", ".yml", ".yaml", ".conf"}),
    ),
    _RegexRule(
        rule_id="QG-EXT-TLS12",
        pattern=re.compile(r"(?:ssl_protocols\s+[^#\n]{0,256}TLSv1(?:\.1|\.2)?|TLSv1_2_method|minVersion\s*:\s*['\"]TLSv1\.[012]['\"])", re.IGNORECASE),
        algorithm="TLS<=1.2",
        primitive="protocol",
        severity="HIGH",
        compliant=False,
        nist_level=0,
        remediation="NSA PP-26-4956 Action 2 requires TLS 1.3 only.",
        extensions=frozenset({".c", ".cpp", ".h", ".js", ".ts", ".conf", ".yml", ".yaml"}),
    ),
    _RegexRule(
        rule_id="QG-EXT-SUBPQC",
        pattern=re.compile(r"\b(ML-?KEM-?(?:512|768)|ml_kem_(?:512|768)|kyber(?:512|768)|ML-?DSA-?(?:44|65))\b", re.IGNORECASE),
        algorithm="Sub-CNSA-PQC (ML-KEM-512/768 or ML-DSA-44/65)",
        primitive="kem/signature",
        severity="HIGH",
        compliant=False,
        nist_level=1,
        remediation="Upgrade sub-CNSA-2.0 PQC parameters to ML-KEM-1024 (FIPS 203) / ML-DSA-87 (FIPS 204).",
        extensions=frozenset({".c", ".cpp", ".h", ".js", ".ts", "Dockerfile", ".yml", ".yaml", ".conf"}),
    ),
    _RegexRule(
        rule_id="QG-EXT-WEAKHASH",
        pattern=re.compile(r"\b(EVP_md5|EVP_sha1|createHash\(\s*['\"](?:md5|sha1)['\"]|DES-EDE3|3DES)\b", re.IGNORECASE),
        algorithm="MD5/SHA-1/3DES",
        primitive="hash/cipher",
        severity="CRITICAL",
        compliant=False,
        nist_level=0,
        remediation="Replace broken MD5/SHA-1/3DES with SHA-384/512 and AES-256-GCM.",
        extensions=frozenset({".c", ".cpp", ".h", ".js", ".ts", "Dockerfile", ".conf"}),
    ),
)


def _scan_python_file(path: Path, rel_path: str) -> list[CryptoFinding]:
    src = path.read_text(encoding="utf-8", errors="replace")
    lines = src.splitlines()
    tree = ast.parse(src, filename=rel_path)
    visitor = _PythonCryptoVisitor(rel_path, lines)
    visitor.visit(tree)
    return visitor.finalize()


def _scan_non_python_file(path: Path, rel_path: str) -> list[CryptoFinding]:
    findings: list[CryptoFinding] = []
    ext_key = path.name if path.name in SCAN_FILENAMES else path.suffix.lower()
    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    for idx, line in enumerate(lines, start=1):
        bounded_line = line[:16_384]
        stripped = bounded_line.strip()
        if not stripped or stripped.startswith(("#", "//", "/*")):
            continue
        for rule in _NON_PY_RULES:
            if ext_key not in rule.extensions:
                continue
            if rule.rule_id == "QG-EXT-SUBPQC":
                # Keep distinct parameter sets on the same configuration line.
                variants: dict[str, int] = {}
                for match in rule.pattern.finditer(bounded_line):
                    token = match[0].lower().replace("-", "").replace("_", "")
                    if token.startswith("mlkem"):
                        algorithm = f"ML-KEM-{token[5:]}"
                    elif token.startswith("mldsa"):
                        algorithm = f"ML-DSA-{token[5:]}"
                    else:
                        # Legacy Kyber identifiers do not establish FIPS 203 compliance.
                        algorithm = f"Kyber{token[5:]}"
                    variants[algorithm] = 3 if algorithm.endswith(("768", "65")) else 1
            elif rule.pattern.search(bounded_line):
                variants = {rule.algorithm: rule.nist_level}
            else:
                continue
            for algorithm, nist_level in variants.items():
                findings.append(
                    CryptoFinding(
                        file_path=rel_path,
                        line_number=idx,
                        algorithm=algorithm,
                        primitive=rule.primitive,
                        severity=rule.severity,
                        compliant_cnsa2=rule.compliant,
                        compliant_eo14412=rule.compliant,
                        compliant_india_cii=rule.compliant,
                        nist_pqc_level=nist_level,
                        evidence=stripped[:120],
                        remediation=rule.remediation,
                        rule_id=rule.rule_id,
                    )
                )
    return findings


def audit_path(target: str | Path) -> CBOMReport:
    """Recursively scan a file or directory and return a CBOMReport."""
    root = Path(target).resolve()
    files: list[Path] = []
    if root.is_file():
        files = [root]
        base = root.parent
    elif root.is_dir():
        base = root
        for p in sorted(root.rglob("*")):
            if any(part in SKIP_DIRS for part in p.parts):
                continue
            if p.is_file() and (p.suffix.lower() in SCAN_EXTENSIONS or p.name in SCAN_FILENAMES):
                files.append(p)
    else:
        raise FileNotFoundError(f"Audit target does not exist: {target}")

    report = CBOMReport(target_path=str(root), scanned_files=len(files))
    for fpath in files:
        rel = str(fpath.relative_to(base)) if root.is_dir() else fpath.name
        try:
            if fpath.suffix.lower() == ".py":
                report.findings.extend(_scan_python_file(fpath, rel))
            else:
                report.findings.extend(_scan_non_python_file(fpath, rel))
        except (SyntaxError, RecursionError, ValueError) as exc:
            report.errors.append(f"ParseError in {rel}: {exc}")
        except Exception as exc:
            report.errors.append(f"Error scanning {rel}: {exc}")
    return report


def generate_cyclonedx_cbom(
    report: CBOMReport, *, policy_tier: str = "cnsa2-nss"
) -> dict[str, Any]:
    """Serialize CBOMReport into CycloneDX v1.6 JSON mapped to CNSA 2.0, EO 14412 & India CII."""
    components: list[dict[str, Any]] = []
    for idx, f in enumerate(report.findings, start=1):
        components.append(
            {
                "bom-ref": f"crypto-{idx:04d}-{f.rule_id}",
                "type": "cryptographic-asset",
                "name": f.algorithm,
                "evidence": {
                    "occurrences": [
                        {
                            "location": f"{f.file_path}:{f.line_number}",
                            "line": f.line_number,
                            "additionalContext": f.evidence,
                        }
                    ]
                },
                "cryptoProperties": {
                    "assetType": "algorithm",
                    "algorithmProperties": {
                        "primitive": f.primitive,
                        "nistQuantumSecurityLevel": f.nist_pqc_level,
                    },
                },
                "properties": [
                    {"name": "quantumguard:rule_id", "value": f.rule_id},
                    {"name": "quantumguard:severity", "value": f.severity},
                    {"name": "quantumguard:cnsa2_compliant", "value": str(f.compliant_cnsa2).lower()},
                    {"name": "quantumguard:eo14412_compliant", "value": str(f.compliant_eo14412).lower()},
                    {"name": "quantumguard:india_cii_compliant", "value": str(f.compliant_india_cii).lower()},
                    {"name": "quantumguard:remediation", "value": f.remediation},
                ],
            }
        )

    tier = validate_policy_tier(policy_tier)
    violations = violations_for_tier(report, tier)
    exit_code = 1 if violations or report.errors else 0
    strict_status = "FAIL" if report.exit_code else "PASS"
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "tools": [{"vendor": "Runtime-Slayers", "name": "quantumguard", "version": _QG_VERSION}],
            "component": {"type": "application", "name": Path(report.target_path).name},
        },
        "quantumguard_policy_verdict": {
            "policy_tier": tier,
            "status": "FAIL" if exit_code else "PASS",
            "exit_code": exit_code,
            "scan_errors": report.errors,
            "scanned_files": report.scanned_files,
            "total_crypto_assets": len(report.findings),
            "violation_count": len(violations),
            "compliant_asset_count": len(report.findings) - len(violations),
            "severity_breakdown": report.summary_counts(),
            "frameworks": {
                "NSA_CNSA_2_0_Jan2027_PP26_4956": strict_status,
                "US_EO_14412_Dec2030_2031": strict_status,
                "India_CERT_In_DST_CII_FY2027_28": strict_status,
            },
        },
        "components": components,
        "findings_raw": [asdict(f) for f in report.findings],
    }


def write_cbom_json(
    report: CBOMReport, output_path: str | Path, *, policy_tier: str = "cnsa2-nss"
) -> Path:
    dest = Path(output_path)
    dest.parent.mkdir(parents=True, exist_ok=True)
    payload = generate_cyclonedx_cbom(report, policy_tier=policy_tier)
    dest.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return dest
