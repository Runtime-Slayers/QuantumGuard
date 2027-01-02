# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Runtime-Slayers Contributors
"""
QuantumGuard: CNSA 2.0 Hybrid PQC + ETSI GS QKD 014 Transport, Downgrade Firewall & CBOM CI Gate.
"""

from quantumguard.crypto_core import (
    AES256GCMChannel,
    CNSA2_SUITE_HYBRID_QKD,
    CNSA2_SUITE_PQC_ONLY,
    Etsi014Client,
    Etsi014Key,
    IdentityKeyPair,
    KeyProvider,
    MLDSA87_PK_BYTES,
    MLDSA87_SIG_BYTES,
    MLKEM1024_CT_BYTES,
    MLKEM1024_EK_BYTES,
    MLKEM1024_SS_BYTES,
    P384_POINT_BYTES,
    SimulatedLEOBB84Provider,
    WegmanCarterMAC,
    derive_hybrid_session_keys,
    generate_uuidv7,
    verify_fips_sizes,
    zeroize_bytes,
)
from quantumguard.guard import (
    DowngradeBlockedError,
    FirewallDecision,
    HandshakeFirewall,
    SecurityPolicy,
)
from quantumguard.kme_mock import create_kme_app, kme_app
from quantumguard.sidechannel import (
    DudectPathResult,
    SideChannelSuiteReport,
    run_tec_91011_suite,
)
from quantumguard.cbom_scanner import (
    CBOMReport,
    CryptoFinding,
    audit_path,
    generate_cyclonedx_cbom,
)
from quantumguard.sarif import (
    PR_COMMENT_MARKER,
    generate_sarif_report,
    render_pr_comment_markdown,
    violations_for_tier,
    write_sarif_json,
)

__version__ = "0.2.3"

__all__ = [
    "__version__",
    "AES256GCMChannel",
    "CNSA2_SUITE_HYBRID_QKD",
    "CNSA2_SUITE_PQC_ONLY",
    "CBOMReport",
    "CryptoFinding",
    "DowngradeBlockedError",
    "DudectPathResult",
    "Etsi014Client",
    "Etsi014Key",
    "FirewallDecision",
    "HandshakeFirewall",
    "IdentityKeyPair",
    "KeyProvider",
    "MLDSA87_PK_BYTES",
    "MLDSA87_SIG_BYTES",
    "MLKEM1024_CT_BYTES",
    "MLKEM1024_EK_BYTES",
    "MLKEM1024_SS_BYTES",
    "P384_POINT_BYTES",
    "PR_COMMENT_MARKER",
    "SecurityPolicy",
    "SideChannelSuiteReport",
    "SimulatedLEOBB84Provider",
    "WegmanCarterMAC",
    "audit_path",
    "create_kme_app",
    "derive_hybrid_session_keys",
    "generate_cyclonedx_cbom",
    "generate_sarif_report",
    "generate_uuidv7",
    "kme_app",
    "render_pr_comment_markdown",
    "run_tec_91011_suite",
    "verify_fips_sizes",
    "violations_for_tier",
    "write_sarif_json",
    "zeroize_bytes",
]
