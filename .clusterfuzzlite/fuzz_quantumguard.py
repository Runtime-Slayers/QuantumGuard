# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Runtime-Slayers Contributors
"""ClusterFuzzLite / Atheris fuzz target for QuantumGuard wire parser, firewall & CBOM scanner."""

from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path

import atheris

with atheris.instrument_imports():
    from quantumguard.cbom_scanner import audit_path
    from quantumguard.crypto_core import CryptoEngineError
    from quantumguard.guard import (
        DowngradeBlockedError,
        HandshakeFirewall,
        decode_client_hello_bin,
        precheck_client_hello_header,
    )
    from quantumguard.tunnel import decode_wire_frame_bytes, parse_json_frame_dict

_FIREWALL = HandshakeFirewall()


def TestOneInput(data: bytes) -> None:
    """Exercise untrusted wire parsing, pre-crypto hello gating, firewall & CBOM AST/regex paths."""
    fdp = atheris.FuzzedDataProvider(data)
    mode = fdp.ConsumeIntInRange(0, 4)
    raw = fdp.ConsumeRemainingBytes()

    try:
        if mode == 0:
            decode_wire_frame_bytes(raw)
        elif mode == 1:
            precheck_client_hello_header(raw)
            decode_client_hello_bin(raw)
        elif mode == 2:
            parsed = parse_json_frame_dict(raw)
            _FIREWALL.inspect_client_hello(parsed)
        elif mode == 3:
            text = raw.decode("utf-8", errors="replace")[:8192]
            with tempfile.TemporaryDirectory() as tmpdir:
                sample = Path(tmpdir) / "fuzz.py"
                sample.write_text(text, encoding="utf-8")
                audit_path(sample)
        else:
            text = raw.decode("utf-8", errors="replace")[:8192]
            with tempfile.TemporaryDirectory() as tmpdir:
                sample = Path(tmpdir) / "fuzz.conf"
                sample.write_text(text, encoding="utf-8")
                audit_path(sample)
    except (
        CryptoEngineError,
        DowngradeBlockedError,
        ValueError,
        UnicodeError,
        json.JSONDecodeError,
        RecursionError,
        SyntaxError,
    ):
        return


def main() -> None:
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()


if __name__ == "__main__":
    main()
