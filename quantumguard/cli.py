# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Runtime-Slayers Contributors
"""
QuantumGuard Command-Line Interface.

Subcommands:
- serve             Start CNSA 2.0 + ETSI 014 encrypted tunnel server (echo or TCP proxy)
- connect           Connect client (one-shot echo test or local port-forwarding bridge)
- attack-test       Run 1,000+ live adversarial downgrade/replay/Key-ID-swap attacks
- audit / cbom-scan Recursively scan code/configs for CycloneDX CBOM & CNSA 2.0 gate
- audit-tls         Inspect live TLS endpoint & flag legacy P-256 CA risk (Mar 15, 2027)
- bench             Run live FIPS 203/204, localhost handshake, and AES-256-GCM throughput benchmarks
- demo              Start interactive FastAPI security console
- kme-mock          Start live ETSI GS QKD 014 HTTP mock KME server
- sidechannel-check Run TEC 91011:2026 / dudect Welch t-test timing detector
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import binascii
import json
import os
from pathlib import Path
import secrets
import statistics
import sys
import time
import urllib.parse

from rich.console import Console
from rich.table import Table

from quantumguard.cbom_scanner import audit_path, generate_cyclonedx_cbom, write_cbom_json
from quantumguard.sarif import (
    generate_sarif_report,
    is_violation_for_tier,
    render_pr_comment_markdown,
    violations_for_tier,
    write_sarif_json,
)
from quantumguard.crypto_core import (
    CryptoEngineError,
    Etsi014Client,
    IdentityKeyPair,
    KeyProvider,
    SimulatedLEOBB84Provider,
    verify_fips_sizes,
)
from quantumguard.guard import SecurityPolicy, run_attack_suite_async
from quantumguard.sidechannel import (
    DEFAULT_SAMPLES_PER_CLASS,
    DEFAULT_WARMUP_SAMPLES,
    WELCH_T_THRESHOLD,
    run_tec_91011_suite,
)
from quantumguard.tls_auditor import (
    audit_tls_endpoint,
    write_tls_html_report,
    write_tls_sarif_json,
)
from quantumguard.tunnel import TunnelClient, TunnelServer, run_local_proxy_bridge

console = Console()


def _parse_host_port(addr: str) -> tuple[str, int]:
    if ":" not in addr:
        raise ValueError(f"Expected host:port, got {addr!r}")
    host, port_str = addr.rsplit(":", 1)
    return host, int(port_str)


def _parse_pins(pin_args: list[str] | None) -> frozenset[str]:
    pins: set[str] = set()
    for raw in pin_args or []:
        for part in raw.split(","):
            val = part.strip().lower()
            if val:
                pins.add(val)
    return frozenset(pins)


def _load_or_init_identity(
    peer_id: str,
    seed_file: str | None,
    *,
    init_identity: bool = False,
) -> IdentityKeyPair:
    if not seed_file:
        return IdentityKeyPair.generate(peer_id)
    path = Path(seed_file)
    if path.exists():
        raw = path.read_bytes()
        if len(raw) < 32:
            raise CryptoEngineError(f"Identity seed file {seed_file!r} must contain at least 32 bytes")
        return IdentityKeyPair.from_seed(peer_id, raw[:32])
    if not init_identity:
        raise CryptoEngineError(
            f"Identity seed file {seed_file!r} does not exist; pass --init-identity to create one (0o600)."
        )
    seed = secrets.token_bytes(32)
    path.parent.mkdir(parents=True, exist_ok=True)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
    fd = os.open(str(path), flags, 0o600)
    try:
        os.write(fd, seed)
    finally:
        os.close(fd)
    try:
        os.chmod(str(path), 0o600)
    except OSError:
        pass
    console.print(f"[green]Initialized identity seed[/] at [bold]{path}[/] (mode 0600)")
    return IdentityKeyPair.from_seed(peer_id, seed)


def _decode_secret_material(secret_text: str) -> tuple[bytes | None, bytes | None]:
    """Return (raw_key_bytes, passphrase_bytes) based on optional hex:/base64: prefix."""
    stripped = secret_text.strip()
    if stripped.startswith("hex:"):
        try:
            raw = bytes.fromhex(stripped[4:].strip())
        except ValueError as exc:
            raise CryptoEngineError("Invalid hex: pool secret encoding") from exc
        if len(raw) < 32:
            raise CryptoEngineError("Decoded hex: pool secret must be at least 32 bytes")
        return raw, None
    if stripped.startswith("base64:"):
        try:
            raw = base64.b64decode(stripped[7:].strip(), validate=True)
        except (ValueError, binascii.Error) as exc:
            raise CryptoEngineError("Invalid base64: pool secret encoding") from exc
        if len(raw) < 32:
            raise CryptoEngineError("Decoded base64: pool secret must be at least 32 bytes")
        return raw, None
    return None, stripped.encode("utf-8")


def _build_provider(
    etsi_url: str | None,
    pool_secret_str: str | None,
    *,
    pool_secret_file: str | None = None,
    etsi_token: str | None = None,
    etsi_cert: str | None = None,
    etsi_key: str | None = None,
    insecure_dev: bool = False,
) -> KeyProvider:
    if etsi_url:
        parsed = urllib.parse.urlparse(etsi_url)
        if parsed.scheme != "https" and not insecure_dev:
            raise CryptoEngineError(
                f"Refusing non-HTTPS --etsi-url {etsi_url!r}; require https:// or pass --insecure-dev explicitly."
            )
        token = etsi_token or os.environ.get("QUANTUMGUARD_ETSI_TOKEN")
        client_cert: tuple[str, str] | None = None
        if bool(etsi_cert) != bool(etsi_key):
            raise CryptoEngineError("Both --etsi-cert and --etsi-key are required for mTLS")
        if etsi_cert and etsi_key:
            client_cert = (etsi_cert, etsi_key)
        return Etsi014Client(
            base_url=etsi_url,
            bearer_token=token,
            client_cert=client_cert,
            allow_insecure_http=insecure_dev and parsed.scheme == "http",
        )

    if pool_secret_file:
        text = Path(pool_secret_file).read_text(encoding="utf-8")
        raw_key, passphrase = _decode_secret_material(text)
        return SimulatedLEOBB84Provider(kms_pool_secret=passphrase, raw_key_bytes=raw_key)

    env_secret = os.environ.get("QUANTUMGUARD_KMS_POOL_SECRET")
    if env_secret:
        raw_key, passphrase = _decode_secret_material(env_secret)
        return SimulatedLEOBB84Provider(kms_pool_secret=passphrase, raw_key_bytes=raw_key)

    if pool_secret_str is not None:
        console.print(
            "[yellow]Warning:[/] --pool-secret on argv is visible in process listings (/proc); "
            "prefer --pool-secret-file or QUANTUMGUARD_KMS_POOL_SECRET."
        )
        raw_key, passphrase = _decode_secret_material(pool_secret_str)
        return SimulatedLEOBB84Provider(kms_pool_secret=passphrase, raw_key_bytes=raw_key)

    if insecure_dev:
        console.print(
            "[bold yellow]WARNING (--insecure-dev):[/] Using non-secret local dev QKD pool key; "
            "NEVER use in production or over untrusted networks."
        )
        return SimulatedLEOBB84Provider(allow_insecure_dev_default=True)

    raise CryptoEngineError(
        "Refusing to start without key material. Supply --etsi-url (HTTPS), --pool-secret-file, "
        "QUANTUMGUARD_KMS_POOL_SECRET, or pass --insecure-dev strictly for local demos."
    )


def _cmd_serve(args: argparse.Namespace) -> int:
    host, port = _parse_host_port(args.listen)
    upstream = _parse_host_port(args.upstream) if args.upstream else None
    try:
        provider = _build_provider(
            args.etsi_url,
            args.pool_secret,
            pool_secret_file=args.pool_secret_file,
            etsi_token=args.etsi_token,
            etsi_cert=args.etsi_cert,
            etsi_key=args.etsi_key,
            insecure_dev=args.insecure_dev,
        )
        identity = _load_or_init_identity(args.peer_id, args.identity, init_identity=args.init_identity)
    except (CryptoEngineError, OSError, ValueError) as exc:
        console.print(f"[bold red]Error:[/] {exc}")
        return 2

    pins = _parse_pins(args.pin)
    policy = SecurityPolicy(
        require_qkd_binding=not args.allow_pqc_only,
        trusted_peer_fingerprints=pins,
    )

    async def _run() -> None:
        srv = TunnelServer(
            host=host,
            port=port,
            identity=identity,
            key_provider=provider,
            policy=policy,
            upstream=upstream,
        )
        bound_port = await srv.start()
        mode = f"proxy->{args.upstream}" if upstream else "echo"
        pin_info = f"pinned={len(pins)}" if pins else "unpinned"
        console.print(
            f"[bold cyan]QuantumGuard Server[/] listening on [bold]{host}:{bound_port}[/] "
            f"mode=[bold]{mode}[/] {pin_info} ML-DSA-87 fp=[green]{identity.fingerprint()}[/]"
        )
        await srv.serve_forever()

    try:
        asyncio.run(_run())
    except KeyboardInterrupt:
        console.print("\n[yellow]Server stopped.[/]")
    return 0


def _cmd_connect(args: argparse.Namespace) -> int:
    peer_host, peer_port = _parse_host_port(args.peer)
    pins = _parse_pins(args.pin)
    if not pins:
        if args.insecure_dev or args.allow_unpinned:
            console.print(
                "[bold yellow]WARNING:[/] Connecting without --pin (server identity is NOT pinned; "
                "vulnerable to active MITM)."
            )
        else:
            console.print(
                "[bold red]Error:[/] Refusing to connect without --pin <server-fingerprint>. "
                "Supply --pin from server startup output, or pass --allow-unpinned / --insecure-dev for local demos."
            )
            return 2

    try:
        provider = _build_provider(
            args.etsi_url,
            args.pool_secret,
            pool_secret_file=args.pool_secret_file,
            etsi_token=args.etsi_token,
            etsi_cert=args.etsi_cert,
            etsi_key=args.etsi_key,
            insecure_dev=args.insecure_dev,
        )
        identity = _load_or_init_identity(args.peer_id, args.identity, init_identity=args.init_identity)
    except (CryptoEngineError, OSError, ValueError) as exc:
        console.print(f"[bold red]Error:[/] {exc}")
        return 2

    policy = SecurityPolicy(trusted_peer_fingerprints=pins)
    client = TunnelClient(identity=identity, key_provider=provider, policy=policy)

    if args.listen:
        l_host, l_port = _parse_host_port(args.listen)

        async def _bridge() -> None:
            srv = await run_local_proxy_bridge(l_host, l_port, peer_host, peer_port, client)
            console.print(
                f"[bold cyan]QuantumGuard Local Bridge[/] {l_host}:{l_port} ==> "
                f"{peer_host}:{peer_port} (CNSA 2.0 + ETSI 014)"
            )
            async with srv:
                await srv.serve_forever()

        try:
            asyncio.run(_bridge())
        except KeyboardInterrupt:
            console.print("\n[yellow]Bridge stopped.[/]")
        return 0

    async def _oneshot() -> int:
        reader, writer, channel, tel = await client.connect(peer_host, peer_port)
        try:
            msg = args.message.encode("utf-8")
            await client.send_encrypted(writer, channel, msg)
            reply = await client.recv_encrypted(reader, channel)
            console.print(f"[green]Connected[/] suite={tel.suite_id} hs={tel.handshake_ms:.2f} ms bytes={tel.wire_bytes_total}")
            console.print(f"Echo verified: {reply == msg} | QKD key_ID={tel.qkd_key_id} | fp={tel.session_fingerprint}")
            return 0 if reply == msg else 1
        finally:
            writer.close()
            await writer.wait_closed()

    try:
        return asyncio.run(_oneshot())
    except CryptoEngineError as exc:
        console.print(f"[bold red]Connection rejected:[/] {exc}")
        return 1


def _cmd_attack_test(args: argparse.Namespace) -> int:
    async def _run() -> int:
        srv: TunnelServer | None = None
        host, port = args.host, args.port
        if args.spawn_local or port == 0:
            srv = TunnelServer(
                host="127.0.0.1",
                port=0,
                key_provider=SimulatedLEOBB84Provider(raw_key_bytes=secrets.token_bytes(32)),
            )
            host = "127.0.0.1"
            port = await srv.start()
        try:
            report = await run_attack_suite_async(host, port, n_attacks=args.count, seed=args.seed)
        finally:
            if srv is not None:
                await srv.stop()

        table = Table(title=f"QuantumGuard Red-Team Attack Report ({report.total_attacks} Probes)")
        table.add_column("Attack Vector", style="cyan")
        table.add_column("Total", justify="right")
        table.add_column("Blocked", justify="right", style="green")
        table.add_column("Bypassed", justify="right", style="red")
        for vec, stats in report.breakdown_by_vector.items():
            table.add_row(vec, str(stats["total"]), str(stats["blocked"]), str(stats["bypassed"]))
        console.print(table)
        console.print(
            f"Summary: {report.blocked_attacks}/{report.total_attacks} blocked in {report.duration_sec:.2f}s | "
            f"Bypasses: [bold {'green' if report.passed else 'red'}]{report.bypassed_attacks}[/]"
        )
        return 0 if report.passed else 1

    return asyncio.run(_run())


def _cmd_audit(args: argparse.Namespace) -> int:
    policy_tier = args.policy_tier
    report = audit_path(args.path)
    out_file = write_cbom_json(report, args.output, policy_tier=policy_tier) if args.output else None
    sarif_file = write_sarif_json(report, args.sarif_out, policy_tier=policy_tier) if args.sarif_out else None
    if args.summary_out:
        summary_path = Path(args.summary_out)
        summary_path.parent.mkdir(parents=True, exist_ok=True)
        summary_path.write_text(
            render_pr_comment_markdown(report, policy_tier=policy_tier),
            encoding="utf-8",
        )

    violations = violations_for_tier(report, policy_tier)
    exit_code = 1 if violations or report.errors else 0

    if args.format == "sarif":
        print(json.dumps(generate_sarif_report(report, policy_tier=policy_tier), indent=2))
        return exit_code
    if args.format == "json":
        print(json.dumps(generate_cyclonedx_cbom(report, policy_tier=policy_tier), indent=2))
        return exit_code

    table = Table(title=f"QuantumGuard CBOM Audit: {args.path}")
    table.add_column("Severity")
    table.add_column("Algorithm", style="cyan")
    table.add_column("Location")
    table.add_column("Policy" if policy_tier != "cnsa2-nss" else "CNSA 2.0")
    table.add_column("Rule")
    for f in report.findings:
        sev_style = {"CRITICAL": "red", "HIGH": "yellow", "MEDIUM": "magenta", "WARN": "yellow", "INFO": "green"}.get(f.severity, "white")
        status = "[red]FAIL[/]" if is_violation_for_tier(f, policy_tier) else "[green]PASS[/]"
        table.add_row(f"[{sev_style}]{f.severity}[/]", f.algorithm, f"{f.file_path}:{f.line_number}", status, f.rule_id)
    console.print(table)

    console.print(
        f"Scanned {report.scanned_files} files | Assets: {len(report.findings)} | "
        f"Violations: [bold {'red' if violations else 'green'}]{len(violations)}[/]"
    )
    if report.errors:
        console.print(f"[bold red]Scan incomplete:[/] {len(report.errors)} error(s)")
        for error in report.errors:
            console.print(error, markup=False, highlight=False)
    if out_file:
        console.print(f"CycloneDX CBOM written to: [cyan]{out_file}[/]")
    if sarif_file:
        console.print(f"SARIF 2.1.0 report written to: [cyan]{sarif_file}[/]")
    return exit_code


def _cmd_audit_tls(args: argparse.Namespace) -> int:
    try:
        report = audit_tls_endpoint(args.target, timeout=args.timeout)
    except ValueError as exc:
        console.print(f"[bold red]Error:[/] {exc}")
        return 2

    if args.sarif_out:
        write_tls_sarif_json(report, args.sarif_out)
    if args.html_out:
        write_tls_html_report(report, args.html_out)

    if args.json:
        print(json.dumps(report.to_dict(), indent=2))
    else:
        summary = Table(title=f"QuantumGuard TLS Audit: {report.host}:{report.port}")
        summary.add_column("Metric", style="cyan")
        summary.add_column("Value")
        summary.add_row("TLS Version", report.negotiated_tls_version)
        summary.add_row("Cipher Suite", f"{report.cipher_name} ({report.cipher_bits}-bit)")
        summary.add_row("CNSA 2.0 (NSS) Ready", "[green]YES[/]" if report.cnsa2_nss_ready else "[red]NO[/]")
        summary.add_row("NIST Commercial Ready", "[green]YES[/]" if report.nist_commercial_ready else "[red]NO[/]")
        summary.add_row(
            "Legacy P-256 CA Risk (Mar 15, 2027)",
            "[red]AT RISK[/]" if report.legacy_p256_ca_risk else "[green]CLEAR[/]",
        )
        console.print(summary)
        if report.certificates:
            cert_tbl = Table(title="Certificate Chain")
            cert_tbl.add_column("Role")
            cert_tbl.add_column("Public Key")
            cert_tbl.add_column("Expiry (UTC)")
            cert_tbl.add_column("Quantum-Vuln")
            cert_tbl.add_column("P-256/RSA<3072")
            for c in report.certificates:
                cert_tbl.add_row(
                    c.position,
                    f"{c.public_key_algorithm} ({c.curve_or_key_size})",
                    f"{c.not_after} ({c.days_until_expiry}d)",
                    "[red]YES[/]" if c.quantum_vulnerable else "[green]NO[/]",
                    "[red]YES[/]" if c.legacy_p256_risk else "[green]NO[/]",
                )
            console.print(cert_tbl)
        if report.findings:
            f_tbl = Table(title="Findings")
            f_tbl.add_column("Rule")
            f_tbl.add_column("Severity")
            f_tbl.add_column("Message")
            for f in report.findings:
                f_tbl.add_row(f.rule_id, f.severity, f.message)
            console.print(f_tbl)
        if args.sarif_out:
            console.print(f"SARIF 2.1.0 report written to: [cyan]{args.sarif_out}[/]")
        if args.html_out:
            console.print(f"HTML report written to: [cyan]{args.html_out}[/]")

    if report.error:
        return 2
    if args.policy_tier == "nist-commercial":
        return 0 if report.nist_commercial_ready else 1
    return 0 if report.cnsa2_nss_ready else 1


def _cmd_bench(args: argparse.Namespace) -> int:
    fips = verify_fips_sizes()
    console.print(
        f"[green]FIPS 203/204 Self-Test PASS[/]: ML-KEM-1024 (ek={fips.mlkem1024_ek_bytes} B, ct={fips.mlkem1024_ct_bytes} B, ss={fips.mlkem1024_ss_bytes} B) | "
        f"ML-DSA-87 (pk={fips.mldsa87_pk_bytes} B, sig={fips.mldsa87_sig_bytes} B) | RFC 10024 Share={fips.hybrid_share_bytes} B"
    )

    async def _run_bench() -> dict[str, object]:
        provider = SimulatedLEOBB84Provider(raw_key_bytes=secrets.token_bytes(32))
        srv = TunnelServer(host="127.0.0.1", port=0, key_provider=provider)
        port = await srv.start()
        hs_times: list[float] = []
        wire_sizes: list[int] = []
        try:
            client = TunnelClient(key_provider=provider)
            for _ in range(args.handshakes):
                r, w, ch, tel = await client.connect("127.0.0.1", port)
                hs_times.append(tel.handshake_ms)
                wire_sizes.append(tel.wire_bytes_total)
                w.close()
                await w.wait_closed()

            r, w, ch, _ = await client.connect("127.0.0.1", port)
            chunk_bytes = max(65536, min(262144, args.chunk_kb * 1024))
            chunk = b"Q" * chunk_bytes
            total_bytes = args.payload_mb * 1024 * 1024
            n_chunks = max(1, total_bytes // len(chunk))
            t0 = time.perf_counter()
            for _ in range(n_chunks):
                await client.send_encrypted(w, ch, chunk)
                echoed = await client.recv_encrypted(r, ch)
                if len(echoed) != len(chunk):
                    raise RuntimeError("Echo length mismatch")
            elapsed = time.perf_counter() - t0
            w.close()
            await w.wait_closed()
            mb_per_sec = (n_chunks * len(chunk)) / (1024 * 1024) / elapsed
            return {
                "handshakes": args.handshakes,
                "handshake_mean_ms": round(statistics.mean(hs_times), 3),
                "handshake_p95_ms": round(sorted(hs_times)[max(0, int(0.95 * len(hs_times)) - 1)], 3),
                "handshake_wire_bytes": wire_sizes[0],
                "chunk_kb": chunk_bytes // 1024,
                "echo_payload_mb": round((n_chunks * len(chunk)) / (1024 * 1024), 2),
                "echo_roundtrip_sec": round(elapsed, 3),
                "throughput_mb_per_sec": round(mb_per_sec, 2),
            }
        finally:
            await srv.stop()

    metrics = asyncio.run(_run_bench())
    console.print_json(json.dumps(metrics))
    return 0


def _cmd_demo(args: argparse.Namespace) -> int:
    import uvicorn
    from quantumguard.dashboard import app as dashboard_app

    token = os.environ.get("QUANTUMGUARD_DASHBOARD_TOKEN") or dashboard_app.state.dashboard_token
    dashboard_app.state.dashboard_token = token
    console.print(f"[bold cyan]Starting QuantumGuard FastAPI Console[/] at http://{args.host}:{args.port}")
    console.print(f"[bold]Dashboard auth token (X-QuantumGuard-Token):[/] [green]{token}[/]")
    uvicorn.run(
        dashboard_app,
        host=args.host,
        port=args.port,
        log_level="info",
        timeout_keep_alive=5,
        limit_concurrency=64,
    )
    return 0


def _cmd_kme_mock(args: argparse.Namespace) -> int:
    import uvicorn
    from quantumguard.kme_mock import create_kme_app

    token = args.auth_token or os.environ.get("QUANTUMGUARD_KME_TOKEN") or secrets.token_urlsafe(32)
    app_inst = create_kme_app(auth_token=token, require_auth=True)
    console.print(
        f"[bold cyan]Starting QuantumGuard ETSI GS QKD 014 Mock KME[/] at http://{args.host}:{args.port}"
    )
    console.print(f"[bold]KME Bearer token:[/] [green]{token}[/]")
    uvicorn.run(
        app_inst,
        host=args.host,
        port=args.port,
        log_level="info",
        timeout_keep_alive=5,
        limit_concurrency=64,
    )
    return 0


def _cmd_sidechannel_check(args: argparse.Namespace) -> int:
    report = run_tec_91011_suite(
        samples_per_class=args.samples,
        warmup_samples=args.warmup,
        threshold=args.threshold,
    )
    if args.json:
        console.print_json(json.dumps(report.to_dict()))
    else:
        table = Table(title=f"QuantumGuard Timing Side-Channel Check ({report.standard})")
        table.add_column("Critical Path", no_wrap=True)
        table.add_column("N0/N1 (5-95%)", justify="right")
        table.add_column("Class 0 Mean (ns)", justify="right")
        table.add_column("Class 1 Mean (ns)", justify="right")
        table.add_column("Cropped |t|", justify="right")
        table.add_column("Raw |t| (gate)", justify="right")
        table.add_column("Verdict", justify="center")
        table.add_column("Gate", justify="center")
        for r in report.results:
            style = "bold green" if r.verdict == "PASS" else ("bold red" if r.verdict == "FAIL" else "bold yellow")
            table.add_row(
                r.name,
                f"{r.cropped_n0}/{r.cropped_n1}",
                f"{r.mean_ns_class0:.1f}",
                f"{r.mean_ns_class1:.1f}",
                f"{r.welch_t_abs:.4f}",
                f"{r.welch_t_raw_abs:.4f}",
                f"[{style}]{r.verdict}[/{style}]",
                "strict" if r.strict_gate else "diagnostic",
            )
        console.print(table)
        verdict_txt = (
            "STRICT GATES PASSED (reference-only paths are diagnostic)"
            if report.all_passed
            else "WARN/INVESTIGATE (strict raw |t| >= threshold)"
        )
        console.print(
            f"[bold]TEC 91011:2026 Summary:[/] {verdict_txt} | "
            f"Samples/Class: {report.samples_per_class} (warmup {report.warmup_samples}, 5%-95% crop) | "
            f"Strict raw threshold |t| < {report.threshold} | Platform: {report.platform_info}"
        )
    if args.strict and not report.all_passed:
        return 1
    return 0


def _add_shared_transport_args(p: argparse.ArgumentParser) -> None:
    p.add_argument("--identity", default=None, help="Path to persistent 32-byte ML-DSA-87 identity seed file")
    p.add_argument("--init-identity", action="store_true", help="Create identity seed file (mode 0600) if missing")
    p.add_argument("--pin", action="append", default=None, help="Trusted peer 24-hex fingerprint (repeatable or comma-separated)")
    p.add_argument("--etsi-url", default=None, help="ETSI GS QKD 014 REST URL (https:// required unless --insecure-dev)")
    p.add_argument("--etsi-token", default=None, help="Bearer token for ETSI 014 KME (or QUANTUMGUARD_ETSI_TOKEN)")
    p.add_argument("--etsi-cert", default=None, help="Client certificate PEM path for ETSI 014 mTLS")
    p.add_argument("--etsi-key", default=None, help="Client private key PEM path for ETSI 014 mTLS")
    p.add_argument("--pool-secret", default=None, help="Shared QKD pool secret (prefer --pool-secret-file or env var)")
    p.add_argument("--pool-secret-file", default=None, help="Path to file containing shared QKD pool secret")
    p.add_argument("--insecure-dev", action="store_true", help="Allow insecure local dev pool/HTTP/unpinned defaults")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="quantumguard",
        description="QuantumGuard: CNSA 2.0 Hybrid PQC + ETSI GS QKD 014 Tunnel, Firewall & CBOM Gate",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_serve = sub.add_parser("serve", help="Run CNSA 2.0 + ETSI 014 tunnel server")
    p_serve.add_argument("--listen", default="127.0.0.1:8443")
    p_serve.add_argument("--upstream", default=None, help="Optional upstream TCP host:port to forward decrypted traffic")
    p_serve.add_argument("--peer-id", default="qg-server")
    p_serve.add_argument("--allow-pqc-only", action="store_true")
    _add_shared_transport_args(p_serve)

    p_conn = sub.add_parser("connect", help="Connect to QuantumGuard server")
    p_conn.add_argument("--peer", required=True, help="Remote QuantumGuard host:port")
    p_conn.add_argument("--listen", default=None, help="Local TCP host:port to bridge over encrypted tunnel")
    p_conn.add_argument("--message", default="QuantumGuard CNSA 2.0 Live Socket Probe")
    p_conn.add_argument("--peer-id", default="qg-client")
    p_conn.add_argument("--allow-unpinned", action="store_true", help="Explicitly permit unpinned server connection (unsafe)")
    _add_shared_transport_args(p_conn)

    p_atk = sub.add_parser("attack-test", help="Run live red-team downgrade/replay/Key-ID attack suite")
    p_atk.add_argument("--host", default="127.0.0.1")
    p_atk.add_argument("--port", type=int, default=0)
    p_atk.add_argument("--count", type=int, default=1000)
    p_atk.add_argument("--seed", type=int, default=42)
    p_atk.add_argument("--spawn-local", action="store_true")

    p_aud = sub.add_parser("audit", aliases=["cbom-scan"], help="Scan directory/file and emit CycloneDX CBOM JSON / SARIF 2.1.0")
    p_aud.add_argument("path", help="File or directory to audit")
    p_aud.add_argument("--output", "-o", default=None, help="Output path for CycloneDX CBOM JSON")
    p_aud.add_argument("--sarif-out", default=None, help="Output path for SARIF 2.1.0 JSON report")
    p_aud.add_argument("--summary-out", default=None, help="Output path for PR Markdown summary comment")
    p_aud.add_argument(
        "--format",
        choices=("table", "json", "sarif"),
        default="table",
        help="Stdout output format (default: table)",
    )
    p_aud.add_argument(
        "--policy-tier",
        choices=("cnsa2-nss", "nist-commercial"),
        default="cnsa2-nss",
        help="Compliance policy tier (default: cnsa2-nss)",
    )

    p_aud_tls = sub.add_parser(
        "audit-tls",
        help="Read-only live TLS & legacy P-256 CA certificate auditor (Mar 15, 2027 cutoff)",
    )
    p_aud_tls.add_argument("target", help="Target host or host:port (default port 443)")
    p_aud_tls.add_argument("--timeout", type=float, default=10.0, help="Connection timeout in seconds")
    p_aud_tls.add_argument("--json", action="store_true", help="Emit JSON report to stdout")
    p_aud_tls.add_argument("--sarif-out", default=None, help="Write SARIF 2.1.0 report JSON")
    p_aud_tls.add_argument("--html-out", default=None, help="Write standalone single-file HTML report")
    p_aud_tls.add_argument(
        "--policy-tier",
        choices=("cnsa2-nss", "nist-commercial"),
        default="cnsa2-nss",
        help="Policy tier used for exit code (default: cnsa2-nss)",
    )

    p_bench = sub.add_parser("bench", help="Benchmark FIPS 203/204 handshake & AES-256-GCM throughput")
    p_bench.add_argument("--handshakes", type=int, default=50)
    p_bench.add_argument("--payload-mb", type=int, default=16)
    p_bench.add_argument("--chunk-kb", type=int, default=128)

    p_demo = sub.add_parser("demo", help="Launch interactive FastAPI web demo")
    p_demo.add_argument("--host", default="127.0.0.1")
    p_demo.add_argument("--port", type=int, default=7860)

    p_kme = sub.add_parser("kme-mock", help="Start ETSI GS QKD 014 HTTP mock KME server")
    p_kme.add_argument("--host", default="127.0.0.1")
    p_kme.add_argument("--port", type=int, default=8443)
    p_kme.add_argument("--auth-token", default=None, help="Bearer token required on KME endpoints (or QUANTUMGUARD_KME_TOKEN)")

    p_sc = sub.add_parser(
        "sidechannel-check",
        help="Run TEC 91011:2026 / dudect Welch's t-test timing side-channel detector",
    )
    p_sc.add_argument("--samples", type=int, default=DEFAULT_SAMPLES_PER_CLASS)
    p_sc.add_argument("--warmup", type=int, default=DEFAULT_WARMUP_SAMPLES)
    p_sc.add_argument("--threshold", type=float, default=WELCH_T_THRESHOLD)
    p_sc.add_argument("--json", action="store_true", help="Emit JSON output")
    p_sc.add_argument("--strict", action="store_true", help="Exit 1 if any path yields |t| >= threshold")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    dispatch = {
        "serve": _cmd_serve,
        "connect": _cmd_connect,
        "attack-test": _cmd_attack_test,
        "audit": _cmd_audit,
        "cbom-scan": _cmd_audit,
        "audit-tls": _cmd_audit_tls,
        "bench": _cmd_bench,
        "demo": _cmd_demo,
        "kme-mock": _cmd_kme_mock,
        "sidechannel-check": _cmd_sidechannel_check,
    }
    return dispatch[args.command](args)


if __name__ == "__main__":
    if sys.platform == "win32":
        pass
    raise SystemExit(main())
