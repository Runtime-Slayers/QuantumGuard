# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Runtime-Slayers Contributors
"""
QuantumGuard Command-Line Interface.

Subcommands:
- serve       Start CNSA 2.0 + ETSI 014 encrypted tunnel server (echo or TCP proxy)
- connect     Connect client (one-shot echo test or local port-forwarding bridge)
- attack-test Run 1,000+ live adversarial downgrade/replay/Key-ID-swap attacks
- audit       Recursively scan code/configs for CycloneDX CBOM & CNSA 2.0 gate
- bench       Run live FIPS 203/204, localhost handshake, and AES-256-GCM throughput benchmarks
- demo              Start interactive FastAPI security console
- kme-mock          Start live ETSI GS QKD 014 HTTP mock KME server
- sidechannel-check Run TEC 91011:2026 / dudect Welch t-test timing detector
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import secrets
import statistics
import time

from rich.console import Console
from rich.table import Table

from quantumguard.cbom_scanner import audit_path, write_cbom_json
from quantumguard.crypto_core import (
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
from quantumguard.tunnel import TunnelClient, TunnelServer, run_local_proxy_bridge

console = Console()


def _parse_host_port(addr: str) -> tuple[str, int]:
    if ":" not in addr:
        raise ValueError(f"Expected host:port, got {addr!r}")
    host, port_str = addr.rsplit(":", 1)
    return host, int(port_str)


def _build_provider(etsi_url: str | None, pool_secret_str: str | None) -> KeyProvider:
    if etsi_url:
        return Etsi014Client(base_url=etsi_url)
    env_secret = os.environ.get("QUANTUMGUARD_KMS_POOL_SECRET")
    chosen = pool_secret_str or env_secret
    if chosen is not None:
        return SimulatedLEOBB84Provider(kms_pool_secret=chosen.encode("utf-8"))
    console.print("[yellow]Warning:[/] No --etsi-url/--pool-secret set; using insecure local dev QKD pool.")
    return SimulatedLEOBB84Provider(allow_insecure_dev_default=True)


def _cmd_serve(args: argparse.Namespace) -> int:
    host, port = _parse_host_port(args.listen)
    upstream = _parse_host_port(args.upstream) if args.upstream else None
    provider = _build_provider(args.etsi_url, args.pool_secret)
    identity = IdentityKeyPair.generate(args.peer_id)
    policy = SecurityPolicy(require_qkd_binding=not args.allow_pqc_only)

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
        console.print(
            f"[bold cyan]QuantumGuard Server[/] listening on [bold]{host}:{bound_port}[/] "
            f"mode=[bold]{mode}[/] ML-DSA-87 fp=[green]{identity.fingerprint()}[/]"
        )
        await srv.serve_forever()

    try:
        asyncio.run(_run())
    except KeyboardInterrupt:
        console.print("\n[yellow]Server stopped.[/]")
    return 0


def _cmd_connect(args: argparse.Namespace) -> int:
    peer_host, peer_port = _parse_host_port(args.peer)
    provider = _build_provider(args.etsi_url, args.pool_secret)
    identity = IdentityKeyPair.generate(args.peer_id)
    client = TunnelClient(identity=identity, key_provider=provider)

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

    return asyncio.run(_oneshot())


def _cmd_attack_test(args: argparse.Namespace) -> int:
    async def _run() -> int:
        srv: TunnelServer | None = None
        host, port = args.host, args.port
        if args.spawn_local or port == 0:
            srv = TunnelServer(
                host="127.0.0.1",
                port=0,
                key_provider=SimulatedLEOBB84Provider(kms_pool_secret=secrets.token_bytes(32)),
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
    report = audit_path(args.path)
    out_file = write_cbom_json(report, args.output) if args.output else None

    table = Table(title=f"QuantumGuard CBOM Audit: {args.path}")
    table.add_column("Severity")
    table.add_column("Algorithm", style="cyan")
    table.add_column("Location")
    table.add_column("CNSA 2.0")
    table.add_column("Rule")
    for f in report.findings:
        sev_style = {"CRITICAL": "red", "HIGH": "yellow", "MEDIUM": "magenta", "INFO": "green"}.get(f.severity, "white")
        status = "[green]PASS[/]" if f.compliant_cnsa2 else "[red]FAIL[/]"
        table.add_row(f"[{sev_style}]{f.severity}[/]", f.algorithm, f"{f.file_path}:{f.line_number}", status, f.rule_id)
    console.print(table)

    console.print(
        f"Scanned {report.scanned_files} files | Assets: {len(report.findings)} | "
        f"Violations: [bold {'red' if report.violations else 'green'}]{len(report.violations)}[/]"
    )
    if out_file:
        console.print(f"CycloneDX CBOM written to: [cyan]{out_file}[/]")
    return report.exit_code


def _cmd_bench(args: argparse.Namespace) -> int:
    fips = verify_fips_sizes()
    console.print(
        f"[green]FIPS 203/204 Self-Test PASS[/]: ML-KEM-1024 (ek={fips.mlkem1024_ek_bytes} B, ct={fips.mlkem1024_ct_bytes} B, ss={fips.mlkem1024_ss_bytes} B) | "
        f"ML-DSA-87 (pk={fips.mldsa87_pk_bytes} B, sig={fips.mldsa87_sig_bytes} B) | RFC 10024 Share={fips.hybrid_share_bytes} B"
    )

    async def _run_bench() -> dict[str, object]:
        provider = SimulatedLEOBB84Provider(kms_pool_secret=secrets.token_bytes(32))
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

            # Throughput benchmark over single live encrypted socket (64-256 KiB chunking)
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
            # Measure one-way plaintext throughput (bidirectional socket echoed 2x bytes)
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

    console.print(f"[bold cyan]Starting QuantumGuard FastAPI Console[/] at http://{args.host}:{args.port}")
    uvicorn.run("quantumguard.dashboard:app", host=args.host, port=args.port, log_level="info")
    return 0


def _cmd_kme_mock(args: argparse.Namespace) -> int:
    import uvicorn

    console.print(
        f"[bold cyan]Starting QuantumGuard ETSI GS QKD 014 Mock KME[/] at http://{args.host}:{args.port}"
    )
    uvicorn.run("quantumguard.kme_mock:kme_app", host=args.host, port=args.port, log_level="info")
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
        table.add_column("Welch |t|", justify="right")
        table.add_column("Raw |t|", justify="right")
        table.add_column("Verdict", justify="center")
        for r in report.results:
            style = "bold green" if r.verdict == "PASS" else "bold yellow"
            table.add_row(
                r.name,
                f"{r.cropped_n0}/{r.cropped_n1}",
                f"{r.mean_ns_class0:.1f}",
                f"{r.mean_ns_class1:.1f}",
                f"{r.welch_t_abs:.4f}",
                f"{r.welch_t_raw_abs:.4f}",
                f"[{style}]{r.verdict}[/{style}]",
            )
        console.print(table)
        verdict_txt = "COMPLIANT" if report.all_passed else "WARN/INVESTIGATE (|t| >= threshold)"
        console.print(
            f"[bold]TEC 91011:2026 Summary:[/] {verdict_txt} | "
            f"Samples/Class: {report.samples_per_class} (warmup {report.warmup_samples}, 5%-95% crop) | "
            f"Threshold |t| < {report.threshold} | Platform: {report.platform_info}"
        )
    if args.strict and not report.all_passed:
        return 1
    return 0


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
    p_serve.add_argument("--etsi-url", default=None, help="Optional ETSI GS QKD 014 REST URL")
    p_serve.add_argument("--pool-secret", default=None, help="Shared simulated QKD KMS pool secret")
    p_serve.add_argument("--allow-pqc-only", action="store_true")

    p_conn = sub.add_parser("connect", help="Connect to QuantumGuard server")
    p_conn.add_argument("--peer", required=True, help="Remote QuantumGuard host:port")
    p_conn.add_argument("--listen", default=None, help="Local TCP host:port to bridge over encrypted tunnel")
    p_conn.add_argument("--message", default="QuantumGuard CNSA 2.0 Live Socket Probe")
    p_conn.add_argument("--peer-id", default="qg-client")
    p_conn.add_argument("--etsi-url", default=None)
    p_conn.add_argument("--pool-secret", default=None)

    p_atk = sub.add_parser("attack-test", help="Run live red-team downgrade/replay/Key-ID attack suite")
    p_atk.add_argument("--host", default="127.0.0.1")
    p_atk.add_argument("--port", type=int, default=0)
    p_atk.add_argument("--count", type=int, default=1000)
    p_atk.add_argument("--seed", type=int, default=42)
    p_atk.add_argument("--spawn-local", action="store_true")

    p_aud = sub.add_parser("audit", help="Scan directory/file and emit CycloneDX CBOM JSON")
    p_aud.add_argument("path", help="File or directory to audit")
    p_aud.add_argument("--output", "-o", default=None, help="Output path for CycloneDX CBOM JSON")

    p_bench = sub.add_parser("bench", help="Benchmark FIPS 203/204 handshake & AES-256-GCM throughput")
    p_bench.add_argument("--handshakes", type=int, default=50)
    p_bench.add_argument("--payload-mb", type=int, default=16)
    p_bench.add_argument("--chunk-kb", type=int, default=128)

    p_demo = sub.add_parser("demo", help="Launch interactive FastAPI web demo")
    p_demo.add_argument("--host", default="127.0.0.1")
    p_demo.add_argument("--port", type=int, default=8080)

    p_kme = sub.add_parser("kme-mock", help="Start ETSI GS QKD 014 HTTP mock KME server")
    p_kme.add_argument("--host", default="127.0.0.1")
    p_kme.add_argument("--port", type=int, default=8443)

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
        "bench": _cmd_bench,
        "demo": _cmd_demo,
        "kme-mock": _cmd_kme_mock,
        "sidechannel-check": _cmd_sidechannel_check,
    }
    return dispatch[args.command](args)


if __name__ == "__main__":
    raise SystemExit(main())
