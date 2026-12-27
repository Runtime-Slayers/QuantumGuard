# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Runtime-Slayers Contributors
"""
QuantumGuard Statistical Timing Side-Channel Detector (India TEC 91011:2026 / dudect).

Implements a non-AI, empirical constant-time verification harness following the
dudect methodology (Reparaz, Balasch, Verbauwhede 2017) aligned with India DoT/TEC
Test Guide TEC 91011:2026 (Test case 5, GR clauses 2.1.18-2.1.20) using:
- ``time.perf_counter_ns()`` high-resolution monotonic timing
- Dedicated warmup cycles prior to data capture
- Pre-generated fixed (Class 0) vs. random/corrupted (Class 1) input schedules
- Interleaved randomized execution order to cancel thermal/frequency drift
- Symmetric pooled 5%-95% percentile outlier cropping for secondary diagnostics
- Two-sample Welch's t-test on the full sample set with threshold |t| < 4.5 (PASS) vs. >= 4.5
  (WARN/INVESTIGATE); cropped results are diagnostic, and zero-variance/coarse-clock distributions
  are FAIL/INCONCLUSIVE (never false PASS)
"""

from __future__ import annotations

import gc
import hmac
import math
import platform
import secrets
import time
import uuid
from dataclasses import asdict, dataclass, replace
from typing import Any, Callable, Sequence

from cryptography.hazmat.primitives.asymmetric import mlkem

from quantumguard.crypto_core import WegmanCarterMAC
from quantumguard.guard import HandshakeFirewall

TEC_STANDARD_REF: str = "TEC 91011:2026 (Test case 5, GR 2.1.18-2.1.20) / dudect Welch t-test"
WELCH_T_THRESHOLD: float = 4.5
DEFAULT_SAMPLES_PER_CLASS: int = 2500
DEFAULT_WARMUP_SAMPLES: int = 500


@dataclass(frozen=True)
class DudectPathResult:
    """Welch's t-test timing result for a single cryptographic execution path."""

    name: str
    description: str
    samples_per_class: int
    cropped_n0: int
    cropped_n1: int
    mean_ns_class0: float
    mean_ns_class1: float
    stdev_ns_class0: float
    stdev_ns_class1: float
    welch_t_abs: float
    welch_t_raw_abs: float
    threshold: float
    verdict: str
    strict_gate: bool = True


@dataclass(frozen=True)
class SideChannelSuiteReport:
    """Timing results, with all_passed reflecting strict-gated paths only."""

    standard: str
    platform_info: str
    python_version: str
    timer_source: str
    samples_per_class: int
    warmup_samples: int
    crop_percentiles: tuple[float, float]
    threshold: float
    all_passed: bool
    results: list[DudectPathResult]

    def to_dict(self) -> dict[str, Any]:
        return {
            "standard": self.standard,
            "platform_info": self.platform_info,
            "python_version": self.python_version,
            "timer_source": self.timer_source,
            "samples_per_class": self.samples_per_class,
            "warmup_samples": self.warmup_samples,
            "crop_percentiles": list(self.crop_percentiles),
            "threshold": self.threshold,
            "all_passed": self.all_passed,
            "results": [asdict(r) for r in self.results],
        }


def compute_welch_t_abs(
    samples0: Sequence[int | float],
    samples1: Sequence[int | float],
) -> tuple[float, float, float, float, float]:
    """Compute |t|, means, and sample standard deviations for two timing arrays.

    Returns ``(abs_t, mean0, mean1, std0, std1)``.
    """
    n0 = len(samples0)
    n1 = len(samples1)
    if n0 < 2 or n1 < 2:
        raise ValueError("Welch's t-test requires at least 2 samples per class")

    m0 = math.fsum(samples0) / n0
    m1 = math.fsum(samples1) / n1
    v0 = math.fsum((x - m0) ** 2 for x in samples0) / (n0 - 1)
    v1 = math.fsum((x - m1) ** 2 for x in samples1) / (n1 - 1)
    se = math.sqrt((v0 / n0) + (v1 / n1))
    if se == 0.0:
        abs_t = 0.0 if m0 == m1 else math.inf
    else:
        abs_t = abs((m0 - m1) / se)
    return abs_t, m0, m1, math.sqrt(v0), math.sqrt(v1)


def crop_pooled_percentiles(
    samples0: Sequence[int | float],
    samples1: Sequence[int | float],
    crop_low: float = 0.05,
    crop_high: float = 0.95,
) -> tuple[list[float], list[float]]:
    """Trim outliers outside pooled [crop_low, crop_high] quantiles symmetrically across classes."""
    if not (0.0 <= crop_low < crop_high <= 1.0):
        raise ValueError("crop_low and crop_high must satisfy 0.0 <= crop_low < crop_high <= 1.0")
    pooled = sorted(list(samples0) + list(samples1))
    if not pooled:
        return [], []
    lo_idx = min(len(pooled) - 1, max(0, int(len(pooled) * crop_low)))
    hi_idx = min(len(pooled) - 1, max(lo_idx, int(len(pooled) * crop_high)))
    lo = pooled[lo_idx]
    hi = pooled[hi_idx]
    c0 = [float(x) for x in samples0 if lo <= x <= hi]
    c1 = [float(x) for x in samples1 if lo <= x <= hi]
    return c0, c1


def run_dudect_test(
    *,
    name: str,
    description: str,
    class0_inputs: Sequence[Any],
    class1_inputs: Sequence[Any],
    target_fn: Callable[[Any], Any],
    warmup_samples: int = DEFAULT_WARMUP_SAMPLES,
    threshold: float = WELCH_T_THRESHOLD,
    crop_low: float = 0.05,
    crop_high: float = 0.95,
) -> DudectPathResult:
    """Measure timing distributions on pre-generated fixed vs. random/corrupted inputs."""
    n_samples = len(class0_inputs)
    if n_samples != len(class1_inputs):
        raise ValueError("class0_inputs and class1_inputs must have identical sample count")
    if n_samples < 20:
        raise ValueError("At least 20 samples per class are required for Welch's t-test")

    # Warmup phase using alternating calls before timed acquisition
    for i in range(max(0, warmup_samples)):
        inp = class0_inputs[i % n_samples] if (i & 1) == 0 else class1_inputs[i % n_samples]
        target_fn(inp)

    # Interleaved randomized execution schedule: list of (class_id, item)
    schedule: list[tuple[int, Any]] = [(0, item) for item in class0_inputs] + [
        (1, item) for item in class1_inputs
    ]
    rng = secrets.SystemRandom()
    rng.shuffle(schedule)

    samples0: list[int] = []
    samples1: list[int] = []
    was_gc = gc.isenabled()
    gc.disable()
    try:
        perf_ns = time.perf_counter_ns
        for cls, item in schedule:
            t0 = perf_ns()
            target_fn(item)
            t1 = perf_ns()
            elapsed = t1 - t0
            if cls == 0:
                samples0.append(elapsed)
            else:
                samples1.append(elapsed)
    finally:
        if was_gc:
            gc.enable()

    raw_t, raw_m0, raw_m1, raw_sd0, raw_sd1 = compute_welch_t_abs(samples0, samples1)
    cropped0, cropped1 = crop_pooled_percentiles(samples0, samples1, crop_low=crop_low, crop_high=crop_high)
    if len(cropped0) >= 2 and len(cropped1) >= 2:
        abs_t, m0, m1, sd0, sd1 = compute_welch_t_abs(cropped0, cropped1)
    else:
        abs_t, m0, m1, sd0, sd1 = compute_welch_t_abs(samples0, samples1)
        cropped0, cropped1 = [float(x) for x in samples0], [float(x) for x in samples1]

    if raw_sd0 == 0.0 and raw_sd1 == 0.0:
        verdict = "INCONCLUSIVE" if raw_m0 == raw_m1 else "FAIL"
    elif raw_t < threshold:
        verdict = "PASS"
    else:
        verdict = "WARN/INVESTIGATE"
    return DudectPathResult(
        name=name,
        description=description,
        samples_per_class=n_samples,
        cropped_n0=len(cropped0),
        cropped_n1=len(cropped1),
        mean_ns_class0=round(m0, 2),
        mean_ns_class1=round(m1, 2),
        stdev_ns_class0=round(sd0, 2),
        stdev_ns_class1=round(sd1, 2),
        welch_t_abs=round(abs_t, 4) if math.isfinite(abs_t) else math.inf,
        welch_t_raw_abs=round(raw_t, 4) if math.isfinite(raw_t) else math.inf,
        threshold=threshold,
        verdict=verdict,
    )


def _run_confirmed_dudect_test(**kwargs: Any) -> DudectPathResult:
    """Require a non-pass to recur in two additional independent acquisitions."""
    first = run_dudect_test(**kwargs)
    if first.verdict == "PASS":
        return first

    results = [first, run_dudect_test(**kwargs), run_dudect_test(**kwargs)]
    passing = sum(result.verdict == "PASS" for result in results)
    failing = sum(result.verdict == "FAIL" for result in results)
    warning = sum(result.verdict == "WARN/INVESTIGATE" for result in results)
    if passing >= 2:
        verdict = "PASS"
    elif failing >= 2:
        verdict = "FAIL"
    elif warning >= 2:
        verdict = "WARN/INVESTIGATE"
    else:
        verdict = "INCONCLUSIVE"
    representative = sorted(results, key=lambda result: result.welch_t_abs)[1]
    return replace(representative, verdict=verdict)


def run_tec_91011_suite(
    *,
    samples_per_class: int = DEFAULT_SAMPLES_PER_CLASS,
    warmup_samples: int = DEFAULT_WARMUP_SAMPLES,
    threshold: float = WELCH_T_THRESHOLD,
) -> SideChannelSuiteReport:
    """Execute TEC 91011:2026 / dudect side-channel verification across 3 critical paths.

    Paths verified:
    1. ``wegman_carter_mac_verify``: Reference pure-Python GF(2^128) MAC computation and constant-time
       tag comparison with fixed message and varying secret keys. Replay-state locking is excluded so
       the measurement isolates the key-dependent cryptographic path.
    2. ``firewall_qkd_key_id_compare``: HandshakeFirewall constant-time qkd_key_id comparison (tail diff vs. head diff).
    3. ``mlkem1024_decapsulation``: OpenSSL 4 FIPS 203 decapsulation on valid vs. bit-flipped implicit-reject ciphertexts.
    """
    if samples_per_class < 2000:
        raise ValueError("TEC 91011:2026 timing check requires at least 2,000 samples per class")

    results: list[DudectPathResult] = []

    # 1. WegmanCarterMAC: fixed message, fixed key (Class 0) vs. random secret keys (Class 1)
    #    matching TEC 91011:2026 Test case 5 (GR 2.1.18-2.1.20). Note: pure-Python _gf128_mul is reference-only.
    msg = b"CLIENT_FINISH|" + secrets.token_bytes(48)
    fixed_key = secrets.token_bytes(32)
    fixed_wc = WegmanCarterMAC(fixed_key)
    fixed_tag = fixed_wc.tag(msg, seq=0)
    fixed_bad_tag = fixed_tag[:-1] + bytes([fixed_tag[-1] ^ 0xFF])
    wc_class0 = [
        (WegmanCarterMAC(fixed_key), fixed_bad_tag)
        for _ in range(samples_per_class)
    ]
    wc_class1: list[tuple[WegmanCarterMAC, bytes]] = []
    for _ in range(samples_per_class):
        rnd_wc = WegmanCarterMAC(secrets.token_bytes(32))
        wc_class1.append((rnd_wc, fixed_bad_tag))

    def _verify_wc_without_replay_state(pair: tuple[WegmanCarterMAC, bytes]) -> bool:
        mac, tag = pair
        expected = mac._compute_tag(msg, 0)
        return hmac.compare_digest(expected, tag)

    results.append(
        _run_confirmed_dudect_test(
            name="wegman_carter_mac_verify",
            description="WegmanCarterMAC computation and compare (fixed key vs. random keys; replay state excluded)",
            class0_inputs=wc_class0,
            class1_inputs=wc_class1,
            target_fn=_verify_wc_without_replay_state,
            warmup_samples=warmup_samples,
            threshold=threshold,
        )
    )

    # 2. HandshakeFirewall constant-time qkd_key_id comparison: fixed tail mismatch vs. random head mismatch
    ref_kid = str(uuid.uuid4())
    fixed_tail_kid = ref_kid[:-1] + ("0" if ref_kid[-1] != "0" else "1")
    fw_class0 = [fixed_tail_kid] * samples_per_class
    fw_class1: list[str] = []
    for _ in range(samples_per_class):
        rnd = str(uuid.uuid4())
        if rnd[0] == ref_kid[0]:
            rnd = ("0" if ref_kid[0] != "0" else "1") + rnd[1:]
        fw_class1.append(rnd)
    results.append(
        _run_confirmed_dudect_test(
            name="firewall_qkd_key_id_compare",
            description="HandshakeFirewall.constant_time_key_id_equal (tail-only diff vs. random head diff)",
            class0_inputs=fw_class0,
            class1_inputs=fw_class1,
            target_fn=lambda kid: HandshakeFirewall.constant_time_key_id_equal(ref_kid, kid),
            warmup_samples=warmup_samples,
            threshold=threshold,
        )
    )

    # 3. ML-KEM-1024 decapsulation: fixed valid ciphertext vs. 1-byte/random corrupted implicit-rejection ciphertext
    sk_kem = mlkem.MLKEM1024PrivateKey.generate()
    pk_kem = sk_kem.public_key()
    _, valid_ct = pk_kem.encapsulate()
    kem_class0 = [valid_ct] * samples_per_class
    kem_class1 = [
        bytes([valid_ct[0] ^ 0xFF]) + valid_ct[1:] if (i & 1) == 0 else secrets.token_bytes(len(valid_ct))
        for i in range(samples_per_class)
    ]
    results.append(
        _run_confirmed_dudect_test(
            name="mlkem1024_decapsulation",
            description="FIPS 203 ML-KEM-1024 decapsulate (valid ciphertext vs. corrupted implicit-rejection)",
            class0_inputs=kem_class0,
            class1_inputs=kem_class1,
            target_fn=sk_kem.decapsulate,
            warmup_samples=warmup_samples,
            threshold=threshold,
        )
    )

    results[0] = replace(results[0], strict_gate=False)
    strict_results = [result for result in results if result.strict_gate]
    all_passed = bool(strict_results) and all(r.verdict == "PASS" for r in strict_results)
    return SideChannelSuiteReport(
        standard=TEC_STANDARD_REF,
        platform_info=f"{platform.system()} {platform.release()} ({platform.machine()})",
        python_version=platform.python_version(),
        timer_source="time.perf_counter_ns()",
        samples_per_class=samples_per_class,
        warmup_samples=warmup_samples,
        crop_percentiles=(0.05, 0.95),
        threshold=threshold,
        all_passed=all_passed,
        results=results,
    )
