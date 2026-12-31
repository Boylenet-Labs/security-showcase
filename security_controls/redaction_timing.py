"""CPU scaling checks for single-threaded redactors and scanners.

Uses ``time.thread_time()`` so concurrent test workers do not charge CPU
preemption delays against the scan under test, while enforcing a wall-time
safety cap and equal batch sizing between small and large inputs so quadratic
ReDoS regressions cannot hide behind padding.
"""

from __future__ import annotations

import math
import time
from collections.abc import Callable

__all__ = ["assert_linear_cpu"]


def assert_linear_cpu(
    scan: Callable[[str], object],
    small: str,
    large: str,
    limit: int | float,
    *,
    max_cpu_s: float = 1.0,
    max_wall_s: float = 5.0,
) -> tuple[float, float, int]:
    """Assert ``scan(large)`` stays under ``max_cpu_s`` and scales sub-quadratically.

    Returns ``(small_cpu_s, large_cpu_s, batch_calls)``.
    """
    if isinstance(limit, bool) or not isinstance(limit, (int, float)) or not math.isfinite(limit) or limit <= 0:
        raise ValueError("limit must be a positive finite number")
    if (
        isinstance(max_cpu_s, bool)
        or not isinstance(max_cpu_s, (int, float))
        or not math.isfinite(max_cpu_s)
        or max_cpu_s <= 0
    ):
        raise ValueError("max_cpu_s must be a positive finite number")
    if (
        isinstance(max_wall_s, bool)
        or not isinstance(max_wall_s, (int, float))
        or not math.isfinite(max_wall_s)
        or max_wall_s <= 0
    ):
        raise ValueError("max_wall_s must be a positive finite number")

    def sample(text: str, calls: int) -> float:
        wall = time.perf_counter()
        start = time.thread_time()
        for _ in range(calls):
            scan(text)
        cpu = time.thread_time() - start
        if not time.perf_counter() - wall < max_wall_s:
            raise AssertionError(f"slow scan of {len(text)} characters")
        return cpu

    # Warm each size once. Batch fast scans equally to target a 2 ms baseline
    # without padding the denominator and masking quadratic growth.
    baseline = sample(small, 1)
    single_cpu = sample(large, 1)
    if not single_cpu < max_cpu_s:
        raise AssertionError(
            f"large scan took {single_cpu:.4f}s (CPU ceiling {max_cpu_s}s)"
        )
    calls = math.ceil(0.002 / max(baseline, 1e-6))
    small_cpu = min(sample(small, calls) for _ in range(3))
    large_cpu = min(sample(large, calls) for _ in range(3))
    if not large_cpu < small_cpu * limit:
        raise AssertionError((small_cpu, large_cpu, calls))
    return small_cpu, large_cpu, calls
