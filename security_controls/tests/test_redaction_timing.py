"""Tests for linear CPU scaling harness and hostile-input ReDoS resilience."""

from __future__ import annotations

import re
import time

import pytest

from security_controls.redaction_timing import assert_linear_cpu
from security_controls.secret_dlp_registry import SecretDlpRegistry
from security_controls.url_secret_boundary import (
    mask_signed_query_values,
    mask_url_userinfo,
)


def test_positive_control_quadratic_redos_shape_is_rejected(monkeypatch):
    # Deterministic O(N^2) CPU cost model to verify the harness catches quadratic growth.
    cpu_clock = 0.0

    def fake_thread_time() -> float:
        return cpu_clock

    def quadratic_scan(text: str) -> int:
        nonlocal cpu_clock
        n = len(text)
        cpu_clock += (n * n) * 1e-8
        return n

    monkeypatch.setattr(time, "thread_time", fake_thread_time)
    with pytest.raises(AssertionError):
        assert_linear_cpu(quadratic_scan, "a" * 500, "a" * 2_000, limit=8)


def test_positive_control_real_catastrophic_regex_is_rejected():
    evil = re.compile(r"^(a+)+$")  # Intentional ReDoS positive control for assert_linear_cpu()

    def slow_match(text: str) -> bool:
        return evil.match(text) is not None

    # Exponential backtracking (~16x work growth from 18 to 22 'a's) breaks linear limit=4.
    with pytest.raises(AssertionError):
        assert_linear_cpu(
            slow_match,
            "a" * 18 + "!",
            "a" * 22 + "!",
            limit=4,
            max_cpu_s=2.0,
        )


def test_positive_control_slow_cpu_ceiling_is_rejected(monkeypatch):
    cpu_clock = 0.0

    def slow_scan(text: str) -> None:
        nonlocal cpu_clock
        cpu_clock += len(text) * 0.125

    monkeypatch.setattr(time, "thread_time", lambda: cpu_clock)
    with pytest.raises(AssertionError, match="CPU ceiling"):
        assert_linear_cpu(slow_scan, "x", "xxxx", limit=8, max_cpu_s=0.25)


def test_positive_control_wall_clock_hang_guard(monkeypatch):
    wall_clock = 0.0

    def tick() -> float:
        nonlocal wall_clock
        wall_clock += 3.0
        return wall_clock

    monkeypatch.setattr(time, "perf_counter", tick)
    with pytest.raises(AssertionError, match="slow scan"):
        assert_linear_cpu(lambda s: s, "a", "aaaa", limit=8, max_wall_s=1.0)


@pytest.mark.parametrize(
    "builder",
    [
        lambda n: "abcdefgh-more " * n,
        lambda n: "secret_prefix_000 " * n + "synthetic_secret_val_001",
        lambda n: ("?next=" + "abcdefgh" * 2) * n,
    ],
    ids=["overlapping-suffixes", "dense-prefix-repeats", "repeated-secrets"],
)
def test_secret_dlp_registry_scales_linearly_on_hostile_inputs(builder):
    registry = SecretDlpRegistry()
    registry.register("short", "abcdefgh")
    registry.register("long", "abcdefgh-more")
    registry.register("tok", "synthetic_secret_val_001")
    assert_linear_cpu(registry.scrub_text, builder(250), builder(2_000), limit=16)


@pytest.mark.parametrize(
    "builder",
    [
        lambda n: "https://" + "a@" * n + "u:p/" + "a@u:p/" * n + "end@cdn.example",
        lambda n: "x://a:b@ " * n,
        lambda n: "https://" + "\\\\" * n + "u:p@example.com",
        lambda n: "https://s3.example/obj?" + "&".join(f"X-Amz-Signature=sig{i}" for i in range(n)),
    ],
    ids=["many-in-authority-ats", "many-schemes", "backslash-run", "many-signed-params"],
)
def test_url_secret_boundary_scales_linearly_on_hostile_inputs(builder):
    is_query = "X-Amz-Signature" in builder(1)
    scan = (
        (lambda s: mask_signed_query_values(s, "[REDACTED]"))
        if is_query
        else (lambda s: mask_url_userinfo(s, "[REDACTED]"))
    )
    assert_linear_cpu(scan, builder(500), builder(4_000), limit=16)


def test_nan_bounds_and_clock_fail_closed(monkeypatch):
    for bad in (float("nan"), float("inf")):
        with pytest.raises(ValueError, match="finite"):
            assert_linear_cpu(lambda s: s, "a", "aa", limit=bad)
        with pytest.raises(ValueError, match="finite"):
            assert_linear_cpu(lambda s: s, "a", "aa", limit=4, max_cpu_s=bad)
        with pytest.raises(ValueError, match="finite"):
            assert_linear_cpu(lambda s: s, "a", "aa", limit=4, max_wall_s=bad)

    monkeypatch.setattr(time, "thread_time", lambda: float("nan"))
    with pytest.raises(AssertionError, match="CPU ceiling"):
        assert_linear_cpu(lambda s: s, "a", "aa", limit=4)

    monkeypatch.undo()
    monkeypatch.setattr(time, "perf_counter", lambda: float("nan"))
    with pytest.raises(AssertionError, match="slow scan"):
        assert_linear_cpu(lambda s: s, "a", "aa", limit=4)

    monkeypatch.undo()
    # Let warmups return finite values, then return NaN for the scaling batch reads.
    calls = 0

    def nan_on_scaling() -> float:
        nonlocal calls
        calls += 1
        return 0.001 if calls <= 4 else float("nan")

    monkeypatch.setattr(time, "thread_time", nan_on_scaling)
    with pytest.raises(AssertionError):
        assert_linear_cpu(lambda s: s, "a", "aa", limit=4)
