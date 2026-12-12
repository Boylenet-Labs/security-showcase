"""Per-domain Retry-After deadlines, rate feedback parsing, and AIMD adaptation."""

import math
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier

import pytest

from security_controls.rate_adapter import (
    MAX_RETRY_AFTER_S,
    RateLimitAdapter,
    parse_ratelimit_headers,
    parse_retry_after,
)

NOW = 1_700_000_000.0


def test_retry_after_paces_one_domain_without_blocking_another():
    """Removing the per-domain deadline would either retry early or stall both lanes."""
    adapter = RateLimitAdapter()
    assert adapter.observe("api.example", 429, {"Retry-After": "5"}, now=10) == 5
    assert adapter.delay_for("api.example", now=12) == 3
    assert adapter.delay_for("other.example", now=12) == 0
    assert adapter.delay_for("api.example", now=15) == 0
    assert adapter.observe("api.example", 200, {}, now=15) == 0


def test_retry_after_http_date_form_is_honoured():
    """RFC 7231 allows an HTTP-date; it must pace like the seconds form."""
    adapter = RateLimitAdapter()
    now = 1_700_000_000.0  # 2023-11-14T22:13:20Z
    delay = adapter.observe("d", 429, {"Retry-After": "Tue, 14 Nov 2023 22:13:50 GMT"}, now=now)
    assert delay == pytest.approx(30.0)
    assert adapter.delay_for("d", now=now + 10) == pytest.approx(20.0)
    assert adapter.observe("d", 429, {"Retry-After": "30"}, now=now) == 30.0


def test_success_before_deadline_recovers_immediately():
    """A 200 before the deadline clears the explicit wait immediately."""
    adapter = RateLimitAdapter()
    assert adapter.observe("api.example", 429, {"Retry-After": "10"}, now=10) == 10
    assert adapter.delay_for("api.example", now=12) == 8
    assert adapter.observe("api.example", 200, {}, now=12) == 0
    assert adapter.delay_for("api.example", now=12) == 0


@pytest.mark.parametrize(
    "value",
    [
        "1e999",
        "inf",
        "nan",
        "-inf",
        "-5",
        "garbage",
        "Tue, 14 Nov 1970 00:00:00 GMT",
        "Tue, 14 Nov 99999 00:00:00 GMT",
    ],
)
def test_malformed_negative_or_non_finite_retry_after_yields_zero(value):
    """A malformed header never blocks a domain forever or negatively."""
    adapter = RateLimitAdapter()
    now = 1_700_000_000.0
    assert adapter.observe("d", 429, {"Retry-After": value}, now=now) == 0.0
    assert adapter.delay_for("d", now=now) == 0
    assert adapter.delay_for("d", now=now + 1e12) == 0


@pytest.mark.parametrize(
    ("headers", "expected"),
    [
        ({}, (None, None)),
        ({"RaTeLiMiT-ReMaInInG": " 02 ", "ratelimit-reset": " 1.5 "}, (2, 1.5)),
        ({"X-RateLimit-Remaining": "0", "x-RATELIMIT-reset": "1700000012"}, (0, 12.0)),
        ({"RateLimit-Reset": "1699999999"}, (None, 0.0)),
        ({"RateLimit-Reset": "1000000000"}, (None, MAX_RETRY_AFTER_S)),
        ({"RateLimit-Reset": "99999999999"}, (None, MAX_RETRY_AFTER_S)),
        ({"RateLimit": "limit=100, remaining=2, reset=15"}, (2, 15.0)),
        ({"ratelimit": '"default";R=2;T=1700000015'}, (2, 15.0)),
        ({"RateLimit": '"a";r=1;t=4, "b";r=12;t=21'}, (1, 21.0)),
        ({"RateLimit": '"a;r=0;t=99;";r=4;t=7'}, (4, 7.0)),
        ({"RateLimit": "other=2, notremaining=0, reset=bad, r=1.5"}, (None, None)),
        (
            {
                "RateLimit": '"a";r=3;t=999999',
                "X-RateLimit-Remaining": "8",
                "RateLimit-Remaining": "1",
                "RateLimit-Reset": "10",
            },
            (1, MAX_RETRY_AFTER_S),
        ),
        (
            {
                "RateLimit": "remaining=5,reset=6",
                "X-RateLimit-Remaining": "2",
                "X-RateLimit-Reset": "32",
                "RateLimit-Reset": "8",
            },
            (2, 32.0),
        ),
    ],
)
def test_parse_rate_windows(headers, expected):
    assert parse_ratelimit_headers(headers, now=NOW) == expected


@pytest.mark.parametrize(
    "bad",
    [
        "",
        "-1",
        "+2",
        "NaN",
        "inf",
        "-Inf",
        "1e300",
        "1_0",
        "3s",
        "9" * 5000,
        True,
        False,
        None,
        float("nan"),
        float("inf"),
    ],
)
def test_invalid_fields_do_not_hide_valid_feedback(bad):
    headers = {"RateLimit-Remaining": bad, "RateLimit-Reset": bad}
    assert parse_ratelimit_headers(headers, now=NOW) == (None, None)
    headers["RateLimit"] = '"ok";r=6;t=10'
    assert parse_ratelimit_headers(headers, now=NOW) == (6, 10.0)


@pytest.mark.parametrize("status", [429, 503])
def test_multiplicative_decrease_and_additive_recovery(status):
    adapter = RateLimitAdapter(
        initial_rps=8,
        min_rps=1,
        max_rps=9,
        multiplicative_dec=0.25,
        additive_inc=3,
    )
    assert adapter.rate_for("d") == 8
    for expected in (2, 1, 1):
        assert adapter.observe("d", status, {}, now=0) == 0
        assert adapter.rate_for("d") == expected
        assert adapter.pacing_delay_for("d", now=0) == 1 / expected
    for expected in (4, 7, 9, 9):
        assert adapter.observe("d", 302, {}, now=1) == 0
        assert adapter.rate_for("d") == expected


@pytest.mark.parametrize("status", [429, 503])
def test_reset_fallback_and_retry_after_precedence(status):
    adapter = RateLimitAdapter()
    headers = {"X-RateLimit-Reset": "1700000030"}
    assert adapter.observe("d", status, headers, now=NOW) == 30
    assert adapter.delay_for("d", now=NOW + 5) == 25
    headers["rEtRy-AfTeR"] = "2.5"
    assert adapter.observe("d", status, headers, now=NOW) == 2.5
    assert adapter.rate_for("d") == 1
    assert adapter.pacing_delay_for("d", now=NOW + 2) == 1
    headers["rEtRy-AfTeR"] = "malformed"
    assert adapter.observe("d", status, headers, now=NOW) == 0
    assert adapter.delay_for("d", now=NOW) == 0


def test_exhausted_quota_blocks_only_the_normalized_domain():
    adapter = RateLimitAdapter()
    assert adapter.observe(" API.Example ", 200, {"RateLimit": '"a";r=0;t=12'}, now=5) == 12
    assert adapter.domain_snapshot("Api.Example ", now=8) == {
        "domain": "api.example",
        "rps": 2.0,
        "blocked_for_s": 9.0,
        "pacing_delay_s": 9.0,
    }
    assert adapter.domain_snapshot("other", now=8) == {
        "domain": "other",
        "rps": 4.0,
        "blocked_for_s": 0.0,
        "pacing_delay_s": 0.25,
    }
    assert adapter.delay_for("api.example", now=17) == 0
    assert adapter.pacing_delay_for("api.example", now=17) == 0.5


def test_low_water_limits_spacing_without_creating_a_retry_after_block():
    adapter = RateLimitAdapter(low_water_remaining=2)
    headers = {"RateLimit": "remaining=2,reset=6"}
    assert adapter.observe("d", 200, headers, now=10) == 0
    assert adapter.rate_for("d") == 0.5
    assert adapter.delay_for("d", now=10) == 0
    assert adapter.pacing_delay_for("d", now=10) == 2
    assert adapter.observe("d", 200, {"RateLimit": "r=1;t=20"}, now=12) == 0
    assert adapter.rate_for("d") == 0.25
    assert adapter.pacing_delay_for("d", now=12) == 10
    assert adapter.pacing_delay_for("d", now=13) == 9
    assert adapter.pacing_delay_for("other", now=13) == 0.25
    adapter.observe("d", 200, {"RateLimit": "r=3;t=20"}, now=14)
    assert adapter.rate_for("d") == 0.5
    assert adapter.pacing_delay_for("d", now=14) == 2


@pytest.mark.parametrize("feedback", ["r=0", "t=30", "r=2;t=0", "r=4;t=30"])
def test_success_recovers_without_a_constrained_window(feedback):
    adapter = RateLimitAdapter()
    assert adapter.observe("d", 200, {"RateLimit": feedback}, now=0) == 0
    assert adapter.rate_for("d") == 4.25


def test_legacy_deadlines_and_error_recovery():
    assert MAX_RETRY_AFTER_S == 86400.0
    date = "Tue, 14 Nov 2023 22:13:50 GMT"
    assert parse_retry_after(date, now=NOW) == 30.0
    adapter = RateLimitAdapter()
    assert adapter.observe("D", 429, {"Retry-After": date}, now=NOW) == 30
    assert adapter.observe("d", 503, {}, now=NOW + 1) == 0
    assert adapter.observe("d", 500, {"RateLimit": "r=0;t=99"}, now=NOW + 2) == 0
    assert adapter.rate_for("d") == 1
    assert adapter.delay_for("d", now=NOW + 3) == 27
    assert adapter.observe("d", 200, {}, now=NOW + 3) == 0
    assert adapter.delay_for("d", now=NOW + 3) == 0
    assert adapter.observe("d", 429, {"Retry-After": "30"}, now=NOW) == 30
    assert adapter.observe("d", 429, {}, now=NOW) == 0
    assert adapter.delay_for("d", now=NOW) == 0


@pytest.mark.parametrize("bad", [True, False, math.nan, math.inf, -math.inf, -1, 0, None, "bad"])
def test_invalid_settings_fall_back_to_safe_rates(bad):
    adapter = RateLimitAdapter(
        initial_rps=bad,
        min_rps=bad,
        max_rps=bad,
        additive_inc=bad,
        multiplicative_dec=bad,
        low_water_remaining=bad,
    )
    assert adapter.rate_for("d") == 4
    adapter.observe("d", 429, {}, now=0)
    assert adapter.rate_for("d") == 2
    adapter.observe("d", 200, {}, now=0)
    assert adapter.rate_for("d") == 2.25
    assert math.isfinite(adapter.pacing_delay_for("d", now=0))


def test_bounds_and_extreme_inputs_keep_pacing_finite():
    assert RateLimitAdapter(initial_rps=80).rate_for("d") == 20
    assert RateLimitAdapter(initial_rps=0.1).rate_for("d") == 0.25
    for adapter in (
        RateLimitAdapter(min_rps=5, max_rps=1),
        RateLimitAdapter(min_rps=1e-320, initial_rps=1e-320),
        RateLimitAdapter(multiplicative_dec=2, initial_rps=10**500),
    ):
        initial = adapter.rate_for("d")
        adapter.observe("d", 503, {}, now=0)
        assert 0 < adapter.rate_for("d") <= initial
        assert 0 < adapter.pacing_delay_for("d", now=0) < math.inf


def test_huge_quota_and_invalid_clock_readings_cannot_make_wait_infinite():
    adapter = RateLimitAdapter(low_water_remaining=10**400)
    headers = {"RateLimit-Remaining": "9" * 350, "RateLimit-Reset": "1"}
    assert adapter.observe("d", 200, headers, now=0) == 0
    assert adapter.observe("d", 429, {"Retry-After": "12"}, now=1) == 12
    for now in (-math.inf, math.inf, math.nan):
        assert 0 <= adapter.pacing_delay_for("d", now=now) < math.inf
    assert adapter.delay_for("d", now=2) == 11


def test_concurrent_observers_do_not_lose_updates_or_mix_domains():
    workers = 8
    iterations = 250
    adapter = RateLimitAdapter(max_rps=1000)
    barrier = Barrier(workers)

    def observe_many(index):
        barrier.wait(timeout=10)
        for _ in range(iterations):
            adapter.observe(" Shared " if index % 2 else "shared", 200, {}, now=0)
            adapter.observe(str(index), 429, {"Retry-After": str(index + 1)}, now=0)
            snapshot = adapter.domain_snapshot("shared", now=0)
            assert snapshot["pacing_delay_s"] == 1 / snapshot["rps"]

    with ThreadPoolExecutor(max_workers=workers) as pool:
        list(pool.map(observe_many, range(workers)))
    assert adapter.rate_for("shared") == 4 + workers * iterations * 0.25
    for index in range(workers):
        assert adapter.rate_for(str(index)) == 0.25
        assert adapter.delay_for(str(index), now=0) == index + 1
