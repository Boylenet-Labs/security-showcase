"""Per-domain Retry-After deadlines and adaptive request pacing."""
from __future__ import annotations

import math
import re
import sys
import threading
from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from email.utils import parsedate_to_datetime

# Longest wait one Retry-After may impose. A server (or a typo) asking for
# years must not park a domain for good; a day is past any real rate window.
MAX_RETRY_AFTER_S = 86400.0

_DELAY_SECONDS = re.compile(r"[0-9]+(?:\.[0-9]+)?\Z")
# Skip quoted policy names, including embedded commas and semicolons.
_RATE_FIELD = re.compile(
    r'"(?:[^"\\]|\\.)*"|(?:^|[,;])\s*(remaining|reset|r|t)\s*=([^,;"]*)'
    r'(?=[,;]|$)',
    re.IGNORECASE | re.ASCII,
)


def parse_retry_after(value: str, *, now: float) -> float:
    """Seconds to wait per RFC 7231 s7.1.3: ``delay-seconds`` or an
    ``HTTP-date``.  Malformed, negative, or non-finite values yield 0 (retry
    at the caller's normal cadence) -- never a permanent block:
    the result is capped at ``MAX_RETRY_AFTER_S``.
    """
    text = str(value).strip()
    if _DELAY_SECONDS.match(text):
        # digits only: float() alone also reads "1_0", "1e300" and "inf"
        delay = float(text)
    else:
        try:
            delay = parsedate_to_datetime(text).timestamp() - now
        except (TypeError, ValueError, OverflowError):
            return 0.0
    if not math.isfinite(delay):
        return 0.0
    return min(MAX_RETRY_AFTER_S, max(0.0, delay))


def _rate_fields(headers: Mapping[str, str]) -> Iterator[tuple[str, str]]:
    for key, value in headers.items():
        if not isinstance(key, str) or isinstance(value, bool):
            continue
        name = key.lower().removeprefix("x-")
        if name in ("ratelimit-remaining", "ratelimit-reset"):
            yield name.removeprefix("ratelimit-"), str(value).strip()
        elif name == "ratelimit" and isinstance(value, str):
            for match in _RATE_FIELD.finditer(value):
                if match[1]:
                    yield match[1].lower(), match[2].strip()


def parse_ratelimit_headers(
    headers: Mapping[str, str], *, now: float
) -> tuple[int | None, float | None]:
    """Combine quota windows using the least remaining and longest reset."""
    remaining = reset = None
    for field, text in _rate_fields(headers):
        if field in ("remaining", "r"):
            if not (text.isascii() and text.isdecimal()):
                continue
            try:
                count = int(text)
            except ValueError:  # Exceeds Python's integer conversion limit.
                continue
            remaining = count if remaining is None else min(remaining, count)
        elif _DELAY_SECONDS.fullmatch(text):
            delay = float(text)
            if delay > 1_000_000_000:
                delay -= now
            if math.isfinite(delay):
                delay = min(MAX_RETRY_AFTER_S, max(0.0, delay))
                reset = delay if reset is None else max(reset, delay)
    return remaining, reset


def _positive(value: float, default: float) -> float:
    """Require a positive finite number with a finite reciprocal for pacing."""
    if isinstance(value, bool):
        return default
    try:
        number = float(value)
    except (TypeError, ValueError, OverflowError):
        return default
    if number > 0 and math.isfinite(number) and math.isfinite(1 / number):
        return number
    return default


@dataclass
class _DomainState:
    rps: float
    blocked_until: float = -math.inf
    paced_until: float = -math.inf

    def delays(self, now: float) -> tuple[float, float]:
        if not math.isfinite(now):
            return 0.0, 1 / self.rps
        if self.blocked_until <= now:
            self.blocked_until = -math.inf
        if self.paced_until <= now:
            self.paced_until = -math.inf
        blocked = min(MAX_RETRY_AFTER_S, max(0.0, self.blocked_until - now))
        pacing = max(blocked, 1 / self.rps, min(self.paced_until - now, MAX_RETRY_AFTER_S))
        return blocked, pacing


class RateLimitAdapter:
    """Adapt each domain independently. All shared state is protected by one lock."""

    def __init__(
        self,
        initial_rps: float = 4.0,
        min_rps: float = 0.25,
        max_rps: float = 20.0,
        additive_inc: float = 0.25,
        multiplicative_dec: float = 0.5,
        low_water_remaining: int = 3,
    ) -> None:
        self._min = _positive(min_rps, 0.25)
        self._max = max(self._min, _positive(max_rps, 20.0))
        self._initial = min(self._max, max(self._min, _positive(initial_rps, 4.0)))
        self._inc = _positive(additive_inc, 0.25)
        factor = _positive(multiplicative_dec, 0.5)
        self._dec = factor if factor < 1 else 0.5
        # Keep the spacing denominator representable even for huge integer inputs.
        self._low_water = (
            min(low_water_remaining, sys.maxsize)
            if type(low_water_remaining) is int and low_water_remaining >= 0
            else 3
        )
        self._states: dict[str, _DomainState] = {}
        self._lock = threading.Lock()

    def rate_for(self, domain: str) -> float:
        """Return the current requests per second, including the initial rate."""
        with self._lock:
            state = self._states.get(domain.strip().lower())
            return state.rps if state else self._initial

    def observe(self, domain: str, status: int, headers: Mapping[str, str], *, now: float) -> float:
        """Update AIMD and return only the explicit block imposed by this response."""
        throttled = status in (429, 503)
        if status >= 400 and not throttled:
            return 0.0

        domain = domain.strip().lower()
        remaining, reset = parse_ratelimit_headers(headers, now=now)
        delay = None
        if throttled:
            retry = next(
                (v for k, v in headers.items() if isinstance(k, str) and k.lower() == "retry-after"),
                None,
            )
            delay = parse_retry_after(retry, now=now) if retry is not None else reset
        elif remaining == 0:
            delay = reset

        with self._lock:
            state = self._states.setdefault(domain, _DomainState(self._initial))
            if throttled or delay is not None:
                state.rps = max(self._min, state.rps * self._dec)
                # A 503 with no timing information leaves a standing block intact.
                if delay is not None or status == 429:
                    state.blocked_until = now + (delay or 0.0)
                    state.paced_until = -math.inf
                return delay or 0.0

            state.blocked_until = state.paced_until = -math.inf
            if remaining is not None and 0 < remaining <= self._low_water and reset:
                spacing = reset / (remaining + 1)
                if spacing > 1 / state.rps:
                    state.rps = max(self._min, 1 / spacing)
                    # Respect this window even if the rate hits its configured floor.
                    state.paced_until = now + spacing
            else:
                state.rps = min(self._max, state.rps + self._inc)
            return 0.0

    def delay_for(self, domain: str, *, now: float) -> float:
        """Return remaining wait for this domain only, and retire elapsed limits."""
        with self._lock:
            state = self._states.get(domain.strip().lower())
            return state.delays(now)[0] if state else 0.0

    def pacing_delay_for(self, domain: str, *, now: float) -> float:
        """Return the longest of the block, rate interval and quota spacing."""
        with self._lock:
            state = self._states.get(domain.strip().lower())
            return state.delays(now)[1] if state else 1 / self._initial

    def domain_snapshot(self, domain: str, *, now: float) -> dict[str, str | float]:
        """Read the rate and both waits from the same observation."""
        domain = domain.strip().lower()
        with self._lock:
            state = self._states.get(domain) or _DomainState(self._initial)
            blocked, pacing = state.delays(now)
            return {
                "domain": domain,
                "rps": state.rps,
                "blocked_for_s": blocked,
                "pacing_delay_s": pacing,
            }
