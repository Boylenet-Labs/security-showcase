"""Read unverified JWT expiry hints for scheduling. Never use them for authentication."""

from __future__ import annotations

import base64
import json
import math
import time
from collections.abc import Iterable, Mapping
from typing import TypedDict


class _ExpiryEntry(TypedDict):
    name: str
    exp: float
    remaining_s: float
    expiring: bool
    expired: bool


def _finite_number(value: object) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    try:
        number = float(value)
    except OverflowError:
        return None
    return number if math.isfinite(number) else None


def _decode_segment(segment: str) -> bytes:
    # Round-trip to reject ignored characters, non-URL alphabets and stray pad bits.
    data = base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4))
    canonical = base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")
    if not data or canonical != segment:
        raise ValueError("Invalid compact JWS segment")
    return data


def _reject_constant(_: str) -> None:
    # json.loads otherwise accepts the non-JSON literals NaN and +/-Infinity.
    raise ValueError("Invalid JSON constant")


def _decode_object(segment: str) -> dict[str, object]:
    data = _decode_segment(segment).decode("utf-8")
    obj = json.loads(data, parse_constant=_reject_constant)
    if not isinstance(obj, dict):
        raise ValueError("Expected a JSON object")
    return obj


def decode_jwt_exp(token: str) -> float | None:
    """Return a finite, nonnegative exp from a compact JWS without verifying it."""
    if not isinstance(token, str) or len(token) > 8192 or token.count(".") != 2:
        return None
    header, payload, signature = token.split(".")
    try:
        _decode_segment(signature)
        _decode_object(header)
        claims = _decode_object(payload)
    except (ValueError, RecursionError):
        return None
    exp = _finite_number(claims.get("exp"))
    return exp if exp is not None and exp >= 0 else None


def _now(now: float | None) -> float | None:
    return _finite_number(time.time() if now is None else now)


def token_time_remaining(token: str, *, now: float | None = None) -> float | None:
    """Return signed seconds to expiry, or None for an unusable token or clock."""
    exp = decode_jwt_exp(token)
    current = _now(now)
    if exp is None or current is None:
        return None
    return _finite_number(exp - current)


def is_token_expiring(
    token: str, *, lead_seconds: float = 300.0, now: float | None = None
) -> bool | None:
    """Include already expired tokens and the exact lead-time boundary."""
    lead = _finite_number(lead_seconds)
    if lead is None or lead < 0:
        return None
    remaining = token_time_remaining(token, now=now)
    return None if remaining is None else remaining <= lead


def _expiry_entries(
    cookies: Iterable[Mapping[str, object]], current: float, lead: float
) -> list[_ExpiryEntry]:
    entries: list[_ExpiryEntry] = []
    prefixes = set()
    for cookie in cookies:
        if not isinstance(cookie, Mapping):
            continue
        token = cookie.get("value")
        if not isinstance(token, str):
            continue
        exp = decode_jwt_exp(token)
        if exp is None:
            continue
        # Three characters cover the first two header bytes, even for "{}".
        prefixes.add(token[:3])
        remaining = exp - current
        if not math.isfinite(remaining):
            continue
        name = cookie.get("name")
        if not isinstance(name, str) or token.startswith(name):
            name = ""
        entries.append(
            {
                "name": name,
                "exp": exp,
                "remaining_s": remaining,
                "expiring": remaining <= lead,
                "expired": remaining <= 0,
            }
        )

    # A name may contain a value from a later cookie, even in a one-shot iterable.
    for entry in entries:
        if any(prefix in entry["name"] for prefix in prefixes):
            entry["name"] = ""
    return entries


def inspect_cookie_jar_jwt_expiry(
    cookies: Iterable[Mapping[str, object]],
    *,
    lead_seconds: float = 300.0,
    now: float | None = None,
) -> dict[str, object]:
    """Summarize expiry at one instant. Invalid timing options yield an empty report."""
    current = _now(now)
    lead = _finite_number(lead_seconds)
    entries: list[_ExpiryEntry] = []
    if current is not None and lead is not None and lead >= 0:
        entries = _expiry_entries(cookies, current, lead)
    return {
        "jwt_count": len(entries),
        "expiring_count": sum(entry["expiring"] for entry in entries),
        "expired_count": sum(entry["expired"] for entry in entries),
        "soonest_remaining_s": min(
            (entry["remaining_s"] for entry in entries), default=None
        ),
        "entries": entries,
    }
