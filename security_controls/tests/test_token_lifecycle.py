"""Offline tests with synthetic claims and an opaque test signature."""

import base64
import json
from unittest.mock import patch

import pytest

from security_controls import token_lifecycle as lifecycle


def _encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _token(payload: bytes, *, header: bytes = b'{"alg":"HS256"}') -> str:
    return ".".join((_encode(header), _encode(payload), _encode(b"\xfb\xff")))


def _jwt(exp, **claims) -> str:
    return _token(json.dumps({"exp": exp, **claims}).encode())


@pytest.mark.parametrize("exp", [0, 42, 1700000000.75])
def test_unpadded_base64url_numeric_exp(exp):
    token = _jwt(exp)
    assert "=" not in token and token.endswith(".-_8")
    result = lifecycle.decode_jwt_exp(token)
    assert isinstance(result, float)
    assert result == exp


def test_length_limit_is_inclusive():
    prefix = _jwt(42).rsplit(".", 1)[0] + "."
    token = prefix.ljust(8192, "A")
    # Keep the final segment a valid encoding on both sides of the limit.
    assert lifecycle.decode_jwt_exp(token) == 42
    assert lifecycle.decode_jwt_exp(token + "AAAA") is None


@pytest.mark.parametrize(
    "token", [None, 42, True, [], {}, b"bytes", "", "a.b", "a.b.c.d"]
)
def test_invalid_token_shape(token):
    assert lifecycle.decode_jwt_exp(token) is None
    assert lifecycle.token_time_remaining(token, now=0) is None
    assert lifecycle.is_token_expiring(token, now=0) is None


@pytest.mark.parametrize("index", [0, 1, 2])
@pytest.mark.parametrize("bad", ["", "x", "!", "+w", "/w", "é", "\n", "=abc"])
def test_all_segments_must_be_nonempty_base64url(index, bad):
    parts = _jwt(42).split(".")
    parts[index] = bad
    assert lifecycle.decode_jwt_exp(".".join(parts)) is None


@pytest.mark.parametrize(
    "data", [b"\xff", b"not json", b"null", b"[]", b'"string"', b"1"]
)
def test_header_and_payload_must_be_utf8_json_objects(data):
    assert lifecycle.decode_jwt_exp(_token(data)) is None
    assert lifecycle.decode_jwt_exp(_token(b'{"exp":42}', header=data)) is None


@pytest.mark.parametrize(
    "exp",
    [
        None,
        False,
        True,
        -0.1,
        "42",
        [],
        {},
        float("nan"),
        float("inf"),
        -float("inf"),
        10**400,
    ],
)
def test_invalid_exp(exp):
    assert lifecycle.decode_jwt_exp(_jwt(exp)) is None


@pytest.mark.parametrize(
    "payload",
    [
        b'{"iat":1}',
        b'{"exp":1e999}',
        b'{"exp":42,"other":NaN}',
        '{"exp":42}'.encode("utf-16"),
        pytest.param(b'{"exp":42,"other":' + b"[" * 4000, id="deep-unclosed-array"),
    ],
)
def test_missing_exp_or_invalid_json(payload):
    assert lifecycle.decode_jwt_exp(_token(payload)) is None


@pytest.mark.parametrize(
    ("exp", "remaining", "expiring"),
    [(99, -1, True), (100, 0, True), (400, 300, True), (400.25, 300.25, False)],
)
def test_signed_remaining_and_inclusive_lead(exp, remaining, expiring):
    token = _jwt(exp)
    assert lifecycle.token_time_remaining(token, now=100) == remaining
    assert lifecycle.is_token_expiring(token, now=100) is expiring
    assert lifecycle.is_token_expiring(token, now=100, lead_seconds=0) is (exp <= 100)


@pytest.mark.parametrize(
    "bad", [True, False, "1", float("inf"), -float("inf"), float("nan"), 10**400]
)
def test_invalid_time_arguments(bad):
    token = _jwt(100)
    assert lifecycle.token_time_remaining(token, now=bad) is None
    assert lifecycle.is_token_expiring(token, now=bad) is None
    assert lifecycle.is_token_expiring(token, now=0, lead_seconds=bad) is None


def test_negative_lead_is_invalid_but_negative_now_is_valid():
    assert lifecycle.is_token_expiring(_jwt(0), now=0, lead_seconds=-1) is None
    assert lifecycle.token_time_remaining(_jwt(0), now=-1) == 1


def test_default_clock_and_overflow():
    with patch.object(lifecycle, "time") as clock:
        clock.time.return_value = 99.5
        assert lifecycle.token_time_remaining(_jwt(100)) == 0.5
        clock.time.return_value = float("nan")
        assert lifecycle.is_token_expiring(_jwt(100)) is None
    assert lifecycle.token_time_remaining(_jwt(1e308), now=-1e308) is None


def test_mixed_jar_uses_one_clock_read_and_preserves_order():
    cookies = [
        {"name": "fresh", "value": _jwt(111)},
        {"name": "theme", "value": "dark"},
        {"name": "soon", "value": _jwt(110)},
        {"name": "bad", "value": _jwt(True)},
        {"name": "old", "value": _jwt(92)},
        {"name": "due", "value": _jwt(100)},
    ]
    with patch.object(lifecycle, "time") as clock:
        clock.time.return_value = 100
        report = lifecycle.inspect_cookie_jar_jwt_expiry(iter(cookies), lead_seconds=10)
        clock.time.assert_called_once_with()
    assert report == {
        "jwt_count": 4,
        "expiring_count": 3,
        "expired_count": 2,
        "soonest_remaining_s": -8.0,
        "entries": [
            {
                "name": "fresh",
                "exp": 111.0,
                "remaining_s": 11.0,
                "expiring": False,
                "expired": False,
            },
            {
                "name": "soon",
                "exp": 110.0,
                "remaining_s": 10.0,
                "expiring": True,
                "expired": False,
            },
            {
                "name": "old",
                "exp": 92.0,
                "remaining_s": -8.0,
                "expiring": True,
                "expired": True,
            },
            {
                "name": "due",
                "exp": 100.0,
                "remaining_s": 0.0,
                "expiring": True,
                "expired": True,
            },
        ],
    }


def test_empty_or_unusable_jar():
    empty = {
        "jwt_count": 0,
        "expiring_count": 0,
        "expired_count": 0,
        "soonest_remaining_s": None,
        "entries": [],
    }
    inspect = lifecycle.inspect_cookie_jar_jwt_expiry
    assert inspect([], now=0) == empty
    assert inspect([None, {}, {"value": 123}, {"value": _token(b"{}")}], now=0) == empty
    assert inspect([{"value": _jwt(42)}], now=False) == empty
    assert inspect([{"value": _jwt(42)}], now=0, lead_seconds=-1) == empty


def test_jar_never_discloses_token_parts_or_private_claims(caplog, capsys):
    private_claim = "synthetic-private-claim"
    payload = json.dumps({"exp": 123, "sub": private_claim}).encode()
    token = _token(payload)
    cookies = [
        {"name": name, "value": token} for name in ("session", token, token[:12], None)
    ]
    cookies.append({"name": "broken", "value": token + "!"})
    report = lifecycle.inspect_cookie_jar_jwt_expiry(cookies, now=0)
    assert report["jwt_count"] == 4
    assert report["entries"][0]["name"] == "session"
    captured = capsys.readouterr()
    output = (
        json.dumps(report) + repr(report) + captured.out + captured.err + caplog.text
    )
    for private in (token, token[:8], *token.split("."), payload.decode(), private_claim):
        assert private not in output


def test_jar_redacts_names_containing_another_cookies_token():
    other = _token(b'{"exp":20}', header=b'{ "alg":"HS256"}')
    cookies = [
        {"name": "copy-" + other, "value": _jwt(10)},
        {"name": "copy-" + other[:5], "value": _jwt(15)},
        {"name": "normal", "value": other},
    ]
    report = lifecycle.inspect_cookie_jar_jwt_expiry(iter(cookies), now=0)
    assert report["jwt_count"] == 3
    assert other[:5] not in json.dumps(report)
    assert report["entries"][-1]["name"] == "normal"
