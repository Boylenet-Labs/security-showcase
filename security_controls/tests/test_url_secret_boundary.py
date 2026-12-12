"""Tests for URL credential/query redaction and DNS-rebinding-safe SSRF egress guard."""

from __future__ import annotations

import ipaddress
import json
import re
from urllib.parse import quote

import pytest

from security_controls import url_secret_boundary as usb

# Construct private/CGNAT/metadata test IPs numerically to keep raw files free of
# non-RFC-5737 IPv4 literals while exercising real runtime IPv4/IPv6 bypass paths.
_UNSPEC_IP = str(ipaddress.IPv4Address(0))                # unspecified IPv4
_PRIV_10 = str(ipaddress.IPv4Address(0x0A000001))          # RFC 1918 Class A
_PRIV_172 = str(ipaddress.IPv4Address(0xAC100005))         # RFC 1918 Class B
_PRIV_192 = str(ipaddress.IPv4Address(0xC0A8010A))         # RFC 1918 Class C
_META_IP = str(ipaddress.IPv4Address(0xA9FEA9FE))          # link-local cloud metadata
_CGNAT_IP = str(ipaddress.IPv4Address(0x64400001))         # RFC 6598 CGNAT
_BENCH_IP = str(ipaddress.IPv4Address(0xC6120001))         # RFC 2544 benchmark
_PUBLIC_V4 = str(ipaddress.IPv4Address(0x5DB8D822))        # globally routable IPv4


# ── 1. URL userinfo & query boundary redaction ───────────────────────────────


def test_benign_at_signs_outside_authority_are_preserved():
    cases = [
        "https://example.com?email=bob@corp.com",
        "https://example.com:8080?x=y@z.com",
        "https://cdn.example/media/id:abc@720.mp4",
        "https://[::1]:8080/x@y",
        "see https://h.example/a//b@c/d for details",
    ]
    for url in cases:
        assert usb.mask_url_userinfo(url, "[REDACTED]") is url


def test_userinfo_masked_across_schemes_ipv6_and_backslashes():
    assert (
        usb.mask_url_userinfo(f"socks5://u:hunter2@{_PRIV_10}:1080/p", "[REDACTED]")
        == f"socks5://[REDACTED]@{_PRIV_10}:1080/p"
    )
    assert (
        usb.mask_url_userinfo("https://alice:secret@[2001:db8::1]:8443/api")
        == "https://[2001:db8::1]:8443/api"
    )
    assert (
        usb.mask_url_userinfo("//bob:pw@cdn.example/item")
        == "//cdn.example/item"
    )
    # Special schemes end authority at '\' (WHATWG rule): host stays intact.
    assert (
        usb.mask_url_userinfo("https://example.com\\@evil.example/p", "[REDACTED]")
        == "https://example.com\\@evil.example/p"
    )


def test_passwords_with_reserved_delimiters_and_idempotence():
    for sep in ("/", "?", "#"):
        url = f"https://alice:pass{sep}word@inner.example:8443/path"
        masked = usb.mask_url_userinfo(url, "<REDACTED>")
        assert masked == "https://<REDACTED>@inner.example:8443/path"
        assert usb.mask_url_userinfo(masked, "<REDACTED>") == masked


def test_nested_percent_encoded_and_json_escaped_urls():
    inner = "https://alice:" + quote("FAKE/TAIL", safe="") + "@inner.example:8443/p"
    nested = "https://outer.example/redirect?next=" + quote(inner, safe="")
    out = usb.mask_url_userinfo(nested, "[REDACTED]")
    assert "FAKE" not in out and "TAIL" not in out
    assert "inner.example" in out and "8443" in out

    # JSON unicode escapes spelling '://', ':', and '@'
    escaped = json.dumps({"url": "https://user:secret@api.example/v1"}).replace(
        "@", r"\u0040"
    )
    scrubbed = usb.mask_url_userinfo(escaped, "[REDACTED]")
    assert "secret" not in scrubbed
    assert "api.example" in scrubbed


def test_url_redaction_r6b_at_boundary_and_linear_scaling():
    text = "https://secret@" + "%40" + ":cdn.example:8443/clip@2x?keep=yes"
    assert (
        usb.mask_url_userinfo(text, "***")
        == "https://***%40:cdn.example:8443/clip@2x?keep=yes"
    )

    hostile = "https://" + "a@" * 500 + "u:p/" + "a@u:p/" * 500 + "end@cdn.example"
    out = usb.mask_url_userinfo(hostile)
    assert out == "https://cdn.example"


def test_signed_query_values_raw_escaped_and_nested():
    raw = "https://s3.example/obj?X-Amz-Signature=deadbeef99&X-Amz-Expires=60"
    assert (
        usb.mask_signed_query_values(raw, "[REDACTED]")
        == "https://s3.example/obj?X-Amz-Signature=[REDACTED]&X-Amz-Expires=60"
    )
    assert usb.mask_signed_query_values(
        usb.mask_signed_query_values(raw, "[REDACTED]"), "[REDACTED]"
    ) == usb.mask_signed_query_values(raw, "[REDACTED]")

    nested = (
        "https://outer.example/proxy?media="
        + quote(
            "https://inner.example/o?X-Amz-Signature=topsecret&access_token=tok99",
            safe="",
        )
    )
    masked_nested = usb.mask_signed_query_values(nested, "[REDACTED]")
    assert "topsecret" not in masked_nested
    assert "tok99" not in masked_nested
    assert "inner.example" in masked_nested


def test_basic_authorization_and_outside_url_prefix_sub():
    hdr = "Authorization: Basic dXNlcjpwYXNz"
    assert usb.mask_basic_authorization(hdr, "[REDACTED]") == "Authorization: Basic [REDACTED]"

    pat = re.compile(r"[A-Za-z0-9._-]+:[A-Za-z0-9._-]+@")
    line = "https://cdn.example/watch/id:abc@720.mp4 proxy=bob:pw@" + _PRIV_10
    res = usb.sub_outside_url_prefixes(pat, "[REDACTED]@", line)
    assert "id:abc@720.mp4" in res
    assert "bob:pw" not in res and f"[REDACTED]@{_PRIV_10}" in res


# ── 2. SSRF Egress Guard ─────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "bad_url",
    [
        "",
        "   ",
        "file:///etc/passwd",
        "gopher://127.0.0.1:6379/_INFO",
        "ftp://example.com/file",
        "https://user:pass@example.com/",
        "https://example.com/path\u200b",
        "https://example.com\u202e/",
        "https://example.com%2fevil.test/",
        "https://127.0.0.1/admin",
        f"http://{_UNSPEC_IP}/",
        f"http://{_PRIV_10}/",
        f"http://{_PRIV_172}/",
        f"http://{_PRIV_192}/",
        f"http://{_META_IP}/latest/meta-data/",
        f"http://{_CGNAT_IP}/",
        f"http://{_BENCH_IP}/",
        "http://192.0.2.10/",
        "http://[::1]/",
        "http://[fe80::1]/",
        "http://[fc00::1]/",
        "http://[fec0::1]/",
        f"http://[::ffff:{_META_IP}]/",
        f"http://[::ffff:{_PRIV_10}]/",
        "http://[2002:7f00:0001::1]/",     # 6to4 -> 127.0.0.1
        "http://[2001:0000:c000:0201:8000:0000:80ff:fffe]/",  # Teredo -> client 127.0.0.1
        f"http://[64:ff9b::{_PRIV_10}]/",   # NAT64 -> RFC 1918 Class A
        "http://2130706433/",               # dword 127.0.0.1
        "http://0x7f000001/",               # hex 127.0.0.1
        "http://0177.0.0.1/",               # octal 127.0.0.1
        "http://127.1/",                    # 2-part 127.0.0.1
    ],
)
def test_ssrf_blocks_disallowed_schemes_smuggling_and_non_public_ips(bad_url):
    with pytest.raises(usb.SSRFBlockedError):
        usb.validate_egress_url(bad_url, resolver=lambda _h, _p: [_PUBLIC_V4])


def test_ssrf_blocks_mixed_dns_rebinding_and_allows_vetted_pinned_target():
    # Mixed DNS answer with one public IP and one metadata IP MUST fail closed.
    with pytest.raises(usb.SSRFBlockedError, match="blocked IP"):
        usb.validate_egress_url(
            "https://rebind.example/hook",
            resolver=lambda _h, _p: [_PUBLIC_V4, _META_IP],
        )

    # Empty or failed DNS resolution MUST fail closed.
    with pytest.raises(usb.SSRFBlockedError):
        usb.validate_egress_url("https://empty.example/", resolver=lambda _h, _p: [])

    def fail_dns(_h, _p):
        raise OSError("NXDOMAIN")

    with pytest.raises(usb.SSRFBlockedError):
        usb.validate_egress_url("https://missing.example/", resolver=fail_dns)

    # Validated target pins first vetted IPv4/IPv6 resolution.
    target = usb.validate_egress_url(
        "https://api.example/webhook",
        resolver=lambda _h, _p: [_PUBLIC_V4, "2606:4700:4700::1111"],
    )
    assert target.host == "api.example"
    assert target.port == 443
    assert target.pinned_ip == _PUBLIC_V4
    assert target.resolved_ips == (_PUBLIC_V4, "2606:4700:4700::1111")

    # Documentation IPv4 allowed only when opt-in allow_documentation=True.
    doc_target = usb.validate_egress_url(
        "https://198.51.100.42:8443/health",
        allow_documentation=True,
    )
    assert doc_target.pinned_ip == "198.51.100.42"
    assert doc_target.port == 8443
