"""Runtime credential redaction, using synthetic values only."""

import base64
import hashlib
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import quote, quote_plus

from security_controls.secret_dlp_registry import SecretDlpRegistry


def test_variants_and_safe_diagnostics():
    registry = SecretDlpRegistry()
    value = "demo /???+.*🦉"
    data = value.encode()
    variants = {
        value,
        quote_plus(value),
        quote(value, safe=""),
        base64.b64encode(data).decode(),
        base64.urlsafe_b64encode(data).decode(),
    }
    assert len(variants) == 5
    tag = "cookie:" + hashlib.sha256(data).hexdigest()[:8]
    assert registry.register("cookie", value) == tag
    output = registry.scrub_text(" | ".join(variants))
    assert output == " | ".join([f"[REDACTED:{tag}]"] * len(variants))
    for surface in (repr(registry), str(registry.stats()), output):
        for variant in variants:
            assert variant not in surface


def test_overlap_and_live_updates():
    registry = SecretDlpRegistry()
    short = registry.register("short", "abcdefgh")
    assert registry.scrub_text("abcdefgh") == f"[REDACTED:{short}]"
    long = registry.register("long", "abcdefgh-more")
    assert registry.scrub_text("abcdefgh-more abcdefgh") == (
        f"[REDACTED:{long}] [REDACTED:{short}]"
    )
    registry.register("shifted", "defgh-more-tail")
    assert "tail" not in registry.scrub_text("abcdefgh-more-tail")


def test_nested_keys_values_and_depth_cutoff():
    registry = SecretDlpRegistry()
    value = "dummy-value"
    marker = f"[REDACTED:{registry.register('api', value)}]"
    original = {value: [(value, None, 7), {"inner": value}]}
    assert registry.scrub_mapping(original) == {marker: [(marker, None, 7), {"inner": marker}]}
    assert value in original
    original[value].append(original)
    assert value not in repr(registry.scrub_mapping(original, max_depth=2))


def test_floor_duplicates_and_capacity():
    registry = SecretDlpRegistry(max_secrets=1)
    for ignored in ("", None, 42, "1234567"):
        assert registry.register("ignored", ignored) is None
    tag = registry.register("first", "12345678")
    assert tag
    assert registry.register("first", "12345678") == tag
    assert registry.register("second", "abcdefgh") is None
    assert registry.scrub_text("1234567 12345678") == f"1234567 [REDACTED:{tag}]"


def test_label_cannot_echo_secret():
    registry = SecretDlpRegistry()
    value = "synthetic_key"
    tag = registry.register(value, value)
    assert tag and value not in tag
    assert value not in registry.scrub_text(value)


def test_concurrent_register_and_scrub():
    registry = SecretDlpRegistry()

    def exercise(index):
        value = f"synthetic-{index:03d}"
        tag = registry.register("token", value)
        assert tag
        assert registry.scrub_text(value) == f"[REDACTED:{tag}]"
        return value

    with ThreadPoolExecutor(max_workers=8) as pool:
        values = list(pool.map(exercise, range(64)))
    assert registry.scrub_text(" ".join(values)).count("[REDACTED:") == len(values)
