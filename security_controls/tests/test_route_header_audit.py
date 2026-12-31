"""Unit tests for security_controls.route_header_audit."""
from __future__ import annotations

import hashlib
import hmac
import re

import pytest

from security_controls.route_header_audit import (
    CRITICAL,
    HIGH,
    INFO,
    MEDIUM,
    REQUIRED_HEADERS,
    CspParseError,
    CspViolation,
    HeaderAuditFinding,
    RouteAuditReport,
    audit_cors_headers,
    audit_flask_source_hooks,
    audit_route_headers,
    audit_set_cookie_flags,
    evaluate_csp_policy,
    evaluate_permissions_policy,
    parse_csp_directives,
    parse_permissions_policy,
    redact_hash8,
    score_route_posture,
    split_csp_policies,
)

STRICT_CSP = (
    "default-src 'none'; script-src 'self'; object-src 'none'; "
    "style-src 'self'; base-uri 'self'; frame-ancestors 'none'"
)


def _compliant_headers() -> dict[str, str]:
    return {
        "Content-Security-Policy": STRICT_CSP,
        "Strict-Transport-Security": "max-age=31536000; includeSubDomains; preload",
        "X-Content-Type-Options": "nosniff",
        "X-Frame-Options": "DENY",
        "Referrer-Policy": "strict-origin-when-cross-origin",
        "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    }


class _MultiHeaders:
    """Minimal werkzeug-style multi-header container preserving duplicate keys."""

    def __init__(self, pairs: list[tuple[str, str]]) -> None:
        self._pairs = list(pairs)

    def items(self) -> list[tuple[str, str]]:
        return list(self._pairs)


# ── 1. Route & Hook Security Header Posture Auditor ──────────────────────────


def test_compliant_route_positive_control() -> None:
    report = audit_route_headers(_compliant_headers(), route="/api/status")
    assert isinstance(report, RouteAuditReport)
    assert report.ok is True
    assert report.fail_closed is False
    assert report.score == 100
    assert report.findings == ()
    assert frozenset(REQUIRED_HEADERS) <= report.header_names


def test_case_insensitive_normalization_and_ows_trimming() -> None:
    headers = {
        "  CONTENT-SECURITY-POLICY  ": f"\t{STRICT_CSP}  ",
        "strict-transport-security": " max-age=31536000; includeSubDomains ",
        "X-CONTENT-TYPE-OPTIONS": "  NOSNIFF\t",
        "x-frame-options": " sameorigin ",
        "Referrer-Policy": " STRICT-ORIGIN ",
        "Permissions-Policy": "camera=()",
    }
    report = audit_route_headers(headers, route="/normalized")
    assert report.ok is True
    assert report.score == 100
    assert report.findings == ()
    assert "x-content-type-options" in report.header_names


def test_header_spec_supports_multi_headers_and_pair_iterables() -> None:
    cookie = "__Host-sid=synthetic-multi-01; HttpOnly; Secure; SameSite=Strict; Path=/"
    pairs = [
        ("Content-Security-Policy", STRICT_CSP),
        ("Strict-Transport-Security", "max-age=31536000; includeSubDomains"),
        ("X-Content-Type-Options", "nosniff"),
        ("X-Frame-Options", "DENY"),
        ("Referrer-Policy", "no-referrer"),
        ("Permissions-Policy", "camera=()"),
        ("Set-Cookie", cookie),
        ("Set-Cookie", "__Secure-prefs=synthetic-multi-02; HttpOnly; Secure; SameSite=Lax"),
    ]
    report_multi = audit_route_headers(_MultiHeaders(pairs), route="/multi")
    report_iter = audit_route_headers(tuple(pairs), route="/iter")
    assert report_multi.ok is True
    assert report_iter.ok is True
    assert report_multi.score == 100
    assert report_iter.score == 100
    assert sum(1 for name, _ in report_multi.headers if name == "set-cookie") == 2


@pytest.mark.parametrize("empty_spec", [{}, [], (), iter(())])
def test_empty_header_spec_fails_closed(empty_spec: object) -> None:
    report = audit_route_headers(empty_spec, route="/empty")
    assert report.fail_closed is True
    assert report.ok is False
    assert report.score == 0
    assert report.codes() == ("EMPTY_HEADER_SPEC",)
    assert report.findings[0].severity == CRITICAL


@pytest.mark.parametrize("bad_spec", [None, "Content-Type: text/plain", b"raw", 42, [("solo",)]])
def test_unparseable_header_spec_fails_closed(bad_spec: object) -> None:
    report = audit_route_headers(bad_spec, route="/bad")
    assert report.fail_closed is True
    assert report.ok is False
    assert report.score == 0
    assert report.codes() == ("UNPARSEABLE_HEADER_SPEC",)
    assert report.findings[0].severity == CRITICAL


def test_invalid_header_name_value_and_crlf_injection() -> None:
    injected_canary = "nosniff\r\nX-Injected: synthetic-canary-split"
    headers = list(_compliant_headers().items()) + [
        ("Bad Header", "value"),
        ("X-Numeric", 123),
        ("X-Extra", injected_canary),
    ]
    report = audit_route_headers(headers, route="/inject")
    assert report.ok is False
    assert "HEADER_INJECTION" in report.codes()
    assert "INVALID_HEADER_NAME" in report.codes()
    assert "INVALID_HEADER_VALUE" in report.codes()
    inj = next(f for f in report.findings if f.code == "HEADER_INJECTION")
    assert inj.severity == CRITICAL
    assert "synthetic-canary-split" not in inj.message
    assert redact_hash8(injected_canary) in inj.message


def test_missing_required_headers_and_report_only_hint() -> None:
    report = audit_route_headers(
        {"Content-Security-Policy-Report-Only": STRICT_CSP},
        route="/report-only",
        require_hsts=True,
    )
    assert report.ok is False
    csp_missing = [
        f
        for f in report.findings
        if f.code == "MISSING_REQUIRED_HEADER" and f.header == "content-security-policy"
    ]
    assert len(csp_missing) == 1
    assert csp_missing[0].severity == HIGH
    assert "Report-Only" in csp_missing[0].message
    hsts_missing = [
        f
        for f in report.findings
        if f.code == "MISSING_REQUIRED_HEADER" and f.header == "strict-transport-security"
    ]
    assert hsts_missing[0].severity == HIGH

    dev_report = audit_route_headers(
        {"X-Content-Type-Options": "nosniff"},
        route="/local-http",
        require_hsts=False,
    )
    hsts_dev = [
        f
        for f in dev_report.findings
        if f.code == "MISSING_REQUIRED_HEADER" and f.header == "strict-transport-security"
    ]
    assert hsts_dev[0].severity == INFO


def test_missing_xfo_is_info_when_frame_ancestors_present() -> None:
    headers = _compliant_headers()
    del headers["X-Frame-Options"]
    report = audit_route_headers(headers, route="/fa")
    assert report.ok is True
    assert report.score == 100
    xfo = [f for f in report.findings if f.header == "x-frame-options"]
    assert len(xfo) == 1
    assert xfo[0].severity == INFO
    assert xfo[0].code == "MISSING_REQUIRED_HEADER"


def test_conflicting_duplicate_singleton_header_flagged() -> None:
    pairs = list(_compliant_headers().items()) + [("X-Frame-Options", "SAMEORIGIN")]
    report = audit_route_headers(pairs, route="/dup")
    assert report.ok is False
    assert "CONFLICTING_DUPLICATE_HEADER" in report.codes()


def test_hsts_xcto_xfo_and_referrer_validation() -> None:
    headers = {
        "Content-Security-Policy": STRICT_CSP,
        "Strict-Transport-Security": "max-age=60; preload",
        "X-Content-Type-Options": "sniff",
        "X-Frame-Options": "ALLOW-FROM https://example.test",
        "Referrer-Policy": "no-referrer, unsafe-url",
        "Permissions-Policy": "camera=()",
    }
    report = audit_route_headers(headers, route="/weak-headers")
    codes = set(report.codes())
    assert {
        "HSTS_SHORT_MAX_AGE",
        "HSTS_PRELOAD_INELIGIBLE",
        "XCTO_INVALID",
        "XFO_INVALID",
        "REFERRER_POLICY_WEAK",
    } <= codes

    # HSTS max-age=0 and duplicate directives
    disabled = _compliant_headers()
    disabled["Strict-Transport-Security"] = "max-age=0"
    assert "HSTS_DISABLED" in audit_route_headers(disabled).codes()

    dup_hsts = _compliant_headers()
    dup_hsts["Strict-Transport-Security"] = "max-age=31536000; max-age=31536000"
    assert "HSTS_INVALID" in audit_route_headers(dup_hsts).codes()


def test_referrer_policy_invalid_vs_last_token_wins() -> None:
    bad_ref = _compliant_headers()
    bad_ref["Referrer-Policy"] = "not-a-real-policy"
    assert "REFERRER_POLICY_INVALID" in audit_route_headers(bad_ref).codes()

    ok_ref = _compliant_headers()
    ok_ref["Referrer-Policy"] = "unsafe-url, strict-origin-when-cross-origin"
    assert audit_route_headers(ok_ref).ok is True


def test_flask_after_request_ast_positive_control() -> None:
    source = """
CSP_BASE = "default-src 'none'; script-src 'self'; "
CSP_TAIL = "object-src 'none'; style-src 'self'; base-uri 'self'; frame-ancestors 'none'"

@app.after_request
def harden_response(resp):
    resp.headers["Content-Security-Policy"] = CSP_BASE + CSP_TAIL
    resp.headers.setdefault(
        "Strict-Transport-Security",
        "; ".join(["max-age=31536000", "includeSubDomains", "preload"]),
    )
    resp.headers.set("X-Content-Type-Options", "nosniff")
    resp.headers.update({"X-Frame-Options": "DENY", "Referrer-Policy": "no-referrer"})
    resp.headers.extend([("Permissions-Policy", "camera=(), microphone=(), geolocation=()")])
    return resp
"""
    report = audit_flask_source_hooks(source, filename="app.py")
    assert report.ok is True
    assert report.fail_closed is False
    assert report.score == 100
    assert report.hooks == ("harden_response",)
    assert report.findings == ()


def test_flask_after_request_imperative_and_blueprint_hooks() -> None:
    source = """
async def apply_headers(response):
    response.headers["Content-Security-Policy"] = (
        "default-src 'none'; script-src 'self'; object-src 'none'; "
        "base-uri 'self'; frame-ancestors 'none'"
    )
    response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "SAMEORIGIN"
    response.headers["Referrer-Policy"] = "strict-origin"
    response.headers["Permissions-Policy"] = "camera=()"
    return response

bp.after_app_request(apply_headers)
"""
    report = audit_flask_source_hooks(source, filename="bp.py")
    assert report.ok is True
    assert report.hooks == ("apply_headers",)


@pytest.mark.parametrize("bad_source", ["def broken(:\n  pass\n", "x = '\x00'", None, 12345])
def test_flask_after_request_unparseable_source_fails_closed(bad_source: object) -> None:
    report = audit_flask_source_hooks(bad_source, filename="broken.py")  # type: ignore[arg-type]
    assert report.fail_closed is True
    assert report.ok is False
    assert report.score == 0
    assert report.codes() == ("UNPARSEABLE_SOURCE",)
    assert report.findings[0].severity == CRITICAL


def test_flask_after_request_missing_hook_and_non_static_values() -> None:
    no_hook = "def index():\n    return 'ok'\n"
    r_no_hook = audit_flask_source_hooks(no_hook, filename="views.py")
    assert r_no_hook.ok is False
    assert "NO_AFTER_REQUEST_HOOK" in r_no_hook.codes()

    dynamic = """
POLICY = "a"
POLICY = "b"

@app.after_request
def dynamic_headers(resp):
    resp.headers["Content-Security-Policy"] = POLICY
    resp.headers[dyn_key()] = "nosniff"
    resp.headers["Strict-Transport-Security"] = "max-age=31536000"
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "no-referrer"
    return resp
"""
    r_dyn = audit_flask_source_hooks(dynamic, filename="dyn.py")
    codes = set(r_dyn.codes())
    assert "HEADER_VALUE_NOT_STATIC" in codes
    assert "NON_LITERAL_HEADER_NAME" in codes
    # Unverifiable dynamic CSP is flagged HEADER_VALUE_NOT_STATIC, not MISSING_REQUIRED_HEADER.
    assert not any(
        f.code == "MISSING_REQUIRED_HEADER" and f.header == "content-security-policy"
        for f in r_dyn.findings
    )


# ── 2. CSP & Permissions-Policy Directive Evaluator ──────────────────────────


def test_parse_csp_directives_collapses_identical_and_preserves_nonce_case() -> None:
    raw = (
        "Default-Src 'self'; "
        "Script-Src 'self' 'nonce-AbCdEf12'; "
        "script-src 'nonce-AbCdEf12' 'self'; "
        "object-src 'none'"
    )
    parsed = parse_csp_directives(raw)
    assert parsed["default-src"] == ("'self'",)
    assert parsed["script-src"] == ("'self'", "'nonce-AbCdEf12'")
    assert parsed["object-src"] == ("'none'",)


@pytest.mark.parametrize(
    "bad_csp",
    [
        "",
        "   ;  ; ",
        123,
        "default-src 'self', script-src 'none'",
        "bad$directive 'self'",
        "script-src 'self'; script-src 'none'",
    ],
)
def test_parse_csp_directives_rejects_invalid_and_conflicting_duplicates(bad_csp: object) -> None:
    with pytest.raises(CspParseError):
        parse_csp_directives(bad_csp)  # type: ignore[arg-type]


def test_split_csp_policies() -> None:
    policies = split_csp_policies(" default-src 'self' , , script-src 'none' ")
    assert policies == ["default-src 'self'", "script-src 'none'"]


def test_evaluate_csp_policy_clean_positive_control() -> None:
    violations = evaluate_csp_policy(STRICT_CSP)
    assert violations == ()


def test_evaluate_csp_policy_severity_classifications() -> None:
    wildcard = evaluate_csp_policy(
        "default-src 'self'; script-src https://cdn.example *; object-src 'none'; "
        "base-uri 'self'; frame-ancestors 'none'"
    )
    assert any(
        isinstance(v, CspViolation)
        and v.severity == CRITICAL
        and v.code == "CSP_WILDCARD_SCRIPT_SRC"
        for v in wildcard
    )

    unsafe = evaluate_csp_policy(
        "default-src 'self'; script-src 'self' 'unsafe-inline' 'unsafe-eval'; "
        "style-src 'self' 'unsafe-inline'"
    )
    by_code = {v.code: v for v in unsafe}
    assert by_code["CSP_UNSAFE_INLINE"].severity == HIGH
    assert by_code["CSP_UNSAFE_EVAL"].severity == HIGH
    assert by_code["CSP_MISSING_OBJECT_SRC_NONE"].severity == MEDIUM
    assert by_code["CSP_STYLE_UNSAFE_INLINE"].severity == INFO
    assert by_code["CSP_NO_BASE_URI"].severity == INFO
    assert by_code["CSP_NO_FRAME_ANCESTORS"].severity == INFO

    nonce_neutralized = evaluate_csp_policy(
        "default-src 'none'; script-src 'unsafe-inline' 'nonce-SyntheticNonce99'; "
        "object-src 'none'; base-uri 'self'; frame-ancestors 'none'"
    )
    assert len(nonce_neutralized) == 1
    assert nonce_neutralized[0].code == "CSP_UNSAFE_INLINE_NEUTRALIZED"
    assert nonce_neutralized[0].severity == INFO


def test_evaluate_csp_policy_none_with_sources_and_unparseable_fail_closed() -> None:
    mixed_none = evaluate_csp_policy(
        "default-src 'self'; script-src 'none' 'self'; object-src 'self'; "
        "base-uri 'self'; frame-ancestors 'none'"
    )
    codes = {v.code: v for v in mixed_none}
    assert codes["CSP_NONE_WITH_SOURCES"].severity == MEDIUM
    assert codes["CSP_OBJECT_SRC_NOT_NONE"].severity == MEDIUM

    no_script = evaluate_csp_policy("img-src 'self'; object-src 'none'")
    assert any(v.code == "CSP_NO_SCRIPT_RESTRICTION" and v.severity == HIGH for v in no_script)

    conflicting = evaluate_csp_policy("script-src 'self'; script-src 'unsafe-inline'")
    assert conflicting[0].code == "CSP_CONFLICTING_DUPLICATE"
    assert conflicting[0].severity == HIGH

    empty_map = evaluate_csp_policy({})
    assert empty_map[0].code == "CSP_UNPARSEABLE"
    assert empty_map[0].severity == HIGH


def test_permissions_policy_parsing_and_evaluation() -> None:
    parsed = parse_permissions_policy(
        'camera=(), microphone=(self "https://app.example"), '
        'fullscreen=*;report-to=endpoint, camera=()'
    )
    assert parsed == {
        "camera": (),
        "microphone": ("self", "https://app.example"),
        "fullscreen": ("*",),
    }
    assert evaluate_permissions_policy(parsed) == ()

    bad_eval = evaluate_permissions_policy("camera=*, camera=()")
    assert bad_eval[0].code == "PP_CONFLICTING_DUPLICATE"
    assert bad_eval[0].severity == MEDIUM

    unparseable = evaluate_permissions_policy("camera=(unclosed")
    assert unparseable[0].code == "PP_UNPARSEABLE"
    assert unparseable[0].severity == MEDIUM

    wildcard_sensitive = evaluate_permissions_policy("geolocation=*, fullscreen=*")
    assert len(wildcard_sensitive) == 1
    assert wildcard_sensitive[0].directive == "geolocation"
    assert wildcard_sensitive[0].code == "PP_WILDCARD_SENSITIVE_FEATURE"
    assert wildcard_sensitive[0].severity == MEDIUM


# ── 3. CORS Origin, Set-Cookie, Redaction & Scoring ──────────────────────────


def test_audit_cors_headers_wildcard_credentials_and_variants() -> None:
    assert audit_cors_headers({"X-Other": "1"}) == ()

    crit = audit_cors_headers({
        "Access-Control-Allow-Origin": "*",
        "Access-Control-Allow-Credentials": "True",
    })
    assert crit[0].severity == CRITICAL
    assert crit[0].code == "CORS_WILDCARD_WITH_CREDENTIALS"

    pub = audit_cors_headers({"Access-Control-Allow-Origin": "*"})
    assert len(pub) == 1
    assert pub[0].severity == INFO
    assert pub[0].code == "CORS_WILDCARD_PUBLIC"

    null_creds = audit_cors_headers({
        "Access-Control-Allow-Origin": "null",
        "Access-Control-Allow-Credentials": "true",
    })
    assert null_creds[0].severity == CRITICAL
    assert null_creds[0].code == "CORS_NULL_WITH_CREDENTIALS"

    null_no_creds = audit_cors_headers({"Access-Control-Allow-Origin": "null"})
    assert null_no_creds[0].severity == HIGH
    assert null_no_creds[0].code == "CORS_NULL_ORIGIN"

    clean_cors = audit_cors_headers({
        "Access-Control-Allow-Origin": "https://portal.example",
        "Access-Control-Allow-Credentials": "true",
        "Vary": "Origin, Accept-Encoding",
    })
    assert clean_cors == ()

    insecure_cors = audit_cors_headers({
        "Access-Control-Allow-Origin": "http://portal.example",
        "Access-Control-Allow-Credentials": "true",
    })
    assert {f.code for f in insecure_cors} == {
        "CORS_CREDENTIALS_INSECURE_ORIGIN",
        "CORS_MISSING_VARY_ORIGIN",
    }

    multi_and_list = audit_cors_headers([
        ("Access-Control-Allow-Origin", "https://a.example, https://b.example"),
        ("Access-Control-Allow-Origin", "https://c.example"),
    ])
    assert {"CORS_MULTIPLE_ORIGINS", "CORS_ORIGIN_LIST"} <= {f.code for f in multi_and_list}

    bad_cors = audit_cors_headers("not-a-header-spec")
    assert bad_cors[0].severity == CRITICAL
    assert bad_cors[0].code == "UNPARSEABLE_HEADER_SPEC"


def test_audit_set_cookie_flags_and_prefixes() -> None:
    assert audit_set_cookie_flags(None) == ()

    good = "__Host-session=synthetic-val-01; HttpOnly; Secure; SameSite=Strict; Path=/"
    assert audit_set_cookie_flags(good) == ()

    weak_session = "auth_token=dummy"
    findings = audit_set_cookie_flags(weak_session)
    by_code = {f.code: f for f in findings}
    assert by_code["COOKIE_MISSING_HTTPONLY"].severity == HIGH
    assert by_code["COOKIE_MISSING_SECURE"].severity == HIGH
    assert by_code["COOKIE_MISSING_SAMESITE"].severity == MEDIUM

    prefs_dev = audit_set_cookie_flags("ui_prefs=synthetic-val-03; SameSite=Lax", require_secure=False)
    prefs_codes = {f.code: f for f in prefs_dev}
    assert prefs_codes["COOKIE_MISSING_HTTPONLY"].severity == MEDIUM
    assert prefs_codes["COOKIE_MISSING_SECURE"].severity == INFO

    samesite_none_bad = audit_set_cookie_flags("sid=synthetic-val-04; HttpOnly; SameSite=None")
    assert any(
        f.code == "COOKIE_SAMESITE_NONE_INSECURE" and f.severity == HIGH
        for f in samesite_none_bad
    )

    samesite_none_ok = audit_set_cookie_flags("sid=synthetic-val-05; HttpOnly; Secure; SameSite=None")
    assert len(samesite_none_ok) == 1
    assert samesite_none_ok[0].code == "COOKIE_SAMESITE_NONE"
    assert samesite_none_ok[0].severity == INFO

    samesite_invalid = audit_set_cookie_flags("sid=synthetic-val-06; HttpOnly; Secure; SameSite=Bogus")
    assert any(f.code == "COOKIE_SAMESITE_INVALID" and f.severity == MEDIUM for f in samesite_invalid)

    host_bad = audit_set_cookie_flags(
        "__Host-sid=synthetic-val-07; HttpOnly; Secure; SameSite=Strict; Path=/app; Domain=x.test"
    )
    assert any(f.code == "COOKIE_PREFIX_VIOLATION" and f.severity == HIGH for f in host_bad)

    secure_bad = audit_set_cookie_flags("__Secure-sid=synthetic-val-08; HttpOnly; SameSite=Strict")
    assert any(f.code == "COOKIE_PREFIX_VIOLATION" and f.severity == HIGH for f in secure_bad)

    deletion = audit_set_cookie_flags("session=; Max-Age=0")
    assert len(deletion) == 1
    assert deletion[0].code == "COOKIE_DELETION"
    assert deletion[0].severity == INFO

    unparseable = audit_set_cookie_flags(["not-a-cookie", 99])
    assert all(f.code == "COOKIE_UNPARSEABLE" and f.severity == HIGH for f in unparseable)
    non_iterable = audit_set_cookie_flags(123)
    assert len(non_iterable) == 1
    assert non_iterable[0].code == "COOKIE_UNPARSEABLE"
    assert non_iterable[0].severity == HIGH


def test_rule_116_cookie_and_sensitive_headers_redacted_to_hash8() -> None:
    canary_cookie = "SYNTHETIC_COOKIE_CANARY_ALPHA_991"
    canary_bearer = "Bearer SYNTHETIC_BEARER_CANARY_BETA_992"
    canary_apikey = "dummy_" + "key_" * 7
    canary_req_cookie = "sid=SYNTHETIC_REQ_COOKIE_DELTA_994"

    raw_set_cookie = f"session_id={canary_cookie}"
    expected_cookie_tag = redact_hash8(raw_set_cookie)
    assert re.fullmatch(r"hash8:[0-9a-f]{8}", expected_cookie_tag)

    headers = _compliant_headers()
    headers["Set-Cookie"] = raw_set_cookie
    headers["Authorization"] = canary_bearer
    headers["X-API-Key"] = canary_apikey
    headers["Cookie"] = canary_req_cookie

    report = audit_route_headers(headers, route="/auth/callback")
    rendered_headers = "\n".join(f"{k}={v}" for k, v in report.headers)
    rendered_findings = "\n".join(f.message for f in report.findings)

    for canary in (canary_cookie, canary_bearer, canary_apikey, canary_req_cookie):
        assert canary not in rendered_headers
        assert canary not in rendered_findings

    header_map = dict(report.headers)
    assert header_map["set-cookie"] == f"session_id={expected_cookie_tag}"
    assert header_map["authorization"] == redact_hash8(canary_bearer)
    assert header_map["x-api-key"] == redact_hash8(canary_apikey)
    assert header_map["cookie"] == redact_hash8(canary_req_cookie)
    assert all(expected_cookie_tag in f.message for f in report.findings if f.header == "set-cookie")


def test_redact_hash8_uses_keyed_hmac_sha256() -> None:
    sample = "synthetic-session-token-for-hmac-test"
    tag_a = redact_hash8(sample)
    tag_b = redact_hash8(sample)
    assert re.fullmatch(r"hash8:[0-9a-f]{8}", tag_a)
    assert tag_a == tag_b

    bare_sha256 = "hash8:" + hashlib.sha256(sample.encode("utf-8")).hexdigest()[:8]
    assert tag_a != bare_sha256

    key_1 = b"synthetic-key-one-0001"
    key_2 = b"synthetic-key-two-0002"
    expected_k1 = (
        "hash8:"
        + hmac.new(key_1, sample.encode("utf-8"), hashlib.sha256).hexdigest()[:8]
    )
    assert redact_hash8(sample, key=key_1) == expected_k1
    assert redact_hash8(sample, key_1) == expected_k1
    assert redact_hash8(sample, key=key_2) != expected_k1

    with pytest.raises(ValueError, match="non-empty"):
        redact_hash8(sample, key=b"")


def test_score_route_posture_deterministic_clamped_and_fail_closed() -> None:
    findings_a = [
        HeaderAuditFinding("/r", "h1", CRITICAL, "C1", "crit"),   # -40
        HeaderAuditFinding("/r", "h2", HIGH, "H1", "high"),       # -15
        HeaderAuditFinding("/r", "h3", MEDIUM, "M1", "med"),      # -5
        HeaderAuditFinding("/r", "h4", INFO, "I1", "info"),       # -0
    ]
    findings_b = list(reversed(findings_a))
    assert score_route_posture(findings_a) == 40
    assert score_route_posture(findings_b) == 40

    over_penalty = [HeaderAuditFinding("/r", "h", CRITICAL, "C", "crit")] * 4
    assert score_route_posture(over_penalty) == 0

    fail_closed_only = [HeaderAuditFinding("/r", "*", CRITICAL, "EMPTY_HEADER_SPEC", "empty")]
    assert score_route_posture(fail_closed_only) == 0

    unknown_sev = [HeaderAuditFinding("/r", "h", "BOGUS", "X", "bad sev")]
    assert score_route_posture(unknown_sev) == 0
