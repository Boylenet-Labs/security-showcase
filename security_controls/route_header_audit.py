"""Defensive HTTP response-header compliance linter for web applications.

Stdlib-only and side-effect free: nothing here opens a socket, a database or a
Flask app. Three capabilities:

1. Route header audit -- ``audit_route_headers`` inspects one route's response
   header spec (a mapping, a werkzeug-style ``Headers`` object, or an iterable
   of ``(name, value)`` pairs) and ``audit_flask_source_hooks`` statically reads
   the Python AST of Flask ``after_request`` hooks to recover the headers they
   set. Both verify the required defensive headers (CSP, HSTS,
   X-Content-Type-Options, X-Frame-Options, Referrer-Policy) and return a
   ``RouteAuditReport`` of ``HeaderAuditFinding`` rows. Header names are
   normalized case-insensitively. FAIL-CLOSED: an empty or unparseable header
   spec, or unparseable source, yields a CRITICAL finding and score 0 -- never
   a clean report.

2. Policy parsing -- ``parse_csp_directives`` / ``evaluate_csp_policy`` and
   ``parse_permissions_policy`` / ``evaluate_permissions_policy`` parse the
   directive lists, reject duplicate *conflicting* directives (identical
   repeats collapse), and classify ``CspViolation`` rows CRITICAL / HIGH /
   MEDIUM / INFO (wildcard ``script-src``, ``'unsafe-inline'``,
   ``'unsafe-eval'``, missing ``object-src 'none'`` ...).

3. CORS, cookies, score -- ``audit_cors_headers`` (wildcard or ``null`` origin
   with credentials = CRITICAL), ``audit_set_cookie_flags`` (HttpOnly, Secure,
   SameSite, ``__Host-``/``__Secure-`` prefixes) and ``score_route_posture``
   (deterministic 0-100). Cookie values and other credential-bearing header
   values are NEVER echoed: they are redacted to ``hash8:<8 hex>`` (fleet
   secret-hygiene policy), both in finding messages and in ``RouteAuditReport.headers``.
"""
from __future__ import annotations

import ast
import contextlib
import hashlib
import hmac
import re
import secrets
from collections.abc import Collection, Iterable, Mapping
from dataclasses import dataclass, field

__all__ = [
    "CRITICAL",
    "HIGH",
    "MEDIUM",
    "INFO",
    "SEVERITIES",
    "REQUIRED_HEADERS",
    "FAIL_CLOSED_CODES",
    "CspParseError",
    "CspViolation",
    "HeaderAuditFinding",
    "RouteAuditReport",
    "audit_cors_headers",
    "audit_flask_source_hooks",
    "audit_route_headers",
    "audit_set_cookie_flags",
    "evaluate_csp_policy",
    "evaluate_permissions_policy",
    "parse_csp_directives",
    "parse_permissions_policy",
    "redact_hash8",
    "score_route_posture",
    "split_csp_policies",
]

# ── severities ───────────────────────────────────────────────────────────────
CRITICAL = "CRITICAL"
HIGH = "HIGH"
MEDIUM = "MEDIUM"
INFO = "INFO"
SEVERITIES = (CRITICAL, HIGH, MEDIUM, INFO)
_SEVERITY_RANK = {s: i for i, s in enumerate(SEVERITIES)}
_SCORE_WEIGHT = {CRITICAL: 40, HIGH: 15, MEDIUM: 5, INFO: 0}

REQUIRED_HEADERS = (
    "content-security-policy",
    "strict-transport-security",
    "x-content-type-options",
    "x-frame-options",
    "referrer-policy",
)

# Codes that mean "the subject could not be judged". Any of them forces the
# posture score to 0: an unmeasurable route is never a passing route.
FAIL_CLOSED_CODES = frozenset({
    "EMPTY_HEADER_SPEC",
    "UNPARSEABLE_HEADER_SPEC",
    "UNPARSEABLE_SOURCE",
})

# Header values that carry credentials; redacted to hash8 wherever they would
# otherwise be stored or printed (secret-hygiene invariant).
_SENSITIVE_HEADERS = frozenset({
    "set-cookie",
    "cookie",
    "authorization",
    "proxy-authorization",
    "x-api-key",
    "x-auth-token",
    "x-csrf-token",
    "x-csrftoken",
})

# Headers a single response must not carry with two different values.
_SINGLETON_HEADERS = frozenset({
    "strict-transport-security",
    "x-content-type-options",
    "x-frame-options",
    "referrer-policy",
    "access-control-allow-origin",
    "access-control-allow-credentials",
    "permissions-policy",
})

_TOKEN_RE = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")  # RFC 9110 token
_CSP_DIRECTIVE_RE = re.compile(r"^[a-z0-9-]+$")
_PP_FEATURE_RE = re.compile(r"^[a-z*][a-z0-9_\-.*]*$")
_HSTS_MIN_MAX_AGE = 15_552_000      # 180 days
_HSTS_PRELOAD_MAX_AGE = 31_536_000  # 1 year

_REFERRER_TOKENS = frozenset({
    "no-referrer",
    "no-referrer-when-downgrade",
    "origin",
    "origin-when-cross-origin",
    "same-origin",
    "strict-origin",
    "strict-origin-when-cross-origin",
    "unsafe-url",
})
_REFERRER_WEAK = frozenset({"unsafe-url", "no-referrer-when-downgrade"})

# script-src sources that let any origin (or inline data) run script.
_CSP_WILDCARD_SOURCES = frozenset({
    "*", "http:", "https:", "data:", "blob:", "http://*", "https://*", "*:*",
    "ws:", "wss:",
})
_CSP_HASH_PREFIXES = ("'nonce-", "'sha256-", "'sha384-", "'sha512-")

_PP_SENSITIVE_FEATURES = frozenset({
    "camera",
    "microphone",
    "geolocation",
    "payment",
    "usb",
    "serial",
    "hid",
    "bluetooth",
    "display-capture",
    "clipboard-read",
    "screen-wake-lock",
})

_SESSIONISH_COOKIE_PARTS = ("session", "sid", "auth", "token", "jwt", "remember")
_AFTER_REQUEST_ATTRS = frozenset({"after_request", "after_app_request"})
_HEADER_WRITE_METHODS = frozenset({"setdefault", "set", "add", "__setitem__"})


class CspParseError(ValueError):
    """A CSP or Permissions-Policy value that cannot be parsed unambiguously."""


# Per-process CSPRNG key for truncated HMAC-SHA256 redaction tags.
_REDACTION_HMAC_KEY: bytes = secrets.token_bytes(32)


def redact_hash8(value: object, key: bytes | None = None) -> str:
    """Keyed redaction: ``hash8:`` + first 8 hex of HMAC-SHA256(key, value).

    Defaults to a per-process CSPRNG key so tags stay consistent within a
    process without enabling unkeyed offline dictionary correlation; callers
    requiring cross-process stability may supply an explicit secret ``key``.
    """
    mac_key = _REDACTION_HMAC_KEY if key is None else key
    if not mac_key:
        raise ValueError("redaction HMAC key must be non-empty")
    text = value if isinstance(value, str) else repr(value)
    digest = hmac.new(
        mac_key, text.encode("utf-8", "surrogatepass"), hashlib.sha256
    ).hexdigest()
    return "hash8:" + digest[:8]


# ── result types ─────────────────────────────────────────────────────────────
@dataclass(frozen=True)
class HeaderAuditFinding:
    """One header-compliance defect on one route."""

    route: str
    header: str
    severity: str
    code: str
    message: str
    location: str = ""

    def sort_key(self) -> tuple[int, str, str, str, str]:
        return (_SEVERITY_RANK.get(self.severity, 99), self.code, self.header,
                self.location, self.message)


@dataclass(frozen=True)
class CspViolation:
    """One CSP / Permissions-Policy defect."""

    directive: str
    severity: str
    code: str
    message: str
    source: str = ""


@dataclass(frozen=True)
class RouteAuditReport:
    """Audit of one route (or one source file's after_request hooks).

    ``headers`` holds the normalized ``(lowercase-name, value)`` pairs that were
    judged, with credential-bearing values already redacted to hash8.
    """

    route: str
    findings: tuple[HeaderAuditFinding, ...]
    headers: tuple[tuple[str, str], ...] = ()
    hooks: tuple[str, ...] = field(default=())

    @property
    def header_names(self) -> frozenset[str]:
        return frozenset(name for name, _ in self.headers)

    @property
    def fail_closed(self) -> bool:
        return any(f.code in FAIL_CLOSED_CODES for f in self.findings)

    @property
    def ok(self) -> bool:
        """True iff the route was judgeable and has no CRITICAL/HIGH finding."""
        return not self.fail_closed and not any(
            f.severity in (CRITICAL, HIGH) for f in self.findings)

    @property
    def score(self) -> int:
        return score_route_posture(self)

    def codes(self) -> tuple[str, ...]:
        return tuple(f.code for f in self.findings)


def _sorted_findings(findings: Iterable[HeaderAuditFinding]) -> tuple[HeaderAuditFinding, ...]:
    return tuple(sorted(findings, key=HeaderAuditFinding.sort_key))


# ── header-spec normalization ────────────────────────────────────────────────
def _iter_raw_pairs(headers: object) -> list[tuple[object, object]] | None:
    """Raw (name, value) pairs, or None when the spec has no recognizable shape."""
    if headers is None or isinstance(headers, (str, bytes, bytearray)):
        return None
    raw: list[tuple[object, object]] = []
    try:
        items_attr = getattr(headers, "items", None)
        if isinstance(headers, Mapping):
            items: Iterable[object] = headers.items()
        elif callable(items_attr):
            raw_items = items_attr()    # werkzeug Headers: duplicates preserved
            if not isinstance(raw_items, Iterable):
                return None
            items = raw_items
        elif isinstance(headers, Iterable):
            items = headers             # iterable of pairs
        else:
            return None
        for item in items:
            if isinstance(item, (str, bytes)) or not isinstance(item, Collection) or len(item) != 2:
                return None
            name, value = item
            if isinstance(value, (list, tuple)):
                raw.extend((name, v) for v in value)
            else:
                raw.append((name, value))
    except (TypeError, ValueError):
        return None
    return raw


def _normalize(headers: object, route: str) -> tuple[list[tuple[str, str]], list[HeaderAuditFinding], bool]:
    """Return (pairs, findings, parseable). Names lowercased, values OWS-stripped."""
    raw = _iter_raw_pairs(headers)
    if raw is None:
        return [], [HeaderAuditFinding(
            route, "*", CRITICAL, "UNPARSEABLE_HEADER_SPEC",
            f"header spec of type {type(headers).__name__} is not a mapping or "
            "iterable of (name, value) pairs; failing closed")], False
    pairs: list[tuple[str, str]] = []
    findings: list[HeaderAuditFinding] = []
    for name, value in raw:
        if not isinstance(name, str) or not _TOKEN_RE.match(name.strip()):
            findings.append(HeaderAuditFinding(
                route, "*", HIGH, "INVALID_HEADER_NAME",
                f"header name {redact_hash8(name)} is not an RFC 9110 token; ignored"))
            continue
        lname = name.strip().lower()
        if isinstance(value, (bytes, bytearray)):
            value = bytes(value).decode("latin-1")
        if not isinstance(value, str):
            findings.append(HeaderAuditFinding(
                route, lname, HIGH, "INVALID_HEADER_VALUE",
                f"value of type {type(value).__name__} is not a string; ignored"))
            continue
        if any(ch in value for ch in "\r\n\x00"):
            findings.append(HeaderAuditFinding(
                route, lname, CRITICAL, "HEADER_INJECTION",
                f"value {redact_hash8(value)} contains CR/LF/NUL (response splitting); ignored"))
            continue
        pairs.append((lname, value.strip(" \t")))
    return pairs, findings, True


def _redacted_pairs(pairs: Iterable[tuple[str, str]]) -> tuple[tuple[str, str], ...]:
    out = []
    for name, value in pairs:
        if name == "set-cookie":
            cname, sep, _ = value.split(";", 1)[0].partition("=")
            out.append((name, f"{cname.strip()}={redact_hash8(value)}" if sep
                        else redact_hash8(value)))
        elif name in _SENSITIVE_HEADERS:
            out.append((name, redact_hash8(value)))
        else:
            out.append((name, value))
    return tuple(sorted(out))


def _grouped(pairs: Iterable[tuple[str, str]]) -> dict[str, list[str]]:
    grouped: dict[str, list[str]] = {}
    for name, value in pairs:
        grouped.setdefault(name, []).append(value)
    return grouped


# ── CSP ──────────────────────────────────────────────────────────────────────
def _norm_source(token: str) -> str:
    low = token.lower()
    for prefix in _CSP_HASH_PREFIXES:
        if low.startswith(prefix):
            return prefix + token[len(prefix):]   # base64 payload is case-sensitive
    return low


def split_csp_policies(value: str) -> list[str]:
    """Split a serialized CSP header value into its comma-separated policies."""
    return [p for p in (part.strip() for part in value.split(",")) if p]


def parse_csp_directives(policy: str) -> dict[str, tuple[str, ...]]:
    """Parse ONE serialized CSP policy into ``{directive: (source, ...)}``.

    Directive names are lowercased; source tokens are kept as written. A
    directive repeated with an identical source set collapses; repeated with a
    DIFFERENT source set raises ``CspParseError`` (browsers silently honour only
    the first, so the author's intent is ambiguous). Empty policies, commas
    (multiple policies -- use ``split_csp_policies``) and malformed directive
    names also raise: an unparseable policy is never treated as enforced.
    """
    if not isinstance(policy, str):
        raise CspParseError(f"CSP must be a string, not {type(policy).__name__}")
    if "," in policy:
        raise CspParseError("value holds several policies; split with split_csp_policies")
    directives: dict[str, tuple[str, ...]] = {}
    normalized: dict[str, frozenset[str]] = {}
    for chunk in policy.split(";"):
        tokens = chunk.split()
        if not tokens:
            continue
        name = tokens[0].lower()
        if not _CSP_DIRECTIVE_RE.match(name):
            raise CspParseError(f"malformed directive name {name!r}")
        sources = tuple(tokens[1:])
        norm = frozenset(_norm_source(t) for t in sources)
        if name in directives:
            if normalized[name] != norm:
                raise CspParseError(f"duplicate conflicting directive {name!r}")
            continue
        directives[name] = sources
        normalized[name] = norm
    if not directives:
        raise CspParseError("empty CSP policy")
    return directives


def evaluate_csp_policy(policy: str | Mapping[str, Iterable[str]]) -> tuple[CspViolation, ...]:
    """Classify the defensive weaknesses of one CSP policy.

    Accepts a serialized policy string or the dict ``parse_csp_directives``
    returns. An unparseable policy yields a single HIGH ``CSP_UNPARSEABLE`` (or
    ``CSP_CONFLICTING_DUPLICATE``) violation: it is treated as absent.
    """
    if isinstance(policy, Mapping):
        directives = {str(k).lower(): (tuple(v.split()) if isinstance(v, str) else tuple(v))
                      for k, v in policy.items()}
        if not directives:
            return (CspViolation("*", HIGH, "CSP_UNPARSEABLE", "empty CSP directive map"),)
    else:
        try:
            directives = parse_csp_directives(policy)
        except CspParseError as exc:
            code = ("CSP_CONFLICTING_DUPLICATE" if "duplicate conflicting" in str(exc)
                    else "CSP_UNPARSEABLE")
            return (CspViolation("*", HIGH, code, f"CSP rejected (treated as absent): {exc}"),)

    out: list[CspViolation] = []
    norm = {k: tuple(_norm_source(t) for t in v) for k, v in directives.items()}

    for name, sources in norm.items():
        if "'none'" in sources and len(sources) > 1:
            out.append(CspViolation(name, MEDIUM, "CSP_NONE_WITH_SOURCES",
                                    f"{name} combines 'none' with other sources; 'none' is ignored"))

    script_dir = "script-src" if "script-src" in norm else (
        "default-src" if "default-src" in norm else None)
    if script_dir is None:
        out.append(CspViolation("script-src", HIGH, "CSP_NO_SCRIPT_RESTRICTION",
                                "neither script-src nor default-src is set; any script may load"))
    else:
        script = norm[script_dir]
        has_nonce_or_hash = any(t.startswith(_CSP_HASH_PREFIXES) for t in script)
        for tok in script:
            if tok in _CSP_WILDCARD_SOURCES:
                out.append(CspViolation(script_dir, CRITICAL, "CSP_WILDCARD_SCRIPT_SRC",
                                        f"{script_dir} allows {tok!r}: script from any origin",
                                        source=tok))
        if "'unsafe-inline'" in script:
            if has_nonce_or_hash:
                out.append(CspViolation(script_dir, INFO, "CSP_UNSAFE_INLINE_NEUTRALIZED",
                                        "'unsafe-inline' is ignored by CSP2+ because a nonce/hash is present",
                                        source="'unsafe-inline'"))
            else:
                out.append(CspViolation(script_dir, HIGH, "CSP_UNSAFE_INLINE",
                                        f"{script_dir} allows 'unsafe-inline' script",
                                        source="'unsafe-inline'"))
        if "'unsafe-eval'" in script:
            out.append(CspViolation(script_dir, HIGH, "CSP_UNSAFE_EVAL",
                                    f"{script_dir} allows 'unsafe-eval'", source="'unsafe-eval'"))

    if "object-src" in norm:
        if norm["object-src"] != ("'none'",):
            out.append(CspViolation("object-src", MEDIUM, "CSP_OBJECT_SRC_NOT_NONE",
                                    "object-src should be exactly 'none'"))
    elif norm.get("default-src") != ("'none'",):
        out.append(CspViolation("object-src", MEDIUM, "CSP_MISSING_OBJECT_SRC_NONE",
                                "object-src 'none' is missing (plugins inherit default-src)"))

    if "style-src" in norm and "'unsafe-inline'" in norm["style-src"]:
        out.append(CspViolation("style-src", INFO, "CSP_STYLE_UNSAFE_INLINE",
                                "style-src allows 'unsafe-inline'", source="'unsafe-inline'"))
    if "base-uri" not in norm:
        out.append(CspViolation("base-uri", INFO, "CSP_NO_BASE_URI",
                                "base-uri is unset; an injected <base> can re-point relative URLs"))
    if "frame-ancestors" not in norm:
        out.append(CspViolation("frame-ancestors", INFO, "CSP_NO_FRAME_ANCESTORS",
                                "frame-ancestors is unset (relying on X-Frame-Options)"))
    return tuple(sorted(out, key=lambda v: (_SEVERITY_RANK[v.severity], v.code, v.directive, v.source)))


# ── Permissions-Policy ───────────────────────────────────────────────────────
def _split_top_level(text: str, sep: str) -> list[str]:
    parts: list[str] = []
    depth = 0
    quoted = False
    cur: list[str] = []
    for ch in text:
        if ch == '"':
            quoted = not quoted
        elif not quoted and ch == "(":
            depth += 1
        elif not quoted and ch == ")":
            depth -= 1
            if depth < 0:
                raise CspParseError("unbalanced ')' in Permissions-Policy")
        if ch == sep and depth == 0 and not quoted:
            parts.append("".join(cur))
            cur = []
        else:
            cur.append(ch)
    if depth or quoted:
        raise CspParseError("unbalanced '(' or '\"' in Permissions-Policy")
    parts.append("".join(cur))
    return parts


def _pp_item(item: str) -> str:
    if item in ("*", "self", "src"):
        return item
    if len(item) >= 2 and item[0] == item[-1] == '"' and '"' not in item[1:-1]:
        return item[1:-1]
    raise CspParseError(f"invalid Permissions-Policy allowlist item {item!r}")


def parse_permissions_policy(policy: str) -> dict[str, tuple[str, ...]]:
    """Parse a Permissions-Policy (structured-field dictionary) value.

    Returns ``{feature: allowlist}`` where ``()`` -> ``()``, ``*`` -> ``("*",)``,
    ``self`` -> ``("self",)``, ``(self "https://a")`` -> ``("self", "https://a")``.
    Parameters (``;report-to=x``) are dropped. Raises ``CspParseError`` on an
    empty value, a malformed member, or a duplicate conflicting feature.
    """
    if not isinstance(policy, str) or not policy.strip():
        raise CspParseError("empty Permissions-Policy")
    out: dict[str, tuple[str, ...]] = {}
    for member in _split_top_level(policy, ","):
        member = member.strip()
        if not member:
            raise CspParseError("empty Permissions-Policy member")
        key, sep, value = member.partition("=")
        key = key.strip()
        if not sep or not _PP_FEATURE_RE.match(key):
            raise CspParseError(f"malformed Permissions-Policy member {member!r}")
        value = _split_top_level(value.strip(), ";")[0].strip()
        if value.startswith("("):
            if not value.endswith(")"):
                raise CspParseError(f"malformed allowlist for {key!r}")
            allow = tuple(_pp_item(i) for i in value[1:-1].split())
        else:
            allow = (_pp_item(value),)
        if key in out and frozenset(out[key]) != frozenset(allow):
            raise CspParseError(f"duplicate conflicting feature {key!r}")
        out.setdefault(key, allow)
    return out


def evaluate_permissions_policy(policy: str | Mapping[str, Iterable[str]]) -> tuple[CspViolation, ...]:
    """Flag sensitive features delegated to every origin; unparseable = MEDIUM."""
    if isinstance(policy, Mapping):
        parsed = {str(k): (tuple(v.split()) if isinstance(v, str) else tuple(v))
                  for k, v in policy.items()}
    else:
        try:
            parsed = parse_permissions_policy(policy)
        except CspParseError as exc:
            code = ("PP_CONFLICTING_DUPLICATE" if "duplicate conflicting" in str(exc)
                    else "PP_UNPARSEABLE")
            return (CspViolation("*", MEDIUM, code, f"Permissions-Policy rejected: {exc}"),)
    out = [CspViolation(feat, MEDIUM, "PP_WILDCARD_SENSITIVE_FEATURE",
                        f"sensitive feature {feat!r} is allowed for every origin", source="*")
           for feat, allow in sorted(parsed.items())
           if feat in _PP_SENSITIVE_FEATURES and "*" in allow]
    return tuple(out)


# ── CORS ─────────────────────────────────────────────────────────────────────
def audit_cors_headers(headers: object, route: str = "<route>") -> tuple[HeaderAuditFinding, ...]:
    """Audit Access-Control-Allow-Origin / -Credentials safety.

    Credentials are judged case-insensitively (``True`` counts): fail-closed.
    No ACAO header -> no findings (same-origin only).
    """
    pairs, _, parseable = _normalize(headers, route)
    if not parseable:
        return (HeaderAuditFinding(route, "access-control-allow-origin", CRITICAL,
                                   "UNPARSEABLE_HEADER_SPEC", "CORS header spec unparseable"),)
    grouped = _grouped(pairs)
    origins = grouped.get("access-control-allow-origin", [])
    if not origins:
        return ()
    hdr = "access-control-allow-origin"
    creds = any(v.strip().lower() == "true"
                for v in grouped.get("access-control-allow-credentials", []))
    out: list[HeaderAuditFinding] = []
    if len(set(origins)) > 1:
        out.append(HeaderAuditFinding(route, hdr, HIGH, "CORS_MULTIPLE_ORIGINS",
                                      "several distinct ACAO values; browsers reject the response"))
    for origin in sorted(set(origins)):
        low = origin.lower()
        if "," in origin or " " in origin:
            out.append(HeaderAuditFinding(route, hdr, HIGH, "CORS_ORIGIN_LIST",
                                          f"ACAO {origin!r} is a list; only one origin is valid"))
        elif low == "*":
            if creds:
                out.append(HeaderAuditFinding(route, hdr, CRITICAL, "CORS_WILDCARD_WITH_CREDENTIALS",
                                              "ACAO '*' combined with Allow-Credentials: true"))
            else:
                out.append(HeaderAuditFinding(route, hdr, INFO, "CORS_WILDCARD_PUBLIC",
                                              "ACAO '*' without credentials (public resource)"))
        elif low == "null":
            out.append(HeaderAuditFinding(
                route, hdr, CRITICAL if creds else HIGH,
                "CORS_NULL_WITH_CREDENTIALS" if creds else "CORS_NULL_ORIGIN",
                "ACAO 'null' is forgeable by sandboxed iframes and file: pages"))
        else:
            if creds and low.startswith("http://"):
                out.append(HeaderAuditFinding(route, hdr, MEDIUM, "CORS_CREDENTIALS_INSECURE_ORIGIN",
                                              f"credentials granted to non-TLS origin {origin!r}"))
            vary = ",".join(grouped.get("vary", [])).lower()
            if "origin" not in {v.strip() for v in vary.split(",")} and vary.strip() != "*":
                out.append(HeaderAuditFinding(route, "vary", MEDIUM, "CORS_MISSING_VARY_ORIGIN",
                                              f"ACAO echoes {origin!r} without 'Vary: Origin' (cache poisoning)"))
    return _sorted_findings(out)


# ── Set-Cookie ───────────────────────────────────────────────────────────────
def audit_set_cookie_flags(set_cookie: object, route: str = "<route>", *,
                           require_secure: bool = True) -> tuple[HeaderAuditFinding, ...]:
    """Audit Set-Cookie values for HttpOnly / Secure / SameSite and prefixes.

    ``set_cookie`` is one Set-Cookie string or an iterable of them. Messages
    identify a cookie by name plus ``hash8`` of the full header value; the raw
    cookie value never appears in output. Deletion cookies (``Max-Age<=0``)
    get one INFO row instead of flag checks.
    """
    if set_cookie is None:
        return ()
    if isinstance(set_cookie, (str, bytes)):
        values: list[object] = [set_cookie]
    elif isinstance(set_cookie, Iterable):
        values = list(set_cookie)
    else:
        return (HeaderAuditFinding(
            route, "set-cookie", HIGH, "COOKIE_UNPARSEABLE",
            f"Set-Cookie of type {type(set_cookie).__name__} is not a string or iterable"),)
    hdr = "set-cookie"
    out: list[HeaderAuditFinding] = []
    for raw in values:
        if isinstance(raw, bytes):
            raw = raw.decode("latin-1")
        if not isinstance(raw, str):
            out.append(HeaderAuditFinding(route, hdr, HIGH, "COOKIE_UNPARSEABLE",
                                          f"Set-Cookie of type {type(raw).__name__} is not a string"))
            continue
        tag = redact_hash8(raw)
        first, *attr_parts = raw.split(";")
        name, sep, _value = first.partition("=")
        name = name.strip()
        if not sep or not name or not _TOKEN_RE.match(name):
            out.append(HeaderAuditFinding(route, hdr, HIGH, "COOKIE_UNPARSEABLE",
                                          f"Set-Cookie {tag} has no valid name=value pair"))
            continue
        attrs: dict[str, str] = {}
        for part in attr_parts:
            key, _, val = part.strip().partition("=")
            if key.strip():
                attrs[key.strip().lower()] = val.strip()
        who = f"cookie {name!r} ({tag})"
        max_age = attrs.get("max-age", "")
        if re.fullmatch(r"-?\d+", max_age) and int(max_age) <= 0:
            out.append(HeaderAuditFinding(route, hdr, INFO, "COOKIE_DELETION",
                                          f"{who} is a deletion cookie (Max-Age<=0); flags not judged"))
            continue
        secure = "secure" in attrs
        sessionish = any(p in name.lower() for p in _SESSIONISH_COOKIE_PARTS)
        if "httponly" not in attrs:
            out.append(HeaderAuditFinding(route, hdr, HIGH if sessionish else MEDIUM,
                                          "COOKIE_MISSING_HTTPONLY", f"{who} lacks HttpOnly"))
        if not secure:
            out.append(HeaderAuditFinding(route, hdr, HIGH if require_secure else INFO,
                                          "COOKIE_MISSING_SECURE", f"{who} lacks Secure"))
        samesite = attrs.get("samesite")
        if samesite is None:
            out.append(HeaderAuditFinding(route, hdr, MEDIUM, "COOKIE_MISSING_SAMESITE",
                                          f"{who} lacks an explicit SameSite"))
        elif samesite.lower() not in ("strict", "lax", "none"):
            out.append(HeaderAuditFinding(route, hdr, MEDIUM, "COOKIE_SAMESITE_INVALID",
                                          f"{who} has an invalid SameSite value"))
        elif samesite.lower() == "none":
            if not secure:
                out.append(HeaderAuditFinding(route, hdr, HIGH, "COOKIE_SAMESITE_NONE_INSECURE",
                                              f"{who} is SameSite=None without Secure (browsers reject it)"))
            else:
                out.append(HeaderAuditFinding(route, hdr, INFO, "COOKIE_SAMESITE_NONE",
                                              f"{who} is sent on cross-site requests"))
        lname = name.lower()
        if lname.startswith("__host-") and (not secure or attrs.get("path") != "/"
                                            or "domain" in attrs):
            out.append(HeaderAuditFinding(route, hdr, HIGH, "COOKIE_PREFIX_VIOLATION",
                                          f"{who} breaks __Host- rules (Secure, Path=/, no Domain)"))
        elif lname.startswith("__secure-") and not secure:
            out.append(HeaderAuditFinding(route, hdr, HIGH, "COOKIE_PREFIX_VIOLATION",
                                          f"{who} breaks __Secure- rules (Secure required)"))
    return _sorted_findings(out)


# ── per-header value checks ──────────────────────────────────────────────────
def _check_hsts(route: str, value: str) -> list[HeaderAuditFinding]:
    hdr = "strict-transport-security"
    seen: dict[str, str] = {}
    for part in value.split(";"):
        key, _, val = part.strip().partition("=")
        key = key.strip().lower()
        if not key:
            continue
        if key in seen:
            return [HeaderAuditFinding(route, hdr, HIGH, "HSTS_INVALID",
                                       f"directive {key!r} repeated (RFC 6797 6.1)")]
        seen[key] = val.strip().strip('"')
    max_age = seen.get("max-age")
    if max_age is None or not max_age.isdigit():
        return [HeaderAuditFinding(route, hdr, HIGH, "HSTS_INVALID",
                                   "max-age missing or not a non-negative integer")]
    age = int(max_age)
    out: list[HeaderAuditFinding] = []
    if age == 0:
        out.append(HeaderAuditFinding(route, hdr, HIGH, "HSTS_DISABLED", "max-age=0 disables HSTS"))
    elif age < _HSTS_MIN_MAX_AGE:
        out.append(HeaderAuditFinding(route, hdr, MEDIUM, "HSTS_SHORT_MAX_AGE",
                                      f"max-age={age} is below {_HSTS_MIN_MAX_AGE} (180 days)"))
    if "preload" in seen and ("includesubdomains" not in seen or age < _HSTS_PRELOAD_MAX_AGE):
        out.append(HeaderAuditFinding(route, hdr, INFO, "HSTS_PRELOAD_INELIGIBLE",
                                      "preload needs includeSubDomains and max-age >= 1 year"))
    return out


def _check_referrer(route: str, value: str) -> list[HeaderAuditFinding]:
    hdr = "referrer-policy"
    # Browsers apply the LAST recognized token of a comma list.
    tokens = [t.strip().lower() for t in value.split(",") if t.strip().lower() in _REFERRER_TOKENS]
    if not tokens:
        return [HeaderAuditFinding(route, hdr, MEDIUM, "REFERRER_POLICY_INVALID",
                                   f"no recognized policy token in {value!r}")]
    if tokens[-1] in _REFERRER_WEAK:
        return [HeaderAuditFinding(route, hdr, MEDIUM, "REFERRER_POLICY_WEAK",
                                   f"{tokens[-1]!r} leaks full URLs cross-origin")]
    return []


def _audit_pairs(pairs: list[tuple[str, str]], route: str, *, require_hsts: bool,
                 unverifiable: frozenset[str] = frozenset()) -> list[HeaderAuditFinding]:
    out: list[HeaderAuditFinding] = []
    grouped = _grouped(pairs)
    if not grouped and not unverifiable:
        return [HeaderAuditFinding(route, "*", CRITICAL, "EMPTY_HEADER_SPEC",
                                   "no headers to judge; failing closed")]

    for name in sorted(grouped):
        if name in _SINGLETON_HEADERS and len(set(grouped[name])) > 1:
            out.append(HeaderAuditFinding(route, name, HIGH, "CONFLICTING_DUPLICATE_HEADER",
                                          f"{len(set(grouped[name]))} different values for {name}"))

    csp_values = grouped.get("content-security-policy", [])
    frame_ancestors = False
    for value in csp_values:
        policies = split_csp_policies(value) or [value]
        for policy in policies:
            violations = evaluate_csp_policy(policy)
            with contextlib.suppress(CspParseError):
                frame_ancestors = frame_ancestors or "frame-ancestors" in parse_csp_directives(policy)
            out.extend(HeaderAuditFinding(route, "content-security-policy", v.severity, v.code,
                                          f"{v.directive}: {v.message}") for v in violations)

    for name in REQUIRED_HEADERS:
        if name in grouped or name in unverifiable:
            continue
        if name == "content-security-policy":
            sev, msg = HIGH, "Content-Security-Policy is missing"
            if "content-security-policy-report-only" in grouped:
                msg += " (only Report-Only is set, which enforces nothing)"
        elif name == "strict-transport-security":
            sev = HIGH if require_hsts else INFO
            msg = "Strict-Transport-Security is missing"
        elif name == "x-frame-options" and frame_ancestors:
            sev, msg = INFO, "X-Frame-Options missing; CSP frame-ancestors covers modern browsers"
        else:
            sev, msg = MEDIUM, f"{name} is missing"
        out.append(HeaderAuditFinding(route, name, sev, "MISSING_REQUIRED_HEADER", msg))

    if "strict-transport-security" in grouped:
        out.extend(_check_hsts(route, grouped["strict-transport-security"][0]))
    if (
        "x-content-type-options" in grouped
        and grouped["x-content-type-options"][0].lower() != "nosniff"
    ):
        out.append(HeaderAuditFinding(route, "x-content-type-options", MEDIUM, "XCTO_INVALID",
                                      "X-Content-Type-Options must be 'nosniff'"))
    if (
        "x-frame-options" in grouped
        and grouped["x-frame-options"][0].upper() not in ("DENY", "SAMEORIGIN")
    ):
        out.append(HeaderAuditFinding(route, "x-frame-options", MEDIUM, "XFO_INVALID",
                                      "X-Frame-Options must be DENY or SAMEORIGIN"))
    if "referrer-policy" in grouped:
        out.extend(_check_referrer(route, grouped["referrer-policy"][0]))
    if "permissions-policy" in grouped:
        out.extend(HeaderAuditFinding(route, "permissions-policy", v.severity, v.code,
                                      f"{v.directive}: {v.message}")
                   for v in evaluate_permissions_policy(grouped["permissions-policy"][0]))
    elif "permissions-policy" not in unverifiable:
        out.append(HeaderAuditFinding(route, "permissions-policy", INFO, "MISSING_PERMISSIONS_POLICY",
                                      "Permissions-Policy is not set (advisory)"))

    out.extend(audit_cors_headers(pairs, route))
    out.extend(audit_set_cookie_flags(grouped.get("set-cookie"), route))
    return out


def audit_route_headers(headers: object, route: str = "<route>", *,
                        require_hsts: bool = True) -> RouteAuditReport:
    """Audit one route's response headers.

    ``headers`` is a mapping (list/tuple values = repeated header), an object
    with ``items()`` yielding pairs, or an iterable of ``(name, value)`` pairs.
    Empty or unparseable specs fail closed (CRITICAL, score 0).
    """
    pairs, findings, parseable = _normalize(headers, route)
    if parseable:
        findings.extend(_audit_pairs(pairs, route, require_hsts=require_hsts))
    return RouteAuditReport(route=route, findings=_sorted_findings(findings),
                            headers=_redacted_pairs(pairs))


# ── Flask after_request AST audit ────────────────────────────────────────────
def _is_after_request_ref(node: ast.AST) -> bool:
    if isinstance(node, ast.Call):
        node = node.func
    return ((isinstance(node, ast.Attribute) and node.attr in _AFTER_REQUEST_ATTRS)
            or (isinstance(node, ast.Name) and node.id in _AFTER_REQUEST_ATTRS))


def _module_str_constants(tree: ast.Module) -> dict[str, str | None]:
    consts: dict[str, str | None] = {}
    for node in tree.body:
        targets: list[ast.expr] = []
        value = None
        if isinstance(node, ast.Assign):
            targets, value = node.targets, node.value
        elif isinstance(node, ast.AnnAssign) and node.value is not None:
            targets, value = [node.target], node.value
        for t in targets:
            if isinstance(t, ast.Name):
                resolved = _static_str(value, consts) if value is not None else None
                # A name bound twice to different values is ambiguous: unresolved.
                if t.id in consts and consts[t.id] != resolved:
                    consts[t.id] = None
                else:
                    consts[t.id] = resolved
    return consts


def _static_str(node: ast.AST | None, consts: Mapping[str, str | None]) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.Name):
        return consts.get(node.id)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left, right = _static_str(node.left, consts), _static_str(node.right, consts)
        return left + right if left is not None and right is not None else None
    if isinstance(node, ast.JoinedStr):
        raw_parts = [_static_str(v, consts) for v in node.values]
        parts = [p for p in raw_parts if p is not None]
        return "".join(parts) if len(parts) == len(raw_parts) else None
    if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
            and node.func.attr == "join" and len(node.args) == 1 and not node.keywords
            and isinstance(node.args[0], (ast.List, ast.Tuple))):
        sep = _static_str(node.func.value, consts)
        raw_items = [_static_str(e, consts) for e in node.args[0].elts]
        items = [i for i in raw_items if i is not None]
        if sep is not None and len(items) == len(raw_items):
            return sep.join(items)
    return None


def _is_headers_attr(node: ast.AST) -> bool:
    return isinstance(node, ast.Attribute) and node.attr == "headers"


def _header_writes(fn: ast.AST) -> list[tuple[ast.AST | None, ast.AST | None, int]]:
    """(name_node, value_node, lineno) for every static-looking header write in fn."""
    writes: list[tuple[ast.AST | None, ast.AST | None, int]] = []
    for node in ast.walk(fn):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) \
                and _is_headers_attr(node.func.value):
            meth = node.func.attr
            if meth in _HEADER_WRITE_METHODS and len(node.args) >= 2:
                writes.append((node.args[0], node.args[1], node.lineno))
            elif meth in ("update", "extend") and node.args:
                arg = node.args[0]
                if isinstance(arg, ast.Dict):
                    writes.extend((k, v, node.lineno) for k, v in zip(arg.keys, arg.values, strict=True))
                elif isinstance(arg, (ast.List, ast.Tuple)):
                    for elt in arg.elts:
                        if isinstance(elt, (ast.Tuple, ast.List)) and len(elt.elts) == 2:
                            writes.append((elt.elts[0], elt.elts[1], node.lineno))
                        else:
                            writes.append((None, None, node.lineno))
                else:
                    writes.append((None, None, node.lineno))
        elif isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Subscript) and _is_headers_attr(target.value):
                    writes.append((target.slice, node.value, node.lineno))
    return writes


def audit_flask_source_hooks(source: str | bytes, *, filename: str = "<source>",
                             require_hsts: bool = True) -> RouteAuditReport:
    """Statically audit the headers Flask ``after_request`` hooks set in *source*.

    Hooks are functions decorated with ``@<x>.after_request`` /
    ``@<x>.after_app_request`` or registered as ``<x>.after_request(fn)``.
    Recognized writes: ``resp.headers[...] = v``, ``.setdefault/.set/.add``,
    and ``.update/.extend`` with literal dicts/lists. Values resolve through
    string literals, module-level string constants, ``+``, f-strings of
    constants and ``"sep".join([...])``. A write whose value is not static is
    reported MEDIUM ``HEADER_VALUE_NOT_STATIC`` and is not value-checked.
    Unparseable source fails closed (CRITICAL ``UNPARSEABLE_SOURCE``).
    """
    route = f"after_request:{filename}"
    if not isinstance(source, (str, bytes)):
        return RouteAuditReport(route, (HeaderAuditFinding(
            route, "*", CRITICAL, "UNPARSEABLE_SOURCE",
            f"source of type {type(source).__name__} is not str/bytes; failing closed"),))
    try:
        tree = ast.parse(source, filename=filename)
    except (SyntaxError, ValueError, RecursionError, MemoryError) as exc:
        return RouteAuditReport(route, (HeaderAuditFinding(
            route, "*", CRITICAL, "UNPARSEABLE_SOURCE",
            f"cannot parse {filename}: {type(exc).__name__}; failing closed"),))
    try:
        return _audit_tree(tree, route, filename, require_hsts)
    except RecursionError:
        return RouteAuditReport(route, (HeaderAuditFinding(
            route, "*", CRITICAL, "UNPARSEABLE_SOURCE",
            f"{filename} is too deeply nested to analyse; failing closed"),))


def _audit_tree(tree: ast.Module, route: str, filename: str, require_hsts: bool) -> RouteAuditReport:
    consts = _module_str_constants(tree)
    defs: dict[str, list[ast.FunctionDef | ast.AsyncFunctionDef]] = {}
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            defs.setdefault(node.name, []).append(node)

    hooks: list[ast.FunctionDef | ast.AsyncFunctionDef] = []
    for fns in defs.values():
        hooks.extend(fn for fn in fns if any(_is_after_request_ref(d) for d in fn.decorator_list))
    for node in ast.walk(tree):
        if (isinstance(node, ast.Call) and _is_after_request_ref(node.func) and node.args
                and isinstance(node.args[0], ast.Name)):
            hooks.extend(fn for fn in defs.get(node.args[0].id, []) if fn not in hooks)
    hooks.sort(key=lambda fn: fn.lineno)

    findings: list[HeaderAuditFinding] = []
    pairs: list[tuple[str, str]] = []
    unverifiable: set[str] = set()
    if not hooks:
        findings.append(HeaderAuditFinding(route, "*", HIGH, "NO_AFTER_REQUEST_HOOK",
                                           f"no after_request hook found in {filename}"))
    for fn in hooks:
        for name_node, value_node, lineno in _header_writes(fn):
            loc = f"{filename}:{lineno}"
            name = _static_str(name_node, consts)
            if name is None:
                findings.append(HeaderAuditFinding(route, "*", INFO, "NON_LITERAL_HEADER_NAME",
                                                   f"{fn.name}: header name not static; skipped", loc))
                continue
            lname = name.strip().lower()
            value = _static_str(value_node, consts)
            if value is None:
                unverifiable.add(lname)
                findings.append(HeaderAuditFinding(route, lname, MEDIUM, "HEADER_VALUE_NOT_STATIC",
                                                   f"{fn.name}: value of {lname} is not static; unverified",
                                                   loc))
                continue
            pairs.append((name, value))

    norm_pairs, norm_findings, _ = _normalize(pairs, route)
    findings.extend(norm_findings)
    # Headers proven by a static write are no longer "unverifiable".
    proven = {n for n, _ in norm_pairs}
    findings.extend(_audit_pairs(norm_pairs, route, require_hsts=require_hsts,
                                 unverifiable=frozenset(unverifiable - proven)))
    return RouteAuditReport(route=route, findings=_sorted_findings(findings),
                            headers=_redacted_pairs(norm_pairs),
                            hooks=tuple(fn.name for fn in hooks))


# ── score ────────────────────────────────────────────────────────────────────
def score_route_posture(report_or_findings: RouteAuditReport | Iterable[HeaderAuditFinding | CspViolation]) -> int:
    """Deterministic 0-100 posture score.

    100 minus 40 per CRITICAL, 15 per HIGH, 5 per MEDIUM (INFO is free),
    clamped to [0, 100]. Any fail-closed code -> 0. Depends only on the multiset
    of (severity, code), so ordering never changes the score.
    """
    findings: Iterable[HeaderAuditFinding | CspViolation] = (
        report_or_findings.findings if isinstance(report_or_findings, RouteAuditReport)
        else tuple(report_or_findings)
    )
    if any(f.code in FAIL_CLOSED_CODES for f in findings):
        return 0
    penalty = 0
    for f in findings:
        if f.severity not in _SCORE_WEIGHT:
            return 0        # unknown severity is unmeasurable: fail closed
        penalty += _SCORE_WEIGHT[f.severity]
    return max(0, min(100, 100 - penalty))
