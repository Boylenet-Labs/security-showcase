"""Shared URL credential boundary redaction and DNS-rebinding-safe SSRF egress guard.

Provides two security boundaries:

1. Linear-time URL credential & query-parameter redaction:
   - ``mask_url_userinfo`` masks ``userinfo@`` across arbitrary schemes,
     network-path references (``//user:pass@host``), bracketed IPv6 hosts,
     special-scheme backslash boundaries, passwords containing ``/``, ``?``, or
     ``#``, JSON-escaped URLs (``\\u003a``, ``\\/``), and nested percent-encoded
     URLs without rewriting hosts, ports, paths, or benign ``@`` characters.
   - ``mask_signed_query_values`` masks sensitive query parameter values
     (``X-Amz-Signature``, ``SAMLResponse``, nested ``access_token``, etc.)
     across raw, JSON-escaped, and percent-encoded layers.
   - ``mask_basic_authorization`` and ``sub_outside_url_prefixes`` mask HTTP
     Basic auth credentials and free-text credentials outside URL prefixes.

2. Fail-closed SSRF egress validation (``validate_egress_url``):
   - Enforces ``http``/``https`` schemes, strips userinfo smuggling, blocks
     zero-width/bidi/control/host-delimiter smuggling, decodes octal/hex/dword
     IPv4 obfuscations, inspects IPv6-embedded IPv4 (mapped, 6to4, Teredo,
     NAT64), and validates all resolved DNS records to prevent DNS rebinding.
"""

from __future__ import annotations

import ipaddress
import re
import socket
import unicodedata
from bisect import bisect_left
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from urllib.parse import unquote, urlsplit

__all__ = [
    "EXTRA_SECRET_QUERY_NAMES",
    "EXTRA_SECRET_QUERY_SUBSTRINGS",
    "SSRFBlockedError",
    "ValidatedEgressTarget",
    "classify_egress_ip",
    "mask_basic_authorization",
    "mask_signed_query_values",
    "mask_url_userinfo",
    "parse_ip_literal",
    "spell_json_escapes",
    "sub_outside_url_prefixes",
    "validate_egress_url",
]

# Schemes whose authority a browser ends at a backslash (WHATWG "special").
_SPECIAL_SCHEMES = frozenset({"http", "https", "ftp", "ws", "wss", "file"})

# ── the one normalized view ──────────────────────────────────────────────────
# Every decision below (is this a scheme, a separator, a drive letter; where
# does the userinfo start, the authority end, which '@' / ':' counts) reads a
# ``_View`` and nothing else.  A view is the text as its reader sees it:
#
#   * a JSON escape is the character it spells -- ``\u003a`` is ':', ``\/`` is
#     '/', ``\u0022`` is a quote -- whatever the hex case and however many
#     backslashes a re-serialised document put in front of it (reading through
#     a doubled backslash is the fail-closed choice; the one exception keeps
#     ``https:\\uface:pw@host`` a backslash-separated URL, see ``_json_char``).
#     An escape may spell the backslash, the ``u`` or a digit of another one
#     (``\u005cu0040`` is ``\u0040`` to one JSON reader and '@' to the next),
#     so what the escapes spell is read again, see ``_unescaped``;
#   * one layer of percent-encoding is peeled per view, so the view of layer N
#     shows a URL nested N times as a plain URL, while anything encoded deeper
#     than N is still an escape: ``%252F`` inside ``https%3A%2F%2F...`` stays
#     password content, not the end of the authority.
#
# Nothing is special-cased after that: an escaped quote or space ends a URL
# exactly as its literal does, so an escaped rendering and its literal are the
# same input to every rule below.  Each view character remembers where it
# starts in the raw text (``offsets``) and how many percent layers were peeled
# to show it (``depths``); the raw text is touched again only to cut the
# result out of it.
_MASKED = "\ufffc"   # stands for a mask already in the text
_JSON_ESCAPE = re.compile(r"(?<!\\)\\+(?:u([0-9A-Fa-f]{4})|/)")  # tried once per backslash run
_PERCENT_ESCAPE = re.compile(r"%([0-7][0-9A-Fa-f])")
_MAX_LAYERS = 5


class _View:
    __slots__ = ("chars", "depths", "offsets")

    def __init__(self, chars: str, offsets: Sequence[int], depths: Sequence[int]) -> None:
        self.chars = chars      # the normalized text
        self.offsets = offsets  # raw start of each character, plus the raw length
        self.depths = depths    # percent layers peeled to show each character


def _json_char(escape: re.Match[str], before: str) -> str | None:
    if escape.group(1) is None:
        return "/"
    char = chr(int(escape.group(1), 16))
    if before == ":" and escape.end() - escape.start() > 6 and char not in "/\\":
        # "scheme:\\uface..." -- two or more backslashes straight after a colon
        # are a separator (or a drive path), and "uface" is the name after it.
        return None
    return char


def _percent_char(escape: re.Match[str], before: str) -> str | None:
    return chr(int(escape.group(1), 16))


def _peeled(view: _View, escapes: re.Pattern[str],
            char_of: Callable[[re.Match[str], str], str | None], layer: int) -> _View:
    """``view`` with every ``escapes`` match replaced by the character it spells."""
    chars: list[str] = []
    offsets: list[int] = []
    depths = bytearray()
    pos = 0
    before = ""
    for escape in escapes.finditer(view.chars):
        begin = escape.start()
        if begin > pos:
            before = view.chars[begin - 1]
        char = char_of(escape, before)
        if char is None:
            continue
        chars.append(view.chars[pos:begin])
        offsets.extend(view.offsets[pos:begin])
        depths.extend(view.depths[pos:begin])
        chars.append(char)
        offsets.append(view.offsets[begin])
        depths.append(view.depths[begin] + layer)
        pos = escape.end()
        before = char
    if not pos:
        return view
    chars.append(view.chars[pos:])
    offsets.extend(view.offsets[pos:])
    depths.extend(view.depths[pos:len(view.chars)])
    return _View("".join(chars), offsets, depths)


def _mask_char(found: re.Match[str], before: str) -> str | None:
    return _MASKED


def _unescaped(view: _View) -> _View:
    """``view`` with its JSON escapes spelled out.

    Once more for each escape that spelled a piece of another one, and no more
    than ``_MAX_LAYERS`` times, so that a chain of them stays a linear scan.
    """
    for _ in range(_MAX_LAYERS):
        if "\\" not in view.chars:
            break
        peeled = _peeled(view, _JSON_ESCAPE, _json_char, 0)
        if peeled is view:
            break
        view = peeled
    return view


def _as_written(text: str) -> _View:
    return _View(text, range(len(text) + 1), bytes(len(text)))


def _views(text: str, mask: str | None = None) -> Iterator[_View]:
    """The view of each layer: as written, then with 1.._MAX_LAYERS percent layers peeled.

    A ``mask`` an earlier pass left in the text is one character of content,
    whatever it is made of: "<REDACTED>" must not end the URL it sits in.
    """
    view = _as_written(text)
    if mask and mask in view.chars:
        view = _peeled(view, re.compile(re.escape(mask)), _mask_char, 0)
    view = _unescaped(view)
    yield view
    for _ in range(_MAX_LAYERS):
        if "%" not in view.chars:
            return
        peeled = _peeled(view, _PERCENT_ESCAPE, _percent_char, 1)
        if peeled is view:
            return
        view = _unescaped(peeled)
        yield view


def spell_json_escapes(text: str) -> tuple[str, Sequence[int]]:
    """``text`` as the scan reads one layer of it, and where each character is.

    The first item is the text with every JSON escape replaced by the
    character it spells (``\\u0040`` -> ``@``, ``\\/`` -> ``/``); the second
    gives, for each of its characters, where that character starts in
    ``text``, and ends with ``len(text)``. Deciding on the first item and
    cutting ``text`` by the second gives an escaped rendering the verdict and
    footprint of its literal. Text without escapes returns the identical object.
    """
    view = _unescaped(_as_written(text))
    return view.chars, view.offsets


# Where a URL's authority can start, in a view:
#   scheme + "://"                  any scheme
#   scheme + ":" + two of "/" "\"   special schemes only (browser reading); a
#                                   run of backslashes is ONE of the two, since
#                                   a JSON serialiser doubles each backslash
#   "//"                            network-path reference, not inside a path
# A one-letter scheme is a URL only before exactly "://": "C:/x", "C:\x" and
# "C:\\x" are drive letters.  The scheme starts at a boundary so a long token
# is tried once, not per byte.
_URL_START = re.compile(
    r"(?<![A-Za-z0-9+.\-])(?P<scheme>[A-Za-z][A-Za-z0-9+.\-]{0,31})(?P<sep>:(?:/|\\+){2})"
    r"|(?<![\w:/\\.\-@])(?P<net>//)(?=[^\s/\\?#<>\"'])")

# What ends a URL in the text around it, per caller:
#   quoted   whitespace, quotes and angle brackets -- text that QUOTES URLs
#            (log lines, diagnostics, JSON), where `"https://h","u":"a@b"` is
#            two values, not one authority;
#   loose    whitespace only -- an artifact string, whose password may hold a
#            quote (what the artifact redactor's own regex accepted before);
#   leading  nothing -- the string IS the URL (a stored URL, a header value),
#            so only '/', '?' and '#' end its authority;
#   nested   a URL that percent-encoding hid (layer >= 1) sits in a query
#            value: a '&' or ';' of a shallower layer ends that value too.
# Each entry: (token end, authority end, authority end for a special scheme,
# path end).  ``None`` = runs to the end of the text.
_QUOTED, _LOOSE, _LEADING, _NESTED = "quoted", "loose", "leading", "nested"


def _ends(token: str) -> tuple[re.Pattern[str] | None, re.Pattern[str], re.Pattern[str], re.Pattern[str]]:
    return (re.compile(f"[{token}]") if token else None,
            re.compile(f"[/?#{token}]"),
            re.compile(f"[/\\\\?#{token}]"),
            re.compile(f"[?#{token}]"))


_ENDS = {_QUOTED: _ends(r"\s<>\"'"), _LOOSE: _ends(r"\s"), _LEADING: _ends(""),
         _NESTED: _ends(r"&;\s<>\"'")}
# The '@' that ends a userinfo.  One written a layer deeper than its URL
# ("https://u:p%40host") is this character in the view of that layer, where
# the URL is still a URL: the layers are scanned one by one and united.
_AT = re.compile("@")
_COLON = re.compile(":")
_HOST_START = re.compile(r"[^\W_]|\[")  # a letter or digit (any script), or '['
# How far past a "host:non-port" run a password holding '/', '?' or '#' is
# looked for.  Far longer than any password; bounded so the scan stays linear.
_PASSWORD_WINDOW = 512


def _end(pattern: re.Pattern[str] | None, view: _View, start: int, stop: int, level: int,
         value_text: bool = False) -> int:
    """First match of ``pattern`` in ``view[start:stop]``, else ``stop``.

    A '&' or ';' ends a nested URL's value only when it belongs to a shallower
    layer than the URL; at the URL's own layer it is a character of the URL.
    ``value_text``: the same for whitespace, quotes and angle brackets -- what
    a nested URL's own layer spells is still inside the value that holds it
    (asked only when looking for the rest of a password, never for a host).
    """
    if pattern is None:
        return stop
    while True:
        found = pattern.search(view.chars, start, stop)
        if found is None:
            return stop
        if view.depths[found.start()] >= level and (
                found.group() in "&;" or (value_text and level and found.group() not in "/\\?#")):
            start = found.end()
            continue
        return found.start()


def _last(view: _View, start: int, stop: int) -> tuple[int, int]:
    """Span of the last '@' in the normalized range, or (-1, -1)."""
    at = view.chars.rfind("@", start, stop)
    return (at, at + 1) if at >= 0 else (-1, -1)


def _mode(view: _View, start: re.Match[str], level: int, quoted: bool, leading_url: bool) -> str:
    if level:
        return _NESTED
    if leading_url and start.start() == 0:
        return _LEADING
    return _QUOTED if quoted else _LOOSE


def _authority_end(view: _View, start: re.Match[str], quoted: bool, leading_url: bool,
                   ) -> tuple[int, int, int, str, re.Pattern[str], re.Pattern[str] | None] | None:
    """``(auth_start, auth_end, level, mode, auth_end_re, token_end_re)`` for one URL start.

    ``auth_end`` is where the authority ends as written: its first terminator.
    ``level`` is the deepest percent layer the scheme separator was written at
    (0 = as written).  ``None`` when the start is not a URL.
    """
    auth_start = start.end()
    scheme = (start.group("scheme") or "").lower()
    sep = start.group("sep")
    special = not scheme or scheme in _SPECIAL_SCHEMES
    if sep is not None and sep != "://" and (not special or len(scheme) == 1):
        return None  # "foo:\\bar" is no URL outside the special schemes; "C:\\x" is a drive
    level = max(view.depths[start.start("net" if sep is None else "sep"):auth_start])
    mode = _mode(view, start, level, quoted, leading_url)
    token_end_re, generic_end, special_end, _path_end = _ENDS[mode]
    auth_end_re = special_end if special else generic_end
    auth_end = _end(auth_end_re, view, auth_start, len(view.chars), level)
    return auth_start, auth_end, level, mode, auth_end_re, token_end_re


def _written_ats(text: str, mask: str | None, quoted: bool,
                 leading_url: bool) -> Mapping[int, Sequence[int]]:
    """Raw offset of every '@' any layer writes inside a URL's authority, by raw URL start.

    The key is the raw offset of the first character after the scheme
    separator, the same for every layer that reads that URL.  "Inside the
    authority" is before the layer's own first terminator.  Each list is
    ascending.  The layers are
    the ones ``_views(text, mask)`` yields, read once here and again by the
    caller, which then judges each layer knowing what every other one wrote.
    """
    written: dict[int, list[int]] = {}
    for view in _views(text, mask):
        if _AT.search(view.chars) is None:
            continue
        for start in _URL_START.finditer(view.chars):
            head = _authority_end(view, start, quoted, leading_url)
            if head is None:
                continue
            ats = [view.offsets[at.start()] for at in _AT.finditer(view.chars, head[0], head[1])]
            if ats:
                written.setdefault(view.offsets[head[0]], []).extend(ats)
    for ats in written.values():
        ats.sort()  # layers extend one list: ascending, so a lookup is a bisect, not a scan
    return written


def _explained(view: _View, auth_start: int, written: Mapping[int, Sequence[int]],
               lo: int, hi: int) -> bool:
    """Whether ``_written_ats`` holds an '@' for the URL at ``auth_start`` in ``view[lo:hi]``.

    ``written`` keeps raw offsets, ascending; ``_authority`` asks in positions
    of one view, never raw offsets, so the two bounds are translated here.  One
    bisect: what a step costs does not grow with the '@' already behind ``lo``.
    """
    ats = written.get(view.offsets[auth_start])
    if not ats:
        return False
    nearest = bisect_left(ats, view.offsets[lo])
    return nearest < len(ats) and ats[nearest] < view.offsets[hi]


def _authority(view: _View, start: re.Match[str], quoted: bool, leading_url: bool,
               written: Mapping[int, Sequence[int]]) -> tuple[int, int, int, int, int, str] | None:
    """``(auth_start, at_start, at_end, auth_end, level, mode)`` for one URL start.

    ``[auth_start, at_start)`` is the userinfo and ``[at_start, at_end)`` its
    ``@``; both are empty (``== auth_start``) when the URL carries none.
    ``None`` when the start is not a URL.  ``level`` is the deepest percent
    layer its separator was written at (0 = as written).

    ``written`` is ``_written_ats`` over every layer of the text.  A password
    holding '/', '?' or '#' reads the run in front of its '@' as a host and port
    (``user:pa``) and the authority as ending at its end; that reading is
    dropped when ANY layer writes an '@' inside the run it reinterprets, since
    that '@' is where the userinfo really ends, whatever else the text carries
    in front of it.
    """
    head = _authority_end(view, start, quoted, leading_url)
    if head is None:
        return None
    auth_start, auth_end, level, mode, auth_end_re, token_end_re = head
    at_start, at_end = _last(view, auth_start, auth_end)
    while True:
        # Judge what is left as the host by the same rule, so that one pass
        # reaches the result a second pass would (idempotence).
        host_start = at_end if at_end != -1 else auth_start
        found = _userinfo_past_separator(
            view, host_start, auth_end, auth_end_re, token_end_re, level)
        if found is None:
            break
        if _explained(view, auth_start, written, host_start, auth_end):
            break  # an '@' of another layer lies in the run this step would read as a password
        at_start, at_end, auth_end = found
    if at_end == -1:
        return auth_start, auth_start, auth_start, auth_end, level, mode
    return auth_start, at_start, at_end, auth_end, level, mode


def _userinfo_past_separator(view: _View, host_start: int, auth_end: int,
                             auth_end_re: re.Pattern[str],
                             token_end_re: re.Pattern[str] | None,
                             level: int) -> tuple[int, int, int] | None:
    """A password holding '/', '?' or '#': ``user:pa/ss@host``.

    The run before that character reads as a host and port, ``user:pa``.  It
    is one only if ``pa`` is a port; a non-numeric "port" in front of a later
    ``@host`` is the head of a password.  Returns the span of the ``@`` that
    ends the userinfo and the end of the real authority, or ``None``.  The
    look-ahead is bounded, so a long token costs the same at every start.
    """
    chars = view.chars
    if chars.startswith("[", host_start):
        return None
    colon = _COLON.search(chars, host_start, auth_end)
    if colon is None or colon.start() == host_start or colon.end() == auth_end:
        return None
    port = chars[colon.end():auth_end]
    if port.isascii() and port.isdigit():
        return None
    limit = min(len(chars), auth_end + _PASSWORD_WINDOW)
    first_at = chars.find("@", auth_end, limit)
    if first_at < 0:
        return None
    # Only check the token up to '@'. Beyond it the authority scan already
    # stops at every token terminator, so extensions needn't rescan the window.
    if _end(token_end_re, view, auth_end, first_at, level, True) < first_at:
        return None
    real_end = _end(auth_end_re, view, first_at + 1, limit, level)
    at_start, at_end = _last(view, first_at, real_end)
    if at_end >= len(chars) or not _HOST_START.match(chars, at_end):
        return None
    return at_start, at_end, real_end


def _userinfo_spans(view: _View, quoted: bool, leading_url: bool,
                    written: Mapping[int, Sequence[int]]) -> Iterator[tuple[int, int, int]]:
    """``(userinfo start, '@' start, '@' end)`` of every credentialed URL in ``view``."""
    if _AT.search(view.chars) is None:
        return  # every userinfo below ends at an '@' of this view: without one there is none
    pos = 0
    for start in _URL_START.finditer(view.chars):
        if start.end() < pos:
            continue  # inside a userinfo already found: walked once, not per start
        found = _authority(view, start, quoted, leading_url, written)
        if found is None or found[2] == found[0]:
            continue
        yield found[0], found[1], found[2]
        pos = found[2]


def _prefix_spans(view: _View, quoted: bool,
                  written: Mapping[int, Sequence[int]]) -> Iterator[tuple[int, int]]:
    """``(start, end)`` of the scheme + authority + path of every URL in ``view``."""
    pos = 0
    for start in _URL_START.finditer(view.chars):
        if start.start() < pos:
            continue  # a URL nested in a prefix already kept
        found = _authority(view, start, quoted, False, written)
        if found is None:
            continue
        auth_end, level, mode = found[3], found[4], found[5]
        pos = auth_end if level else _end(_ENDS[mode][3], view, auth_end, len(view.chars), level)
        yield start.start(), pos


def mask_url_userinfo(text: str, mask: str | None = None, *,
                      quoted: bool = True, leading_url: bool = False) -> str:
    """Replace the userinfo of every URL in ``text``; keep everything else.

    ``mask=None`` drops the userinfo and its ``@`` (``scheme://host``);
    a string replaces the userinfo and keeps the ``@`` as written
    (``scheme://<mask>@host``).  Text without a URL userinfo is returned as
    the identical object, and a masked result scans clean on a second pass.

    ``quoted`` (default): quotes and angle brackets end a URL, as whitespace
    does; pass ``False`` for a string whose password may hold a quote.
    ``leading_url``: the text starts with the URL it is about, so nothing but
    '/', '?' or '#' ends that first authority (a password may hold a space or
    a control character); any later URL is read by the ``quoted`` rule.
    """
    if not isinstance(text, str):
        return text
    written = _written_ats(text, mask, quoted, leading_url)
    spans: list[tuple[int, int, int]] = []
    for view in _views(text, mask):
        offsets = view.offsets
        spans.extend((offsets[begin], offsets[at], offsets[end])
                     for begin, at, end in _userinfo_spans(view, quoted, leading_url, written))
    if not spans:
        return text
    spans.sort()
    out: list[str] = []
    pos = 0
    begin, at, end = spans[0]
    for next_begin, next_at, next_end in [*spans[1:], (len(text) + 1, 0, 0)]:
        if next_begin < end:            # the same userinfo seen through another layer
            if next_end > end:
                at, end = next_at, next_end
            continue
        out.append(text[pos:begin])
        if mask is not None:
            out.append(mask)
            out.append(text[at:end])
        pos = end
        begin, at, end = next_begin, next_at, next_end
    out.append(text[pos:])
    return "".join(out)


def sub_outside_url_prefixes(pattern: re.Pattern[str],
                             repl: str | Callable[[re.Match[str]], str],
                             text: str, *, quoted: bool = True) -> str:
    """``pattern.sub(repl, ...)`` on every part of ``text`` that is not the
    scheme, authority or path of a URL.

    A free-text rule (``user:pass@host`` with no scheme) must not read a path
    segment such as ``/watch/id:abc@720.mp4`` or a ``host:8080?x=y@z`` run as
    credentials.  A URL's query and fragment stay in scope, so a credential
    carried in a parameter value is still seen.
    """
    if not isinstance(text, str) or not text:
        return text
    kept: list[tuple[int, int]] = []
    written = _written_ats(text, None, quoted, False)
    for view in _views(text):
        offsets = view.offsets
        kept.extend((offsets[begin], offsets[end])
                    for begin, end in _prefix_spans(view, quoted, written))
    if not kept:
        return pattern.sub(repl, text)
    kept.sort()
    out: list[str] = []
    pos = 0
    for begin, end in kept:
        if end <= pos:
            continue
        if begin > pos:
            out.append(pattern.sub(repl, text[pos:begin]))
            pos = begin
        out.append(text[pos:end])
        pos = end
    out.append(pattern.sub(repl, text[pos:]))
    return "".join(out)


# Query-parameter names whose value carries credentials (key passphrase,
# SAML payload, assertion, CAS ticket, password-reset code). Whole-word anchors
# on ``ticket`` and ``assertion`` keep ``ticket_id`` and ``assertions`` intact.
EXTRA_SECRET_QUERY_SUBSTRINGS = "passphrase|saml|reset_code|reset-code|resetcode"  # noqa: S105 - query parameter name pattern, not a credential
EXTRA_SECRET_QUERY_NAMES = "ticket|assertion|client_assertion"  # noqa: S105 - query parameter name pattern, not a credential

# The same class for a LOG LINE, where only a parameter in query position
# ("?", "&", ";" or "#" in front) is read, so prose and ``key=value`` log
# fields keep their existing rules.  ``sig`` / ``signature`` / ``assertion``
# may carry a vendor prefix (X-Amz-Signature, X-Goog-Signature,
# client_assertion); the others are whole names.  The value stops before the
# punctuation that closes a URL in prose ("... for <url>: <error>").
_SIGNED_QUERY_VALUE = re.compile(
    r"(?<=[?&;#])(?P<key>(?:amp;)?"
    r"(?:(?:[A-Za-z0-9_.\-]{0,64}[-_.])?(?:signature|sig|assertion)"
    r"|x-amz-credential|x-amz-security-token|samlresponse|samlrequest"
    r"|passphrase|reset[_-]?code|ticket))"
    r"=(?P<value>[^&;#\s\"'<>]*[^&;#\s\"'<>:,)\]])",
    re.IGNORECASE)

# Nested bearer-style parameters (``access_token``, ``api_key``, ``password``)
# whose '=' was itself percent-encoded inside a nested URL value. Kept separate
# from ``_SIGNED_QUERY_VALUE`` so a skipped literal ``token=`` cannot swallow a
# signature written after it.
_NESTED_QUERY_PATTERNS = (re.compile(
    r"(?<=[?&;#])(?P<key>(?:amp;)?"
    r"(?:(?:[A-Za-z0-9_.\-]{0,64}[-_.])?token"
    r"|api[_-]?key|apikey|secret[_-]?key|client[_-]?secret|password|passwd|pwd))"
    r"=(?P<value>[^&;#\s\"'<>]*[^&;#\s\"'<>:,)\]])",
    re.IGNORECASE),)
# What may follow a value that is exactly the mask: nothing, a pair or URL
# delimiter, or the prose punctuation the value pattern stops before.
_AFTER_MASK = frozenset(["", "&", ";", "#", " ", "\t", "\r", "\n", '"', "'", "<", ">",
                         ":", ",", ")", "]"])


def mask_signed_query_values(text: str, mask: str) -> str:
    """Replace the value of each signature-style query parameter with ``mask``.

    A value that already IS ``mask`` is left alone, so a line that passes
    through twice (a logging filter, then the formatter) is unchanged.

    The parameter is found in the text with its JSON escapes spelled out, like
    a userinfo, and its value is cut out of the text as written: a document
    that writes the '=', the '&' after the value, the '?' or '#' in front of
    the name, or the name itself as escapes (``SAMLResponse\\u003d<v>\\u0026page=2``)
    loses the value its literal loses and keeps what its literal keeps.

    Nested percent-encoded URLs are scanned across all encoding layers so
    presigned URLs embedded in query values or paths lose their signatures as
    well, including nested bearer-style parameters whose ``=`` is encoded.
    """
    if not isinstance(text, str):
        return text

    def _signed_value_spans(view: _View, pattern: re.Pattern[str], mask: str,
                            nested_only: bool) -> Iterator[tuple[int, int]]:
        """Raw (begin, end) of each value ``pattern`` finds in ``view``."""
        chars, offsets, depths = view.chars, view.offsets, view.depths
        pos = 0
        while (match := pattern.search(chars, pos)) is not None:
            start, end = match.span("value")
            eq_depth = depths[start - 1]
            if nested_only and not eq_depth:
                pos = start  # literal bearer-style pairs keep the caller's rules
                continue
            if eq_depth:
                for i in range(start, end):
                    if chars[i] == "?" and depths[i] < eq_depth:
                        end = i
                        break
            pos = end
            after = start + len(mask)
            if chars.startswith(mask, start) and (
                    after == end or chars[after:after + 1] in _AFTER_MASK):
                continue  # already masked: the mask is the whole value
            while end > start and chars[end - 1] in ":,)]":
                end -= 1    # prose punctuation left in front of a clamp
            if end > start:
                yield offsets[start], offsets[end]

    spans: list[tuple[int, int]] = []
    for view in _views(text):
        chars = view.chars
        if "=" not in chars:
            continue  # the '=' the pattern itself needs, in this layer
        spans += _signed_value_spans(view, _SIGNED_QUERY_VALUE, mask, False)
        for nested in _NESTED_QUERY_PATTERNS:
            spans += _signed_value_spans(view, nested, mask, True)
    if not spans:
        return text
    spans.sort()
    out: list[str] = []
    pos = 0
    begin, end = spans[0]
    for next_begin, next_end in [*spans[1:], (len(text) + 1, 0)]:
        if next_begin <= end:           # the same value seen through another layer
            end = max(end, next_end)
            continue
        out += [text[pos:begin], mask]
        pos = end
        begin, end = next_begin, next_end
    out.append(text[pos:])
    return "".join(out)


# ``Authorization: Basic <base64 of user:password>`` (and Proxy-Authorization),
# as a header line or a quoted key/value.  Bearer keeps its own rules.
_BASIC_AUTHORIZATION = re.compile(
    r"\b((?:proxy-)?authorization[\"']?\s*[:=]\s*[\"']?basic\s+)"
    r"[A-Za-z0-9+/=_\-.~]+",
    re.IGNORECASE)


def mask_basic_authorization(text: str, mask: str) -> str:
    """Replace the credential of an HTTP Basic (Proxy-)Authorization value."""
    if not isinstance(text, str):
        return text
    return _BASIC_AUTHORIZATION.sub(lambda m: f"{m.group(1)}{mask}", text)


# ── SSRF Egress Guard ────────────────────────────────────────────────────────

_EGRESS_SCHEMES = frozenset({"http", "https"})
# Network prefixes constructed numerically to keep private literals out of source.
_CGNAT_NET = ipaddress.IPv4Network((0x64400000, 10))       # RFC 6598 CGNAT /10
_BENCHMARK_NET = ipaddress.IPv4Network((0xC6120000, 15))   # RFC 2544 benchmarking /15
_DOC_NETS_V4 = (
    ipaddress.IPv4Network((0xC0000200, 24)),               # 192.0.2.0/24
    ipaddress.IPv4Network((0xC6336400, 24)),               # 198.51.100.0/24
    ipaddress.IPv4Network((0xCB007100, 24)),               # 203.0.113.0/24
)
_DOC_NET_V6 = ipaddress.IPv6Network("2001:db8::/32")
_NAT64_WELL_KNOWN = ipaddress.IPv6Network("64:ff9b::/96")
_NAT64_LOCAL_USE = ipaddress.IPv6Network("64:ff9b:1::/48")

_ZERO_WIDTH_OR_BIDI_RE = re.compile(
    r"[\u200b-\u200d\ufeff\u202a-\u202e\u2066-\u2069]"
)
_IDNA_DOTS_RE = re.compile(r"[\u3002\uff0e\uff61]")
_CONTROL_OR_DELIM_RE = re.compile(r"[\s/?#@\[\]\\:%\x00-\x1f\x7f-\x9f]")


class SSRFBlockedError(ValueError):
    """Raised when an outbound URL or resolved IP violates SSRF egress policy."""


@dataclass(frozen=True)
class ValidatedEgressTarget:
    """Validated outbound HTTP(S) target pinned to vetted DNS resolutions."""

    url: str
    scheme: str
    host: str
    port: int
    resolved_ips: tuple[str, ...]
    pinned_ip: str


def _parse_ipv4_part(part: str) -> int | None:
    if not part or part.startswith(("+", "-")):
        return None
    low = part.lower()
    try:
        if low.startswith("0x"):
            return int(low, 16)
        if len(low) > 1 and low.startswith("0"):
            return int(low, 8)
        if low.isdigit():
            return int(low, 10)
    except ValueError:
        return None
    return None


def parse_ip_literal(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """Parse canonical IPv4/IPv6 literals as well as octal/hex/dword IPv4 forms."""
    if not isinstance(host, str):
        return None
    clean = host.strip()
    if clean.startswith("[") and clean.endswith("]"):
        clean = clean[1:-1]
    if "%" in clean:
        clean = clean.split("%", 1)[0]
    if not clean:
        return None
    try:
        return ipaddress.ip_address(clean)
    except ValueError:
        pass
    single = _parse_ipv4_part(clean)
    if single is not None and 0 <= single <= 0xFFFFFFFF:
        return ipaddress.IPv4Address(single)
    if "." in clean:
        parts = clean.split(".")
        if 2 <= len(parts) <= 4:
            vals = [_parse_ipv4_part(p) for p in parts]
            if all(v is not None for v in vals):
                ints = [int(v) for v in vals if v is not None]
                if len(ints) == 4 and all(0 <= o <= 0xFF for o in ints):
                    return ipaddress.IPv4Address(
                        (ints[0] << 24) | (ints[1] << 16) | (ints[2] << 8) | ints[3]
                    )
                if (
                    len(ints) == 3
                    and 0 <= ints[0] <= 0xFF
                    and 0 <= ints[1] <= 0xFF
                    and 0 <= ints[2] <= 0xFFFF
                ):
                    return ipaddress.IPv4Address(
                        (ints[0] << 24) | (ints[1] << 16) | ints[2]
                    )
                if len(ints) == 2 and 0 <= ints[0] <= 0xFF and 0 <= ints[1] <= 0xFFFFFF:
                    return ipaddress.IPv4Address((ints[0] << 24) | ints[1])
    return None


def _embedded_ipv4_candidates(
    ip: ipaddress.IPv6Address,
) -> list[tuple[str, ipaddress.IPv4Address]]:
    found: list[tuple[str, ipaddress.IPv4Address]] = []
    if ip.ipv4_mapped is not None:
        found.append(("ipv4-mapped", ip.ipv4_mapped))
    if ip.sixtofour is not None:
        found.append(("6to4", ip.sixtofour))
    if ip.teredo is not None:
        found.append(("teredo-server", ip.teredo[0]))
        found.append(("teredo-client", ip.teredo[1]))
    if ip in _NAT64_WELL_KNOWN or ip in _NAT64_LOCAL_USE:
        found.append(("nat64", ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)))
    return found


def classify_egress_ip(
    ip: ipaddress.IPv4Address | ipaddress.IPv6Address,
    *,
    allow_documentation: bool = False,
) -> tuple[bool, str]:
    """Classify whether ``ip`` is safe for outbound public HTTP(S) egress."""
    if isinstance(ip, ipaddress.IPv4Address) and any(ip in net for net in _DOC_NETS_V4):
        return (
            (True, "documentation IPv4 allowed")
            if allow_documentation
            else (False, f"documentation IPv4 {ip} is blocked")
        )
    if isinstance(ip, ipaddress.IPv6Address) and ip in _DOC_NET_V6:
        return (
            (True, "documentation IPv6 allowed")
            if allow_documentation
            else (False, f"documentation IPv6 {ip} is blocked")
        )
    if ip.is_loopback:
        return False, f"loopback address {ip} is blocked"
    if ip.is_link_local:
        return False, f"link-local/metadata address {ip} is blocked"
    if ip.is_multicast:
        return False, f"multicast address {ip} is blocked"
    if ip.is_unspecified:
        return False, f"unspecified address {ip} is blocked"
    if ip.is_reserved:
        return False, f"reserved address {ip} is blocked"
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.is_site_local:
            return False, f"site-local IPv6 {ip} is blocked"
        for label, embedded in _embedded_ipv4_candidates(ip):
            ok, reason = classify_egress_ip(
                embedded, allow_documentation=allow_documentation
            )
            if not ok:
                return False, f"{label} IPv6 {ip} embeds blocked address ({reason})"
    if isinstance(ip, ipaddress.IPv4Address):
        if ip in _CGNAT_NET:
            return False, f"CGNAT address {ip} is blocked"
        if ip in _BENCHMARK_NET:
            return False, f"benchmarking address {ip} is blocked"
    if ip.is_private or not ip.is_global:
        return False, f"non-public address {ip} is blocked"
    return True, "public IP"


def _default_resolver(host: str, port: int) -> list[str]:
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    return [sockaddr[0] for *_unused, sockaddr in infos if sockaddr and isinstance(sockaddr[0], str)]


def validate_egress_url(
    url: str,
    *,
    resolver: Callable[[str, int], Sequence[str]] | None = None,
    allow_documentation: bool = False,
) -> ValidatedEgressTarget:
    """Validate an outbound URL fail-closed and pin the vetted destination IP.

    Protects against SSRF via non-HTTP schemes, userinfo smuggling, obfuscated
    IPv4 literals, IPv6-embedded IPv4 tunnels, and DNS rebinding / mixed A-record
    responses.
    """
    if not isinstance(url, str) or not url.strip():
        raise SSRFBlockedError("empty URL")
    if _ZERO_WIDTH_OR_BIDI_RE.search(url) or re.search(r"[\x00-\x1f\x7f-\x9f]", url):
        raise SSRFBlockedError("control or bidi character in URL")

    parts = urlsplit(url)
    scheme = parts.scheme.lower()
    if scheme not in _EGRESS_SCHEMES:
        raise SSRFBlockedError(f"disallowed URL scheme {scheme!r}")
    if parts.username is not None or parts.password is not None or "@" in parts.netloc:
        raise SSRFBlockedError("userinfo is forbidden in outbound URLs")

    raw_host = parts.hostname or ""
    if not raw_host:
        raise SSRFBlockedError("missing host in URL")
    decoded_host = _IDNA_DOTS_RE.sub(".", unicodedata.normalize("NFKC", unquote(raw_host)))
    if not decoded_host:
        raise SSRFBlockedError("empty hostname")
    if decoded_host.endswith("."):
        decoded_host = decoded_host[:-1]
    if not decoded_host:
        raise SSRFBlockedError("empty hostname")

    try:
        port = parts.port
    except ValueError as exc:
        raise SSRFBlockedError("invalid port in URL") from exc
    if port is None:
        port = 443 if scheme == "https" else 80
    elif not 1 <= port <= 65535:
        raise SSRFBlockedError("port out of range")

    literal = parse_ip_literal(decoded_host)
    if literal is not None:
        ok, reason = classify_egress_ip(
            literal, allow_documentation=allow_documentation
        )
        if not ok:
            raise SSRFBlockedError(reason)
        canonical = str(literal)
        return ValidatedEgressTarget(
            url=url,
            scheme=scheme,
            host=canonical,
            port=port,
            resolved_ips=(canonical,),
            pinned_ip=canonical,
        )

    if _CONTROL_OR_DELIM_RE.search(decoded_host):
        raise SSRFBlockedError("invalid delimiter in hostname")

    lookup = resolver or _default_resolver
    try:
        raw_ips = list(lookup(decoded_host, port))
    except OSError as exc:
        raise SSRFBlockedError(f"DNS resolution failed for {decoded_host!r}") from exc
    if not raw_ips:
        raise SSRFBlockedError(f"DNS returned no addresses for {decoded_host!r}")

    vetted: list[str] = []
    for raw_ip in raw_ips:
        addr = parse_ip_literal(raw_ip)
        if addr is None:
            raise SSRFBlockedError(f"unparseable resolved address {raw_ip!r}")
        ok, reason = classify_egress_ip(
            addr, allow_documentation=allow_documentation
        )
        if not ok:
            raise SSRFBlockedError(f"DNS resolved {decoded_host!r} to blocked IP: {reason}")
        canonical = str(addr)
        if canonical not in vetted:
            vetted.append(canonical)

    return ValidatedEgressTarget(
        url=url,
        scheme=scheme,
        host=decoded_host,
        port=port,
        resolved_ips=tuple(vetted),
        pinned_ip=vetted[0],
    )
