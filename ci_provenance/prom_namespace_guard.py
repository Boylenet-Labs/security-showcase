#!/usr/bin/env python3
"""prom_namespace_guard.py -- fail-closed guard against Prometheus textfile-collector
metric-family collisions (stdlib only, read-only).

Why: node_exporter's textfile collector rejects the *whole* scrape when two `*.prom`
files expose the same metric family (e.g. `node_ntp.prom` vs `custom.prom`
both emitting `node_ntp_synchronized`). This guard catches that
class of bug statically (before landing) and at runtime (on a live collector dir).

Modes (either or both; at least one is required, otherwise exit 2):

  --repo <dir>      Static analysis. Scans Python/shell scripts under scripts/, bin/ and
                    harness/bin/ (skipping tests/ dirs and this guard), de-duplicates
                    symlinks by real path, identifies `.prom`-file emitters (writes to a
                    `*.prom` path, or exposes --prom-out/--textfile-out style flags),
                    extracts the metric families each emitter declares/emits, and fails
                    when two distinct emitters emit the same family, when two emitters
                    write the same literal `.prom` target, when a declared name/type is
                    invalid, or when an emitter yields no extractable metric at all.

  --live-dir <dir>  Runtime check of a textfile collector directory. Every `*.prom` entry
                    (same match rule as node_exporter, which also reads dot-prefixed
                    `*.prom` names) is parsed strictly as text exposition format 0.0.4;
                    any syntax error, duplicate/conflicting HELP/TYPE, duplicate series,
                    unreadable/non-regular/dangling entry, invalid UTF-8, or a metric
                    family present in more than one file fails the run.

Exit codes: 0 = every requested check passed; 1 = any failure (fail-closed, including
"could not look"); 2 = usage error.

`--json` prints a machine-readable summary (schema_version 1) instead of the report.
"""

from __future__ import annotations

import argparse
import ast
import json
import math
import os
import posixpath
import re
import stat
import string
import sys
from collections import deque
from collections.abc import Callable, Iterable, Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, NoReturn

TOOL = "prom-namespace-guard"
SELF_NAME = "prom_namespace_guard.py"
JSON_SCHEMA_VERSION = 1
SCAN_ROOTS = ("scripts", "bin", "harness/bin")
SKIP_DIR_NAMES = frozenset({"tests", "__pycache__", "node_modules"})

METRIC_NAME_RE = re.compile(r"[a-zA-Z_:][a-zA-Z0-9_:]*")
LABEL_NAME_RE = re.compile(r"[a-zA-Z_][a-zA-Z0-9_]*")
FLOAT_RE = re.compile(r"NaN|[+-]?Inf|[+-]?(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:[eE][+-]?[0-9]+)?")
TIMESTAMP_RE = re.compile(r"-?[0-9]+")
PROM_TYPES = frozenset({"counter", "gauge", "histogram", "summary", "untyped"})
PROM_FLAG_RE = re.compile(r"--(?:prom|textfile)-(?:out|output|file|path)")
CANDIDATE_BYTES_RE = re.compile(rb"\.prom\b|--(?:prom|textfile)-(?:out|output|file|path)\b")
DYNAMIC_PRAGMA = "prom-namespace-guard: dynamic-metrics"
SHEBANG_SHELL_RE = re.compile(r"\b(?:ba|da|z|k)?sh\b")

# Placeholder for any value the static evaluator cannot resolve.
WILD = "\x00"
WILD_SET = frozenset({WILD})
MAX_VARIANTS = 512
MAX_DEPTH = 40
MEMO_ENTRIES = 8  # replay-context variants kept per memoized (evaluator, node) key

REMEDIATION_COLLISION = (
    "give each emitter its own metric namespace (e.g. rename the loop-built family "
    "`node_ntp_{field}` -> `node_ntp_fleet_{field}`), or emit the "
    "family from exactly one exporter; node_exporter rejects the whole textfile scrape "
    "when two *.prom files expose the same family"
)
REMEDIATION_LIVE_COLLISION = (
    "remove the stale/duplicate *.prom file or rename the family in one emitter; "
    "node_exporter fails the textfile scrape while both files are present"
)


def _normalize_prom_target(target: str) -> str:
    if WILD in target:
        return target
    norm = posixpath.normpath(target)
    if target.startswith("//") and not target.startswith("///"):
        norm = "/" + norm.lstrip("/")
    return norm


def _is_metric_name(name: str) -> bool:
    return METRIC_NAME_RE.fullmatch(name) is not None


def _display(value: str) -> str:
    return value.replace(WILD, "*")


# --------------------------------------------------------------------------------------
# Shared: extract metric declarations / samples from rendered exposition text.
# --------------------------------------------------------------------------------------

SAMPLE_CANDIDATE_RE = re.compile(
    r"(?P<name>[a-zA-Z_:][a-zA-Z0-9_:]*)[ \t]*(?P<labels>\{.*\})?[ \t]+(?P<value>[^ \t]+)"
    r"(?:[ \t]+(?P<ts>[^ \t]+))?[ \t]*"
)
WILD_NUMERIC_RE = re.compile(r"[\x000-9.eE+-]*\x00[\x000-9.eE+-]*")


def _is_valid_prom_float(token: str) -> bool:
    if FLOAT_RE.fullmatch(token) is None:
        return False
    if token in ("NaN", "Inf", "+Inf", "-Inf"):
        return True
    try:
        return math.isfinite(float(token))
    except ValueError:
        return False


def _owned_names(family: str, mtype: str | None) -> set[str]:
    """Return every metric name reserved/generated by `family` (including derived series)."""
    owned = {family}
    if mtype == "histogram":
        owned |= {f"{family}_bucket", f"{family}_sum", f"{family}_count"}
    elif mtype == "summary":
        owned |= {f"{family}_sum", f"{family}_count"}
    elif mtype == "counter":
        if family.endswith("_total"):
            base = family[:-6]
            if base:
                owned.add(base)
        else:
            owned.add(f"{family}_total")
    return owned


@dataclass
class Extraction:
    names: dict[str, set[str]] = field(default_factory=dict)  # metric -> {"help","type","sample","call"}
    types: dict[str, str] = field(default_factory=dict)
    invalid: list[str] = field(default_factory=list)
    dynamic_sites: int = 0
    unresolved_sites: int = 0

    def add(self, name: str, how: str) -> None:
        self.names.setdefault(name, set()).add(how)


def _looks_like_value(token: str) -> bool:
    return _is_valid_prom_float(token) or WILD_NUMERIC_RE.fullmatch(token) is not None


def _sanitize_quoted_wild(line: str) -> tuple[str, bool]:
    """Replace wildcards inside double-quoted label values; report whether any remain outside quotes."""
    out: list[str] = []
    in_quote = False
    escaped = False
    residual = False
    for ch in line:
        if in_quote:
            if escaped:
                escaped = False
                out.append("n" if ch == WILD else ch)
                continue
            if ch == "\\":
                escaped = True
            elif ch == '"':
                in_quote = False
            out.append("w" if ch == WILD else ch)
            continue
        if ch == '"':
            in_quote = True
        elif ch == WILD:
            residual = True
        out.append(ch)
    return "".join(out), residual


def _labels_syntax_ok(labels_text: str) -> bool:
    if labels_text == "{}":
        return True
    if WILD in labels_text:
        # Allow wildcard placeholders inside quoted values while still checking brace closure.
        sanitized = labels_text.replace(WILD, "w")
        _, _, err = _parse_labels(sanitized, 0)
        return err is None
    _, end, err = _parse_labels(labels_text, 0)
    return err is None and end == len(labels_text)


def extract_from_text(
    text: str,
    out: Extraction,
    *,
    prom_context: bool = False,
    check_duplicates: bool = False,
    allow_dyn_header: bool = False,
    record_types: bool = True,
    strict_file: bool = False,
) -> None:
    """Pull HELP/TYPE declarations and sample lines out of (possibly partial) text."""
    if strict_file:
        if "\r" in text:
            out.invalid.append("carriage return found in static .prom payload")
        if text and not text.endswith("\n"):
            out.invalid.append("static .prom payload missing final newline")
    seen_helps: set[str] = set()
    seen_types: dict[str, str] = {}
    local_sample_names: set[str] = set()
    dyn_line_seen = False  # a line whose metric name/content is unresolved could hold any sample
    has_metadata = bool(re.search(r"(?:^|\n)[ \t]*#[ \t]*(?:HELP|TYPE)[ \t]+", text))
    for raw in text.split("\n"):
        line = raw.strip(" \t\r")
        if not line:
            continue
        if line.startswith("#"):
            keyword, after = _split_token(line[1:].lstrip(" \t"))
            if keyword not in ("HELP", "TYPE"):
                continue
            if keyword == "HELP":
                name, doc = _split_token(after)
                if not name or WILD in name:
                    dyn_line_seen = True
                    if not allow_dyn_header:
                        out.dynamic_sites += 1
                        out.unresolved_sites += 1
                    continue
                if not _is_metric_name(name):
                    out.invalid.append("invalid metric name in `# HELP` declaration")
                    continue
                if WILD not in doc and _has_invalid_help_escape(doc):
                    out.invalid.append(f"`# HELP {name}`: only \\\\ and \\n escapes are allowed")
                if check_duplicates and name in seen_helps:
                    out.invalid.append(f"duplicate `# HELP {name}` declaration")
                seen_helps.add(name)
                out.add(name, "help")
                continue
            name, rest = _split_token(after)
            rest = rest.rstrip(" \t")
            if not name or WILD in name:
                dyn_line_seen = True
                if not allow_dyn_header:
                    out.dynamic_sites += 1
                    out.unresolved_sites += 1
                continue
            if not _is_metric_name(name):
                out.invalid.append("invalid metric name in `# TYPE` declaration")
                continue
            if not rest:
                out.invalid.append(f"`# TYPE {name}` has no type")
                continue
            if WILD not in rest:
                if rest not in PROM_TYPES:
                    out.invalid.append(f"`# TYPE {name}` uses an invalid or malformed type")
                    continue
                already_conflicted = check_duplicates and name in seen_types and seen_types[name] != rest
                if check_duplicates and name in seen_types:
                    if seen_types[name] != rest:
                        a, b = sorted((seen_types[name], rest))
                        out.invalid.append(f"conflicting `# TYPE {name}` (`{a}` vs `{b}`)")
                    else:
                        out.invalid.append(f"duplicate `# TYPE {name}` declaration")
                seen_types[name] = rest
                if record_types:
                    if name in out.types and out.types[name] != rest:
                        a, b = sorted((out.types[name], rest))
                        if not already_conflicted:
                            out.invalid.append(f"conflicting `# TYPE {name}` (`{a}` vs `{b}`)")
                        out.types[name] = a
                    else:
                        out.types[name] = rest
            out.add(name, "type")
            continue
        if WILD in line:
            sanitized, residual_wild = _sanitize_quoted_wild(line)
            if not residual_wild:
                line = sanitized  # every wildcard sits inside a quoted label value: validate strictly
        head = re.split(r"[ \t{]", line, maxsplit=1)[0]
        if WILD in head:
            dyn_line_seen = True
            if prom_context and (
                re.match(r"^[^\s{]+\s*(?:\{.*\})?\s+\S", line)
                or (head != WILD and re.match(r"^[a-zA-Z0-9_:\x00]+$", head))
            ):
                out.dynamic_sites += 1
                out.unresolved_sites += 1
            continue
        m = SAMPLE_CANDIDATE_RE.fullmatch(line)
        if not m:
            if WILD in line:
                dyn_line_seen = True
            elif prom_context:
                out.invalid.append("malformed Prometheus sample syntax in emitter payload")
            continue
        name, labels, value, ts = m.group("name", "labels", "value", "ts")
        if WILD in name:
            dyn_line_seen = True
            if prom_context:
                out.dynamic_sites += 1
                out.unresolved_sites += 1
            continue
        if not _looks_like_value(value):
            if prom_context and WILD not in value:
                out.invalid.append(f"sample `{name}` has invalid numeric value")
            continue
        if labels is not None and WILD not in labels and not _labels_syntax_ok(labels):
            # A wildcard left here sits outside any quoted value (e.g. a runtime-built label set);
            # its syntax is unknowable, but the literal metric name still counts as a sample.
            if prom_context:
                out.invalid.append(f"sample `{name}` has malformed label syntax")
            continue
        if ts is not None:
            if prom_context and WILD not in ts:
                if TIMESTAMP_RE.fullmatch(ts):
                    out.invalid.append(f"sample `{name}` includes forbidden client-side timestamp")
                else:
                    out.invalid.append(f"sample `{name}` has trailing token after value")
                continue
            if not (TIMESTAMP_RE.fullmatch(ts) or set(ts) <= {WILD, "-"} | set("0123456789")):
                continue
        if (
            not prom_context
            and labels is None
            and not has_metadata
            and ("_" not in name or not name[0].islower())
        ):
            continue
        local_sample_names.add(name)
        out.add(name, "sample")
    if strict_file and not dyn_line_seen and not allow_dyn_header:
        sample_families = {_family_of(n, seen_types) for n in local_sample_names}
        for decl in sorted(seen_helps | set(seen_types)):
            fam = _family_of(decl, seen_types)
            if fam == decl and decl not in sample_families:
                out.invalid.append(f"`{decl}` declared in HELP/TYPE has no samples in static payload")


# --------------------------------------------------------------------------------------
# Python static evaluator.
# --------------------------------------------------------------------------------------


class _Unknown:
    __slots__ = ()

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return "UNKNOWN"


UNKNOWN = _Unknown()


class Pair:
    """Synthetic tuple produced by dict.items()/enumerate()/zip() iteration."""

    __slots__ = ("items",)

    def __init__(self, items: Iterable[Any]) -> None:
        self.items = tuple(items)


SCOPE_TYPES = (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)
FUNC_TYPES = (ast.FunctionDef, ast.AsyncFunctionDef)
TRY_TYPES = tuple(t for t in (getattr(ast, "Try", None), getattr(ast, "TryStar", None)) if t is not None)
COMP_TYPES = (ast.ListComp, ast.SetComp, ast.GeneratorExp, ast.DictComp)
PASSTHROUGH_ITER_FUNCS = frozenset({"sorted", "list", "tuple", "set", "frozenset", "reversed", "iter"})
PATH_CTORS = frozenset({"Path", "PurePath", "PosixPath", "PurePosixPath", "str", "fspath"})
RENAME_FUNCS = frozenset({("os", "replace"), ("os", "rename"), ("shutil", "move")})
COPY_FUNCS = frozenset({("os", "link"), ("shutil", "copy"), ("shutil", "copy2"), ("shutil", "copyfile")})
MOVE_FUNCS = RENAME_FUNCS | COPY_FUNCS
OS_WRITE_FLAGS = frozenset({
    "O_WRONLY", "O_RDWR", "O_CREAT", "O_APPEND", "O_TRUNC", "O_TMPFILE", "O_EXCL",
})
OS_READONLY_FLAGS = frozenset({
    "O_RDONLY", "O_CLOEXEC", "O_NONBLOCK", "O_NDELAY", "O_NOFOLLOW", "O_DIRECTORY",
    "O_NOATIME", "O_SYNC", "O_DSYNC", "O_RSYNC", "O_LARGEFILE", "O_PATH", "O_NOCTTY",
    "O_BINARY", "O_ASYNC", "O_DIRECT",
})
VALID_PROM_ENCODINGS = frozenset({"utf-8", "utf8", "ascii", "us-ascii"})
WRITER_NAME_RE = re.compile(r"(?i)write|publish|atomic|save|dump")
PERCENT_RE = re.compile(
    r"%(?:\((?P<key>[^)]*)\))?[-#0 +]*(?:\*|\d+)?(?:\.(?:\*|\d+))?[hlL]?(?P<conv>[diouxXeEfFgGcrsa%])"
)


@dataclass
class _RawWrite:
    scope: ast.AST
    lineno: int
    path_expr: ast.AST
    aliases: set[str]
    steps: list[tuple[Any, ...]]
    single_write: bool = False
    is_temp_handle: bool = False
    truncates: bool = True


@dataclass
class _RawMove:
    scope: ast.AST
    lineno: int
    src_expr: ast.AST
    dst_expr: ast.AST
    consumes_src: bool = True


@dataclass
class _PromSinkInstance:
    scope: ast.AST
    dst_expr: ast.AST
    steps: list[tuple[Any, ...]]
    single_write: bool
    t_paths: list[str]
    call_env: dict[tuple[int, str], list[Any]]


_LITERAL_SUFFIX_RE = re.compile(r"\.[A-Za-z0-9_-]+\Z")


def _has_literal_non_prom_suffix(vals: Iterable[str]) -> bool:
    """True when every value ends in a literal, non-`.prom` file suffix (e.g. `<dir>/status.json`)."""
    vals = list(vals)
    if not vals:
        return False
    for v in vals:
        if v.endswith(".prom"):
            return False
        base = v.rsplit(WILD, 1)[-1].rsplit("/", 1)[-1]
        if not _LITERAL_SUFFIX_RE.search(base):
            return False
    return True


def _call_name(func: ast.AST) -> str | None:
    if isinstance(func, ast.Name):
        return func.id
    if isinstance(func, ast.Attribute):
        return func.attr
    return None


def _concat(parts: list[frozenset[str]]) -> frozenset[str]:
    result: set[str] = {""}
    for options in parts:
        result = {a + b for a in result for b in options}
        if len(result) > MAX_VARIANTS:
            return WILD_SET
    return frozenset(result)


def _docstring_nodes(tree: ast.AST, nodes: Iterable[ast.AST] | None = None) -> set[int]:
    ids: set[int] = set()
    for node in ast.walk(tree) if nodes is None else nodes:
        if isinstance(node, (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            body = node.body
            if body and isinstance(body[0], ast.Expr) and isinstance(body[0].value, ast.Constant) \
                    and isinstance(body[0].value.value, str):
                ids.add(id(body[0].value))
    return ids


class _MemoFrame:
    """Replay preconditions gathered while one memoized evaluation runs."""

    __slots__ = ("env", "hi", "hits", "lo", "pushed")

    def __init__(self) -> None:
        self.lo = -(1 << 30)  # allowed depth shift range for MAX_DEPTH checks
        self.hi = 1 << 30
        self.pushed: set[tuple] = set()  # cycle keys this evaluation pushed
        self.hits: set[tuple] = set()  # cycle keys found already active
        self.env: dict[tuple, tuple[int, ...] | None] = {}  # call-env overrides read

    def merge(
        self, lo: int, hi: int, pushed: frozenset[tuple], hits: frozenset[tuple],
        env: dict[tuple, tuple[int, ...] | None],
    ) -> None:
        self.lo = max(self.lo, lo)
        self.hi = min(self.hi, hi)
        self.pushed |= pushed
        self.hits |= hits
        self.env.update(env)


class PyAnalyzer:
    def __init__(self, tree: ast.Module) -> None:
        self.tree = tree
        self.parent: dict[ast.AST, ast.AST] = {}
        self.functions: dict[str, list[ast.AST]] = {}
        self.calls: list[ast.Call] = []
        self.calls_by_name: dict[str, list[ast.Call]] = {}
        # Single traversal in exact `ast.walk` order, reused by `maximal_string_nodes`.
        self._walk_order: list[ast.AST] = []
        todo = deque([tree])
        while todo:
            node = todo.popleft()
            children = list(ast.iter_child_nodes(node))
            todo.extend(children)
            self._walk_order.append(node)
            for child in children:
                self.parent[child] = node
            if isinstance(node, FUNC_TYPES):
                self.functions.setdefault(node.name, []).append(node)
            elif isinstance(node, ast.Call):
                self.calls.append(node)
                name = _call_name(node.func)
                if name:
                    self.calls_by_name.setdefault(name, []).append(node)
        self._bindings: dict[ast.AST, dict[str, list[tuple]]] = {}
        self._active: set[tuple] = set()
        self._call_env: dict[tuple[int, str], list[Any]] = {}
        # Memo for the recursive evaluators (see `_memoized`).
        self._memo: dict[tuple, list] = {}
        self._frame: _MemoFrame | None = None
        self._sink_instances: list[_PromSinkInstance] | None = None

    @contextmanager
    def _using_call_env(self, env: dict[tuple[int, str], list[Any]]) -> Iterator[None]:
        prev = self._call_env
        self._call_env = env
        try:
            yield
        finally:
            self._call_env = prev

    # ---- memoization -----------------------------------------------------------------
    #
    # The evaluators below are pure functions of (arguments, depth, `_active`, call env).
    # A result is reused only when replaying it would take the identical path: every
    # MAX_DEPTH check keeps its outcome at the new depth (shift range [lo, hi]), no key
    # the computation pushed is active now, every cycle sentinel it hit from an
    # enclosing evaluation is active again, and every call-env override it read is
    # unchanged. This keeps output byte-identical while collapsing the exponential
    # re-evaluation of shared bindings.

    def _env_sig(self, key: tuple[int, str]) -> tuple[int, ...] | None:
        override = self._call_env.get(key)
        return None if override is None else tuple(map(id, override))

    def _env_get(self, key: tuple[int, str]) -> list[Any] | None:
        if self._frame is not None:
            self._frame.env[key] = self._env_sig(key)
        return self._call_env.get(key)

    def _over(self, depth: int, limit: int = MAX_DEPTH) -> bool:
        """`depth > limit`, recording the outcome's depth-shift constraint."""
        frame = self._frame
        if depth > limit:
            if frame is not None and limit - depth + 1 > frame.lo:
                frame.lo = limit - depth + 1
            return True
        if frame is not None and limit - depth < frame.hi:
            frame.hi = limit - depth
        return False

    def _hit(self, key: tuple) -> bool:
        if key in self._active:
            if self._frame is not None:
                self._frame.hits.add(key)
            return True
        return False

    def _push(self, key: tuple) -> None:
        self._active.add(key)
        if self._frame is not None:
            self._frame.pushed.add(key)

    def _memoized(self, kind: str, obj: Any, extra: Any, depth: int, compute: Callable[[], Any]) -> Any:
        mkey = (kind, id(obj), extra)
        entries = self._memo.get(mkey)
        parent = self._frame
        if entries is None or entries[0] is not obj:
            entries = [obj]
            self._memo[mkey] = entries
        for d0, lo, hi, pushed, ext, env, result in entries[:0:-1]:
            shift = depth - d0
            if lo <= shift <= hi and self._active.isdisjoint(pushed) and ext <= self._active \
                    and all(self._env_sig(k) == v for k, v in env.items()):
                if parent is not None:
                    parent.merge(lo - shift, hi - shift, pushed, ext, env)
                return result
        frame = _MemoFrame()
        self._frame = frame
        try:
            result = compute()
        except BaseException:
            if parent is not None:
                parent.lo, parent.hi = 1, -1  # poison: never reuse the enclosing result
            raise
        finally:
            self._frame = parent
        pushed = frozenset(frame.pushed)
        ext = frozenset(frame.hits - pushed)
        if len(entries) > MEMO_ENTRIES:
            del entries[1]
        entries.append((depth, frame.lo, frame.hi, pushed, ext, frame.env, result))
        if parent is not None:
            parent.merge(frame.lo, frame.hi, pushed, ext, frame.env)
        return result

    # ---- scopes and bindings ---------------------------------------------------------

    def scope_of(self, node: ast.AST) -> ast.AST:
        cur = self.parent.get(node)
        while cur is not None and not isinstance(cur, SCOPE_TYPES):
            cur = self.parent.get(cur)
        return cur if cur is not None else self.tree

    def bindings(self, scope: ast.AST) -> dict[str, list[tuple]]:
        cached = self._bindings.get(scope)
        if cached is not None:
            return cached
        out: dict[str, list[tuple]] = {}

        def add(name: str, binding: tuple) -> None:
            out.setdefault(name, []).append(binding)

        if isinstance(scope, (*FUNC_TYPES, ast.Lambda)):
            args = scope.args
            for index, arg in enumerate([*args.posonlyargs, *args.args]):
                add(arg.arg, ("param", scope, index, arg.arg))
            for arg in args.kwonlyargs:
                add(arg.arg, ("param", scope, None, arg.arg))
            for extra_arg in (args.vararg, args.kwarg):
                if extra_arg is not None:
                    add(extra_arg.arg, ("unknown",))
            stack: list[ast.AST] = list(scope.body) if isinstance(scope.body, list) else [scope.body]
        elif isinstance(scope, ast.Module):
            stack = list(scope.body)
        else:
            stack = []
        while stack:
            node = stack.pop()
            if isinstance(node, (*FUNC_TYPES, ast.ClassDef)):
                add(node.name, ("unknown",))
                continue
            if isinstance(node, (ast.Lambda, *COMP_TYPES)):
                # Own scope; only walrus targets would leak, which we ignore.
                continue
            if isinstance(node, ast.Assign):
                for target in node.targets:
                    self._bind_target(target, ("value", node.value), (), add)
            elif isinstance(node, ast.AnnAssign) and node.value is not None:
                self._bind_target(node.target, ("value", node.value), (), add)
            elif isinstance(node, ast.AugAssign) and isinstance(node.target, ast.Name):
                add(node.target.id, ("unknown",))
            elif isinstance(node, ast.NamedExpr):
                add(node.target.id, ("value", node.value, ()))
            elif isinstance(node, (ast.For, ast.AsyncFor)):
                self._bind_target(node.target, ("iter", node.iter), (), add)
            elif isinstance(node, (ast.With, ast.AsyncWith)):
                for item in node.items:
                    if item.optional_vars is not None:
                        self._bind_target(item.optional_vars, ("unknown",), (), add)
            elif isinstance(node, (ast.Import, ast.ImportFrom)):
                for alias in node.names:
                    add((alias.asname or alias.name).split(".")[0], ("unknown",))
            elif isinstance(node, ast.ExceptHandler) and node.name:
                add(node.name, ("unknown",))
            stack.extend(ast.iter_child_nodes(node))
        self._bindings[scope] = out
        return out

    def _bind_target(self, target: ast.AST, source: tuple, path: tuple, add: Callable) -> None:
        if isinstance(target, ast.Name):
            add(target.id, (*source, path) if source[0] in ("value", "iter") else source)
        elif isinstance(target, (ast.Tuple, ast.List)):
            for index, elt in enumerate(target.elts):
                if isinstance(elt, ast.Starred):
                    self._bind_target(elt.value, ("unknown",), (), add)
                else:
                    self._bind_target(elt, source, (*path, index), add)

    @staticmethod
    def _target_path(target: ast.AST, name: str) -> tuple | None:
        if isinstance(target, ast.Name):
            return () if target.id == name else None
        if isinstance(target, (ast.Tuple, ast.List)):
            for index, elt in enumerate(target.elts):
                if isinstance(elt, ast.Starred):
                    if isinstance(elt.value, ast.Name) and elt.value.id == name:
                        return ("*",)
                    continue
                sub = PyAnalyzer._target_path(elt, name)
                if sub is not None:
                    return (index, *sub)
        return None

    def _destructure(self, value: Any, path: tuple, depth: int) -> list[Any]:
        values = [value]
        for index in path:
            nxt: list[Any] = []
            for item in values:
                if index == "*":
                    nxt.append(UNKNOWN)
                elif isinstance(item, (ast.Tuple, ast.List)) and not any(
                    isinstance(e, ast.Starred) for e in item.elts
                ):
                    nxt.append(item.elts[index] if index < len(item.elts) else UNKNOWN)
                elif isinstance(item, Pair):
                    nxt.append(item.items[index] if index < len(item.items) else UNKNOWN)
                elif isinstance(item, ast.Name) and not self._over(depth, MAX_DEPTH - 1):
                    for resolved in self.name_values(item.id, item, depth + 1):
                        nxt.extend(self._destructure(resolved, (index,), depth + 1))
                else:
                    nxt.append(UNKNOWN)
            values = nxt
        return values

    def _from_iter(self, iter_node: ast.AST, path: tuple, depth: int) -> list[Any]:
        elems = self.iter_elems(iter_node, depth + 1)
        if elems is None:
            return [UNKNOWN]
        out: list[Any] = []
        for elem in elems:
            out.extend(self._destructure(elem, path, depth + 1))
        return out or [UNKNOWN]

    def resolve_binding(self, binding: tuple, depth: int) -> list[Any]:
        kind = binding[0]
        if kind == "value":
            return self._destructure(binding[1], binding[2], depth + 1)
        if kind == "iter":
            return self._from_iter(binding[1], binding[2], depth + 1)
        if kind == "param":
            return self.param_values(binding[1], binding[2], binding[3], depth + 1)
        return [UNKNOWN]

    def enclosing_scope(self, scope: ast.AST) -> ast.AST | None:
        if isinstance(scope, ast.Module):
            return None
        return self.scope_of(scope)

    def name_values(self, name: str, at: ast.AST, depth: int) -> list[Any]:
        return list(self._memoized("name", at, name, depth, lambda: self._name_values(name, at, depth)))

    def _name_values(self, name: str, at: ast.AST, depth: int) -> list[Any]:
        if self._over(depth):
            return [UNKNOWN]
        child, node = at, self.parent.get(at)
        excluded_gen: ast.AST | None = None
        while node is not None and not isinstance(node, SCOPE_TYPES):
            if isinstance(node, (ast.For, ast.AsyncFor)):
                if child is not node.iter and child is not node.target:
                    path = self._target_path(node.target, name)
                    if path is not None:
                        return self._from_iter(node.iter, path, depth)
            elif isinstance(node, ast.comprehension):
                if child is node.iter:
                    excluded_gen = node
            elif isinstance(node, COMP_TYPES):
                gens = node.generators
                limit = len(gens)
                if isinstance(child, ast.comprehension):
                    index = next(i for i, g in enumerate(gens) if g is child)
                    limit = index if excluded_gen is child else index + 1
                for gen in reversed(gens[:limit]):
                    path = self._target_path(gen.target, name)
                    if path is not None:
                        return self._from_iter(gen.iter, path, depth)
            child, node = node, self.parent.get(node)
        scope: ast.AST | None = node if node is not None else self.tree
        while scope is not None:
            found = self.bindings(scope).get(name)
            if found:
                key = ("name", id(scope), name)
                if self._hit(key):
                    return [UNKNOWN]
                self._push(key)
                try:
                    out: list[Any] = []
                    for binding in found:
                        out.extend(self.resolve_binding(binding, depth + 1))
                    return out or [UNKNOWN]
                finally:
                    self._active.discard(key)
            scope = self.enclosing_scope(scope)
        return [UNKNOWN]

    def param_values(self, fn: ast.AST, index: int | None, pname: str, depth: int) -> list[Any]:
        return list(self._memoized(
            "param", fn, (index, pname), depth, lambda: self._param_values(fn, index, pname, depth),
        ))

    def _param_values(self, fn: ast.AST, index: int | None, pname: str, depth: int) -> list[Any]:
        if self._over(depth) or not isinstance(fn, FUNC_TYPES):
            return [UNKNOWN]
        override = self._env_get((id(fn), pname))
        if override is not None:
            return list(override)
        key = ("param", id(fn), pname)
        if self._hit(key):
            return [UNKNOWN]
        args = fn.args
        positional = [*args.posonlyargs, *args.args]
        defaults: dict[str, ast.AST] = {}
        for arg, default in zip(positional[len(positional) - len(args.defaults):], args.defaults, strict=True):
            defaults[arg.arg] = default
        for arg, kw_default in zip(args.kwonlyargs, args.kw_defaults, strict=True):
            if kw_default is not None:
                defaults[arg.arg] = kw_default
        is_method = isinstance(self.parent.get(fn), ast.ClassDef)
        calls = self.calls_by_name.get(fn.name, [])
        out: list[Any] = []
        self._push(key)
        try:
            for call in calls:
                if isinstance(call.func, ast.Name) and is_method:
                    continue
                offset = 1 if is_method and isinstance(call.func, ast.Attribute) else 0
                if index is not None:
                    pos = index - offset
                    if pos < 0:
                        out.append(UNKNOWN)
                        continue
                    if any(isinstance(a, ast.Starred) for a in call.args[: pos + 1]):
                        out.append(UNKNOWN)
                        continue
                    if pos < len(call.args):
                        out.append(call.args[pos])
                        continue
                kw = next((k for k in call.keywords if k.arg == pname), None)
                if kw is not None:
                    out.append(kw.value)
                elif any(k.arg is None for k in call.keywords):
                    out.append(UNKNOWN)
                else:
                    out.append(defaults.get(pname, UNKNOWN))
        finally:
            self._active.discard(key)
        return out or [UNKNOWN]

    # ---- iterables -----------------------------------------------------------------

    def dict_nodes(self, node: ast.AST, depth: int) -> list[Any] | None:
        out = self._memoized("dict", node, None, depth, lambda: self._dict_nodes(node, depth))
        return None if out is None else list(out)

    def _dict_nodes(self, node: ast.AST, depth: int) -> list[Any] | None:
        if self._over(depth):
            return None
        if isinstance(node, ast.Dict):
            return [node]
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "dict" \
                and not node.args and all(k.arg for k in node.keywords):
            return [ast.Dict(keys=[ast.Constant(k.arg) for k in node.keywords],
                             values=[k.value for k in node.keywords])]
        if isinstance(node, ast.Name):
            out: list[Any] = []
            known = False
            for value in self.name_values(node.id, node, depth + 1):
                sub = self.dict_nodes(value, depth + 1) if isinstance(value, ast.AST) else None
                if sub:
                    out.extend(sub)
                    known = True
                else:
                    out.append(UNKNOWN)
            return out if known else None
        return None

    def iter_elems(self, node: Any, depth: int) -> list[Any] | None:
        if not isinstance(node, ast.AST):
            return None
        out = self._memoized("iter", node, None, depth, lambda: self._iter_elems(node, depth))
        return None if out is None else list(out)

    def _iter_elems(self, node: ast.AST, depth: int) -> list[Any] | None:
        if self._over(depth):
            return None
        if isinstance(node, (ast.Tuple, ast.List, ast.Set)):
            out: list[Any] = []
            for elt in node.elts:
                if isinstance(elt, ast.Starred):
                    sub = self.iter_elems(elt.value, depth + 1)
                    out.extend(sub if sub is not None else [UNKNOWN])
                else:
                    out.append(elt)
            return out
        if isinstance(node, ast.Dict):
            return [k if k is not None else UNKNOWN for k in node.keys]
        if isinstance(node, ast.Name):
            out = []
            known = False
            for value in self.name_values(node.id, node, depth + 1):
                sub = self.iter_elems(value, depth + 1) if isinstance(value, ast.AST) else None
                if sub is not None:
                    out.extend(sub)
                    known = True
                else:
                    out.append(UNKNOWN)
            return out if known else None
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            left = self.iter_elems(node.left, depth + 1)
            right = self.iter_elems(node.right, depth + 1)
            if left is None or right is None:
                return None
            return left + right
        if isinstance(node, ast.IfExp):
            body = self.iter_elems(node.body, depth + 1)
            orelse = self.iter_elems(node.orelse, depth + 1)
            if body is None and orelse is None:
                return None
            return (body or [UNKNOWN]) + (orelse or [UNKNOWN])
        if isinstance(node, ast.Call):
            func = node.func
            if isinstance(func, ast.Name) and node.args:
                if func.id in PASSTHROUGH_ITER_FUNCS:
                    return self.iter_elems(node.args[0], depth + 1)
                if func.id == "enumerate":
                    sub = self.iter_elems(node.args[0], depth + 1)
                    return None if sub is None else [Pair((UNKNOWN, e)) for e in sub]
                if func.id == "zip":
                    subs = [self.iter_elems(a, depth + 1) for a in node.args]
                    if any(s is None for s in subs):
                        return None
                    return [Pair(t) for t in zip(*subs, strict=False)]
            if isinstance(func, ast.Attribute) and func.attr in ("items", "keys", "values") and not node.args:
                dicts = self.dict_nodes(func.value, depth + 1)
                if dicts is None:
                    return None
                out = []
                for d in dicts:
                    if not isinstance(d, ast.Dict):
                        out.append(UNKNOWN)
                        continue
                    for k, v in zip(d.keys, d.values, strict=True):
                        key = k if k is not None else UNKNOWN
                        if func.attr == "items":
                            out.append(Pair((key, v)))
                        elif func.attr == "keys":
                            out.append(key)
                        else:
                            out.append(v)
                return out
        return None

    # ---- string evaluation -----------------------------------------------------------

    def eval_str(self, value: Any, depth: int = 0) -> frozenset[str]:
        if not isinstance(value, ast.AST):
            return WILD_SET
        if isinstance(value, ast.Constant):  # leaf: nothing to memoize
            return self._eval_str(value, depth)
        return self._memoized("str", value, None, depth, lambda: self._eval_str(value, depth))

    def _eval_str(self, value: ast.AST, depth: int) -> frozenset[str]:
        if self._over(depth):
            return WILD_SET
        node = value
        if isinstance(node, ast.Constant):
            if isinstance(node.value, str):
                return frozenset({node.value})
            if isinstance(node.value, bytes):
                try:
                    return frozenset({node.value.decode("utf-8")})
                except UnicodeDecodeError:
                    return WILD_SET
            if isinstance(node.value, (bool, int, float)):
                return frozenset({str(node.value)})
            return WILD_SET
        if isinstance(node, ast.JoinedStr):
            parts: list[frozenset[str]] = []
            for part in node.values:
                if isinstance(part, ast.Constant):
                    parts.append(frozenset({str(part.value)}))
                elif isinstance(part, ast.FormattedValue) and part.format_spec is None \
                        and part.conversion in (-1, ord("s")):
                    parts.append(self.eval_str(part.value, depth + 1))
                else:
                    parts.append(WILD_SET)
            return _concat(parts)
        if isinstance(node, ast.BinOp):
            if isinstance(node.op, ast.Add):
                return _concat([self.eval_str(node.left, depth + 1), self.eval_str(node.right, depth + 1)])
            if isinstance(node.op, ast.Div):
                return _concat([self.eval_str(node.left, depth + 1), frozenset({"/"}),
                                self.eval_str(node.right, depth + 1)])
            if isinstance(node.op, ast.Mod):
                return self._percent_format(node, depth)
            return WILD_SET
        if isinstance(node, ast.Name):
            out: set[str] = set()
            for resolved in self.name_values(node.id, node, depth + 1):
                out |= self.eval_str(resolved, depth + 1)
                if len(out) > MAX_VARIANTS:
                    return WILD_SET
            return frozenset(out) or WILD_SET
        if isinstance(node, ast.IfExp):
            return self.eval_str(node.body, depth + 1) | self.eval_str(node.orelse, depth + 1)
        if isinstance(node, ast.Call):
            return self._eval_call(node, depth)
        return WILD_SET

    def _eval_call(self, node: ast.Call, depth: int) -> frozenset[str]:
        func = node.func
        name = _call_name(func)
        if name in PATH_CTORS and node.args and not node.keywords:
            parts: list[frozenset[str]] = []
            for index, arg in enumerate(node.args):
                if index:
                    parts.append(frozenset({"/"}))
                parts.append(self.eval_str(arg, depth + 1))
            return _concat(parts)
        if isinstance(func, ast.Attribute):
            if func.attr == "join" and isinstance(func.value, ast.Attribute) and func.value.attr == "path":
                parts = []
                for index, arg in enumerate(node.args):
                    if index:
                        parts.append(frozenset({"/"}))
                    parts.append(self.eval_str(arg, depth + 1))
                return _concat(parts) if parts else WILD_SET
            if func.attr == "joinpath":
                parts = [self.eval_str(func.value, depth + 1)]
                for arg in node.args:
                    parts += [frozenset({"/"}), self.eval_str(arg, depth + 1)]
                return _concat(parts)
            if func.attr == "with_suffix" and len(node.args) == 1:
                return _concat([WILD_SET, self.eval_str(node.args[0], depth + 1)])
            if func.attr == "with_name" and len(node.args) == 1:
                return _concat([WILD_SET, frozenset({"/"}), self.eval_str(node.args[0], depth + 1)])
            if func.attr == "format":
                return self._str_format(node, depth)
            if func.attr == "encode":
                return self.eval_str(func.value, depth + 1) if self._encode_is_valid(node) else WILD_SET
        if isinstance(func, ast.Name) and func.id in self.functions and not node.args and not node.keywords:
            fns = self.functions[func.id]
            if len(fns) == 1 and isinstance(fns[0], FUNC_TYPES):
                key = ("call", func.id)
                if not self._hit(key):
                    self._push(key)
                    try:
                        out: set[str] = set()
                        for sub in ast.walk(fns[0]):
                            if isinstance(sub, ast.Return) and sub.value is not None:
                                out |= self.eval_str(sub.value, depth + 1)
                                if len(out) > MAX_VARIANTS:
                                    return WILD_SET
                        return frozenset(out) or WILD_SET
                    finally:
                        self._active.discard(key)
        return WILD_SET

    def _percent_format(self, node: ast.BinOp, depth: int) -> frozenset[str]:
        if isinstance(node.right, ast.Tuple):
            args: list[Any] = list(node.right.elts)
        elif isinstance(node.right, ast.Dict):
            args = []
        else:
            args = [node.right]
        out: set[str] = set()
        for fmt in self.eval_str(node.left, depth + 1):
            parts: list[frozenset[str]] = []
            pos = 0
            arg_index = 0
            for m in PERCENT_RE.finditer(fmt):
                parts.append(frozenset({fmt[pos:m.start()]}))
                pos = m.end()
                conv = m.group("conv")
                if conv == "%":
                    parts.append(frozenset({"%"}))
                    continue
                if conv == "s" and m.group("key") is None and arg_index < len(args) \
                        and not isinstance(args[arg_index], ast.Starred):
                    parts.append(self.eval_str(args[arg_index], depth + 1))
                else:
                    parts.append(WILD_SET)
                arg_index += 1
            parts.append(frozenset({fmt[pos:]}))
            out |= _concat(parts)
            if len(out) > MAX_VARIANTS:
                return WILD_SET
        return frozenset(out) or WILD_SET

    def _str_format(self, node: ast.Call, depth: int) -> frozenset[str]:
        func = node.func
        if not isinstance(func, ast.Attribute):
            raise RuntimeError("expected ast.Attribute for str.format call")
        kwargs = {k.arg: k.value for k in node.keywords if k.arg}
        out: set[str] = set()
        for fmt in self.eval_str(func.value, depth + 1):
            try:
                fields = list(string.Formatter().parse(fmt))
            except ValueError:
                return WILD_SET
            parts: list[frozenset[str]] = []
            auto = 0
            for literal, fname, spec, conv in fields:
                parts.append(frozenset({literal}))
                if fname is None:
                    continue
                arg: Any = UNKNOWN
                if fname == "":
                    if auto < len(node.args):
                        arg = node.args[auto]
                    auto += 1
                elif fname.isascii() and fname.isdigit():
                    idx = int(fname)
                    if idx < len(node.args):
                        arg = node.args[idx]
                elif fname in kwargs:
                    arg = kwargs[fname]
                if spec or conv not in (None, "s") or isinstance(arg, ast.Starred):
                    parts.append(WILD_SET)
                else:
                    parts.append(self.eval_str(arg, depth + 1))
            out |= _concat(parts)
            if len(out) > MAX_VARIANTS:
                return WILD_SET
        return frozenset(out) or WILD_SET

    # ---- metric extraction -----------------------------------------------------------

    def maximal_string_nodes(self) -> list[ast.AST]:
        docstrings = _docstring_nodes(self.tree, self._walk_order)
        nodes: list[ast.AST] = []
        for node in self._walk_order:
            is_str = (
                (isinstance(node, ast.Constant) and isinstance(node.value, (str, bytes)))
                or isinstance(node, ast.JoinedStr)
                or (isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)))
                or (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                    and node.func.attr == "format")
            )
            if not is_str or id(node) in docstrings:
                continue
            parent = self.parent.get(node)
            if isinstance(parent, (ast.JoinedStr, ast.FormattedValue)):
                continue
            if isinstance(parent, ast.BinOp) and isinstance(parent.op, (ast.Add, ast.Mod)):
                continue
            if isinstance(parent, ast.Attribute) and parent.attr == "format":
                continue
            nodes.append(node)
        return nodes

    def _prom_builder_classes(self) -> set[int]:
        """ClassDef ids containing a `(name, prom_type, ...)` registration method."""
        builder_classes: set[int] = set()
        for call in self.calls:
            if len(call.args) < 2 or any(isinstance(a, ast.Starred) for a in call.args[:2]):
                continue
            mtypes = self.eval_str(call.args[1])
            if not mtypes or WILD in "".join(mtypes) or not mtypes <= PROM_TYPES:
                continue
            if isinstance(call.func, ast.Attribute):
                # Find any ClassDef defining a method with this name.
                for fn in self.functions.get(call.func.attr, []):
                    parent = self.parent.get(fn)
                    if isinstance(parent, ast.ClassDef):
                        builder_classes.add(id(parent))
        return builder_classes

    def _enclosing_class_id(self, node: ast.AST) -> int | None:
        cur = self.parent.get(node)
        while cur is not None:
            if isinstance(cur, ast.ClassDef):
                return id(cur)
            cur = self.parent.get(cur)
        return None

    def _encode_is_valid(self, node: ast.Call) -> bool:
        enc_expr: ast.AST | None = None
        if node.args:
            enc_expr = node.args[0]
        else:
            enc_expr = next((k.value for k in node.keywords if k.arg == "encoding"), None)
        if enc_expr is None:
            for kw in node.keywords:
                if kw.arg is not None:
                    continue
                # `**kwargs`: resolve a literal dict; anything opaque fails closed.
                if not isinstance(kw.value, ast.Dict) or any(k is None for k in kw.value.keys):
                    return False
                for k, v in zip(kw.value.keys, kw.value.values, strict=True):
                    kvals = self.eval_str(k)
                    if not kvals or WILD in "".join(kvals):
                        return False
                    if "encoding" in kvals:
                        enc_expr = v
            if enc_expr is None:
                return True
        encs = self.eval_str(enc_expr)
        if not encs or WILD in "".join(encs):
            return False
        return all(e.lower().replace("_", "-") in VALID_PROM_ENCODINGS for e in encs)

    def _unwrap_payload(self, expr: ast.AST) -> ast.AST:
        if isinstance(expr, ast.Call):
            fn = expr.func
            if isinstance(fn, ast.Attribute) and fn.attr == "encode":
                if self._encode_is_valid(expr):
                    return self._unwrap_payload(fn.value)
                return expr
            if _call_name(fn) == "BytesIO" and expr.args:
                return self._unwrap_payload(expr.args[0])
        return expr

    def _prom_arg_names(self) -> set[str]:
        names: set[str] = set()
        for call in self.calls_by_name.get("add_argument", []):
            is_prom_flag = any(
                isinstance(arg, ast.Constant) and isinstance(arg.value, str) and PROM_FLAG_RE.fullmatch(arg.value)
                for arg in call.args
            )
            if not is_prom_flag:
                continue
            dest = next((k.value for k in call.keywords if k.arg == "dest"), None)
            if isinstance(dest, ast.Constant) and isinstance(dest.value, str):
                names.add(dest.value)
                continue
            for arg in call.args:
                if isinstance(arg, ast.Constant) and isinstance(arg.value, str) and arg.value.startswith("--"):
                    names.add(arg.value.lstrip("-").replace("-", "_"))
        return names

    def _expr_uses_prom_arg(
        self,
        expr: Any,
        prom_args: set[str],
        depth: int = 0,
        seen: set[int] | None = None,
    ) -> bool:
        if depth > 8 or not prom_args or not isinstance(expr, ast.AST):
            return False
        if seen is None:
            seen = set()
        if id(expr) in seen:
            return False
        seen.add(id(expr))
        if isinstance(expr, ast.Attribute):
            return expr.attr in prom_args or self._expr_uses_prom_arg(expr.value, prom_args, depth + 1, seen)
        if isinstance(expr, ast.Call):
            name = _call_name(expr.func)
            if name in PATH_CTORS and expr.args:
                return self._expr_uses_prom_arg(expr.args[0], prom_args, depth + 1, seen)
            if isinstance(expr.func, ast.Attribute) and expr.func.attr in ("absolute", "resolve", "expanduser"):
                return self._expr_uses_prom_arg(expr.func.value, prom_args, depth + 1, seen)
            return False
        if isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.Div):
            return self._expr_uses_prom_arg(expr.left, prom_args, depth + 1, seen)
        if isinstance(expr, ast.Name):
            scope = self.scope_of(expr)
            for binding in self.bindings(scope).get(expr.id, []):
                if binding[0] == "param":
                    vals = self.param_values(binding[1], binding[2], binding[3], depth + 1)
                    if any(self._expr_uses_prom_arg(v, prom_args, depth + 1, seen) for v in vals):
                        return True
                elif (
                    binding[0] == "value"
                    and not binding[2]
                    and self._expr_uses_prom_arg(binding[1], prom_args, depth + 1, seen)
                ):
                    return True
        return False

    def _param_refs(self, expr: ast.AST, depth: int = 0) -> set[tuple]:
        """Function parameters an expression is (transparently) derived from."""
        if depth > 8:
            return set()
        if isinstance(expr, ast.Call):
            name = _call_name(expr.func)
            if name in PATH_CTORS and expr.args:
                return self._param_refs(expr.args[0], depth + 1)
            if isinstance(expr.func, ast.Attribute) and expr.func.attr in ("absolute", "resolve", "expanduser"):
                return self._param_refs(expr.func.value, depth + 1)
            return set()
        if not isinstance(expr, ast.Name):
            return set()
        scope: ast.AST | None = self.scope_of(expr)
        while scope is not None:
            found = self.bindings(scope).get(expr.id)
            if found:
                refs: set[tuple] = set()
                for binding in found:
                    if binding[0] == "param":
                        refs.add((id(binding[1]), binding[1], binding[2], binding[3]))
                    elif binding[0] == "value" and not binding[2]:
                        refs |= self._param_refs(binding[1], depth + 1)
                return refs
            scope = self.enclosing_scope(scope)
        return set()

    def _payload_param_values(self, expr: ast.Name) -> list[ast.AST]:
        vals: list[ast.AST] = []
        for ref in self._param_refs(expr):
            fn, index, pname = ref[1], ref[2], ref[3]
            if isinstance(fn, ast.Lambda):
                continue
            override = self._call_env.get((id(fn), pname))
            if override is not None:
                for item in override:
                    if isinstance(item, ast.AST):
                        vals.append(item)
                continue
            is_method = isinstance(self.parent.get(fn), ast.ClassDef)
            for call in self.calls_by_name.get(fn.name, []):
                offset = 1 if is_method and isinstance(call.func, ast.Attribute) else 0
                if index is not None and 0 <= index - offset < len(call.args):
                    vals.append(call.args[index - offset])
                else:
                    kw = next((k.value for k in call.keywords if k.arg == pname), None)
                    if kw is not None:
                        vals.append(kw)
        return vals

    @staticmethod
    def _step_exprs(steps: list[tuple[Any, ...]]) -> list[ast.AST]:
        out: list[ast.AST] = []
        stack = list(steps)
        while stack:
            item = stack.pop(0)
            if item[0] == "chunk":
                _tag, expr, print_args, _sep, _end = item
                if print_args is not None:
                    out.extend(a for a in print_args if isinstance(a, ast.AST))
                elif isinstance(expr, ast.AST):
                    out.append(expr)
            elif item[0] == "alt":
                for branch in item[1]:
                    stack = list(branch) + stack
            elif item[0] == "loop":
                stack = list(item[1]) + stack
        return out

    @staticmethod
    def _steps_has_loop(steps: list[tuple[Any, ...]]) -> bool:
        for step in steps:
            if step[0] == "loop":
                return True
            if step[0] == "alt" and any(PyAnalyzer._steps_has_loop(br) for br in step[1]):
                return True
        return False

    def _collect_reachable_payload(self, roots: list[ast.AST]) -> tuple[set[int], list[ast.AST], bool]:
        """Return (node_ids, leaf_exprs, has_invalid_bytes_or_encoding) reachable from `roots`."""
        ids: set[int] = set()
        leaves: list[ast.AST] = []
        bad_encoding = False
        queue: list[ast.AST] = list(roots)
        seen: set[int] = set()
        while queue:
            raw = queue.pop()
            if (
                isinstance(raw, ast.Call)
                and isinstance(raw.func, ast.Attribute)
                and raw.func.attr == "encode"
                and not self._encode_is_valid(raw)
            ):
                bad_encoding = True
            expr = self._unwrap_payload(raw)
            if id(expr) in seen:
                continue
            seen.add(id(expr))
            ids.add(id(expr))
            if isinstance(expr, ast.Constant):
                if isinstance(expr.value, bytes):
                    try:
                        expr.value.decode("utf-8")
                    except UnicodeDecodeError:
                        bad_encoding = True
                leaves.append(expr)
            elif isinstance(expr, ast.JoinedStr):
                leaves.append(expr)
                vals = expr.values
                prefix = ""
                for idx, p in enumerate(vals):
                    if isinstance(p, ast.Constant):
                        prefix += str(p.value)
                    elif isinstance(p, ast.FormattedValue):
                        nxt_lit = ""
                        if idx + 1 < len(vals):
                            nxt_node = vals[idx + 1]
                            if isinstance(nxt_node, ast.Constant):
                                nxt_lit = str(nxt_node.value)
                        line_start = prefix.rsplit("\n", 1)[-1].strip(" \t") == ""
                        line_end = nxt_lit == "" or nxt_lit.lstrip(" \t").startswith("\n")
                        if line_start and line_end:
                            queue.append(p.value)
                        else:
                            for sub in ast.walk(p.value):
                                if isinstance(sub, ast.Constant) and isinstance(sub.value, bytes):
                                    try:
                                        sub.value.decode("utf-8")
                                    except UnicodeDecodeError:
                                        bad_encoding = True
                                elif isinstance(sub, ast.Call) and isinstance(sub.func, ast.Attribute) \
                                        and sub.func.attr == "encode" and not self._encode_is_valid(sub):
                                    bad_encoding = True
                        prefix = " placeholder "
            elif isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.Add):
                queue.extend((expr.left, expr.right))
            elif isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.Mod):
                leaves.append(expr)
            elif isinstance(expr, (ast.List, ast.Tuple, ast.Set)):
                queue.extend(expr.elts)
            elif isinstance(expr, (ast.ListComp, ast.GeneratorExp, ast.SetComp)):
                queue.append(expr.elt)
            elif isinstance(expr, ast.IfExp):
                queue.extend((expr.body, expr.orelse))
            elif isinstance(expr, ast.Call):
                if isinstance(expr.func, ast.Attribute) and expr.func.attr == "format":
                    leaves.append(expr)
                elif isinstance(expr.func, ast.Attribute) and expr.func.attr == "join" and expr.args:
                    queue.append(expr.args[0])
                elif isinstance(expr.func, ast.Name) and expr.func.id in self.functions:
                    for fn in self.functions[expr.func.id]:
                        if isinstance(fn, FUNC_TYPES):
                            for sub in ast.walk(fn):
                                if isinstance(sub, ast.Return) and sub.value is not None:
                                    queue.append(sub.value)
            elif isinstance(expr, ast.Name):
                scope = self.scope_of(expr)
                for binding in self.bindings(scope).get(expr.id, []):
                    if binding[0] == "value" and not binding[2]:
                        queue.append(binding[1])
                queue.extend(self._payload_param_values(expr))
                for sub in ast.walk(scope):
                    if isinstance(sub, ast.Call) and isinstance(sub.func, ast.Attribute) \
                            and isinstance(sub.func.value, ast.Name) and sub.func.value.id == expr.id \
                            and sub.func.attr in ("append", "extend") and sub.args:
                        queue.append(sub.args[0])
        return ids, leaves, bad_encoding

    def _concat_handle_texts(self, steps: list[tuple[Any, ...]]) -> tuple[list[str], bool]:
        """Concatenate sequential writes on one handle; return (texts, all_resolved)."""
        acc: frozenset[str] = frozenset({""})
        for step in steps:
            if step[0] == "chunk":
                _tag, expr, print_args, sep_expr, end_expr = step
                if print_args is None:
                    unwrapped = self._unwrap_payload(expr)
                    if unwrapped is not expr and isinstance(expr, ast.Call) \
                            and isinstance(expr.func, ast.Attribute) and expr.func.attr == "encode" \
                            and not self._encode_is_valid(expr):
                        return [], False
                    vals = self.eval_str(unwrapped)
                    if not vals or vals == WILD_SET or any(line.strip() == WILD for v in vals for line in v.split("\n")):
                        return [], False
                else:
                    seps = self.eval_str(sep_expr) if sep_expr is not None else frozenset({" "})
                    ends = self.eval_str(end_expr) if end_expr is not None else frozenset({"\n"})
                    if not seps or seps == WILD_SET or not ends or ends == WILD_SET:
                        return [], False
                    parts: list[frozenset[str]] = []
                    for idx, parg in enumerate(print_args):
                        if idx:
                            parts.append(seps)
                        avals = self.eval_str(parg)
                        if not avals:
                            return [], False
                        parts.append(avals)
                    parts.append(ends)
                    vals = _concat(parts)
                    if vals == WILD_SET:
                        return [], False
                acc = _concat([acc, vals])
                if acc == WILD_SET:
                    return [], False
            elif step[0] == "loop":
                l_texts, l_ok = self._concat_handle_texts(step[1])
                if not l_ok:
                    return [], False
                if l_texts:
                    acc = _concat([acc, frozenset(l_texts)])
                    if acc == WILD_SET:
                        return [], False
            elif step[0] == "alt":
                branch_vals: set[str] = set()
                for br in step[1]:
                    b_texts, b_ok = self._concat_handle_texts(br)
                    if not b_ok:
                        return [], False
                    branch_vals.update(b_texts)
                if branch_vals:
                    acc = _concat([acc, frozenset(branch_vals)])
                    if acc == WILD_SET:
                        return [], False
        return sorted(acc), True

    @staticmethod
    def _prefix_is_metric_pos(literal_prefix: str) -> bool:
        tail = literal_prefix.rsplit("\n", 1)[-1].lstrip(" \t")
        return not any(ch in tail for ch in (" ", "\t", "{")) and not tail.startswith("#")

    def _is_builder_receiver(
        self,
        expr: ast.AST,
        builder_classes: set[int],
        seen: set[int] | None = None,
    ) -> bool:
        if not builder_classes:
            return False
        if seen is None:
            seen = set()
        if id(expr) in seen:
            return False
        seen.add(id(expr))
        if isinstance(expr, ast.Call) and isinstance(expr.func, ast.Name):
            for node in ast.walk(self.tree):
                if isinstance(node, ast.ClassDef) and node.name == expr.func.id and id(node) in builder_classes:
                    return True
        if isinstance(expr, ast.Name):
            if expr.id == "self":
                cid = self._enclosing_class_id(expr)
                return cid is not None and cid in builder_classes
            scope = self.scope_of(expr)
            for b in self.bindings(scope).get(expr.id, []):
                if b[0] == "value" and not b[2] and self._is_builder_receiver(b[1], builder_classes, seen):
                    return True
                if b[0] == "param":
                    for v in self.param_values(b[1], b[2], b[3], 0):
                        if isinstance(v, ast.AST) and self._is_builder_receiver(v, builder_classes, seen):
                            return True
        return False

    def _expr_is_opaque_payload(
        self,
        expr: ast.AST,
        builder_classes: set[int],
        seen: set[int] | None = None,
    ) -> bool:
        """Return True if `expr` written to a `.prom` sink cannot be statically inspected."""
        if seen is None:
            seen = set()
        if (
            isinstance(expr, ast.Call)
            and isinstance(expr.func, ast.Attribute)
            and expr.func.attr == "encode"
            and not self._encode_is_valid(expr)
        ):
            return True
        expr = self._unwrap_payload(expr)
        if id(expr) in seen:
            return False
        seen.add(id(expr))
        if isinstance(expr, ast.Constant):
            return False
        if isinstance(expr, ast.JoinedStr):
            prefix = ""
            for part in expr.values:
                if isinstance(part, ast.Constant):
                    prefix += str(part.value)
                elif isinstance(part, ast.FormattedValue):
                    if self._prefix_is_metric_pos(prefix):
                        if part.format_spec is not None or part.conversion not in (-1, ord("s")):
                            return True
                        if self._expr_is_opaque_payload(part.value, builder_classes, seen):
                            return True
                    prefix = " placeholder "
            return False
        if isinstance(expr, ast.BinOp):
            if isinstance(expr.op, ast.Add):
                return (
                    self._expr_is_opaque_payload(expr.left, builder_classes, seen)
                    or self._expr_is_opaque_payload(expr.right, builder_classes, seen)
                )
            if isinstance(expr.op, ast.Mod):
                fmts = self.eval_str(expr.left)
                if not fmts or fmts == WILD_SET:
                    return True
                m_args = list(expr.right.elts) if isinstance(expr.right, ast.Tuple) else [expr.right]
                for fmt in sorted(fmts):
                    prefix = ""
                    pos = 0
                    idx = 0
                    for pm in PERCENT_RE.finditer(fmt):
                        prefix += fmt[pos:pm.start()]
                        pos = pm.end()
                        if pm.group("conv") == "%":
                            prefix += "%"
                            continue
                        if self._prefix_is_metric_pos(prefix) and (
                            pm.group("key") is not None or pm.group("conv") != "s" or idx >= len(m_args)
                            or isinstance(m_args[idx], ast.Starred)
                            or self._expr_is_opaque_payload(m_args[idx], builder_classes, seen)
                        ):
                            return True
                        idx += 1
                        prefix = " placeholder "
                return False
            return self.eval_str(expr) == WILD_SET
        if isinstance(expr, (ast.List, ast.Tuple, ast.Set)):
            return any(self._expr_is_opaque_payload(e, builder_classes, seen) for e in expr.elts)
        if isinstance(expr, (ast.ListComp, ast.GeneratorExp, ast.SetComp)):
            return self._expr_is_opaque_payload(expr.elt, builder_classes, seen)
        if isinstance(expr, ast.IfExp):
            return (
                self._expr_is_opaque_payload(expr.body, builder_classes, seen)
                or self._expr_is_opaque_payload(expr.orelse, builder_classes, seen)
            )
        if isinstance(expr, ast.Call):
            fn = expr.func
            if isinstance(fn, ast.Attribute):
                if fn.attr == "format":
                    fmts = self.eval_str(fn.value)
                    if not fmts or fmts == WILD_SET:
                        return True
                    kwargs = {k.arg: k.value for k in expr.keywords if k.arg}
                    for fmt in sorted(fmts):
                        try:
                            fields = list(string.Formatter().parse(fmt))
                        except ValueError:
                            return True
                        prefix = ""
                        auto = 0
                        for lit, fname, _spec, _conv in fields:
                            prefix += lit
                            if fname is None:
                                continue
                            f_arg: ast.AST | None = None
                            if fname == "":
                                if auto < len(expr.args) and not isinstance(expr.args[auto], ast.Starred):
                                    f_arg = expr.args[auto]
                                auto += 1
                            elif fname.isascii() and fname.isdigit():
                                idx = int(fname)
                                if idx < len(expr.args) and not isinstance(expr.args[idx], ast.Starred):
                                    f_arg = expr.args[idx]
                            elif fname in kwargs:
                                f_arg = kwargs[fname]
                            if self._prefix_is_metric_pos(prefix) and (
                                f_arg is None or self._expr_is_opaque_payload(f_arg, builder_classes, seen)
                            ):
                                return True
                            prefix = " placeholder "
                    return False
                if fn.attr == "join" and expr.args:
                    return self._expr_is_opaque_payload(expr.args[0], builder_classes, seen)
                if fn.attr == "render":
                    return not self._is_builder_receiver(fn.value, builder_classes)
                return self.eval_str(expr) == WILD_SET
            if isinstance(fn, ast.Name) and fn.id in self.functions:
                rets = [
                    sub.value for fdef in self.functions[fn.id] if isinstance(fdef, FUNC_TYPES)
                    for sub in ast.walk(fdef) if isinstance(sub, ast.Return) and sub.value is not None
                ]
                if not rets:
                    return True
                return any(self._expr_is_opaque_payload(r, builder_classes, seen) for r in rets)
            return self.eval_str(expr) == WILD_SET
        if isinstance(expr, ast.Name):
            scope = self.scope_of(expr)
            sources: list[ast.AST] = []
            for binding in self.bindings(scope).get(expr.id, []):
                if binding[0] == "value" and not binding[2]:
                    sources.append(binding[1])
            sources.extend(self._payload_param_values(expr))
            for sub in ast.walk(scope):
                if isinstance(sub, ast.Call) and isinstance(sub.func, ast.Attribute) \
                        and isinstance(sub.func.value, ast.Name) and sub.func.value.id == expr.id \
                        and sub.func.attr in ("append", "extend") and sub.args:
                    sources.append(sub.args[0])
            if not sources:
                return self.eval_str(expr) == WILD_SET
            return any(self._expr_is_opaque_payload(s, builder_classes, seen) for s in sources)
        return self.eval_str(expr) == WILD_SET

    def extract_metrics(self) -> Extraction:
        out = Extraction()
        builder_classes = self._prom_builder_classes()
        helper_fn_ids: set[int] = set()
        # PromBuilder.add("name", "gauge", ...) / _emit_family("name", "counter", ...)
        for call in self.calls:
            if len(call.args) < 2 or any(isinstance(a, ast.Starred) for a in call.args[:2]):
                continue
            mtypes = self.eval_str(call.args[1])
            if not mtypes or WILD in "".join(mtypes) or not mtypes <= PROM_TYPES:
                continue
            sorted_mtypes = sorted(mtypes)
            cname = _call_name(call.func)
            if cname and isinstance(call.func, ast.Name):
                for fn in self.functions.get(cname, []):
                    helper_fn_ids.add(id(fn))
            for name in sorted(self.eval_str(call.args[0])):
                if WILD in name:
                    out.dynamic_sites += 1
                    out.unresolved_sites += 1
                    continue
                if not _is_metric_name(name):
                    out.invalid.append(f"invalid metric name at `{cname}(...)` line {call.lineno}")
                    continue
                out.add(name, "call")
                if len(sorted_mtypes) == 1:
                    mtype = sorted_mtypes[0]
                    if name in out.types and out.types[name] != mtype:
                        a, b = sorted((out.types[name], mtype))
                        out.invalid.append(f"conflicting `# TYPE {name}` (`{a}` vs `{b}`)")
                        out.types[name] = a
                    else:
                        out.types[name] = mtype
                elif len(sorted_mtypes) > 1:
                    out.invalid.append(
                        f"conflicting `# TYPE {name}` (`{sorted_mtypes[0]}` vs `{sorted_mtypes[1]}`)"
                    )
                    out.types.setdefault(name, sorted_mtypes[0])

        handled_payload_ids: set[int] = set()
        bad_encoding_flagged = False
        for inst in self._prom_sink_instances():
            with self._using_call_env(inst.call_env):
                roots = self._step_exprs(inst.steps)
                r_ids, leaves, bad_enc = self._collect_reachable_payload(roots)
                handled_payload_ids |= r_ids
                if bad_enc and not bad_encoding_flagged:
                    out.invalid.append("non-UTF-8 bytes or encoding used in .prom emitter payload")
                    bad_encoding_flagged = True
                for root_expr in roots:
                    if self._expr_is_opaque_payload(root_expr, builder_classes):
                        out.dynamic_sites += 1
                        out.unresolved_sites += 1
                joined_texts, complete = self._concat_handle_texts(inst.steps) if inst.steps else ([], False)
                has_loop = self._steps_has_loop(inst.steps)
                if complete and joined_texts:
                    if not has_loop:
                        for text in joined_texts:
                            if text == WILD:
                                continue
                            extract_from_text(
                                text,
                                out,
                                prom_context=True,
                                check_duplicates=True,
                                record_types=True,
                                strict_file=True,
                            )
                    else:
                        agg_ex = Extraction()
                        for text in joined_texts:
                            if text == WILD:
                                continue
                            if WILD not in text:
                                if "\r" in text and "carriage return found in static .prom payload" not in out.invalid:
                                    out.invalid.append("carriage return found in static .prom payload")
                                if text and not text.endswith("\n") and "static .prom payload missing final newline" not in out.invalid:
                                    out.invalid.append("static .prom payload missing final newline")
                            extract_from_text(
                                text,
                                agg_ex,
                                prom_context=True,
                                check_duplicates=True,
                                record_types=True,
                                strict_file=False,
                            )
                        if WILD not in "".join(joined_texts):
                            sampled_fams = {
                                _family_of(n, agg_ex.types)
                                for n, how in agg_ex.names.items()
                                if "sample" in how
                            }
                            for decl, how in sorted(agg_ex.names.items()):
                                if ("help" in how or "type" in how):
                                    fam = _family_of(decl, agg_ex.types)
                                    if fam == decl and decl not in sampled_fams:
                                        out.invalid.append(
                                            f"`{decl}` declared in HELP/TYPE has no samples in static payload"
                                        )
                        for mk, mv in agg_ex.names.items():
                            out.names.setdefault(mk, set()).update(mv)
                        for tk, tv in agg_ex.types.items():
                            if tk in out.types and out.types[tk] != tv:
                                a, b = sorted((out.types[tk], tv))
                                msg = f"conflicting `# TYPE {tk}` (`{a}` vs `{b}`)"
                                if msg not in out.invalid:
                                    out.invalid.append(msg)
                                out.types[tk] = a
                            else:
                                out.types[tk] = tv
                        for msg in agg_ex.invalid:
                            if msg not in out.invalid:
                                out.invalid.append(msg)
                        out.dynamic_sites += agg_ex.dynamic_sites
                        out.unresolved_sites += agg_ex.unresolved_sites
                else:
                    for leaf in leaves:
                        for text in sorted(self.eval_str(leaf)):
                            if text == WILD:
                                continue
                            extract_from_text(
                                text,
                                out,
                                prom_context=True,
                                check_duplicates=False,
                                record_types=not isinstance(inst.scope, FUNC_TYPES) or inst.scope.name == "main",
                                strict_file=False,
                            )

        for node in self.maximal_string_nodes():
            if id(node) in handled_payload_ids:
                continue
            cls_id = self._enclosing_class_id(node)
            allow_dyn = cls_id is not None and cls_id in builder_classes
            in_helper = id(self.scope_of(node)) in helper_fn_ids
            for text in sorted(self.eval_str(node)):
                if text == WILD:
                    continue
                extract_from_text(
                    text,
                    out,
                    prom_context=False,
                    check_duplicates=False,
                    allow_dyn_header=allow_dyn,
                    record_types=not (allow_dyn or in_helper),
                    strict_file=False,
                )
        return out

    # ---- emitter detection -----------------------------------------------------------

    def cli_flags(self) -> list[str]:
        flags: list[str] = []
        for call in self.calls_by_name.get("add_argument", []):
            for arg in call.args:
                if isinstance(arg, ast.Constant) and isinstance(arg.value, str) \
                        and PROM_FLAG_RE.fullmatch(arg.value):
                    flags.append(f"{arg.value} (line {call.lineno})")
        return sorted(flags)

    def _mode_writes(self, node: ast.AST | None) -> bool | None:
        if node is None:
            return False
        modes = self.eval_str(node)
        if not modes or WILD in "".join(modes):
            return None
        return any(any(ch in m for ch in "wax+") for m in modes)

    def _mode_truncates(self, node: ast.AST | None) -> bool:
        """True only when every resolved open() mode starts a fresh file (`w`/`x`)."""
        modes = self.eval_str(node) if node is not None else frozenset()
        if not modes or WILD in "".join(modes):
            return False
        return all(("w" in m or "x" in m) for m in modes)

    @staticmethod
    def _flags_truncate(node: ast.AST | None) -> bool:
        if node is None:
            return False
        return any(
            (isinstance(sub, ast.Attribute) and sub.attr == "O_TRUNC")
            or (isinstance(sub, ast.Name) and sub.id == "O_TRUNC")
            for sub in ast.walk(node)
        )

    def _flags_write(self, node: ast.AST | None, depth: int = 0) -> bool | None:
        if node is None or depth > 12:
            return None
        if isinstance(node, ast.Constant) and node.value == 0:
            return False
        if isinstance(node, ast.Attribute):
            if node.attr in OS_WRITE_FLAGS:
                return True
            if node.attr in OS_READONLY_FLAGS:
                return False
            return None
        if isinstance(node, ast.Name):
            if node.id in OS_WRITE_FLAGS:
                return True
            if node.id in OS_READONLY_FLAGS:
                return False
            scope = self.scope_of(node)
            results: list[bool | None] = []
            for binding in self.bindings(scope).get(node.id, []):
                if binding[0] == "value" and not binding[2]:
                    results.append(self._flags_write(binding[1], depth + 1))
            if any(r is True for r in results):
                return True
            if results and all(r is False for r in results):
                return False
            return None
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitOr):
            left = self._flags_write(node.left, depth + 1)
            right = self._flags_write(node.right, depth + 1)
            if left is True or right is True:
                return True
            if left is False and right is False:
                return False
            return None
        return None

    def _call_mode(self, call: ast.Call, pos: int) -> ast.AST | None:
        if len(call.args) > pos:
            return call.args[pos]
        return next((k.value for k in call.keywords if k.arg == "mode"), None)

    @staticmethod
    def _rebinds_handle(stmt: ast.AST, handle_names: set[str]) -> bool:
        if isinstance(stmt, ast.Assign):
            return any(isinstance(t, ast.Name) and t.id in handle_names for t in stmt.targets)
        if isinstance(stmt, (ast.With, ast.AsyncWith)):
            return any(
                isinstance(item.optional_vars, ast.Name) and item.optional_vars.id in handle_names
                for item in stmt.items
            )
        return False

    def _walk_stmt_for_handle(self, stmt: ast.AST, handle_names: set[str], steps: list[tuple[Any, ...]]) -> None:
        if isinstance(stmt, ast.If):
            b_steps: list[tuple[Any, ...]] = []
            o_steps: list[tuple[Any, ...]] = []
            for s in stmt.body:
                self._walk_stmt_for_handle(s, handle_names, b_steps)
            for s in stmt.orelse:
                self._walk_stmt_for_handle(s, handle_names, o_steps)
            if b_steps or o_steps:
                steps.append(("alt", [b_steps, o_steps]))
            return
        if isinstance(stmt, (ast.With, ast.AsyncWith)):
            shadowed = {
                item.optional_vars.id
                for item in stmt.items
                if isinstance(item.optional_vars, ast.Name) and item.optional_vars.id in handle_names
            }
            active = handle_names - shadowed
            if not active:
                return
            for child in stmt.body:
                self._walk_stmt_for_handle(child, active, steps)
            return
        if isinstance(stmt, (ast.For, ast.AsyncFor)):
            l_steps: list[tuple[Any, ...]] = []
            for child in stmt.body:
                self._walk_stmt_for_handle(child, handle_names, l_steps)
            if l_steps:
                steps.append(("loop", l_steps))
            return
        if isinstance(stmt, TRY_TYPES):
            for child in stmt.body:
                self._walk_stmt_for_handle(child, handle_names, steps)
            branches: list[list[tuple[Any, ...]]] = [[]]
            for child in stmt.orelse:
                self._walk_stmt_for_handle(child, handle_names, branches[0])
            for handler in stmt.handlers:
                h_steps: list[tuple[Any, ...]] = []
                for child in handler.body:
                    self._walk_stmt_for_handle(child, handle_names, h_steps)
                branches.append(h_steps)
            if any(branches):
                steps.append(("alt", branches))
            for child in stmt.finalbody:
                self._walk_stmt_for_handle(child, handle_names, steps)
            return
        for sub in ast.walk(stmt):
            if isinstance(sub, ast.Call):
                if isinstance(sub.func, ast.Attribute) and sub.func.attr == "write" \
                        and isinstance(sub.func.value, ast.Name) and sub.func.value.id in handle_names \
                        and sub.args:
                    steps.append(("chunk", sub.args[0], None, None, None))
                elif isinstance(sub.func, ast.Attribute) and sub.func.attr == "writelines" \
                        and isinstance(sub.func.value, ast.Name) and sub.func.value.id in handle_names \
                        and sub.args:
                    arg = sub.args[0]
                    if isinstance(arg, (ast.List, ast.Tuple)):
                        for elt in arg.elts:
                            steps.append(("chunk", elt, None, None, None))
                    else:
                        steps.append(("chunk", arg, None, None, None))
                elif isinstance(sub.func, ast.Name) and sub.func.id == "print":
                    f_kw = next((k.value for k in sub.keywords if k.arg == "file"), None)
                    if isinstance(f_kw, ast.Name) and f_kw.id in handle_names:
                        sep_kw = next((k.value for k in sub.keywords if k.arg == "sep"), None)
                        end_kw = next((k.value for k in sub.keywords if k.arg == "end"), None)
                        steps.append(("chunk", sub, list(sub.args), sep_kw, end_kw))
                elif _call_name(sub.func) == "copyfileobj" and len(sub.args) >= 2 \
                        and isinstance(sub.args[1], ast.Name) and sub.args[1].id in handle_names:
                    steps.append(("chunk", sub.args[0], None, None, None))

    def _following_stmts(self, stmt: ast.AST) -> list[ast.AST]:
        container = self.parent.get(stmt)
        if container is None:
            return []
        for field_name in ("body", "orelse", "finalbody"):
            seq = getattr(container, field_name, None)
            if isinstance(seq, list) and stmt in seq:
                return seq[seq.index(stmt) + 1:]
        return []

    def _handle_write_contents(self, open_call: ast.Call) -> list[tuple[Any, ...]]:
        """Collect structured write steps on a handle returned by `open_call`."""
        steps: list[tuple[Any, ...]] = []
        parent = self.parent.get(open_call)
        if isinstance(parent, ast.Attribute) and parent.attr == "write":
            grand = self.parent.get(parent)
            if isinstance(grand, ast.Call) and grand.func is parent and grand.args:
                steps.append(("chunk", grand.args[0], None, None, None))
                return steps
        if isinstance(parent, ast.Attribute) and parent.attr == "writelines":
            grand = self.parent.get(parent)
            if isinstance(grand, ast.Call) and grand.func is parent and grand.args:
                arg = grand.args[0]
                if isinstance(arg, (ast.List, ast.Tuple)):
                    for elt in arg.elts:
                        steps.append(("chunk", elt, None, None, None))
                else:
                    steps.append(("chunk", arg, None, None, None))
                return steps
        if isinstance(parent, ast.withitem) and isinstance(parent.optional_vars, ast.Name):
            hname = parent.optional_vars.id
            with_stmt = self.parent.get(parent)
            if isinstance(with_stmt, (ast.With, ast.AsyncWith)):
                for child in with_stmt.body:
                    self._walk_stmt_for_handle(child, {hname}, steps)
            return steps
        if isinstance(parent, ast.Assign):
            handle_names = {t.id for t in parent.targets if isinstance(t, ast.Name)}
            if not handle_names:
                return steps
            for sibling in self._following_stmts(parent):
                self._walk_stmt_for_handle(sibling, handle_names, steps)
                if self._rebinds_handle(sibling, handle_names):
                    break
        return steps

    def _os_fd_write_info(
        self,
        open_call: ast.Call,
        *,
        tuple_fd_unpack: bool = False,
    ) -> tuple[list[tuple[Any, ...]], bool, str | None]:
        """Return (write_steps, is_explicitly_readonly, unpacked_tmp_var_name)."""
        steps: list[tuple[Any, ...]] = []
        saw_read = False
        tmp_var: str | None = None
        parent = self.parent.get(open_call)
        fd_names: set[str] = set()
        if isinstance(parent, ast.Assign):
            for t in parent.targets:
                if isinstance(t, ast.Name):
                    fd_names.add(t.id)
                elif tuple_fd_unpack and isinstance(t, (ast.Tuple, ast.List)) and len(t.elts) >= 2:
                    if isinstance(t.elts[0], ast.Name):
                        fd_names.add(t.elts[0].id)
                    if isinstance(t.elts[1], ast.Name):
                        tmp_var = t.elts[1].id
            stmts = self._following_stmts(parent)
        elif isinstance(parent, ast.Call):
            stmts = [parent]
        else:
            return steps, False, None
        for stmt in stmts:
            for sub in ast.walk(stmt):
                if not isinstance(sub, ast.Call):
                    continue
                if isinstance(sub.func, ast.Attribute) and isinstance(sub.func.value, ast.Name) \
                        and sub.func.value.id == "os":
                    if sub.func.attr == "write" and len(sub.args) >= 2:
                        if sub.args[0] is open_call or (
                            isinstance(sub.args[0], ast.Name) and sub.args[0].id in fd_names
                        ):
                            steps.append(("chunk", sub.args[1], None, None, None))
                    elif sub.func.attr == "read" and sub.args:
                        if sub.args[0] is open_call or (
                            isinstance(sub.args[0], ast.Name) and sub.args[0].id in fd_names
                        ):
                            saw_read = True
                    elif sub.func.attr == "fdopen" and sub.args and (
                        sub.args[0] is open_call or (
                            isinstance(sub.args[0], ast.Name) and sub.args[0].id in fd_names
                        )
                    ):
                        mw = self._mode_writes(self._call_mode(sub, 1))
                        h_steps = self._handle_write_contents(sub)
                        if mw is True or h_steps:
                            steps.extend(h_steps)
                        elif mw is False:
                            saw_read = True
            if fd_names and self._rebinds_handle(stmt, fd_names):
                break
        return steps, (saw_read and not steps), tmp_var

    def _expr_root_names(self, expr: ast.AST, scope: ast.AST, depth: int = 0) -> set[str]:
        if depth > 6:
            return set()
        if isinstance(expr, ast.Name):
            roots = {expr.id}
            for b in self.bindings(scope).get(expr.id, []):
                if b[0] == "value" and not b[2]:
                    roots |= self._expr_root_names(b[1], scope, depth + 1)
            return roots
        if isinstance(expr, ast.Attribute) and expr.attr == "name":
            return self._expr_root_names(expr.value, scope, depth + 1)
        if isinstance(expr, ast.Call) and _call_name(expr.func) in PATH_CTORS and expr.args:
            return self._expr_root_names(expr.args[0], scope, depth + 1)
        return set()

    def _tempfile_aliases(self, call: ast.Call, scope: ast.AST, extra_name: str | None = None) -> set[str]:
        aliases: set[str] = set()
        if extra_name:
            aliases.add(extra_name)
        parent = self.parent.get(call)
        if isinstance(parent, ast.withitem) and isinstance(parent.optional_vars, ast.Name):
            aliases.add(parent.optional_vars.id)
        elif isinstance(parent, ast.Assign):
            for t in parent.targets:
                if isinstance(t, ast.Name):
                    aliases.add(t.id)
        if aliases:
            for bname, blist in self.bindings(scope).items():
                for b in blist:
                    if b[0] == "value" and not b[2] and (self._expr_root_names(b[1], scope) & aliases):
                        aliases.add(bname)
        return aliases

    def _raw_sinks_and_moves(self) -> tuple[list[_RawWrite], list[_RawMove]]:
        writes: list[_RawWrite] = []
        moves: list[_RawMove] = []
        for call in self.calls:
            scope = self.scope_of(call)
            lineno = getattr(call, "lineno", 0)
            func = call.func
            if isinstance(func, ast.Attribute):
                owner = func.value.id if isinstance(func.value, ast.Name) else None
                if func.attr in ("write_text", "write_bytes"):
                    arg = call.args[0] if call.args else next((k.value for k in call.keywords if k.arg == "data"), None)
                    steps: list[tuple[Any, ...]] = [("chunk", arg, None, None, None)] if arg is not None else []
                    writes.append(_RawWrite(scope, lineno, func.value, self._expr_root_names(func.value, scope), steps, single_write=True))
                elif func.attr in ("touch", "symlink_to", "hardlink_to"):
                    writes.append(_RawWrite(scope, lineno, func.value, self._expr_root_names(func.value, scope), [], truncates=False))
                elif func.attr == "open" and owner in ("io", "codecs", "builtins", "os"):
                    if owner == "os":
                        path_arg = call.args[0] if call.args else next((k.value for k in call.keywords if k.arg == "path"), None)
                        flags_arg = call.args[1] if len(call.args) > 1 else next((k.value for k in call.keywords if k.arg == "flags"), None)
                        if path_arg is not None:
                            fw = self._flags_write(flags_arg)
                            fd_steps, fd_readonly, _tmp = self._os_fd_write_info(call)
                            if fw is True or (fw is None and not fd_readonly):
                                writes.append(_RawWrite(scope, lineno, path_arg, self._expr_root_names(path_arg, scope), fd_steps,
                                                        truncates=self._flags_truncate(flags_arg)))
                    else:
                        file_arg = call.args[0] if call.args else next((k.value for k in call.keywords if k.arg == "file"), None)
                        if file_arg is not None:
                            mw = self._mode_writes(self._call_mode(call, 1))
                            h_steps = self._handle_write_contents(call)
                            if mw is True or (mw is None and h_steps):
                                writes.append(_RawWrite(scope, lineno, file_arg, self._expr_root_names(file_arg, scope), h_steps,
                                                        truncates=self._mode_truncates(self._call_mode(call, 1))))
                elif func.attr == "open":
                    mw = self._mode_writes(self._call_mode(call, 0))
                    h_steps = self._handle_write_contents(call)
                    if mw is True or (mw is None and h_steps):
                        writes.append(_RawWrite(scope, lineno, func.value, self._expr_root_names(func.value, scope), h_steps,
                                                truncates=self._mode_truncates(self._call_mode(call, 0))))
                elif func.attr == "NamedTemporaryFile":
                    h_steps = self._handle_write_contents(call)
                    aliases = self._tempfile_aliases(call, scope)
                    writes.append(_RawWrite(scope, lineno, call, aliases, h_steps, is_temp_handle=True))
                elif func.attr == "mkstemp":
                    fd_steps, _ro, tmp_var = self._os_fd_write_info(call, tuple_fd_unpack=True)
                    aliases = self._tempfile_aliases(call, scope, extra_name=tmp_var)
                    writes.append(_RawWrite(scope, lineno, call, aliases, fd_steps, is_temp_handle=True))
                elif (owner, func.attr) in MOVE_FUNCS:
                    src = call.args[0] if call.args else next((k.value for k in call.keywords if k.arg == "src"), None)
                    dst = call.args[1] if len(call.args) >= 2 else next((k.value for k in call.keywords if k.arg == "dst"), None)
                    if src is not None and dst is not None:
                        moves.append(_RawMove(scope, lineno, src, dst, consumes_src=(owner, func.attr) in RENAME_FUNCS))
                    elif dst is not None:
                        writes.append(_RawWrite(scope, lineno, dst, self._expr_root_names(dst, scope), []))
                elif func.attr in ("replace", "rename") \
                        and not (isinstance(func.value, ast.Constant) and isinstance(func.value.value, str)):
                    dst_expr: ast.AST | None = None
                    if len(call.args) == 1 and not call.keywords:
                        dst_expr = call.args[0]
                    elif not call.args and len(call.keywords) == 1 and call.keywords[0].arg == "target":
                        dst_expr = call.keywords[0].value
                    if dst_expr is not None:
                        moves.append(_RawMove(scope, lineno, func.value, dst_expr))
                elif WRITER_NAME_RE.search(func.attr) and func.attr not in self.functions:
                    content_arg = call.args[1] if len(call.args) >= 2 else None
                    c_steps: list[tuple[Any, ...]] = [("chunk", content_arg, None, None, None)] if content_arg is not None else []
                    for a in call.args:
                        writes.append(_RawWrite(scope, lineno, a, set(), c_steps if a is not content_arg else [], single_write=bool(c_steps and a is not content_arg)))
            elif isinstance(func, ast.Name):
                if func.id == "open":
                    file_arg = call.args[0] if call.args else next((k.value for k in call.keywords if k.arg == "file"), None)
                    if file_arg is not None:
                        mw = self._mode_writes(self._call_mode(call, 1))
                        h_steps = self._handle_write_contents(call)
                        if mw is True or (mw is None and h_steps):
                            writes.append(_RawWrite(scope, lineno, file_arg, self._expr_root_names(file_arg, scope), h_steps,
                                                    truncates=self._mode_truncates(self._call_mode(call, 1))))
                elif func.id == "NamedTemporaryFile":
                    h_steps = self._handle_write_contents(call)
                    aliases = self._tempfile_aliases(call, scope)
                    writes.append(_RawWrite(scope, lineno, call, aliases, h_steps, is_temp_handle=True))
                elif func.id == "mkstemp":
                    fd_steps, _ro, tmp_var = self._os_fd_write_info(call, tuple_fd_unpack=True)
                    aliases = self._tempfile_aliases(call, scope, extra_name=tmp_var)
                    writes.append(_RawWrite(scope, lineno, call, aliases, fd_steps, is_temp_handle=True))
                elif WRITER_NAME_RE.search(func.id) and func.id not in self.functions:
                    content_arg = call.args[1] if len(call.args) >= 2 else None
                    c_steps = [("chunk", content_arg, None, None, None)] if content_arg is not None else []
                    for a in call.args:
                        writes.append(_RawWrite(scope, lineno, a, set(), c_steps if a is not content_arg else [], single_write=bool(c_steps and a is not content_arg)))
        return writes, moves

    def _effective_sinks(self) -> list[tuple[ast.AST, ast.AST, list[tuple[Any, ...]], bool]]:
        """Return (scope, dst_expr, steps, single_write) linking staged tmp writes to move destinations."""
        writes, moves = self._raw_sinks_and_moves()
        by_scope: dict[int, list[_RawWrite]] = {}
        for w in writes:
            by_scope.setdefault(id(w.scope), []).append(w)
        for lst in by_scope.values():
            lst.sort(key=lambda item: item.lineno)

        consumed_write_ids: set[int] = set()
        prom_args = self._prom_arg_names()
        effective: list[tuple[ast.AST, ast.AST, list[tuple[Any, ...]], bool]] = []
        for mv in sorted(moves, key=lambda m: m.lineno):
            candidates = [w for w in by_scope.get(id(mv.scope), []) if w.lineno <= mv.lineno]
            src_roots = self._expr_root_names(mv.src_expr, mv.scope)
            src_lits = {
                _normalize_prom_target(v)
                for v in self.eval_str(mv.src_expr)
                if v != WILD and WILD not in v
            }

            def _matches(w: _RawWrite, src_roots: set[str] = src_roots, src_lits: set[str] = src_lits) -> bool:
                if w.aliases & src_roots:
                    return True
                if src_lits and not w.is_temp_handle:
                    w_lits = {
                        _normalize_prom_target(v)
                        for v in self.eval_str(w.path_expr)
                        if v != WILD and WILD not in v
                    }
                    return bool(w_lits & src_lits)
                return False

            # Every write that still reaches the source file at move time: walk back through
            # append/reopen writes until the write that started the file fresh (truncating).
            chain: list[_RawWrite] = []
            for w in reversed(candidates):
                if not _matches(w):
                    continue
                if id(w) in consumed_write_ids:
                    break  # an earlier rename already moved that content away
                chain.append(w)
                if w.truncates:
                    break
            chain.reverse()
            steps = [st for w in chain for st in w.steps]
            single = len(chain) == 1 and chain[0].single_write
            effective.append((mv.scope, mv.dst_expr, steps, single))
            if not mv.consumes_src:
                continue  # copy/link: the source file (and any .prom sink it is) survives
            dst_vals = self.eval_str(mv.dst_expr)
            dst_resolved = (
                (bool(dst_vals) and not any(WILD in v for v in dst_vals))
                or self._expr_uses_prom_arg(mv.dst_expr, prom_args)
                or bool(self._param_refs(mv.dst_expr))
            )
            if dst_resolved:
                consumed_write_ids.update(id(w) for w in chain)
        for w in writes:
            if w.is_temp_handle or id(w) in consumed_write_ids:
                continue
            effective.append((w.scope, w.path_expr, w.steps, w.single_write))
        return effective

    def _expand_call_chains(
        self,
        scope: ast.AST,
        env: dict[tuple[int, str], list[Any]],
        seen_fns: frozenset[int],
        depth: int = 0,
    ) -> Iterable[dict[tuple[int, str], list[Any]]]:
        if depth > 5 or not isinstance(scope, FUNC_TYPES) or id(scope) in seen_fns:
            yield env
            return
        is_method = isinstance(self.parent.get(scope), ast.ClassDef)
        calls = [
            c for c in self.calls_by_name.get(scope.name, [])
            if not (is_method and isinstance(c.func, ast.Name))
        ]
        if not calls or not (scope.args.posonlyargs or scope.args.args or scope.args.kwonlyargs):
            yield env
            return
        positional = [*scope.args.posonlyargs, *scope.args.args]
        defaults: dict[str, ast.AST] = {}
        for arg, default in zip(positional[len(positional) - len(scope.args.defaults):], scope.args.defaults, strict=True):
            defaults[arg.arg] = default
        for arg, kw_default in zip(scope.args.kwonlyargs, scope.args.kw_defaults, strict=True):
            if kw_default is not None:
                defaults[arg.arg] = kw_default
        next_seen = seen_fns | {id(scope)}
        for call in calls:
            offset = 1 if is_method and isinstance(call.func, ast.Attribute) else 0
            step_env = dict(env)
            for idx, parg in enumerate(positional):
                pos = idx - offset
                if pos >= 0 and pos < len(call.args) and not any(isinstance(a, ast.Starred) for a in call.args[: pos + 1]):
                    step_env[(id(scope), parg.arg)] = [call.args[pos]]
                else:
                    kw = next((k for k in call.keywords if k.arg == parg.arg), None)
                    if kw is not None:
                        step_env[(id(scope), parg.arg)] = [kw.value]
                    elif parg.arg in defaults:
                        step_env[(id(scope), parg.arg)] = [defaults[parg.arg]]
                    else:
                        step_env[(id(scope), parg.arg)] = [UNKNOWN]
            for parg in scope.args.kwonlyargs:
                kw = next((k for k in call.keywords if k.arg == parg.arg), None)
                if kw is not None:
                    step_env[(id(scope), parg.arg)] = [kw.value]
                elif parg.arg in defaults:
                    step_env[(id(scope), parg.arg)] = [defaults[parg.arg]]
                else:
                    step_env[(id(scope), parg.arg)] = [UNKNOWN]
            caller_scope = self.scope_of(call)
            yield from self._expand_call_chains(caller_scope, step_env, next_seen, depth + 1)

    def _prom_sink_instances(self) -> list[_PromSinkInstance]:
        # Deterministic for a given analyzer; only the top-level (empty env) result is cached.
        if self._call_env or self._active:
            return self._compute_prom_sink_instances()
        if self._sink_instances is None:
            self._sink_instances = self._compute_prom_sink_instances()
        return list(self._sink_instances)

    def _compute_prom_sink_instances(self) -> list[_PromSinkInstance]:
        prom_args = self._prom_arg_names()
        instances: list[_PromSinkInstance] = []
        for scope, dst_expr, steps, single_write in self._effective_sinks():
            for call_env in self._expand_call_chains(scope, {}, frozenset()):
                with self._using_call_env(call_env):
                    dst_vals = sorted(self.eval_str(dst_expr))
                    is_prom = any(v.endswith(".prom") for v in dst_vals) or (
                        self._expr_uses_prom_arg(dst_expr, prom_args)
                        and not _has_literal_non_prom_suffix(dst_vals)
                    )
                    if not is_prom:
                        continue
                    t_paths = sorted({
                        _normalize_prom_target(_display(v))
                        for v in dst_vals
                        if v.endswith(".prom")
                    })
                    instances.append(_PromSinkInstance(scope, dst_expr, steps, single_write, t_paths, call_env))
        return instances

    def prom_write_targets(self) -> list[str]:
        targets: set[str] = set()
        for inst in self._prom_sink_instances():
            targets.update(inst.t_paths)
        return sorted(targets)

    def target_metrics(self, script_owned: set[str]) -> dict[str, set[str]]:
        """Map each concrete `.prom` target to the metric names owned in that file."""
        per_target: dict[str, set[str]] = {}
        for inst in self._prom_sink_instances():
            if not inst.t_paths:
                continue
            sink_owned: set[str] | None = None
            if inst.steps:
                with self._using_call_env(inst.call_env):
                    ex = Extraction()
                    joined_texts, complete = self._concat_handle_texts(inst.steps)
                    if complete and joined_texts:
                        for text in joined_texts:
                            if text != WILD:
                                extract_from_text(text, ex, prom_context=True)
                    else:
                        roots = self._step_exprs(inst.steps)
                        _rids, leaves, _bad = self._collect_reachable_payload(roots)
                        for leaf in leaves:
                            for text in sorted(self.eval_str(leaf)):
                                if text != WILD:
                                    extract_from_text(text, ex, prom_context=True)
                    if ex.names:
                        sink_owned = set()
                        for n in ex.names:
                            fam = _family_of(n, ex.types)
                            sink_owned |= _owned_names(fam, ex.types.get(fam))
            chosen = sink_owned if sink_owned is not None else script_owned
            for tp in inst.t_paths:
                per_target.setdefault(tp, set()).update(chosen)
        return per_target


# --------------------------------------------------------------------------------------
# Shell static analysis.
# --------------------------------------------------------------------------------------

SH_ASSIGN_RE = re.compile(
    r"^[ \t]*(?:export[ \t]+|local[ \t]+|readonly[ \t]+|declare[ \t]+(?:-\w+[ \t]+)*)?"
    r"([A-Za-z_][A-Za-z0-9_]*)=(.*)$"
)
SH_FOR_RE = re.compile(r"^[ \t]*for[ \t]+([A-Za-z_][A-Za-z0-9_]*)[ \t]+in[ \t]+(.*?)[ \t]*(?:;[ \t]*do\b.*)?$")
SH_VAR_RE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)(?:(:?[-=])([^}]*))?\}|\$([A-Za-z_][A-Za-z0-9_]*)")
SH_HEREDOC_RE = re.compile(r"<<(-?)[ \t]*(['\"]?)([A-Za-z_][A-Za-z0-9_]*)\2")
SH_TARGET = r"(?P<q>[\"']?)(?P<t>[^\s;&|()<>\"']*\.prom)(?P=q)(?=$|[\s;&|)])"
SH_ANY_TARGET = r"(?P<q>[\"']?)(?P<t>[^\s;&|()<>\"']+)(?P=q)(?=$|[\s;&|)])"
SH_WRITE_RES = (
    re.compile(r"(?<![<>&\d])>{1,2}\|?[ \t]*" + SH_TARGET),
    re.compile(r"\btee\b(?:[ \t]+-[A-Za-z-]+)*[ \t]+" + SH_TARGET),
    re.compile(r"\b(?:mv|cp|install|ln)\b[^\n;&|]*[ \t]" + SH_TARGET + r"[ \t]*(?:$|[;&|)])"),
)
SH_ANY_WRITE_RES = (
    re.compile(r"(?<![<>&\d])>{1,2}\|?[ \t]*" + SH_ANY_TARGET),
    re.compile(r"\btee\b(?:[ \t]+-[A-Za-z-]+)*[ \t]+" + SH_ANY_TARGET),
)
SH_FLAG_RE = re.compile(r"(?:^|[\s|(])--(?:prom|textfile)-(?:out|output|file|path)\)")


def _sh_move_pairs(variant: str) -> list[tuple[str, str, str]]:
    """Return `(cmd, src, dst_prom)` normalized triples for `mv`/`cp`/`install`/`ln` statements."""
    pairs: list[tuple[str, str, str]] = []
    for seg in _sh_split_without_redirections(variant):
        tokens: list[str] = []
        for m in re.finditer(r"\"((?:[^\"\\]|\\.)*)\"|'([^']*)'|([^\s;&|()<>]+)", seg):
            tokens.append(next(g for g in m.groups() if g is not None))
        while tokens and ("=" in tokens[0].split("/", 1)[0] and SH_ENV_ASSIGN_RE.match(tokens[0] + " ")):
            tokens.pop(0)
        if not tokens:
            continue
        cmd = tokens[0].rsplit("/", 1)[-1]
        if cmd not in ("mv", "cp", "install", "ln"):
            continue
        operands: list[str] = []
        skip_next = False
        for tok in tokens[1:]:
            if skip_next:
                skip_next = False
                continue
            if tok.startswith("-"):
                if tok in ("-m", "-o", "-g", "-S", "-t"):
                    skip_next = True
                continue
            operands.append(tok)
        if len(operands) >= 2:
            src = _normalize_prom_target(_display(operands[-2]))
            dst = _normalize_prom_target(_display(operands[-1]))
            if dst.endswith(".prom"):
                pairs.append((cmd, src, dst))
    return pairs


def _sh_split_statements(line: str) -> list[str]:
    """Split a shell line on unquoted `;`, `&&`, `||`, preserving pipes `|` and stripping `#` comments."""
    out: list[str] = []
    buf: list[str] = []
    i = 0
    n = len(line)
    while i < n:
        ch = line[i]
        if ch == "\\":
            buf.append(line[i : i + 2])
            i += 2
            continue
        if ch in ("'", '"') or line.startswith("$'", i):
            end = _sh_skip_quoted(line, i)
            buf.append(line[i:end])
            i = end
            continue
        if ch == "#" and (i == 0 or line[i - 1] in " \t;|&"):
            break
        if line.startswith(("&&", "||"), i) or ch == ";":
            seg = "".join(buf).strip()
            if seg:
                out.append(seg)
            buf.clear()
            i += 2 if line.startswith(("&&", "||"), i) else 1
            continue
        buf.append(ch)
        i += 1
    seg = "".join(buf).strip()
    if seg:
        out.append(seg)
    return out


def _sh_printf_format(args: list[tuple[str, bool]], expand_fn: Callable[[str], frozenset[str]]) -> list[str]:
    """Format shell `printf` invocation into rendered string variant(s)."""
    if not args:
        return []
    raw_fmt, exp_fmt = args[0]
    fmt_variants = sorted(expand_fn(raw_fmt)) if exp_fmt else [raw_fmt]
    if len(args) == 1:
        return [fv.replace("\\n", "\n") for fv in fmt_variants]
    arg_variants_list = [sorted(expand_fn(a)) if exp else [a] for a, exp in args[1:]]
    rendered: set[str] = set()
    spec_re = re.compile(r"%([-+#0 ]*\d*(?:\.\d+)?[a-zA-Z%])")
    for fv in fmt_variants:
        fmt = fv.replace("\\n", "\n")
        if "%" not in fmt:
            rendered.add(fmt)
            continue
        arg_combos: list[list[str]] = [[]]
        for avs in arg_variants_list:
            arg_combos = [c + [a] for c in arg_combos for a in avs]
            if len(arg_combos) > MAX_VARIANTS:
                arg_combos = [[WILD for _ in arg_variants_list]]
                break
        for combo in arg_combos:
            pieces: list[str] = []
            idx = 0
            while idx < len(combo) or not idx:
                pos = 0
                start_idx = idx
                for m in spec_re.finditer(fmt):
                    pieces.append(fmt[pos:m.start()])
                    pos = m.end()
                    conv = m.group(1)[-1]
                    if conv == "%":
                        pieces.append("%")
                    else:
                        val = combo[idx] if idx < len(combo) else ""
                        if conv == "b":
                            val = val.replace("\\n", "\n")
                        pieces.append(val)
                        idx += 1
                pieces.append(fmt[pos:])
                if idx == start_idx or idx >= len(combo):
                    break
            rendered.add("".join(pieces))
            if len(rendered) > MAX_VARIANTS:
                return sorted(rendered)
    return sorted(rendered)


def _sh_stmt_truncates(stmt: str, target: str) -> bool:
    """Return True if `stmt` uses a truncating `>` / `>|` redirect (not `>>`) to `target`."""
    for m in re.finditer(r"(?<![<>&\d])(>{1,2}\|?)[ \t]*" + SH_ANY_TARGET, stmt):
        if m.group(1) in (">", ">|") and _normalize_prom_target(_display(m.group("t"))) == target:
            return True
    return False


def _sh_words(text: str) -> list[str]:
    words: list[str] = []
    for m in re.finditer(r"\"((?:[^\"\\]|\\.)*)\"|'([^']*)'|([^\s;]+)", text):
        if m.group(3) is not None and m.group(3) in ("do", "done"):
            break
        words.append(next(g for g in m.groups() if g is not None))
    return words


SH_FILE_OP_CMDS = frozenset({
    "mv", "cp", "install", "ln", "rm", "rmdir", "chmod", "chown", "chgrp",
    "mkdir", "touch", "stat", "test", "[", "[[", "mktemp", "readlink", "realpath",
    "basename", "dirname", "grep", "egrep", "fgrep", "sed", "awk", "sort", "uniq",
    "head", "tail", "wc", "cut", "tr", "tee", "cat",
})
SH_CMD_PREFIXES = frozenset({"command", "env", "exec", "sudo", "time", "nohup", "then", "do", "else", "elif"})
SH_ENV_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=(?:\$'(?:[^'\\]|\\.)*'|\"(?:[^\"\\]|\\.)*\"|'[^']*'|[^\s'\"]*)[ \t]*")


def _sh_skip_quoted(text: str, i: int) -> int:
    n = len(text)
    if text.startswith("$'", i):
        j = i + 2
        while j < n:
            if text[j] == "\\":
                j += 2
                continue
            if text[j] == "'":
                return j + 1
            j += 1
        return n
    quote = text[i]
    j = i + 1
    while j < n:
        if quote == '"' and text[j] == "\\":
            j += 2
            continue
        if text[j] == quote:
            return j + 1
        j += 1
    return n


def _sh_skip_word(text: str, i: int) -> int:
    n = len(text)
    while i < n and text[i] not in " \t;|&><":
        if text[i] == "\\":
            i += 2
            continue
        if text[i] in ("'", '"') or text.startswith("$'", i):
            i = _sh_skip_quoted(text, i)
            continue
        i += 1
    return i


def _sh_split_without_redirections(line: str) -> list[str]:
    """Strip unquoted comments/redirections and split a shell line into command segments."""
    segments: list[str] = []
    buf: list[str] = []
    i = 0
    n = len(line)
    while i < n:
        ch = line[i]
        if ch == "\\":
            buf.append(line[i : i + 2])
            i += 2
            continue
        if ch in ("'", '"') or line.startswith("$'", i):
            end = _sh_skip_quoted(line, i)
            buf.append(line[i:end])
            i = end
            continue
        if ch == "#" and (i == 0 or line[i - 1] in " \t;|&"):
            break
        if line.startswith(("&&", "||"), i) or ch in ";|":
            seg = "".join(buf).strip()
            if seg:
                segments.append(seg)
            buf.clear()
            i += 2 if line.startswith(("&&", "||"), i) else 1
            continue
        m_fd = re.match(r"\d+(?=[><])", line[i:])
        fd_len = m_fd.end() if m_fd else 0
        op_pos = i + fd_len
        if op_pos < n and line[op_pos] in "<>":
            if line.startswith(("<<<", "<<-"), op_pos):
                j = op_pos + 3
                while j < n and line[j] in " \t":
                    j += 1
                i = _sh_skip_word(line, j)
                buf.append(" ")
                continue
            if line.startswith(("<<", ">>", "<>", ">|"), op_pos):
                j = op_pos + 2
            else:
                j = op_pos + 1
            while j < n and line[j] in " \t":
                j += 1
            if j < n and line[j] == "&":
                j += 1
                while j < n and line[j].isdigit():
                    j += 1
            else:
                j = _sh_skip_word(line, j)
            i = j
            buf.append(" ")
            continue
        buf.append(ch)
        i += 1
    seg = "".join(buf).strip()
    if seg:
        segments.append(seg)
    return segments


def _sh_payload_segments(line: str) -> list[tuple[str, str]]:
    """Return [(command_name, stripped_segment)] excluding shell file-op commands."""
    kept: list[tuple[str, str]] = []
    for raw_seg in _sh_split_without_redirections(line):
        seg = raw_seg.lstrip(" \t{(")
        while seg:
            m_env = SH_ENV_ASSIGN_RE.match(seg)
            if m_env:
                seg = seg[m_env.end() :].lstrip()
                continue
            parts = seg.split(None, 1)
            cmd = parts[0].rsplit("/", 1)[-1]
            if cmd in SH_CMD_PREFIXES and len(parts) > 1:
                seg = parts[1].lstrip()
                continue
            break
        if not seg:
            continue
        cmd = seg.split(None, 1)[0].rsplit("/", 1)[-1].rstrip("})")
        if cmd in SH_FILE_OP_CMDS:
            continue
        kept.append((cmd, seg))
    return kept


class ShellAnalyzer:
    def __init__(self, text: str) -> None:
        self.text = text
        self.lines = text.split("\n")
        self.vars: dict[str, set[str]] = {}
        for line in self.lines:
            if line.lstrip().startswith("#"):
                continue
            m = SH_FOR_RE.match(line)
            if m:
                self.vars.setdefault(m.group(1), set()).update(_sh_words(m.group(2)))
                continue
            m = SH_ASSIGN_RE.match(line)
            if m:
                value = m.group(2).strip()
                words = _sh_words(value)
                literal = WILD if value.startswith(("$(", "`", "(")) or not words else words[0]
                self.vars.setdefault(m.group(1), set()).add(literal)
        self._move_sources: set[str] = set()
        for (line, _exp), in_hd in self._logical_lines():
            if in_hd or line.lstrip().startswith("#"):
                continue
            for variant in sorted(self.expand(line)):
                for _cmd, src, _dst in _sh_move_pairs(variant):
                    self._move_sources.add(src)

    def expand(self, text: str, depth: int = 0) -> frozenset[str]:
        if depth > 6:
            return WILD_SET
        parts: list[frozenset[str]] = []
        pos = 0
        for m in SH_VAR_RE.finditer(text):
            parts.append(frozenset({text[pos:m.start()]}))
            pos = m.end()
            name = m.group(1) or m.group(4)
            values = self.vars.get(name)
            if values:
                expanded: set[str] = set()
                for value in sorted(values):
                    expanded |= self.expand(value, depth + 1) if "$" in value else {value}
                parts.append(frozenset(expanded))
            elif m.group(2) and m.group(3) is not None:
                parts.append(self.expand(m.group(3), depth + 1))
            else:
                parts.append(WILD_SET)
        parts.append(frozenset({text[pos:]}))
        result = _concat(parts)
        return frozenset(r.replace("$(", WILD).replace("`", WILD) for r in result)

    def _logical_lines(self) -> Iterable[tuple[tuple[str, bool], bool]]:
        """Yield ((line, expand), is_heredoc_body)."""
        heredoc: tuple[str, bool, bool] | None = None  # (delimiter, strip_tabs, expand)
        for line in self.lines:
            if heredoc is not None:
                delim, strip_tabs, expand = heredoc
                check = line.lstrip("\t") if strip_tabs else line
                if check.rstrip() == delim:
                    heredoc = None
                    continue
                yield (line, expand), True
                continue
            m = SH_HEREDOC_RE.search(line)
            if m and not line.lstrip().startswith("#"):
                heredoc = (m.group(3), m.group(1) == "-", m.group(2) == "")
            yield (line, True), False

    def write_targets(self) -> list[str]:
        targets: set[str] = set()
        for (line, _expand), in_heredoc in self._logical_lines():
            if in_heredoc or line.lstrip().startswith("#"):
                continue
            for variant in sorted(self.expand(line)):
                for regex in SH_WRITE_RES:
                    for m in regex.finditer(variant):
                        targets.add(_normalize_prom_target(_display(m.group("t"))))
        return sorted(targets)

    def cli_flags(self) -> list[str]:
        flags: list[str] = []
        for number, line in enumerate(self.lines, 1):
            if line.lstrip().startswith("#"):
                continue
            m = PROM_FLAG_RE.search(line)
            if m and SH_FLAG_RE.search(line):
                flags.append(f"{m.group(0)} (line {number})")
        return sorted(flags)

    def _line_targets(self, line: str) -> list[str]:
        found: list[str] = []
        for variant in sorted(self.expand(line)):
            for regex in SH_WRITE_RES:
                for m in regex.finditer(variant):
                    t = _normalize_prom_target(_display(m.group("t")))
                    if t not in found:
                        found.append(t)
        return found

    def _raw_line_targets(self, line: str) -> list[str]:
        found: list[str] = []
        for variant in sorted(self.expand(line)):
            for regex in SH_ANY_WRITE_RES:
                for m in regex.finditer(variant):
                    t = _normalize_prom_target(_display(m.group("t")))
                    if t != "/dev/null" and t not in found:
                        found.append(t)
        return found

    def _line_writes_prom(self, line: str) -> bool:
        if self._line_targets(line):
            return True
        if any(t in self._move_sources for t in self._raw_line_targets(line)):
            return True
        return any(".prom" in v and (">" in v or "tee" in v) for v in sorted(self.expand(line)))

    def _extract_from_sh_line(
        self,
        line: str,
        in_heredoc: bool,
        expand: bool,
        out: Extraction,
        *,
        prom_context: bool = False,
    ) -> None:
        if in_heredoc:
            variants = sorted(self.expand(line)) if expand else [line]
            for variant in variants:
                extract_from_text(
                    variant, out, prom_context=prom_context,
                    check_duplicates=prom_context, strict_file=prom_context,
                )
            return
        if line.lstrip().startswith("#"):
            return
        for cmd, seg in _sh_payload_segments(line):
            if cmd == "printf":
                arg_str = re.sub(r"^[ \t]*printf\b(?:[ \t]+-v[ \t]+\S+|[ \t]+--)?[ \t]*", "", seg)
                pargs: list[tuple[str, bool]] = []
                tok_re = re.compile(r"\$'((?:[^'\\]|\\.)*)'|\"((?:[^\"\\]|\\.)*)\"|'([^']*)'|([^\s;&|()<>\"']+)")
                for m in tok_re.finditer(arg_str):
                    if m.group(1) is not None:
                        pargs.append((m.group(1), False))
                    elif m.group(2) is not None:
                        pargs.append((re.sub(r"\\([\"\\$`])", r"\1", m.group(2)), True))
                    elif m.group(3) is not None:
                        pargs.append((m.group(3), False))
                    else:
                        pargs.append((m.group(4), True))
                for variant in _sh_printf_format(pargs, self.expand):
                    extract_from_text(
                        variant,
                        out,
                        prom_context=prom_context,
                        check_duplicates=prom_context,
                    )
                continue
            contents: list[tuple[str, bool]] = []
            for m in re.finditer(r"\$'((?:[^'\\]|\\.)*)'|\"((?:[^\"\\]|\\.)*)\"|'([^']*)'", seg):
                if m.group(1) is not None:
                    contents.append((m.group(1), False))
                elif m.group(2) is not None:
                    raw = re.sub(r"\\([\"\\$`])", r"\1", m.group(2))
                    contents.append((raw, True))
                else:
                    contents.append((m.group(3), False))
            m_echo = re.match(r"^[ \t]*(?:echo)(?:[ \t]+-[neE]+)*[ \t]+([^\"'\s][^\"'>|;]*?)[ \t]*(?:[>|;]|$)", seg)
            if m_echo:
                contents.append((m_echo.group(1), True))
            for content, do_expand in contents:
                variants = sorted(self.expand(content)) if do_expand else [content]
                for variant in variants:
                    extract_from_text(
                        variant.replace("\\n", "\n"),
                        out,
                        prom_context=prom_context,
                        check_duplicates=prom_context,
                    )

    def _extract_heredoc_block(
        self,
        buf: list[str],
        expand: bool,
        out: Extraction,
        *,
        prom_context: bool,
    ) -> None:
        block = ("\n".join(buf) + "\n") if buf else ""
        variants = sorted(self.expand(block)) if expand else [block]
        for variant in variants:
            extract_from_text(
                variant, out,
                prom_context=prom_context,
                check_duplicates=prom_context,
                strict_file=prom_context,
            )

    def extract_metrics(self) -> Extraction:
        out = Extraction()
        heredoc: tuple[str, bool, bool, bool, list[str]] | None = None
        for line in self.lines:
            if heredoc is not None:
                delim, strip_tabs, expand, prom_ctx, buf = heredoc
                check = line.lstrip("\t") if strip_tabs else line
                if check.rstrip() == delim:
                    self._extract_heredoc_block(buf, expand, out, prom_context=prom_ctx)
                    heredoc = None
                    continue
                buf.append(check if strip_tabs else line)
                continue
            if line.lstrip().startswith("#"):
                continue
            for stmt in _sh_split_statements(line):
                prom_ctx = self._line_writes_prom(stmt)
                m_hd = SH_HEREDOC_RE.search(stmt)
                if m_hd:
                    heredoc = (m_hd.group(3), m_hd.group(1) == "-", m_hd.group(2) == "", prom_ctx, [])
                self._extract_from_sh_line(stmt, False, True, out, prom_context=prom_ctx)
        if heredoc is not None:
            _delim, _strip_tabs, expand, prom_ctx, buf = heredoc
            self._extract_heredoc_block(buf, expand, out, prom_context=prom_ctx)
        return out

    def target_metrics(self, script_owned: set[str]) -> dict[str, set[str]]:
        per_target: dict[str, set[str]] = {}
        staged: dict[str, set[str]] = {}
        heredoc: tuple[str, bool, bool, list[str], list[str], list[str], bool] | None = None

        def record(ex: Extraction, prom_ts: list[str], raw_ts: list[str], stmt_text: str) -> None:
            for rt in raw_ts:
                if _sh_stmt_truncates(stmt_text, rt):
                    staged[rt] = set()
            for n in ex.names:
                fam = _family_of(n, ex.types)
                owned = _owned_names(fam, ex.types.get(fam))
                for t in prom_ts:
                    per_target.setdefault(t, set()).update(owned)
                for rt in raw_ts:
                    staged.setdefault(rt, set()).update(owned)

        for line in self.lines:
            if heredoc is not None:
                delim, strip_tabs, expand, targets, raw_targets, buf, trunc = heredoc
                check = line.lstrip("\t") if strip_tabs else line
                if check.rstrip() == delim:
                    if targets or any(rt in self._move_sources for rt in raw_targets):
                        for rt in raw_targets:
                            if trunc:
                                staged[rt] = set()
                        ex = Extraction()
                        self._extract_heredoc_block(
                            buf, expand, ex,
                            prom_context=bool(targets or any(rt in self._move_sources for rt in raw_targets)),
                        )
                        record(ex, targets, raw_targets, "")
                    heredoc = None
                    continue
                buf.append(check if strip_tabs else line)
                continue
            if line.lstrip().startswith("#"):
                continue
            for stmt in _sh_split_statements(line):
                lt = self._line_targets(stmt)
                raw_lt = self._raw_line_targets(stmt)
                move_pairs = [
                    (cmd, src, dst)
                    for variant in sorted(self.expand(stmt))
                    for cmd, src, dst in _sh_move_pairs(variant)
                ]
                moved_dsts: set[str] = set()
                for _cmd, src, dst in move_pairs:
                    if src in staged:
                        per_target.setdefault(dst, set()).update(staged[src])
                        moved_dsts.add(dst)
                for cmd, src, _dst in move_pairs:
                    if cmd == "mv":
                        staged.pop(src, None)
                m_hd = SH_HEREDOC_RE.search(stmt)
                if m_hd:
                    trunc = any(_sh_stmt_truncates(stmt, rt) for rt in raw_lt)
                    heredoc = (m_hd.group(3), m_hd.group(1) == "-", m_hd.group(2) == "", lt, raw_lt, [], trunc)
                elif (lt or any(rt in self._move_sources for rt in raw_lt)) and not (
                    move_pairs and all(t in moved_dsts for t in lt)
                ):
                    ex = Extraction()
                    self._extract_from_sh_line(stmt, False, True, ex, prom_context=True)
                    if ex.names:
                        record(ex, lt, raw_lt, stmt)
                    else:
                        for t in lt:
                            if t not in moved_dsts:
                                per_target.setdefault(t, set()).update(script_owned)
        if heredoc is not None:
            _delim, _strip_tabs, expand, targets, raw_targets, buf, trunc = heredoc
            if targets or any(rt in self._move_sources for rt in raw_targets):
                for rt in raw_targets:
                    if trunc:
                        staged[rt] = set()
                ex = Extraction()
                self._extract_heredoc_block(buf, expand, ex, prom_context=True)
                record(ex, targets, raw_targets, "")
        for t in self.write_targets():
            if t not in per_target:
                per_target[t] = set(script_owned)
        return per_target


# --------------------------------------------------------------------------------------
# --repo mode.
# --------------------------------------------------------------------------------------


@dataclass
class Emitter:
    script: str
    language: str
    aliases: list[str] = field(default_factory=list)
    evidence: list[str] = field(default_factory=list)
    targets: list[str] = field(default_factory=list)
    metrics: dict[str, set[str]] = field(default_factory=dict)
    owned: set[str] = field(default_factory=set)
    per_target_owned: dict[str, set[str]] = field(default_factory=dict)
    types: dict[str, str] = field(default_factory=dict)
    dynamic_sites: int = 0
    unresolved_sites: int = 0
    pragma_dynamic: bool = False

    def to_json(self) -> dict[str, Any]:
        return {
            "script": self.script,
            "aliases": sorted(self.aliases),
            "language": self.language,
            "evidence": sorted(self.evidence),
            "targets": sorted(self.targets),
            "metrics": sorted(self.metrics),
            "metric_count": len(self.metrics),
            "dynamic_name_sites": self.dynamic_sites,
            "unresolved_metric_sites": self.unresolved_sites,
            "pragma_dynamic": self.pragma_dynamic,
        }


def _classify(path: Path, head: bytes) -> str | None:
    name = path.name
    if name.endswith(".py"):
        return "python"
    if name.endswith((".sh", ".bash")):
        return "shell"
    if head.startswith(b"#!"):
        first = head.split(b"\n", 1)[0].decode("utf-8", "replace")
        if "python" in first:
            return "python"
        if SHEBANG_SHELL_RE.search(first):
            return "shell"
    return None


def _family_of(name: str, types: dict[str, str]) -> str:
    for suffix, kinds in (("_bucket", ("histogram",)), ("_sum", ("histogram", "summary")),
                          ("_count", ("histogram", "summary"))):
        if name.endswith(suffix):
            base = name[: -len(suffix)]
            if types.get(base) in kinds:
                return base
    return name


def _iter_script_files(root: Path, scan_roots: Sequence[str], warnings: list[str]) -> Iterable[tuple[Path, Path]]:
    """Yield (display_path, real_path) for every candidate file, following in-repo dir links."""
    visited_dirs: set[Path] = set()
    for top in scan_roots:
        base = root / top
        if not base.is_dir():
            continue
        stack = [base]
        while stack:
            directory = stack.pop()
            try:
                real_dir = directory.resolve(strict=True)
            except OSError:
                continue
            if real_dir in visited_dirs:
                continue
            visited_dirs.add(real_dir)
            try:
                entries = sorted(os.scandir(directory), key=lambda e: e.name)
            except OSError as exc:
                raise GuardError(f"could not list {directory}: {exc}") from exc
            for entry in entries:
                path = Path(entry.path)
                if entry.name.startswith("."):
                    continue
                try:
                    is_dir = entry.is_dir(follow_symlinks=True)
                except OSError:
                    is_dir = False
                if is_dir:
                    if entry.name in SKIP_DIR_NAMES:
                        continue
                    try:
                        real = path.resolve(strict=True)
                    except OSError:
                        continue
                    if real.is_relative_to(root):
                        stack.append(path)
                    else:
                        warnings.append(f"symlink leaving the repo skipped: {path.relative_to(root)}")
                    continue
                try:
                    real = path.resolve(strict=True)
                except OSError:
                    if entry.is_symlink():
                        warnings.append(f"dangling symlink skipped: {path.relative_to(root)}")
                    continue
                if not real.is_relative_to(root):
                    warnings.append(f"symlink leaving the repo skipped: {path.relative_to(root)}")
                    continue
                if not real.is_file():
                    continue
                yield path, real


class GuardError(Exception):
    pass


def scan_repo(root_arg: str) -> dict[str, Any]:
    result: dict[str, Any] = {
        "root": root_arg, "status": "FAIL", "outcome": "COULD NOT LOOK", "scanned_files": 0,
        "emitters": [], "metric_count": 0, "errors": [], "warnings": [],
    }
    errors: list[dict[str, Any]] = result["errors"]
    warnings: list[str] = result["warnings"]
    root_path = Path(root_arg)
    if not root_path.exists():
        errors.append({"code": "REPO-MISSING", "message": f"--repo {root_arg} does not exist"})
        return result
    if not root_path.is_dir():
        errors.append({"code": "REPO-NOT-DIR", "message": f"--repo {root_arg} is not a directory"})
        return result
    root = root_path.resolve()
    present: list[str] = []
    absent: list[str] = []
    for top in SCAN_ROOTS:
        candidate = root / top
        if not candidate.exists() and not candidate.is_symlink():
            absent.append(top)
            continue
        try:
            real_top = candidate.resolve(strict=True)
        except OSError as exc:
            errors.append({"code": "SCAN-ROOT-UNREADABLE", "script": top,
                           "message": f"scan root {top} cannot be resolved ({exc})"})
            continue
        if not real_top.is_relative_to(root):
            errors.append({"code": "EXTERNAL-SCAN-ROOT", "script": top,
                           "message": f"scan root {top} resolves outside repository root"})
            continue
        if not real_top.is_dir():
            errors.append({"code": "SCAN-ROOT-UNREADABLE", "script": top,
                           "message": f"scan root {top} is not a directory"})
            continue
        present.append(top)
    if not present:
        if not errors:
            errors.append({"code": "NO-SCAN-ROOTS",
                           "message": f"none of {', '.join(SCAN_ROOTS)} exist inside {root_arg}"})
        errors.sort(key=lambda item: (item.get("code", ""), item.get("script", ""), item.get("target", ""), item.get("metric", ""), item.get("message", "")))
        warnings.sort()
        result["status"] = "FAIL"
        result["outcome"] = "COULD NOT LOOK"
        return result
    if absent:
        warnings.append(f"scan roots absent (skipped): {', '.join(sorted(absent))}")

    emitters: dict[Path, Emitter] = {}
    seen_real: dict[Path, list[str]] = {}
    try:
        files = list(_iter_script_files(root, present, warnings))
    except GuardError as exc:
        errors.append({"code": "SCAN-FAILED", "message": str(exc)})
        return result
    for display, real in files:
        rel_display = display.relative_to(root).as_posix()
        if real in seen_real:
            seen_real[real].append(rel_display)
            continue
        seen_real[real] = [rel_display]
    for real, displays in seen_real.items():
        if real.name == SELF_NAME or any(Path(d).name == SELF_NAME for d in displays):
            continue
        try:
            with open(real, "rb") as handle:
                data = handle.read()
        except OSError as exc:
            errors.append({"code": "SCRIPT-UNREADABLE", "script": displays[0], "message": str(exc)})
            continue
        language = _classify(real, data[:256])
        if language is None:
            continue
        result["scanned_files"] += 1
        if not CANDIDATE_BYTES_RE.search(data):
            continue
        script = real.relative_to(root).as_posix()
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError as exc:
            errors.append({"code": "SCRIPT-UNREADABLE", "script": script,
                           "message": f"mentions .prom but is not valid UTF-8 ({exc})"})
            continue
        if language == "python":
            try:
                tree = ast.parse(text, filename=script)
            except (SyntaxError, ValueError) as exc:
                errors.append({"code": "SCRIPT-PARSE-ERROR", "script": script,
                               "message": f"mentions .prom but cannot be parsed: {exc}"})
                continue
            analyzer: PyAnalyzer | ShellAnalyzer = PyAnalyzer(tree)
        else:
            analyzer = ShellAnalyzer(text)
        flags = analyzer.cli_flags()
        targets = analyzer.prom_write_targets() if isinstance(analyzer, PyAnalyzer) else analyzer.write_targets()
        if not flags and not targets:
            continue
        extraction = analyzer.extract_metrics()
        emitter = Emitter(script=script, language=language,
                          aliases=sorted(d for d in displays if d != script),
                          pragma_dynamic=DYNAMIC_PRAGMA in text)
        emitter.evidence = sorted([f"cli-flag {f}" for f in flags] + [f"writes {t}" for t in targets])
        emitter.targets = sorted(targets + [f"<runtime {f.split()[0]}>" for f in flags])
        emitter.types = extraction.types
        emitter.dynamic_sites = extraction.dynamic_sites
        emitter.unresolved_sites = extraction.unresolved_sites
        for name, how in extraction.names.items():
            family = _family_of(name, extraction.types)
            emitter.metrics.setdefault(family, set()).update(how)
            if family != name and ("help" in how or "type" in how):
                errors.append({
                    "code": "INVALID-METRIC-DECLARATION",
                    "script": script,
                    "message": f"{script}: `{name}` declared on its own conflicts with {extraction.types[family]} `{family}`",
                    "remediation": "declare metadata only on the base family name",
                })
        for family in emitter.metrics:
            emitter.owned |= _owned_names(family, extraction.types.get(family))
        emitter.per_target_owned = analyzer.target_metrics(emitter.owned)
        for bad in extraction.invalid:
            errors.append({
                "code": "INVALID-METRIC-DECLARATION", "script": script,
                "message": f"{script}: {bad} violates Prometheus naming/type rules "
                           f"(name must match ^[a-zA-Z_:][a-zA-Z0-9_:]*$, type in {sorted(PROM_TYPES)})",
                "remediation": "fix the metric name/type in the emitter",
            })
        if not emitter.metrics:
            message = (f"{script} emits .prom ({'; '.join(emitter.evidence)}) but no metric family "
                       f"could be extracted ({emitter.dynamic_sites} dynamic name site(s))")
            if emitter.pragma_dynamic:
                warnings.append(message + f" [allowed by `{DYNAMIC_PRAGMA}` pragma]")
            else:
                errors.append({
                    "code": "NO-METRICS-EXTRACTED", "script": script, "message": message,
                    "remediation": "emit literal `# HELP`/`# TYPE` lines or literal family names; if names "
                                   f"are genuinely runtime-only, add a `{DYNAMIC_PRAGMA}` comment",
                })
        elif emitter.unresolved_sites > 0:
            message = (f"{script} has {emitter.unresolved_sites} unresolved dynamic metric name site(s) "
                       "alongside static metrics")
            if emitter.pragma_dynamic:
                warnings.append(message + f" [allowed by `{DYNAMIC_PRAGMA}` pragma]")
            else:
                errors.append({
                    "code": "UNRESOLVED-DYNAMIC-METRIC", "script": script, "message": message,
                    "remediation": "make all metric family names statically resolvable, or add a "
                                   f"`{DYNAMIC_PRAGMA}` comment if names are genuinely runtime-only",
                })
        emitters[real] = emitter

    by_metric: dict[str, list[Emitter]] = {}
    for emitter in emitters.values():
        for name in emitter.owned:
            by_metric.setdefault(name, []).append(emitter)
    for metric in sorted(by_metric):
        owners = by_metric[metric]
        if len(owners) < 2:
            continue
        scripts = sorted(o.script for o in owners)
        detail = "; ".join(f"{o.script} -> {', '.join(o.targets) or '?'}" for o in sorted(owners, key=lambda e: e.script))
        errors.append({
            "code": "METRIC-COLLISION", "metric": metric, "scripts": scripts,
            "message": f"metric/derived name `{metric}` is owned by {len(owners)} distinct .prom emitters: {detail}",
            "remediation": REMEDIATION_COLLISION,
        })
    # Intra-emitter same-directory multi-target collisions (two *.prom files in the same dir).
    for emitter in sorted(emitters.values(), key=lambda e: e.script):
        by_dir: dict[str, dict[str, set[str]]] = {}
        for target, owned in emitter.per_target_owned.items():
            if "*" in target or target.startswith("<runtime"):
                continue
            by_dir.setdefault(posixpath.dirname(target), {})[target] = owned
        for _dir, tmap in sorted(by_dir.items()):
            if len(tmap) < 2:
                continue
            by_dir_metric: dict[str, list[str]] = {}
            for target, owned in sorted(tmap.items()):
                for mname in owned:
                    by_dir_metric.setdefault(mname, []).append(target)
            for mname, tlist in sorted(by_dir_metric.items()):
                if len(tlist) > 1:
                    errors.append({
                        "code": "METRIC-COLLISION",
                        "metric": mname,
                        "scripts": [emitter.script],
                        "targets": sorted(tlist),
                        "message": f"metric/derived name `{mname}` is written by {emitter.script} to "
                                   f"{len(tlist)} distinct targets in the same directory: {', '.join(sorted(tlist))}",
                        "remediation": REMEDIATION_COLLISION,
                    })
    by_target: dict[str, list[Emitter]] = {}
    for emitter in emitters.values():
        for target in emitter.targets:
            if "*" not in target and not target.startswith("<runtime"):
                by_target.setdefault(target, []).append(emitter)
    for target in sorted(by_target):
        owners = by_target[target]
        if len(owners) > 1:
            scripts = sorted(o.script for o in owners)
            errors.append({
                "code": "TARGET-CLOBBER", "target": target, "scripts": scripts,
                "message": f".prom target {target} is written by {len(owners)} scripts: {', '.join(scripts)} "
                           "(last writer silently drops the other's families)",
                "remediation": "give every emitter its own *.prom file",
            })

    result["emitters"] = [e.to_json() for e in sorted(emitters.values(), key=lambda e: e.script)]
    result["metric_count"] = len({m for e in emitters.values() for m in e.metrics})
    collisions = sum(1 for e in errors if e["code"] == "METRIC-COLLISION")
    result["collisions"] = collisions
    if not emitters and not errors:
        warnings.append("no .prom emitters found")
    errors.sort(key=lambda item: (item.get("code", ""), item.get("script", ""), item.get("target", ""), item.get("metric", ""), item.get("message", "")))
    warnings.sort()
    incomplete = any(e.get("code") != "METRIC-COLLISION" for e in errors)
    result["status"] = "FAIL" if errors else "PASS"
    if incomplete:
        result["outcome"] = "COULD NOT LOOK"
    elif collisions:
        result["outcome"] = f"FOUND {collisions}"
    else:
        result["outcome"] = "FOUND NONE"
    return result


# --------------------------------------------------------------------------------------
# --live-dir mode: strict text exposition format 0.0.4 parser.
# --------------------------------------------------------------------------------------


def _split_token(text: str) -> tuple[str, str]:
    m = re.match(r"([^ \t]*)[ \t]*(.*)\Z", text, re.S)
    if m is None:
        raise RuntimeError("unexpected non-matching token regex")
    return m.group(1), m.group(2)


def _parse_labels(line: str, i: int) -> tuple[list[tuple[str, str]], int, str | None]:
    """Parse `{...}` starting at line[i] == '{'. Returns (labels, index after '}', error)."""
    n = len(line)
    i += 1
    labels: list[tuple[str, str]] = []
    names: set[str] = set()
    while True:
        while i < n and line[i] in " \t":
            i += 1
        if i >= n:
            return labels, i, "unterminated label set (missing `}`)"
        if line[i] == "}":
            return labels, i + 1, None
        m = re.compile(r"[^ \t=,}\"]*").match(line, i)
        if m is None:
            raise RuntimeError("unexpected non-matching label regex")
        lname = m.group(0)
        if not LABEL_NAME_RE.fullmatch(lname):
            return labels, i, "invalid label name"
        if lname == "__name__":
            return labels, i, "label name `__name__` is reserved"
        if lname in names:
            return labels, i, f"duplicate label name `{lname}`"
        names.add(lname)
        i = m.end()
        while i < n and line[i] in " \t":
            i += 1
        if i >= n or line[i] != "=":
            return labels, i, "expected `=` after label name"
        i += 1
        while i < n and line[i] in " \t":
            i += 1
        if i >= n or line[i] != '"':
            return labels, i, f"label `{lname}` value must start with a double quote"
        i += 1
        value: list[str] = []
        closed = False
        while i < n:
            ch = line[i]
            if ch == "\\":
                if i + 1 >= n:
                    break
                nxt = line[i + 1]
                if nxt == "n":
                    value.append("\n")
                elif nxt in '\\"':
                    value.append(nxt)
                else:
                    return labels, i, f"invalid escape sequence in label `{lname}` value"
                i += 2
                continue
            if ch == '"':
                closed = True
                i += 1
                break
            value.append(ch)
            i += 1
        if not closed:
            return labels, i, f"unclosed quote in label `{lname}` value"
        labels.append((lname, "".join(value)))
        while i < n and line[i] in " \t":
            i += 1
        if i < n and line[i] == ",":
            i += 1
            continue
        if i < n and line[i] == "}":
            return labels, i + 1, None
        return labels, i, "expected `,` or `}` after label value"


def _has_invalid_help_escape(doc: str) -> bool:
    i = 0
    n = len(doc)
    while i < n:
        if doc[i] == "\\":
            if i + 1 >= n or doc[i + 1] not in ("\\", "n"):
                return True
            i += 2
        else:
            i += 1
    return False


def parse_exposition(text: str) -> dict[str, Any]:
    """Strictly parse one textfile; returns families/names/sample count/errors."""
    errors: list[dict[str, Any]] = []

    def err(code: str, line: int, message: str) -> None:
        errors.append({"code": code, "line": line, "message": message})

    if not text.strip(" \t\n"):
        err("EMPTY-FILE", 1, "textfile is empty or whitespace-only")
        return {"families": [], "names": [], "samples": 0, "errors": errors}
    if "\r" in text:
        err("CRLF", text.count("\n", 0, text.index("\r")) + 1,
            "carriage return found; the textfile collector requires LF-only line endings")
    if text and not text.endswith("\n"):
        err("NO-FINAL-NEWLINE", text.count("\n") + 1, "last line must end with a line feed")
    helps: dict[str, int] = {}
    types: dict[str, tuple[str, int]] = {}
    sample_names: set[str] = set()
    samples: list[tuple[int, str, dict[str, str]]] = []
    series: dict[tuple, int] = {}
    lines = text.split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    for lineno, raw in enumerate(lines, 1):
        line = raw.replace("\r", "")
        body = line.lstrip(" \t")
        if not body.strip(" \t"):
            continue
        if body.startswith("#"):
            keyword, after = _split_token(body[1:].lstrip(" \t"))
            if keyword not in ("HELP", "TYPE"):
                continue
            if keyword == "HELP":
                name, doc = _split_token(after)
                if not name:
                    err("MALFORMED-HELP", lineno, "`# HELP` without a metric name")
                    continue
                if not _is_metric_name(name):
                    err("INVALID-METRIC-NAME", lineno, "`# HELP` has invalid metric name")
                    continue
                if _has_invalid_help_escape(doc):
                    err("INVALID-HELP-ESCAPE", lineno, f"`# HELP {name}`: only \\\\ and \\n escapes are allowed")
                if name in helps:
                    err("DUPLICATE-HELP", lineno, f"duplicate `# HELP {name}` (first at line {helps[name]})")
                    continue
                helps[name] = lineno
                continue
            name, rest = _split_token(after)
            rest = rest.rstrip(" \t")
            if not name:
                err("MALFORMED-TYPE", lineno, "`# TYPE` without a metric name")
                continue
            if not _is_metric_name(name):
                err("INVALID-METRIC-NAME", lineno, "`# TYPE` has invalid metric name")
                continue
            if not rest:
                err("MALFORMED-TYPE", lineno, f"`# TYPE {name}` without a type")
                continue
            if rest not in PROM_TYPES:
                err("INVALID-TYPE", lineno,
                    f"`# TYPE {name}`: type must be one of {', '.join(sorted(PROM_TYPES))}")
                continue
            if name in types:
                first_type, first_line = types[name]
                if first_type != rest:
                    err("CONFLICTING-TYPE", lineno,
                        f"`# TYPE {name}` conflicts with `{first_type}` at line {first_line}")
                else:
                    err("DUPLICATE-TYPE", lineno, f"duplicate `# TYPE {name}` (first at line {first_line})")
                continue
            derived = {name}
            if rest == "histogram":
                derived |= {name + "_bucket", name + "_sum", name + "_count"}
            elif rest == "summary":
                derived |= {name + "_sum", name + "_count"}
            if derived & sample_names:
                err("TYPE-AFTER-SAMPLES", lineno, f"`# TYPE {name}` appears after samples of that family")
            types[name] = (rest, lineno)
            continue
        m = re.match(r"[^ \t{]*", body)
        if m is None:
            raise RuntimeError("unexpected non-matching metric name regex")
        name = m.group(0)
        if not _is_metric_name(name):
            err("INVALID-METRIC-NAME", lineno, "sample has invalid metric name or non-ASCII whitespace")
            continue
        pos = m.end()
        j = pos
        while j < len(body) and body[j] in " \t":
            j += 1
        labels: list[tuple[str, str]] = []
        if j < len(body) and body[j] == "{":
            labels, pos, label_error = _parse_labels(body, j)
            if label_error:
                err("BAD-LABELS", lineno, f"`{name}`: {label_error}")
                continue
        rest = body[pos:]
        if not rest.strip(" \t"):
            err("MISSING-VALUE", lineno, f"`{name}`: sample has no value")
            continue
        if rest[0] not in " \t":
            err("MISSING-WHITESPACE", lineno, f"`{name}`: whitespace required before the value")
            continue
        tokens = re.split(r"[ \t]+", rest.strip(" \t"))
        if len(tokens) > 2:
            err("EXTRA-TOKENS", lineno, f"`{name}`: unexpected trailing token(s) ({len(tokens) - 1} extra)")
            continue
        if not _is_valid_prom_float(tokens[0]):
            err("BAD-VALUE", lineno, f"`{name}`: value is not a valid finite/special Prometheus float")
            continue
        if len(tokens) == 2:
            if TIMESTAMP_RE.fullmatch(tokens[1]):
                err("CLIENT-TIMESTAMP", lineno,
                    f"`{name}`: client-side sample timestamps are rejected by node_exporter textfile collector")
            else:
                err("EXTRA-TOKENS", lineno, f"`{name}`: unexpected trailing token after value")
            continue
        key = (name, tuple(sorted(labels)))
        if key in series:
            lkeys = sorted(k for k, _v in labels)
            err("DUPLICATE-SERIES", lineno,
                f"`{name}` duplicate series with label keys {lkeys} (first at line {series[key]})")
            continue
        series[key] = lineno
        sample_names.add(name)
        samples.append((lineno, name, dict(labels)))

    type_names = {name: t for name, (t, _line) in types.items()}
    sample_families = {_family_of(n, type_names) for n in sample_names}
    for name in sorted(set(helps) | set(type_names)):
        family = _family_of(name, type_names)
        if family != name:
            decl_line = helps.get(name) or types[name][1]
            err("DERIVED-NAME-CONFLICT", decl_line,
                f"`{name}` is declared on its own but is a series of {type_names[family]} `{family}`")
        elif name not in sample_families:
            decl_line = helps.get(name) or types[name][1]
            err("ORPHAN-METADATA", decl_line, f"`{name}` declared in HELP/TYPE has no samples in this file")
    for s_lineno, s_name, label_map in samples:
        family = _family_of(s_name, type_names)
        ftype = type_names.get(family)
        if (
            ftype == "histogram"
            and s_name == family + "_bucket"
            and ("le" not in label_map or not _is_valid_prom_float(label_map["le"]))
        ):
            err("BAD-HISTOGRAM", s_lineno, f"`{s_name}` bucket needs a valid float `le` label")
        elif (
            ftype == "summary"
            and s_name == family
            and ("quantile" not in label_map or not _is_valid_prom_float(label_map["quantile"]))
        ):
            err("BAD-SUMMARY", s_lineno, f"`{s_name}` quantile sample needs a valid float `quantile` label")
    families = sample_families | set(helps) | set(type_names)
    owned_all: set[str] = set(sample_names)
    for fam in families:
        owned_all |= _owned_names(fam, type_names.get(fam))
    return {
        "families": sorted(families),
        "names": sorted(owned_all),
        "samples": len(samples),
        "errors": errors,
    }


def scan_live_dir(dir_arg: str) -> dict[str, Any]:
    result: dict[str, Any] = {
        "dir": dir_arg, "status": "FAIL", "outcome": "COULD NOT LOOK", "files": [],
        "family_count": 0, "errors": [], "warnings": [],
    }
    errors: list[dict[str, Any]] = result["errors"]
    directory = Path(dir_arg)
    try:
        st = directory.stat()
    except FileNotFoundError:
        errors.append({"code": "LIVE-DIR-MISSING", "message": f"--live-dir {dir_arg} does not exist"})
        return result
    except OSError as exc:
        errors.append({"code": "LIVE-DIR-UNREADABLE", "message": f"--live-dir {dir_arg}: {exc}"})
        return result
    if not stat.S_ISDIR(st.st_mode):
        errors.append({"code": "LIVE-DIR-NOT-DIR", "message": f"--live-dir {dir_arg} is not a directory"})
        return result
    try:
        entries = sorted(os.scandir(directory), key=lambda e: e.name)
    except OSError as exc:
        errors.append({"code": "LIVE-DIR-UNREADABLE", "message": f"--live-dir {dir_arg}: {exc}"})
        return result

    owners: dict[str, list[str]] = {}
    for entry in entries:
        if not entry.name.endswith(".prom"):
            continue
        info: dict[str, Any] = {"file": entry.name, "families": [], "samples": 0, "errors": []}
        result["files"].append(info)

        def fail(code: str, message: str, line: int | None = None, info: dict[str, Any] = info) -> None:
            item = {"code": code, "file": info["file"], "message": message}
            if line is not None:
                item["line"] = line
            info["errors"].append(item)
            errors.append(item)

        path = Path(entry.path)
        fd = -1
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
            fst = os.fstat(fd)
            if not stat.S_ISREG(fst.st_mode):
                fail("NOT-REGULAR-FILE", f"{entry.name}: *.prom entry is not a regular file")
                continue
            with os.fdopen(fd, "rb") as handle:
                fd = -1
                data = handle.read()
        except FileNotFoundError:
            fail("DANGLING-SYMLINK" if entry.is_symlink() else "VANISHED", f"{entry.name}: target does not exist")
            continue
        except IsADirectoryError:
            fail("NOT-REGULAR-FILE", f"{entry.name}: *.prom entry is not a regular file")
            continue
        except OSError as exc:
            fail("UNREADABLE", f"{entry.name}: {exc}")
            continue
        finally:
            if fd != -1:
                os.close(fd)
        if not data:
            fail("EMPTY-FILE", f"{entry.name}:1: textfile is empty (0 bytes)", 1)
            continue
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError as exc:
            fail("INVALID-UTF8", f"{entry.name}: invalid UTF-8 at byte {exc.start}")
            continue
        parsed = parse_exposition(text)
        info["families"] = parsed["families"]
        info["samples"] = parsed["samples"]
        for item in parsed["errors"]:
            fail(item["code"], f"{entry.name}:{item['line']}: {item['message']}", item["line"])
        for name in parsed["names"]:
            owners.setdefault(name, []).append(entry.name)

    collisions = 0
    for name in sorted(owners):
        files = sorted(owners[name])
        if len(files) > 1:
            collisions += 1
            errors.append({
                "code": "METRIC-COLLISION", "metric": name, "files": files,
                "message": f"metric/derived name `{name}` appears in {len(files)} files: {', '.join(files)}",
                "remediation": REMEDIATION_LIVE_COLLISION,
            })
    result["collisions"] = collisions
    result["family_count"] = len({n for info in result["files"] for n in info["families"]})
    if not result["files"]:
        result["warnings"].append("no *.prom files present")
    errors.sort(key=lambda item: (item.get("code", ""), item.get("file", ""), item.get("line", 0), item.get("metric", ""), item.get("message", "")))
    result["warnings"].sort()
    incomplete = any(e.get("code") != "METRIC-COLLISION" for e in errors)
    result["status"] = "FAIL" if errors else "PASS"
    if incomplete:
        result["outcome"] = "COULD NOT LOOK"
    elif collisions:
        result["outcome"] = f"FOUND {collisions}"
    else:
        result["outcome"] = "FOUND NONE"
    return result


# --------------------------------------------------------------------------------------
# CLI.
# --------------------------------------------------------------------------------------


def render_human(summary: dict[str, Any]) -> str:
    out: list[str] = [f"{TOOL}: {summary['status']}"]
    repo = summary.get("repo")
    if repo is not None:
        out.append(
            f"[repo] {repo['root']}: {repo['status']} -- collisions {repo['outcome']}; "
            f"{len(repo['emitters'])} .prom emitter(s), {repo['metric_count']} metric families, "
            f"{repo['scanned_files']} scripts scanned, {len(repo['errors'])} error(s)"
        )
        for em in repo["emitters"]:
            alias = f" (+{', '.join(em['aliases'])})" if em["aliases"] else ""
            out.append(f"  emitter {em['script']}{alias} [{em['language']}] metrics={em['metric_count']} "
                       f"targets={', '.join(em['targets'])}")
        for item in repo["errors"]:
            out.append(f"  ERROR {item['code']}: {item['message']}")
            if item.get("remediation"):
                out.append(f"    remediation: {item['remediation']}")
        for warning in repo["warnings"]:
            out.append(f"  warning: {warning}")
    live = summary.get("live")
    if live is not None:
        out.append(
            f"[live] {live['dir']}: {live['status']} -- collisions {live['outcome']}; "
            f"{len(live['files'])} *.prom file(s), {live['family_count']} metric families, "
            f"{len(live['errors'])} error(s)"
        )
        for info in live["files"]:
            out.append(f"  file {info['file']}: families={len(info['families'])} samples={info['samples']}")
        for item in live["errors"]:
            out.append(f"  ERROR {item['code']}: {item['message']}")
            if item.get("remediation"):
                out.append(f"    remediation: {item['remediation']}")
        for warning in live["warnings"]:
            out.append(f"  warning: {warning}")
    return "\n".join(out)


_SAFE_ARGPARSE_ERROR_RE = re.compile(
    r"at least one of --repo or --live-dir is required"
    r"|argument --(?:repo|live-dir): expected one argument"
)


class _SafeArgumentParser(argparse.ArgumentParser):
    def error(self, message: str) -> NoReturn:
        # Secret-hygiene invariant: argparse diagnostics can echo raw argv (`unrecognized arguments: X`,
        # `ignored explicit argument 'X'`, `ambiguous option: --=X ...`); only fixed
        # diagnostics that carry no caller-supplied text pass through verbatim.
        if message.startswith("unrecognized arguments"):
            message = "unrecognized arguments (redacted)"
        elif not _SAFE_ARGPARSE_ERROR_RE.fullmatch(message):
            message = "invalid command-line arguments (redacted)"
        super().error(message)


def build_parser() -> argparse.ArgumentParser:
    parser = _SafeArgumentParser(
        prog=SELF_NAME,
        description="Fail-closed Prometheus textfile metric-namespace collision guard.",
    )
    parser.add_argument("--repo", metavar="DIR", help="statically scan scripts/, bin/, harness/bin/ under DIR")
    parser.add_argument("--live-dir", metavar="DIR", help="strictly validate *.prom files in a textfile collector DIR")
    parser.add_argument("--json", action="store_true", help="print a machine-readable JSON summary")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.repo is None and args.live_dir is None:
        parser.error("at least one of --repo or --live-dir is required")
    summary: dict[str, Any] = {"tool": TOOL, "schema_version": JSON_SCHEMA_VERSION, "status": "FAIL",
                               "exit_code": 1, "repo": None, "live": None}
    try:
        if args.repo is not None:
            summary["repo"] = scan_repo(args.repo)
        if args.live_dir is not None:
            summary["live"] = scan_live_dir(args.live_dir)
        ok = all(summary[k] is None or summary[k]["status"] == "PASS" for k in ("repo", "live"))
    except Exception as exc:  # fail closed on any internal error
        summary["internal_error"] = f"{type(exc).__name__}: {exc}"
        ok = False
    summary["status"] = "PASS" if ok else "FAIL"
    summary["exit_code"] = 0 if ok else 1
    if args.json:
        print(json.dumps(summary, indent=2, sort_keys=True))
    else:
        text = render_human(summary)
        if "internal_error" in summary:
            text += f"\nCOULD NOT LOOK: internal error {summary['internal_error']}"
        print(text)
    return summary["exit_code"]


if __name__ == "__main__":
    sys.exit(main())
