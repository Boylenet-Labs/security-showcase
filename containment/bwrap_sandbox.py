"""Bubblewrap (bwrap) command builder and fail-closed containment policy auditor.

Enforces defense-in-depth sandboxing invariants:
- Mandatory ``--unshare-all``, ``--die-with-parent``, and ``--new-session``.
- Read-only root filesystem (``--ro-bind``), isolated ``--proc /proc``,
  ``--dev /dev``, and ephemeral ``--tmpfs /tmp``.
- Environment sanitization via ``--clearenv`` and an explicit allowlist.
- Traversal and symlink-resolving deny-list blocking sensitive host files
  (``/etc/shadow``, ``.ssh``, ``.gnupg``, vault stores, kernel security trees).
- Independent ``validate_bwrap_command()`` and ``audit_apparmor_profile()``
  auditors failing closed on policy drift.
"""

from __future__ import annotations

import os
import re
from collections.abc import Iterable, Mapping, Sequence
from pathlib import Path

__all__ = [
    "DEFAULT_ENV_ALLOWLIST",
    "DEFAULT_RO_ROOTFS",
    "SENSITIVE_PATH_FRAGMENTS",
    "SandboxPolicyError",
    "audit_apparmor_profile",
    "build_bwrap_command",
    "validate_bwrap_command",
]

DEFAULT_RO_ROOTFS: tuple[str, ...] = ("/usr", "/lib", "/lib64", "/bin", "/etc/ssl")
DEFAULT_ENV_ALLOWLIST: Mapping[str, str] = {
    "PATH": "/usr/local/bin:/usr/bin:/bin",
    "LANG": "C.UTF-8",
    "LC_ALL": "C.UTF-8",
    "PYTHONDONTWRITEBYTECODE": "1",
    "PYTHONNOUSERSITE": "1",
}

SENSITIVE_EXACT_PATHS: frozenset[str] = frozenset(
    {
        "/etc/shadow",
        "/etc/gshadow",
        "/etc/sudoers",
        "/etc/master.passwd",
        "/proc/kcore",
    }
)
SENSITIVE_PREFIXES: tuple[str, ...] = (
    "/etc/sudoers.d",
    "/sys/kernel/security",
)
SENSITIVE_PATH_FRAGMENTS: tuple[str, ...] = (
    ".ssh",
    ".gnupg",
    ".aws",
    ".kube",
    ".docker",
    "vault",
    "secrets.json",
    "id_ed25519",
    "id_rsa",
)


class SandboxPolicyError(ValueError):
    """Raised when sandbox arguments, mounts, or AppArmor profiles violate policy."""


def _has_traversal(raw_path: str) -> bool:
    parts = re.split(r"[\\/]+", raw_path)
    return ".." in parts


def _is_sensitive_path(candidate: str) -> bool:
    norm = os.path.normpath(candidate)
    if norm in SENSITIVE_EXACT_PATHS:
        return True
    if any(norm == p or norm.startswith(p + "/") for p in SENSITIVE_PREFIXES):
        return True
    lowered_parts = [part.lower() for part in Path(norm).parts]
    for part in lowered_parts:
        if any(frag in part for frag in SENSITIVE_PATH_FRAGMENTS):
            return True
    return False


def _validate_host_bind_path(
    path: str | Path,
    *,
    role: str,
    check_filesystem: bool = True,
) -> str:
    raw = str(path)
    if not raw or "\0" in raw:
        raise SandboxPolicyError(f"{role} path must be non-empty without NUL bytes")
    if _has_traversal(raw):
        raise SandboxPolicyError(f"{role} path contains parent traversal ('..'): {raw!r}")
    p = Path(raw)
    if not p.is_absolute():
        raise SandboxPolicyError(f"{role} path must be absolute: {raw!r}")
    if _is_sensitive_path(raw):
        raise SandboxPolicyError(f"{role} path targets restricted host location: {raw!r}")

    if check_filesystem:
        for ancestor in (p, *p.parents):
            if ancestor.is_symlink():
                raise SandboxPolicyError(
                    f"{role} path refuses symlink component: {ancestor}"
                )
        resolved = str(p.resolve())
        if _is_sensitive_path(resolved):
            raise SandboxPolicyError(
                f"{role} path resolves to restricted host location: {resolved!r}"
            )
    return os.path.normpath(raw)


def build_bwrap_command(
    argv: Sequence[str],
    *,
    workspace: str | Path,
    bwrap_bin: str = "/usr/bin/bwrap",
    ro_rootfs: Iterable[str] = DEFAULT_RO_ROOTFS,
    extra_ro_binds: Iterable[tuple[str | Path, str]] = (),
    allow_network: bool = False,
    env: Mapping[str, str] | None = None,
    check_filesystem: bool = True,
) -> list[str]:
    """Build a hardened ``bwrap`` invocation isolating ``argv`` inside ``workspace``."""
    if not argv or any(not isinstance(arg, str) or not arg for arg in argv):
        raise SandboxPolicyError("command argv must contain non-empty strings")
    if isinstance(argv[0], str) and argv[0].startswith("-"):
        raise SandboxPolicyError("command executable must not start with '-'")
    if type(allow_network) is not bool:
        raise SandboxPolicyError("allow_network must be boolean")

    ws = _validate_host_bind_path(
        workspace, role="workspace", check_filesystem=check_filesystem
    )
    if ws == "/":
        raise SandboxPolicyError("workspace cannot be '/'")
    if check_filesystem and not Path(ws).is_dir():
        raise SandboxPolicyError(f"workspace directory does not exist: {ws!r}")

    cmd: list[str] = [
        bwrap_bin,
        "--unshare-all",
        "--die-with-parent",
        "--new-session",
        "--clearenv",
    ]
    if allow_network:
        cmd.append("--share-net")
    else:
        cmd.append("--unshare-net")

    for sys_dir in ro_rootfs:
        clean_sys = _validate_host_bind_path(
            sys_dir, role="ro_rootfs", check_filesystem=False
        )
        if clean_sys == "/":
            raise SandboxPolicyError("ro_rootfs must bind explicit subtrees, not '/'")
        if check_filesystem and not Path(clean_sys).exists():
            continue
        cmd.extend(["--ro-bind", clean_sys, clean_sys])

    for src, dst in extra_ro_binds:
        clean_src = _validate_host_bind_path(
            src, role="extra_ro_bind", check_filesystem=check_filesystem
        )
        clean_dst = str(dst)
        if not clean_dst.startswith("/") or _has_traversal(clean_dst) or _is_sensitive_path(clean_dst):
            raise SandboxPolicyError(f"invalid sandbox mount destination: {dst!r}")
        cmd.extend(["--ro-bind", clean_src, os.path.normpath(clean_dst)])

    cmd.extend(
        [
            "--proc",
            "/proc",
            "--dev",
            "/dev",
            "--tmpfs",
            "/tmp",  # noqa: S108 - isolated bubblewrap tmpfs mount, not host /tmp
            "--bind",
            ws,
            "/workspace",
            "--chdir",
            "/workspace",
        ]
    )

    env_map = dict(DEFAULT_ENV_ALLOWLIST)
    if env is not None:
        for k, v in env.items():
            if not isinstance(k, str) or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", k):
                raise SandboxPolicyError(f"invalid environment variable name: {k!r}")
            if not isinstance(v, str) or "\0" in v:
                raise SandboxPolicyError(f"invalid environment variable value for {k}")
            env_map[k] = v
    for k in sorted(env_map):
        cmd.extend(["--setenv", k, env_map[k]])

    cmd.append("--")
    cmd.extend(argv)
    validate_bwrap_command(cmd)
    return cmd


def validate_bwrap_command(cmd: Sequence[str]) -> None:
    """Audit an arbitrary ``bwrap`` command list fail-closed."""
    if not cmd or os.path.basename(cmd[0]) != "bwrap":
        raise SandboxPolicyError("command must invoke bwrap")
    if "--" not in cmd:
        raise SandboxPolicyError("command must separate bwrap flags from target argv with '--'")
    sep_idx = list(cmd).index("--")
    if sep_idx >= len(cmd) - 1:
        raise SandboxPolicyError("missing target executable after '--'")

    flags = list(cmd[1:sep_idx])
    for required in ("--unshare-all", "--die-with-parent", "--new-session", "--clearenv"):
        if required not in flags:
            raise SandboxPolicyError(f"missing required containment flag: {required}")

    i = 0
    while i < len(flags):
        flag = flags[i]
        if flag in ("--bind", "--ro-bind", "--dev-bind", "--bind-try", "--ro-bind-try"):
            if i + 2 >= len(flags):
                raise SandboxPolicyError(f"incomplete {flag} arguments")
            src, dst = flags[i + 1], flags[i + 2]
            if flag in ("--bind", "--dev-bind", "--bind-try") and src == "/":
                raise SandboxPolicyError("writable bind of '/' is forbidden")
            if flag == "--ro-bind" and src == "/":
                raise SandboxPolicyError("broad '/' --ro-bind is forbidden; mount explicit subtrees")
            if _has_traversal(src) or _has_traversal(dst):
                raise SandboxPolicyError("bind mount contains '..' traversal")
            if _is_sensitive_path(src) or _is_sensitive_path(dst):
                raise SandboxPolicyError(f"bind mount touches sensitive host path: {src!r}")
            i += 3
        elif flag in ("--proc", "--dev", "--tmpfs", "--chdir", "--setenv"):
            step = 3 if flag == "--setenv" else 2
            if i + step - 1 >= len(flags):
                raise SandboxPolicyError(f"incomplete {flag} arguments")
            i += step
        else:
            i += 1


_SYSCTL_ZERO_RE = re.compile(
    r"apparmor_restrict_unprivileged_userns\s*[=:]\s*['\"]?0['\"]?"
)
_PROFILE_HEADER_RE = re.compile(
    r"^\s*(?:profile\s+(\S+)\s+)?(/\S+)\s+(?:flags=\(([^)]*)\)\s*)?\{"
)
_APPARMOR_EXEC_QUALIFIERS = frozenset("ipPuUcC")
_APPARMOR_LEADING_MODIFIER_RE = re.compile(
    r"^(?:audit|allow|deny|owner|safe|unsafe|file|priority=[-+]?\d+)\s+"
)
_APPARMOR_FILE_RULE_RE = re.compile(
    r'^(?:"[^"]+"|(?:/|@\{)[^\s,]+)\s+([rwamlkixpPuUcC]+)(?:\s+->\s+\S+)?\s*,$'
)


def _check_bare_exec_permission(line: str, lineno: int) -> str | None:
    """Reject bare ``x`` on non-``deny`` AppArmor file rules."""
    rest = line
    while True:
        mod = _APPARMOR_LEADING_MODIFIER_RE.match(rest)
        if not mod:
            break
        if mod.group(0).strip() == "deny":
            return None
        rest = rest[mod.end() :]
    m = _APPARMOR_FILE_RULE_RE.match(rest)
    if not m:
        return None
    perms = m.group(1)
    for idx, ch in enumerate(perms):
        if ch == "x" and (idx == 0 or perms[idx - 1] not in _APPARMOR_EXEC_QUALIFIERS):
            return (
                f"line {lineno}: bare 'x' permission ({perms!r}) on allow rule "
                "must be preceded by an exec qualifier (i, p, P, u, U, c, C)"
            )
    return None


def audit_apparmor_profile(text: str) -> list[str]:
    """Return policy violations in an AppArmor ``bwrap`` confinement profile."""
    if not isinstance(text, str) or not text.strip():
        return ["empty AppArmor profile"]

    findings: list[str] = []
    depth = 0
    headers: list[tuple[str | None, str, str]] = []
    has_userns = False
    denied_rules: set[str] = set()

    for lineno, raw in enumerate(text.splitlines(), 1):
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        if _SYSCTL_ZERO_RE.search(line):
            findings.append(f"line {lineno}: relaxes apparmor_restrict_unprivileged_userns to 0")
        m = _PROFILE_HEADER_RE.match(line)
        if m:
            headers.append((m.group(1), m.group(2), m.group(3) or ""))
        if line == "userns,":
            has_userns = True
        if line.startswith("deny "):
            denied_rules.add(line)
        bare_x_finding = _check_bare_exec_permission(line, lineno)
        if bare_x_finding is not None:
            findings.append(bare_x_finding)
        depth += line.count("{") - line.count("}")
        if depth < 0:
            findings.append(f"line {lineno}: unmatched closing brace")
            break

    if depth != 0:
        findings.append("unbalanced braces in AppArmor profile")
    if len(headers) != 1 or headers[0][1] != "/usr/bin/bwrap":
        findings.append("profile must confine exclusively /usr/bin/bwrap")
    if headers and "unconfined" in headers[0][2]:
        findings.append("profile must enforce confinement rather than flags=(unconfined)")
    if not has_userns:
        findings.append("profile missing narrow 'userns,' permission for bwrap")

    for required_deny in ("/etc/shadow", "@{HOME}/.ssh/**", "vault"):
        if not any(required_deny in rule for rule in denied_rules):
            findings.append(f"missing explicit deny rule covering {required_deny!r}")
    return findings
