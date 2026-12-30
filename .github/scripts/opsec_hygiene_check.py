#!/usr/bin/env python3
"""Public-repository OPSEC and secret-hygiene verification gate (stdlib only).

Verifies that tracked/repository files contain:
- Zero symlinks pointing to absolute paths or escaping the repository root.
- Zero IPv4 addresses outside RFC 5737 documentation ranges (192.0.2.0/24,
  198.51.100.0/24, 203.0.113.0/24) and loopback 127.0.0.1.
- Zero private host paths, internal .local domains, personal emails, key
  material, API token prefixes, or non-ubuntu-latest GitHub runner labels.
- Only GitHub noreply commit metadata when run inside a git repository.
"""

from __future__ import annotations

import ipaddress
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

ALLOWED_IPV4_NETS = (
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
    ipaddress.ip_network("127.0.0.1/32"),
)

IPV4_CANDIDATE_RE = re.compile(
    r"(?<![0-9.])(?:25[0-5]|2[0-4]\d|1?\d?\d)"
    r"(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}(?![0-9.])"
)

# Split literal prefixes so this scanner passes its own pattern scan cleanly.
FORBIDDEN_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("host-home-path", re.compile(r"(?:^|[\s'\"=(])/(?:home|Users)/[A-Za-z0-9._-]+")),
    ("internal-local-domain", re.compile(r"\b[A-Za-z0-9-]+\." + r"local\b", re.I)),
    ("personal-email-domain", re.compile(r"@" + r"(?:gmail|me|pm)\.(?:com|me)\b", re.I)),
    ("private-key-header", re.compile(r"-----BEGIN [A-Z ]*PRIVATE " + r"KEY-----")),
    ("ssh-public-key", re.compile(r"\bssh-" + r"(?:ed25519|rsa|ecdsa)\s+[A-Za-z0-9+/]{16,}")),
    (
        "token-prefix",
        re.compile(
            r"\b(?:"
            + r"gh[pousr]_[A-Za-z0-9]{20,}"
            + r"|github_pat_[A-Za-z0-9_]{20,}"
            + r"|pk-" + r"lf-[A-Za-z0-9_-]{8,}"
            + r"|sk-" + r"lf-[A-Za-z0-9_-]{8,}"
            + r")\b"
        ),
    ),
)

WORKFLOW_RUNS_ON_RE = re.compile(r"^\s*runs-on\s*:\s*(.+?)\s*$")
IGNORED_PARTS = frozenset({".git", "__pycache__", ".pytest_cache", ".ruff_cache"})


def _is_allowed_ip(addr_str: str) -> bool:
    try:
        addr = ipaddress.ip_address(addr_str)
    except ValueError:
        return False
    return any(addr in net for net in ALLOWED_IPV4_NETS)


def _scan_line_patterns(line: str) -> list[str]:
    hits: list[str] = []
    for match in IPV4_CANDIDATE_RE.finditer(line):
        ip = match.group(0)
        if not _is_allowed_ip(ip):
            hits.append(f"disallowed-ipv4:{ip}")
    for rule_name, rx in FORBIDDEN_PATTERNS:
        if rx.search(line):
            hits.append(rule_name)
    return hits


def run_self_test() -> list[str]:
    """Verify every OPSEC detector fires on synthetic positive controls and stays quiet on clean lines."""
    errors: list[str] = []
    a, b, c, d = 10, 42, 0, 9
    samples: tuple[tuple[str, str], ...] = (
        ("disallowed-ipv4", f"addr={a}.{b}.{c}.{d}"),
        ("disallowed-ipv4", f"addr={a}.{0}.{0}.0{1}"),
        ("host-home-path", "/" + "ho" + "me/demo/work"),
        ("internal-local-domain", "build." + "loc" + "al"),
        ("personal-email-domain", "user" + "@" + "pm" + ".me"),
        ("private-key-header", "-----BEGIN " + "OPENSSH PRIVATE " + "KEY-----"),
        ("ssh-public-key", "ssh-" + "ed25519 " + ("A" * 24)),
        ("token-prefix", "gh" + "p_" + ("A1b2C3d4" * 4)),
    )
    for expected, sample in samples:
        hits = _scan_line_patterns(sample)
        if not any(h.startswith(expected) for h in hits):
            errors.append(f"positive control FAILED for {expected}: got {hits}")

    clean_lines: tuple[str, ...] = (
        "RFC 5737: 192.0.2.1 198.51.100.2 203.0.113.3 127.0.0.1",
        "Author: Matthew Boyle <132790785+mcboyle@users.noreply.github.com>",
    )
    for clean in clean_lines:
        hits = _scan_line_patterns(clean)
        if hits:
            errors.append(f"negative control FALSE POSITIVE on {clean!r}: {hits}")

    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        (tmp / "abs_link").symlink_to("/etc/hosts")
        sym_hits = scan_repository(tmp)
        if not any("absolute symlink" in h for h in sym_hits):
            errors.append(f"positive control FAILED for absolute symlink: got {sym_hits}")

    return errors


def iter_repo_paths(root: Path) -> list[Path]:
    """Return tracked and non-ignored untracked files in git, else walk non-cache files."""
    if (root / ".git").exists():
        proc = subprocess.run(  # noqa: S603 - fixed git argv, shell=False
            [  # noqa: S607 - PATH lookup matches CI git binary
                "git",
                "-C",
                str(root),
                "ls-files",
                "--cached",
                "--others",
                "--exclude-standard",
                "-z",
            ],
            capture_output=True,
            check=False,
        )
        if proc.returncode == 0:
            entries = sorted({p for p in proc.stdout.decode("utf-8").split("\0") if p})
            return [root / rel for rel in entries]
    paths: list[Path] = []
    for cur, dirs, files in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d not in IGNORED_PARTS)
        for name in sorted(files):
            paths.append(Path(cur) / name)
    return paths


def scan_repository(root: Path) -> list[str]:
    """Return human-readable OPSEC findings for ``root`` (empty means clean)."""
    findings: list[str] = []
    root_resolved = root.resolve()

    for path in iter_repo_paths(root):
        rel = path.relative_to(root).as_posix()
        if path.is_symlink():
            target = os.readlink(path)
            if os.path.isabs(target):
                findings.append(f"{rel}: absolute symlink target {target!r}")
                continue
            try:
                resolved = path.resolve(strict=True)
            except OSError as exc:
                findings.append(f"{rel}: broken symlink ({exc})")
                continue
            if not resolved.is_relative_to(root_resolved):
                findings.append(f"{rel}: symlink escapes repository root")
                continue

        if not path.is_file():
            continue
        raw = path.read_bytes()
        if b"\0" in raw:
            continue
        text = raw.decode("utf-8")

        for lineno, line in enumerate(text.splitlines(), 1):
            for match in IPV4_CANDIDATE_RE.finditer(line):
                ip = match.group(0)
                if not _is_allowed_ip(ip):
                    findings.append(f"{rel}:{lineno}: disallowed IPv4 address {ip}")
            for rule_name, rx in FORBIDDEN_PATTERNS:
                if rx.search(line):
                    findings.append(f"{rel}:{lineno}: forbidden pattern ({rule_name})")
            if rel.startswith(".github/workflows/"):
                m = WORKFLOW_RUNS_ON_RE.match(line)
                if m and m.group(1) != "ubuntu-latest":
                    findings.append(
                        f"{rel}:{lineno}: workflow runner must be ubuntu-latest (got {m.group(1)!r})"
                    )

    if (root / ".git").exists():
        proc = subprocess.run(  # noqa: S603 - fixed git argv, shell=False
            ["git", "-C", str(root), "log", "--format=%H%x09%an%x09%ae%x09%cn%x09%ce"],  # noqa: S607
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            findings.append("git-metadata: unable to inspect commit log")
        else:
            for line in proc.stdout.splitlines():
                parts = line.split("\t")
                if len(parts) != 5:
                    continue
                sha, an, ae, cn, ce = parts
                for name, email in ((an, ae), (cn, ce)):
                    if email.endswith("@users.noreply.github.com"):
                        continue
                    if name == "GitHub" and email == "noreply@github.com":
                        continue
                    findings.append(
                        f"git-metadata:{sha[:12]}: non-noreply email {email}"
                    )
    return findings


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    self_test_only = False
    if "--self-test" in args:
        st_errors = run_self_test()
        if st_errors:
            for item in st_errors:
                print(f"OPSEC-SELFTEST-FAIL: {item}", file=sys.stderr)
            return 1
        print("OPSEC-SELFTEST-PASS: 9 positive controls, 2 clean controls")
        args = [a for a in args if a != "--self-test"]
        self_test_only = not args
    if self_test_only:
        return 0
    if not argv and "--self-test" not in (sys.argv[1:] if argv is None else argv):
        st_errors = run_self_test()
        if st_errors:
            for item in st_errors:
                print(f"OPSEC-SELFTEST-FAIL: {item}", file=sys.stderr)
            return 1

    root = Path(args[0]).resolve() if args else Path(__file__).resolve().parents[2]
    findings = scan_repository(root)
    if findings:
        for item in findings:
            print(f"OPSEC-FAIL: {item}", file=sys.stderr)
        return 1
    print(f"OPSEC-PASS: scanned {len(iter_repo_paths(root))} files cleanly")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
