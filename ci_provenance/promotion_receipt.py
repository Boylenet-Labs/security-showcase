#!/usr/bin/env python3
"""SHA-bound CI promotion receipts with step-level provenance and fail-closed verification.

Extracted as a standalone library and offline CLI from the merge-gate provenance
pipeline. Receipts bind a PR head commit, target base commit, prospective
integration merge commit, Actions workflow run/attempt, checked-out commit and
git tree SHAs, and step-level test execution coverage.

Design invariants:
1. A promotion receipt is untrusted evidence: trusted policy inputs (required
   checks, promotion kind, baseline health, expected SHAs) come from the verifier
   and cannot be relaxed or overridden by fields inside the receipt.
2. Duplicate JSON object keys and non-finite constants (NaN/Infinity) are
   rejected during parsing.
3. Advisory third-party checks (for example CodeRabbit) may be neutral/skipped
   only when explicitly named in the advisory policy and emitted by a third-party
   app slug — never under github-actions/status/empty app or for required checks.
4. Step-level coverage separates ``executed_steps`` from ``skipped_steps`` so
   a green CI job that skipped actual test steps cannot satisfy
   ``require_step_evidence=True``.
"""

from __future__ import annotations

import argparse
import datetime
import json
import os
import re
import sys
import tempfile
from collections.abc import Iterable
from pathlib import Path
from typing import Any

REPO_RX = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
SHA_RX = re.compile(r"^[0-9a-f]{40}$")
PR_RX = re.compile(r"^[1-9][0-9]{0,6}$")
EVENT_RUN_RX = re.compile(r"/actions/runs/([1-9][0-9]*)/jobs?/[1-9][0-9]*\Z")
PROVENANCE_LINE_RX = re.compile(
    r"^(?:\d{4}-\S+\s+)?BD_CI_PROVENANCE=(\{.*\})\s*$", re.MULTILINE
)

ADVISORY_NEUTRAL_CHECKS: frozenset[str] = frozenset({"CodeRabbit"})
_FIRST_PARTY_OR_STATUS_APPS: frozenset[str] = frozenset(
    {"github-actions", "status", "gitea-actions", ""}
)
DEFAULT_TEST_STEPS: frozenset[str] = frozenset(
    {
        "Run python unit tests",
        "Run targeted python unit tests",
        "Run unit-safe harness tests",
        "Run targeted harness tests",
        "Run lint and unit tests",
        "Check build sync and run server tests",
    }
)


def _unique_fields(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ValueError("duplicate JSON field")
    return fields


def _reject_constant(token: str) -> Any:
    raise ValueError(f"non-finite JSON constant: {token!r}")


def load_json_strict(raw: str) -> Any:
    """Parse JSON while rejecting duplicate object keys and NaN/Infinity literals."""
    return json.loads(
        raw,
        object_pairs_hook=_unique_fields,
        parse_constant=_reject_constant,
    )


def _is_valid_sha(value: object) -> bool:
    return isinstance(value, str) and SHA_RX.fullmatch(value) is not None


def _is_positive_int(value: object) -> bool:
    return type(value) is int and value > 0


def parse_provenance_marker(
    log_text: str,
    *,
    expected_run_id: int,
    expected_run_attempt: int,
    expected_head_sha: str,
    expected_event: str,
    pr: int | None = None,
) -> dict[str, Any]:
    """Extract and validate the ``BD_CI_PROVENANCE={...}`` line from a job log."""
    if not isinstance(log_text, str):
        raise ValueError("log text must be a string")
    lines = PROVENANCE_LINE_RX.findall(log_text)
    if len(lines) != 1:
        raise ValueError("missing or ambiguous checkout provenance marker")
    marker = load_json_strict(lines[0])
    if not isinstance(marker, dict):
        raise ValueError("checkout provenance marker must be a JSON object")
    if (
        not _is_positive_int(marker.get("run_id"))
        or not _is_positive_int(marker.get("run_attempt"))
        or marker.get("run_id") != expected_run_id
        or marker.get("run_attempt") != expected_run_attempt
        or marker.get("head_sha") != expected_head_sha
        or marker.get("event_name") != expected_event
        or type(marker.get("full_matrix")) is not bool
        or not isinstance(marker.get("planned_selection"), dict)
    ):
        raise ValueError("checkout marker does not match workflow run")
    if expected_event == "pull_request":
        if pr is None or marker.get("ref") != f"refs/pull/{pr}/merge":
            raise ValueError("checkout marker pull_request ref mismatch")
    for sha_field in ("tested_commit_sha", "tested_tree_sha"):
        if not _is_valid_sha(marker.get(sha_field)):
            raise ValueError(f"checkout marker has invalid {sha_field}")
    return marker


def step_coverage(
    jobs: list[dict[str, Any]], planned_selection: dict[str, Any] | None
) -> dict[str, Any]:
    """Classify every workflow step into executed, skipped, or failed buckets."""
    if planned_selection is not None and not isinstance(planned_selection, dict):
        raise ValueError("planned_selection must be a dict or None")
    buckets: dict[str, list[str]] = {
        "executed_steps": [],
        "skipped_steps": [],
        "failed_steps": [],
    }
    if not isinstance(jobs, list) or not jobs:
        raise ValueError("missing workflow jobs")
    for job in jobs:
        if (
            not isinstance(job, dict)
            or job.get("conclusion") not in ("success", "skipped")
            or job.get("status", "completed") != "completed"
        ):
            raise ValueError("unsuccessful workflow job")
        name, steps = job.get("name"), job.get("steps")
        if (
            not isinstance(name, str)
            or not name.strip()
            or not isinstance(steps, list)
        ):
            raise ValueError("malformed workflow job")
        for step in steps:
            if (
                not isinstance(step, dict)
                or not isinstance(step.get("name"), str)
                or not step["name"].strip()
            ):
                raise ValueError("malformed workflow step")
            result = step.get("conclusion")
            if (
                result == "success"
                and job["conclusion"] == "success"
                and step.get("status", "completed") == "completed"
            ):
                key = "executed_steps"
            elif result == "skipped":
                key = "skipped_steps"
            else:
                key = "failed_steps"
            buckets[key].append(f"{name} / {step['name']}")
    return {
        **{k: sorted(v) for k, v in buckets.items()},
        "planned_selection": planned_selection,
    }


def is_advisory_skip(
    check: dict[str, Any], advisory: frozenset[str] = ADVISORY_NEUTRAL_CHECKS
) -> bool:
    """True only when a check is explicitly advisory, non-first-party, and neutral/skipped."""
    if not isinstance(check, dict):
        return False
    app = check.get("app")
    return (
        check.get("name") in advisory
        and check.get("state") == "green"
        and check.get("conclusion") in ("neutral", "skipped")
        and isinstance(app, str)
        and app not in _FIRST_PARTY_OR_STATUS_APPS
    )


def receipt_required_checks(
    checks: list[dict[str, Any]],
    pins: set[str] | None,
    protected: set[str],
    advisory: frozenset[str] = ADVISORY_NEUTRAL_CHECKS,
) -> set[str]:
    """Resolve required check names, filtering advisories before inferring names."""
    inferred = {c["name"] for c in checks if not is_advisory_skip(c, advisory)}
    return (inferred if pins is None else pins) | protected


def validate_promotion_receipt(
    receipt: object,
    *,
    repo: str,
    pr_head_sha: str,
    base_sha: str,
    integration_sha: str,
    required_checks: set[str],
    baseline_status: str | None = None,
    promotion_kind: str = "feature",
    workflow_run_id: int | None = None,
    workflow_run_attempt: int | None = None,
    tested_commit_sha: str | None = None,
    tested_tree_sha: str | None = None,
    integration_tree_sha: str | None = None,
    require_step_evidence: bool = False,
    require_tested_tree: bool = False,
    test_steps: Iterable[str] = DEFAULT_TEST_STEPS,
) -> bool:
    """Verify a promotion receipt against trusted caller policy (fail-closed).

    The receipt cannot choose the promotion policy, declare a repair, or waive
    missing/skipped checks or failed workflow steps.
    """
    if promotion_kind not in ("feature", "repair") or (
        promotion_kind == "feature" and baseline_status != "success"
    ):
        return False
    if (
        not isinstance(receipt, dict)
        or not isinstance(repo, str)
        or not REPO_RX.fullmatch(repo)
    ):
        return False
    if receipt.get("repo") != repo:
        return False
    for field, sha in (
        ("pr_head_sha", pr_head_sha),
        ("base_sha", base_sha),
        ("integration_sha", integration_sha),
    ):
        if not _is_valid_sha(sha) or receipt.get(field) != sha:
            return False

    checks = receipt.get("required_checks")
    coverage = receipt.get("executed_coverage")
    if not required_checks or not isinstance(checks, dict) or not isinstance(coverage, dict):
        return False
    if checks.keys() != required_checks or any(
        status != "success" for status in checks.values()
    ):
        return False

    executed, skipped = coverage.get("executed"), coverage.get("skipped")
    for names in (executed, skipped):
        if not isinstance(names, list) or not all(
            isinstance(n, str) and n.strip() for n in names
        ):
            return False
    ran = set(executed)
    if not checks.keys() <= ran or not ran.isdisjoint(skipped):
        return False

    expected: dict[str, Any] = {
        "workflow_run_id": workflow_run_id,
        "workflow_run_attempt": workflow_run_attempt,
        "tested_commit_sha": tested_commit_sha,
        "tested_tree_sha": tested_tree_sha,
    }
    has_provenance_policy = bool(
        require_step_evidence
        or require_tested_tree
        or integration_tree_sha is not None
        or any(v is not None for v in expected.values())
        or (
            receipt.keys()
            & (
                expected.keys()
                | {"step_coverage", "tested_tree_binding_mode", "check_outcomes"}
            )
        )
        or (coverage.keys() - {"executed", "skipped"})
    )
    if not has_provenance_policy:
        return True  # Minimal SHA-bound receipt without extended run/step provenance.

    for key, value in expected.items():
        actual = receipt.get(key)
        if value is not None and (type(actual) is not type(value) or actual != value):
            return False
        if key.startswith("workflow_"):
            if not _is_positive_int(actual):
                return False
        elif not _is_valid_sha(actual):
            return False

    commit = receipt["tested_commit_sha"]
    if commit not in (pr_head_sha, integration_sha):
        return False
    integrated = (
        commit == integration_sha
        or receipt["tested_tree_sha"] == integration_tree_sha
    )
    expected_mode = "verified_integration_tree" if integrated else "pr_head_only"
    if receipt.get("tested_tree_binding_mode") != expected_mode:
        return False
    if (
        commit == integration_sha
        and integration_tree_sha is not None
        and receipt["tested_tree_sha"] != integration_tree_sha
    ):
        return False

    outcomes = receipt.get("check_outcomes")
    if not isinstance(outcomes, dict) or any(
        outcomes.get(name) != "success" for name in ran
    ):
        return False
    if (
        coverage.get("executed_checks") != executed
        or coverage.get("skipped_checks") != skipped
    ):
        return False

    neutral = coverage.get("advisory_neutral")
    if not isinstance(neutral, list) or any(name not in skipped for name in neutral):
        return False
    if any(
        outcomes.get(name) != ("neutral" if name in neutral else "skipped")
        for name in skipped
    ):
        return False
    if outcomes.keys() != ran.union(skipped):
        return False

    steps = receipt.get("step_coverage")
    if (
        not isinstance(steps, dict)
        or steps.get("failed_steps") != []
        or coverage.get("failed_steps", []) != []
        or receipt.get("failed_steps", []) != []
    ):
        return False
    for key in ("executed_steps", "skipped_steps"):
        names = steps.get(key)
        if (
            not isinstance(names, list)
            or coverage.get(key) != names
            or not all(isinstance(n, str) and n.strip() for n in names)
        ):
            return False
    if "planned_selection" not in steps or not isinstance(
        steps["planned_selection"], (dict, type(None))
    ):
        return False
    if not set(steps["executed_steps"]).isdisjoint(steps["skipped_steps"]):
        return False

    if not require_step_evidence:
        return True
    recognized = set(test_steps)
    return any(
        name.rsplit(" / ", 1)[-1] in recognized for name in steps["executed_steps"]
    )


def build_promotion_receipt(
    *,
    repo: str,
    pr: int,
    pr_head_sha: str,
    base_sha: str,
    integration_sha: str,
    required_checks: set[str],
    checks: list[dict[str, Any]],
    workflow_run_id: int,
    workflow_run_attempt: int,
    tested_commit_sha: str,
    tested_tree_sha: str,
    jobs: list[dict[str, Any]],
    integration_tree_sha: str | None = None,
    planned_selection: dict[str, Any] | None = None,
    full_matrix: bool | None = None,
    advisory: frozenset[str] = ADVISORY_NEUTRAL_CHECKS,
) -> dict[str, Any]:
    """Construct and self-validate a SHA-bound promotion receipt."""
    if not _is_positive_int(pr):
        raise ValueError("pr must be a positive integer")
    if not _is_positive_int(workflow_run_id) or not _is_positive_int(
        workflow_run_attempt
    ):
        raise ValueError("workflow_run_id and workflow_run_attempt must be positive ints")
    if not isinstance(checks, list) or not checks:
        raise ValueError("checks must be a non-empty list")

    executed: set[str] = set()
    skipped: set[str] = set()
    results: dict[str, str] = {}
    outcomes: dict[str, str] = {}

    for check in checks:
        if not isinstance(check, dict) or not isinstance(check.get("name"), str):
            raise ValueError("malformed check record")
        name, conclusion = check["name"], check.get("conclusion")
        if name in outcomes:
            raise ValueError(f"duplicate check record for {name!r}")
        if (
            name not in required_checks
            and check.get("state") == "green"
            and (conclusion == "skipped" or is_advisory_skip(check, advisory))
        ):
            skipped.add(name)
            outcomes[name] = conclusion
        elif check.get("state") == "green" and conclusion == "success":
            executed.add(name)
            outcomes[name] = conclusion
            if name in required_checks:
                results[name] = conclusion
        else:
            raise ValueError(f"check {name!r} did not succeed ({conclusion})")

    binding = {
        "repo": repo,
        "pr_head_sha": pr_head_sha,
        "base_sha": base_sha,
        "integration_sha": integration_sha,
    }
    steps = step_coverage(jobs, planned_selection)

    # Bind Actions check-runs matching this workflow_run_id strictly to observed jobs.
    linked = [
        (c, match.group(1))
        for c in checks
        if c.get("app") == "github-actions"
        and (match := EVENT_RUN_RX.search(c.get("url") or ""))
    ]
    if linked:
        scoped = {
            (c["name"], c.get("conclusion"), c["url"].rsplit("/", 1)[1])
            for c, rid in linked
            if rid == str(workflow_run_id)
        }
        expected_jobs = {
            (j["name"], j["conclusion"], str(j.get("id"))) for j in jobs
        }
        if scoped != expected_jobs:
            raise ValueError("workflow jobs do not match the scoped checks")

    integrated = (
        tested_commit_sha == integration_sha
        or (integration_tree_sha is not None and tested_tree_sha == integration_tree_sha)
    )
    receipt = {
        **binding,
        "pr": pr,
        "workflow_run_id": workflow_run_id,
        "workflow_run_attempt": workflow_run_attempt,
        "tested_commit_sha": tested_commit_sha,
        "tested_tree_sha": tested_tree_sha,
        "tested_tree_binding_mode": (
            "verified_integration_tree" if integrated else "pr_head_only"
        ),
        "full_matrix": full_matrix,
        "step_coverage": steps,
        "check_outcomes": outcomes,
        "emitted_at_utc": datetime.datetime.now(datetime.timezone.utc).strftime(
            "%Y-%m-%dT%H:%M:%SZ"
        ),
        "required_checks": results,
        "executed_coverage": {
            "executed": sorted(executed),
            "skipped": sorted(skipped),
            "executed_checks": sorted(executed),
            "skipped_checks": sorted(skipped),
            "advisory_neutral": sorted(
                {c["name"] for c in checks if c.get("conclusion") == "neutral"}
            ),
            "executed_steps": steps["executed_steps"],
            "skipped_steps": steps["skipped_steps"],
        },
    }
    if not validate_promotion_receipt(
        receipt,
        **binding,
        required_checks=required_checks,
        promotion_kind="repair",
        integration_tree_sha=integration_tree_sha,
        require_tested_tree=True,
    ):
        raise ValueError(
            "invalid SHA binding, missing required successes, or conflicting coverage"
        )
    return receipt


def _atomic_write_text(path: Path, content: str) -> None:
    if any(p.is_symlink() for p in (path, *path.parents)):
        raise ValueError("refusing symlink in output path")
    fd, tmp_name = tempfile.mkstemp(
        prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent)
    )
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp_name, 0o644)
        os.replace(tmp_name, path)
    except BaseException:
        Path(tmp_name).unlink(missing_ok=True)
        raise


class _StrictParser(argparse.ArgumentParser):
    def error(self, message: str) -> Any:
        self.exit(2, f"usage error: {message}\n")


def _build_parser() -> argparse.ArgumentParser:
    parser = _StrictParser(
        prog="promotion_receipt",
        description="Emit and verify SHA-bound CI promotion receipts (offline).",
        allow_abbrev=False,
    )
    sub = parser.add_subparsers(dest="command", required=True)

    emit_p = sub.add_parser("emit", help="emit a promotion receipt from JSON evidence")
    emit_p.add_argument("--repo", required=True)
    emit_p.add_argument("--pr", type=int, required=True)
    emit_p.add_argument("--pr-head-sha", required=True)
    emit_p.add_argument("--base-sha", required=True)
    emit_p.add_argument("--integration-sha", required=True)
    emit_p.add_argument("--run-id", type=int, required=True)
    emit_p.add_argument("--run-attempt", type=int, required=True)
    emit_p.add_argument("--tested-commit-sha", required=True)
    emit_p.add_argument("--tested-tree-sha", required=True)
    emit_p.add_argument("--integration-tree-sha")
    emit_p.add_argument("--checks-json", type=Path, required=True)
    emit_p.add_argument("--jobs-json", type=Path, required=True)
    emit_p.add_argument("--required-check", action="append", default=[])
    emit_p.add_argument("--advisory-check", action="append", default=[])
    emit_p.add_argument("--provenance-log", type=Path)
    emit_p.add_argument("--out", required=True, help="output file path or '-' for stdout")

    ver_p = sub.add_parser("verify", help="verify a promotion receipt fail-closed")
    ver_p.add_argument("--receipt", type=Path, required=True)
    ver_p.add_argument("--repo", required=True)
    ver_p.add_argument("--pr-head-sha", required=True)
    ver_p.add_argument("--base-sha", required=True)
    ver_p.add_argument("--integration-sha", required=True)
    ver_p.add_argument("--required-check", action="append", required=True)
    ver_p.add_argument("--baseline-status")
    ver_p.add_argument("--kind", choices=("feature", "repair"), default="feature")
    ver_p.add_argument("--run-id", type=int)
    ver_p.add_argument("--run-attempt", type=int)
    ver_p.add_argument("--tested-commit-sha")
    ver_p.add_argument("--tested-tree-sha")
    ver_p.add_argument("--integration-tree-sha")
    ver_p.add_argument("--require-step-evidence", action="store_true")
    ver_p.add_argument("--require-tested-tree", action="store_true")
    ver_p.add_argument("--json", action="store_true")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.command == "emit":
        try:
            checks = load_json_strict(args.checks_json.read_text(encoding="utf-8"))
            jobs_raw = load_json_strict(args.jobs_json.read_text(encoding="utf-8"))
            jobs = jobs_raw["jobs"] if isinstance(jobs_raw, dict) else jobs_raw
            advisory = ADVISORY_NEUTRAL_CHECKS | frozenset(args.advisory_check)
            pins = set(args.required_check) if args.required_check else None
            required = receipt_required_checks(checks, pins, set(), advisory)
            planned_selection = None
            full_matrix = None
            if args.provenance_log is not None:
                marker = parse_provenance_marker(
                    args.provenance_log.read_text(encoding="utf-8"),
                    expected_run_id=args.run_id,
                    expected_run_attempt=args.run_attempt,
                    expected_head_sha=args.pr_head_sha,
                    expected_event="pull_request",
                    pr=args.pr,
                )
                if (
                    marker["tested_commit_sha"] != args.tested_commit_sha
                    or marker["tested_tree_sha"] != args.tested_tree_sha
                ):
                    raise ValueError("provenance marker SHA disagrees with CLI arguments")
                planned_selection = marker["planned_selection"]
                full_matrix = marker["full_matrix"]
            receipt = build_promotion_receipt(
                repo=args.repo,
                pr=args.pr,
                pr_head_sha=args.pr_head_sha,
                base_sha=args.base_sha,
                integration_sha=args.integration_sha,
                required_checks=required,
                checks=checks,
                workflow_run_id=args.run_id,
                workflow_run_attempt=args.run_attempt,
                tested_commit_sha=args.tested_commit_sha,
                tested_tree_sha=args.tested_tree_sha,
                jobs=jobs,
                integration_tree_sha=args.integration_tree_sha,
                planned_selection=planned_selection,
                full_matrix=full_matrix,
                advisory=advisory,
            )
            payload = json.dumps(receipt, sort_keys=True, indent=2) + "\n"
            if args.out == "-":
                sys.stdout.write(payload)
            else:
                _atomic_write_text(Path(args.out), payload)
        except (OSError, ValueError, KeyError, TypeError, RecursionError) as exc:
            print(f"REFUSED: {exc}", file=sys.stderr)
            return 1
        return 0

    try:
        receipt_obj = load_json_strict(args.receipt.read_text(encoding="utf-8"))
    except (OSError, ValueError, RecursionError) as exc:
        if args.json:
            print(json.dumps({"valid": False, "reason": str(exc)}))
        else:
            print(f"REFUSED: {exc}", file=sys.stderr)
        return 1

    ok = validate_promotion_receipt(
        receipt_obj,
        repo=args.repo,
        pr_head_sha=args.pr_head_sha,
        base_sha=args.base_sha,
        integration_sha=args.integration_sha,
        required_checks=set(args.required_check),
        baseline_status=args.baseline_status,
        promotion_kind=args.kind,
        workflow_run_id=args.run_id,
        workflow_run_attempt=args.run_attempt,
        tested_commit_sha=args.tested_commit_sha,
        tested_tree_sha=args.tested_tree_sha,
        integration_tree_sha=args.integration_tree_sha,
        require_step_evidence=args.require_step_evidence,
        require_tested_tree=args.require_tested_tree,
    )
    if args.json:
        print(json.dumps({"valid": ok, "kind": args.kind}))
    elif ok:
        print(f"VERIFIED {args.repo} {args.pr_head_sha[:12]} ({args.kind})")
    else:
        print("REFUSED: invalid or stale promotion receipt", file=sys.stderr)
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
