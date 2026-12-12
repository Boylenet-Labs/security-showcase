"""Tests for SHA-bound promotion receipts, step provenance, and advisory check isolation."""

from __future__ import annotations

import json
import stat
from pathlib import Path

import pytest

from ci_provenance import promotion_receipt as pr_mod

REPO = "acme-sec/showcase-repo"
HEAD, BASE, INTEGRATION = "a" * 40, "b" * 40, "c" * 40
TREE, INT_TREE = "e" * 40, "f" * 40
TARGET = {
    "repo": REPO,
    "pr_head_sha": HEAD,
    "base_sha": BASE,
    "integration_sha": INTEGRATION,
}
PLAN = {"run_core_full": "false", "run_core_targeted": "true"}
JOBS = [
    {"id": 10, "name": "lint", "conclusion": "success", "steps": []},
    {
        "id": 11,
        "name": "unit",
        "conclusion": "success",
        "steps": [
            {"name": "Record CI provenance", "conclusion": "success"},
            {"name": "Run python unit tests", "conclusion": "skipped"},
            {"name": "Run targeted python unit tests", "conclusion": "success"},
        ],
    },
]
CHECKS = [
    {
        "name": "lint",
        "state": "green",
        "app": "github-actions",
        "conclusion": "success",
        "url": f"https://github.com/{REPO}/actions/runs/123/job/10",
    },
    {
        "name": "unit",
        "state": "green",
        "app": "github-actions",
        "conclusion": "success",
        "url": f"https://github.com/{REPO}/actions/runs/123/job/11",
    },
]
EVIDENCE = {
    "workflow_run_id": 123,
    "workflow_run_attempt": 2,
    "tested_commit_sha": HEAD,
    "tested_tree_sha": TREE,
}
BAD_STATUSES = [
    "failure",
    "missing",
    "pending",
    "cancelled",
    "superseded",
    "neutral",
    "skipped",
    "SUCCESS",
    None,
]


@pytest.fixture
def minimal_receipt():
    return {
        **TARGET,
        "required_checks": {"lint": "success", "unit": "success"},
        "executed_coverage": {"executed": ["unit", "lint"], "skipped": ["optional"]},
    }


def valid(receipt, baseline="success", kind="feature", **extra):
    return pr_mod.validate_promotion_receipt(
        receipt,
        **TARGET,
        required_checks={"lint", "unit"},
        baseline_status=baseline,
        promotion_kind=kind,
        **extra,
    )


def test_valid_and_closed_promotion_kind(minimal_receipt):
    assert valid(minimal_receipt)
    assert not valid(minimal_receipt, kind="emergency")


@pytest.mark.parametrize("field", TARGET)
def test_stale_or_wrong_identity_rejected_even_for_repair(minimal_receipt, field):
    minimal_receipt[field] = "other/repo" if field == "repo" else "d" * 40
    assert not valid(minimal_receipt)
    assert not valid(minimal_receipt, baseline="failure", kind="repair")


@pytest.mark.parametrize("status", BAD_STATUSES)
def test_baseline_waiver_only_for_green_repair(minimal_receipt, status):
    assert not valid(minimal_receipt, baseline=status)
    assert valid(minimal_receipt, baseline=status, kind="repair")
    minimal_receipt["required_checks"]["unit"] = status
    assert not valid(minimal_receipt)
    assert not valid(minimal_receipt, baseline=status, kind="repair")


@pytest.mark.parametrize(
    "coverage",
    [
        None,
        {},
        {"executed": ["unit", "lint"]},
        {"executed": ["lint"], "skipped": ["unit"]},
        {"executed": ["unit", "lint"], "skipped": ["lint"]},
        {"executed": "lint unit", "skipped": []},
        {"executed": ["unit", "lint", {}], "skipped": []},
    ],
)
def test_coverage_must_be_explicit_and_disjoint(minimal_receipt, coverage):
    minimal_receipt["executed_coverage"] = coverage
    assert not valid(minimal_receipt)


def test_receipt_cannot_shrink_required_policy(minimal_receipt):
    del minimal_receipt["required_checks"]["unit"]
    assert not valid(minimal_receipt)
    assert not pr_mod.validate_promotion_receipt(
        minimal_receipt, **TARGET, required_checks=set(), baseline_status="success"
    )


def test_receipt_cannot_self_declare_repair_or_baseline(minimal_receipt):
    minimal_receipt.update(promotion_kind="repair", baseline_status="success")
    assert not valid(minimal_receipt, baseline="failure", kind="feature")


def test_duplicate_json_keys_and_nonfinite_rejected():
    dup = '{"required_checks": {"lint": "failure", "lint": "success"}}'
    with pytest.raises(ValueError):
        pr_mod.load_json_strict(dup)
    with pytest.raises(ValueError):
        pr_mod.load_json_strict('{"run_id": NaN}')


def test_build_receipt_and_step_coverage_validation():
    emitted = pr_mod.build_promotion_receipt(
        **TARGET,
        **EVIDENCE,
        pr=7,
        checks=[*CHECKS, {"name": "optional", "state": "green", "conclusion": "skipped"}],
        jobs=JOBS,
        required_checks={"lint", "unit"},
        planned_selection=PLAN,
        full_matrix=False,
    )
    policy = {
        **EVIDENCE,
        "require_tested_tree": True,
        "require_step_evidence": True,
    }
    assert valid(emitted, **policy)
    assert emitted["tested_tree_binding_mode"] == "pr_head_only"
    assert emitted["check_outcomes"]["unit"] == "success"
    steps = emitted["step_coverage"]
    assert steps["planned_selection"] == PLAN
    assert "unit / Run python unit tests" in steps["skipped_steps"]
    assert "unit / Run targeted python unit tests" in steps["executed_steps"]

    # Tampering with run_id, attempt, tested SHAs, or booleans masquerading as ints fails closed.
    for field, value in EVIDENCE.items():
        wrong = value + 1 if isinstance(value, int) else "d" * 40
        assert not valid({**emitted, field: wrong}, **policy)
        assert not valid({k: v for k, v in emitted.items() if k != field}, **policy)
    assert not valid({**emitted, "workflow_run_id": True}, **{**policy, "workflow_run_id": True})

    # Tampering with step_coverage (failed steps, empty steps, or only provenance step) fails closed.
    for change in (
        {"failed_steps": ["unit / lint"]},
        {"executed_steps": []},
        {"executed_steps": ["unit / Record CI provenance"]},
    ):
        edited = {
            **emitted,
            "step_coverage": {**steps, **change},
            "executed_coverage": {**emitted["executed_coverage"], **change},
        }
        assert not valid(edited, **policy)


@pytest.mark.parametrize("conclusion", ["neutral", "skipped"])
def test_advisory_neutral_isolation_round_trip(conclusion):
    checks = [
        *CHECKS,
        {
            "name": "CodeRabbit",
            "app": "coderabbitai",
            "state": "green",
            "conclusion": conclusion,
        },
    ]
    req = pr_mod.receipt_required_checks(
        checks, pins=None, protected=set(), advisory=pr_mod.ADVISORY_NEUTRAL_CHECKS
    )
    assert req == {"lint", "unit"}
    emitted = pr_mod.build_promotion_receipt(
        **TARGET,
        **EVIDENCE,
        pr=7,
        checks=checks,
        jobs=JOBS,
        required_checks=req,
    )
    cov = emitted["executed_coverage"]
    assert cov["executed"] == cov["executed_checks"] == ["lint", "unit"]
    assert cov["skipped"] == cov["skipped_checks"] == ["CodeRabbit"]
    assert cov["advisory_neutral"] == (["CodeRabbit"] if conclusion == "neutral" else [])
    assert valid(emitted, require_tested_tree=True, require_step_evidence=True)


@pytest.mark.parametrize(
    ("name", "app", "conclusion", "in_required"),
    [
        ("ruff", "github-actions", "neutral", False),
        ("ruff", "github-actions", "skipped", False),
        ("ruff", "", "neutral", False),
        ("ruff", None, "neutral", False),
        ("CodeRabbit", "coderabbitai", "failure", False),
        ("CodeRabbit", "coderabbitai", "neutral", True),
        ("CodeRabbit", "coderabbitai", "skipped", True),
    ],
)
def test_advisory_cannot_waive_first_party_or_required_checks(name, app, conclusion, in_required):
    checks = [
        *CHECKS,
        {"name": name, "app": app, "state": "green" if conclusion != "failure" else "red", "conclusion": conclusion},
    ]
    advisory = pr_mod.ADVISORY_NEUTRAL_CHECKS | {name}
    protected = {name} if in_required else set()
    req = pr_mod.receipt_required_checks(checks, pins=None, protected=protected, advisory=advisory)
    with pytest.raises(ValueError):
        pr_mod.build_promotion_receipt(
            **TARGET,
            **EVIDENCE,
            pr=7,
            checks=checks,
            jobs=JOBS,
            required_checks=req,
            advisory=advisory,
        )


def test_integration_tree_binding_modes():
    emitted_int = pr_mod.build_promotion_receipt(
        **TARGET,
        pr=7,
        checks=CHECKS,
        jobs=JOBS,
        required_checks={"lint", "unit"},
        workflow_run_id=123,
        workflow_run_attempt=2,
        tested_commit_sha=INTEGRATION,
        tested_tree_sha=INT_TREE,
        integration_tree_sha=INT_TREE,
    )
    assert emitted_int["tested_tree_binding_mode"] == "verified_integration_tree"
    assert valid(emitted_int, integration_tree_sha=INT_TREE, require_tested_tree=True)
    # Wrong integration_tree_sha fails closed.
    assert not valid(emitted_int, integration_tree_sha="9" * 40, require_tested_tree=True)


def test_scoped_job_urls_reject_mismatched_run_or_missing_job():
    tampered_checks = [
        *CHECKS,
        {
            "name": "extra",
            "state": "green",
            "app": "github-actions",
            "conclusion": "success",
            "url": f"https://github.com/{REPO}/actions/runs/123/job/999",
        },
    ]
    with pytest.raises(ValueError):
        pr_mod.build_promotion_receipt(
            **TARGET,
            **EVIDENCE,
            pr=7,
            checks=tampered_checks,
            jobs=JOBS,
            required_checks={"lint", "unit"},
        )


def test_failed_step_in_green_job_refused():
    bad_jobs = [
        JOBS[0],
        {
            "id": 11,
            "name": "unit",
            "conclusion": "success",
            "steps": [{"name": "Run python unit tests", "conclusion": "failure"}],
        },
    ]
    with pytest.raises(ValueError):
        pr_mod.build_promotion_receipt(
            **TARGET,
            **EVIDENCE,
            pr=7,
            checks=CHECKS,
            jobs=bad_jobs,
            required_checks={"lint", "unit"},
        )


def test_cli_emit_verify_symlink_refusal_and_provenance_log(tmp_path: Path, capsys):
    checks_file = tmp_path / "checks.json"
    jobs_file = tmp_path / "jobs.json"
    log_file = tmp_path / "prov.log"
    out_file = tmp_path / "receipt.json"

    checks_file.write_text(json.dumps(CHECKS), encoding="utf-8")
    jobs_file.write_text(json.dumps({"jobs": JOBS}), encoding="utf-8")
    marker = {
        "run_id": 123,
        "run_attempt": 2,
        "event_name": "pull_request",
        "ref": "refs/pull/7/merge",
        "head_sha": HEAD,
        "tested_commit_sha": HEAD,
        "tested_tree_sha": TREE,
        "full_matrix": False,
        "planned_selection": PLAN,
    }
    log_file.write_text(
        "2026-01-01T00:00:00Z BD_CI_PROVENANCE=" + json.dumps(marker) + "\n",
        encoding="utf-8",
    )

    rc = pr_mod.main(
        [
            "emit",
            "--repo",
            REPO,
            "--pr",
            "7",
            "--pr-head-sha",
            HEAD,
            "--base-sha",
            BASE,
            "--integration-sha",
            INTEGRATION,
            "--run-id",
            "123",
            "--run-attempt",
            "2",
            "--tested-commit-sha",
            HEAD,
            "--tested-tree-sha",
            TREE,
            "--checks-json",
            str(checks_file),
            "--jobs-json",
            str(jobs_file),
            "--provenance-log",
            str(log_file),
            "--out",
            str(out_file),
        ]
    )
    assert rc == 0
    assert stat.S_IMODE(out_file.stat().st_mode) == 0o644

    # Verify succeeds with matching baseline & step evidence.
    assert (
        pr_mod.main(
            [
                "verify",
                "--receipt",
                str(out_file),
                "--repo",
                REPO,
                "--pr-head-sha",
                HEAD,
                "--base-sha",
                BASE,
                "--integration-sha",
                INTEGRATION,
                "--required-check",
                "lint",
                "--required-check",
                "unit",
                "--baseline-status",
                "success",
                "--require-step-evidence",
                "--require-tested-tree",
                "--json",
            ]
        )
        == 0
    )
    assert json.loads(capsys.readouterr().out)["valid"] is True

    # Failed baseline blocks feature, repair allows.
    assert (
        pr_mod.main(
            [
                "verify",
                "--receipt",
                str(out_file),
                "--repo",
                REPO,
                "--pr-head-sha",
                HEAD,
                "--base-sha",
                BASE,
                "--integration-sha",
                INTEGRATION,
                "--required-check",
                "lint",
                "--required-check",
                "unit",
                "--baseline-status",
                "failure",
            ]
        )
        == 1
    )
    assert (
        pr_mod.main(
            [
                "verify",
                "--receipt",
                str(out_file),
                "--repo",
                REPO,
                "--pr-head-sha",
                HEAD,
                "--base-sha",
                BASE,
                "--integration-sha",
                INTEGRATION,
                "--required-check",
                "lint",
                "--required-check",
                "unit",
                "--baseline-status",
                "failure",
                "--kind",
                "repair",
            ]
        )
        == 0
    )

    # Symlink output is refused without clobbering target.
    target = tmp_path / "target.json"
    target.write_text("untouched", encoding="utf-8")
    link = tmp_path / "link.json"
    link.symlink_to(target)
    assert (
        pr_mod.main(
            [
                "emit",
                "--repo",
                REPO,
                "--pr",
                "7",
                "--pr-head-sha",
                HEAD,
                "--base-sha",
                BASE,
                "--integration-sha",
                INTEGRATION,
                "--run-id",
                "123",
                "--run-attempt",
                "2",
                "--tested-commit-sha",
                HEAD,
                "--tested-tree-sha",
                TREE,
                "--checks-json",
                str(checks_file),
                "--jobs-json",
                str(jobs_file),
                "--out",
                str(link),
            ]
        )
        == 1
    )
    assert target.read_text(encoding="utf-8") == "untouched"
