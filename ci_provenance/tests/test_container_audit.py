"""Offline controls for the container and registry CLI."""

import json
import runpy
import stat
import subprocess
import sys
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "container_audit.py"
audit = runpy.run_path(str(SCRIPT))
PIN = "mirror.test:5000/team/qdrant@sha256:" + "a" * 64
MARKER = "PRIVATE_FIXTURE_MARKER"
SCOPE_INFO = 'bd_p3_ctrdig_scope_info{audit_scope="image_conformance_oom_restarts_only",checks_service_availability="false"} 1'


def save(path, value):
    path.write_text(value if isinstance(value, str) else json.dumps(value))
    return path


def cli(*args, code=0):
    proc = subprocess.run(  # noqa: S603 - invokes repository CLI with sys.executable
        [sys.executable, SCRIPT, "--json", *args], text=True, capture_output=True
    )
    assert MARKER not in proc.stdout + proc.stderr
    assert proc.returncode == code, (proc.stdout, proc.stderr)
    assert not proc.stderr
    result = json.loads(proc.stdout)
    assert result["status"] == ("PASS", "FAIL", "UNKNOWN")[code]
    assert result["audit_scope"] == "image_conformance_oom_restarts_only"
    assert result["checks_service_availability"] is False
    return result


@pytest.fixture
def runtime():
    return {
        "schema_version": 1,
        "containers": [
            {
                "Name": "/project-qdrant-1",
                "Config": {
                    "Image": PIN,
                    "Env": ["CONTROL=" + MARKER],
                    "Labels": {"com.docker.compose.service": "qdrant"},
                },
                "State": {"OOMKilled": False},
                "RestartCount": 3,
                "Image": "sha256:" + "f" * 64,
            }
        ],
        "images": [
            {"RepoTags": None, "Size": 2**30},
            {"RepoTags": ["kept:v1"], "Size": 9 * 2**30},
        ],
    }


@pytest.fixture
def compose(tmp_path):
    return save(
        tmp_path / "compose.yml", f'services:\n  qdrant:\n    image: "{PIN}" # pin\n'
    )


def test_complete_positive_control(tmp_path, compose, runtime):
    output = tmp_path / "metrics"
    result = cli(
        "--compose-files",
        compose,
        "--runtime-inspect",
        save(tmp_path / "run", runtime),
        "--require-sha256",
        "--max-dangling-gb",
        "1",
        "--prom-out",
        output,
        "--registry-probes",
        save(
            tmp_path / "probe",
            {
                "schema_version": 1,
                "probes": [{"url": "https://new.test", "status_code": 204}],
            },
        ),
        "--npmrc-snapshots",
        save(tmp_path / "npmrc", "registry=https://new.test"),
        "--retired-hosts",
        "old.test",
    )
    assert result["services"] == result["containers"] == result["dangling_gb"] == 1
    assert result["configs"] == result["probes"] == 1
    assert output.read_text().splitlines() == [
        '# audit_scope="image_conformance_oom_restarts_only" checks_service_availability=false',
        "# HELP bd_p3_ctrdig_scope_info Explicit audit scope metadata (image conformance, OOM, restarts only; does not check live service availability)",
        "# TYPE bd_p3_ctrdig_scope_info gauge",
        SCOPE_INFO,
        "# TYPE bd_p3_ctrdig_pass gauge",
        "bd_p3_ctrdig_pass 1",
        "# TYPE bd_p3_ctrdig_faults gauge",
        "bd_p3_ctrdig_faults 0",
    ]


@pytest.mark.parametrize("code", [0, 2], ids=["PASS", "UNKNOWN"])
def test_prom_permissions_and_scope(tmp_path, compose, code):
    output = tmp_path / "audit.prom"
    source = compose if code == 0 else tmp_path / "missing.yml"
    report = cli("--compose-files", source, "--prom-out", output, code=code)
    assert stat.S_IMODE(output.stat().st_mode) == 0o644
    lines = output.read_text().splitlines()
    assert SCOPE_INFO in lines
    metadata = lines[0]
    assert metadata.startswith("# ")
    for key in ("audit_scope", "checks_service_availability"):
        assert f"{key}={json.dumps(report[key])}" in metadata


@pytest.mark.parametrize(
    "image,code",
    [
        ("ollama", 1),
        ("ollama:latest", 1),
        ("ollama:v2", 0),
        ("ollama@sha256:abc", 2),
        ("ollama@sha256:" + "z" * 64, 2),
        ("ollama:latest@sha256:" + "0" * 64, 0),
    ],
)
def test_pins(tmp_path, image, code):
    path = save(tmp_path / "manifest", {"services": {"ollama": {"image": image}}})
    cli("--compose-files", path, code=code)
    if image == "ollama:v2":
        cli("--compose-files", path, "--require-sha256", code=1)


@pytest.mark.parametrize(
    "raw",
    [
        "",
        "services:",
        "services:\n  x:\n    build: .",
        "services:\n  x:\n    image: x:latest\n    image: x:v1",
        "services:\n  x:\n    environment:\n      image: x:v1",
        "services:\n  x:\n    image: ${IMAGE}",
        '{"services":{},"services":{}}',
    ],
)
def test_invalid_manifest(tmp_path, raw):
    cli("--compose-files", save(tmp_path / "c", raw), code=2)


def test_multi_file(tmp_path, compose):
    other = save(tmp_path / "other", "services:\n  tei:\n    image: tei:latest")
    assert cli("--compose-files", compose, other, code=1)["services"] == 2


def test_manifest_drift(tmp_path, compose, runtime):
    runtime["containers"][0]["Config"]["Image"] = PIN[:-1] + "b"
    assert (
        "container[0]_manifest_drift"
        in cli(
            "--compose-files",
            compose,
            "--runtime-inspect",
            save(tmp_path / "r", runtime),
            code=1,
        )["faults"]
    )


def test_resolved_drift(tmp_path, runtime):
    runtime["containers"][0]["RepoDigests"] = [PIN[:-1] + "b"]
    assert (
        "container[0]_resolved_drift"
        in cli("--runtime-inspect", save(tmp_path / "r", runtime), code=1)["faults"]
    )


def test_multiple_runtime_failures(tmp_path, runtime):
    item = runtime["containers"][0]
    item["State"]["OOMKilled"] = True
    item["RestartCount"] += 1
    item["Config"]["Image"] = "ollama:latest"
    metrics = tmp_path / "prom"
    result = cli(
        "--runtime-inspect",
        save(tmp_path / "r", runtime),
        "--max-dangling-gb",
        "0.99",
        "--prom-out",
        metrics,
        code=1,
    )
    assert set(result["faults"]) == {
        "container[0]_oom",
        "container[0]_restart_loop",
        "container[0]_unpinned",
        "dangling_over_limit",
    }
    assert "bd_p3_ctrdig_pass 0" in metrics.read_text()
    assert MARKER not in metrics.read_text()


def test_inspect_array_scope(tmp_path, runtime):
    path = save(tmp_path / "r", runtime["containers"])
    assert cli("--runtime-inspect", path)["disk_checked"] is False
    cli("--runtime-inspect", path, "--max-dangling-gb", "1", code=2)


@pytest.mark.parametrize(
    "key,value",
    [
        ("schema_version", True),
        ("schema_version", 1.0),
        ("containers", []),
        ("images", [{"RepoTags": [], "Size": True}]),
        ("images", None),
    ],
)
def test_invalid_runtime(tmp_path, runtime, key, value):
    runtime[key] = value
    cli("--runtime-inspect", save(tmp_path / "r", runtime), code=2)


@pytest.mark.parametrize(
    "restart,gb",
    [
        (True, 1),
        (0, False),
        (-1, 0),
        (1, -1),
        (1, float("nan")),
        (1, float("inf")),
        (1.2, 0),
    ],
)
def test_numeric_types(runtime, restart, gb):
    with pytest.raises(ValueError):
        audit["audit_runtime"](runtime, {}, False, restart, gb)


@pytest.mark.parametrize(
    "field,value",
    [
        ("State", {"OOMKilled": 0}),
        ("RestartCount", True),
        ("Config", {"Image": MARKER + " bad"}),
    ],
)
def test_invalid_container(tmp_path, runtime, field, value):
    runtime["containers"][0][field] = value
    cli("--runtime-inspect", save(tmp_path / "r", runtime), code=2)


@pytest.mark.parametrize(
    "probe,code",
    [
        ({"ok": True}, 0),
        ({"ok": False}, 1),
        ({"status_code": 503}, 1),
        ({"ok": 1}, 2),
        ({"status_code": True}, 2),
        ({}, 2),
    ],
)
def test_registry(tmp_path, probe, code):
    data = {"schema_version": 1, "probes": [{"url": "https://registry.test", **probe}]}
    cli("--registry-probes", save(tmp_path / "p", data), code=code)
    data["schema_version"] = True
    cli("--registry-probes", save(tmp_path / "p", data), code=2)


@pytest.mark.parametrize(
    "raw,code",
    [
        ("registry=https://OLD.test:5000/", 1),
        ("[global]\nindex-url=https://192.0.2.5/simple", 1),
        ({"registry-mirrors": ["https://sub.old.test/"]}, 1),
        ("registry=https://notold.test/", 0),
        ("mirror=192.0.2.55", 0),
        ("", 2),
    ],
)
def test_mirror_configs(tmp_path, raw, code):
    cli(
        "--npmrc-snapshots",
        save(tmp_path / "config", raw),
        "--retired-hosts",
        save(tmp_path / "hosts", "old.test\n192.0.2.5"),
        code=code,
    )


def test_missing_evidence(tmp_path):
    cli(code=2)
    cli("--runtime-inspect", tmp_path / "missing", code=2)
    cli("--registry-probes", save(tmp_path / "p", '{"bad":"' + MARKER), code=2)
    cli("--npmrc-snapshots", save(tmp_path / "npmrc", MARKER), code=2)


def test_output_protection(tmp_path, compose):
    before = compose.read_bytes()
    link = tmp_path / "link"
    link.symlink_to(compose)
    directory = tmp_path / "dir"
    directory.symlink_to(tmp_path, target_is_directory=True)
    for out in (link, compose, directory / "metrics"):
        assert (
            cli("--compose-files", compose, "--prom-out", out, code=2)["error"]
            == "prom_out"
        )
    assert compose.read_bytes() == before and link.is_symlink()
    assert not (tmp_path / "metrics").exists()


def test_tag_drift_without_strict_pinning(tmp_path, runtime):
    manifest = save(tmp_path / "compose", "services:\n  qdrant:\n    image: qdrant:v1")
    item = runtime["containers"][0]
    item["RepoDigests"] = ["qdrant@sha256:" + "c" * 64]
    for tag, code in (("v1", 0), ("v2", 1)):
        item["Config"]["Image"] = "qdrant:" + tag
        cli(
            "--compose-files",
            manifest,
            "--runtime-inspect",
            save(tmp_path / "r", runtime),
            code=code,
        )


def test_zero_limits_and_aggregate(tmp_path, runtime):
    del runtime["images"]
    runtime["dangling_gb"] = 0
    runtime["containers"][0]["RestartCount"] = 0
    cli(
        "--runtime-inspect",
        save(tmp_path / "r", runtime),
        "--max-restarts",
        "0",
        "--max-dangling-gb",
        "0",
    )


def test_retired_probe(tmp_path):
    data = {"schema_version": 1, "probes": [{"url": "https://old.test", "ok": True}]}
    cli(
        "--registry-probes",
        save(tmp_path / "p", data),
        "--retired-hosts",
        "old.test",
        code=1,
    )
