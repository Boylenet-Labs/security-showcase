"""Tests for ci_provenance/prom_namespace_guard.py (Prometheus textfile namespace guard).

Every zero is paired with a positive control: each "passes" case has a sibling
that must fail for the reason the guard exists, including a replay of a real-world
NTP metric-namespace collision incident.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest

PKG_ROOT = Path(__file__).resolve().parents[1]
SCRIPT = PKG_ROOT / "prom_namespace_guard.py"
CONTAINER_AUDIT = PKG_ROOT / "container_audit.py"


def run_guard(
    *args: str,
    env: dict[str, str] | None = None,
    timeout: int = 300,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # noqa: S603 - invokes repository CLI with sys.executable
        [sys.executable, str(SCRIPT), *args],
        capture_output=True,
        text=True,
        env=env,
        timeout=timeout,
        check=False,
    )


def run_json(*args: str, env: dict[str, str] | None = None, timeout: int = 300) -> tuple[int, dict]:
    proc = run_guard(*args, "--json", env=env, timeout=timeout)
    return proc.returncode, json.loads(proc.stdout)


def write(path: Path, content: str, executable: bool = False) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(textwrap.dedent(content), encoding="utf-8")
    if executable:
        path.chmod(0o755)
    return path


def error_codes(section: dict) -> list[str]:
    return [item["code"] for item in section["errors"]]


# --------------------------------------------------------------------------------------
# --repo against curated emitters and real-world incident replay.
# --------------------------------------------------------------------------------------


def test_container_audit_emitter_extracts_cleanly(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    write(repo / "harness" / "bin" / "container_audit.py", CONTAINER_AUDIT.read_text(encoding="utf-8"))
    code, data = run_json("--repo", str(repo))
    assert code == 0, json.dumps(data["repo"]["errors"], indent=2)
    assert data["repo"]["outcome"] == "FOUND NONE"
    emitters = {e["script"]: e for e in data["repo"]["emitters"]}
    assert "harness/bin/container_audit.py" in emitters
    assert set(emitters["harness/bin/container_audit.py"]["metrics"]) == {
        "bd_p3_ctrdig_faults",
        "bd_p3_ctrdig_pass",
        "bd_p3_ctrdig_scope_info",
    }


def test_ntp_incident_replay_fails_and_namespaced_passes(tmp_path: Path) -> None:
    """Replay the multi-file Prometheus collision where two emitters emit node_ntp_synchronized."""
    exporter_src = '''\
        from pathlib import Path

        OUT = Path("/var/lib/node_exporter/textfile_collector/custom.prom")
        OUT.write_text(
            "# HELP node_ntp_synchronized NTP sync state\\n"
            "# TYPE node_ntp_synchronized gauge\\n"
            "node_ntp_synchronized 1\\n"
        )
        '''
    audit_template = '''\
        import argparse
        from pathlib import Path


        def render(rows):
            lines = []
            for field in ("synchronized", "stratum"):
                metric = f"__PREFIX___{field}"
                lines.append(f"# TYPE {metric} gauge")
                lines.extend(f'{metric}{{host="{h}"}} {v}' for h, v in rows)
            return "\\n".join(lines) + "\\n"


        p = argparse.ArgumentParser()
        p.add_argument("--prom-out")
        args = p.parse_args()
        Path(args.prom_out).write_text(render([]))
        '''

    bad_repo = tmp_path / "bad_repo"
    write(bad_repo / "harness" / "bin" / "exporter.py", exporter_src)
    write(bad_repo / "scripts" / "ntp_audit.py", audit_template.replace("__PREFIX__", "node_ntp"))
    code, data = run_json("--repo", str(bad_repo))
    assert code == 1
    collisions = [e for e in data["repo"]["errors"] if e["code"] == "METRIC-COLLISION"]
    assert [e["metric"] for e in collisions] == ["node_ntp_synchronized"]
    assert collisions[0]["scripts"] == ["harness/bin/exporter.py", "scripts/ntp_audit.py"]
    assert "remediation" in collisions[0]

    good_repo = tmp_path / "good_repo"
    write(good_repo / "harness" / "bin" / "exporter.py", exporter_src)
    write(good_repo / "scripts" / "ntp_audit.py", audit_template.replace("__PREFIX__", "node_ntp_fleet"))
    ok_code, ok_data = run_json("--repo", str(good_repo))
    assert ok_code == 0, ok_data["repo"]["errors"]
    assert ok_data["repo"]["outcome"] == "FOUND NONE"


# --------------------------------------------------------------------------------------
# --repo synthetic controls.
# --------------------------------------------------------------------------------------

PROMBUILDER_EMITTER = '''\
    from pathlib import Path

    OUT = Path("/var/lib/node_exporter/textfile_collector/alpha.prom")


    class PromBuilder:
        def __init__(self):
            self.families = {}

        def add(self, name, mtype, help_text, value, labels=None):
            self.families.setdefault(name, {"type": mtype, "help": help_text})

        def render(self):
            return "".join(f"# HELP {n} {f['help']}\\n" for n, f in self.families.items())


    def main():
        pb = PromBuilder()
        pb.add("demo_sync_synchronized", "gauge", "sync flag", 1)
        pb.add("demo_sync_stratum", "gauge", "stratum", 2)
        OUT.write_text(pb.render())
    '''

FSTRING_LOOP_EMITTER = '''\
    import argparse
    from pathlib import Path


    def prometheus(samples):
        lines = []
        for field in ("offset_seconds", "synchronized", "stratum"):
            metric = f"demo_sync_{field}"
            lines.append(f"# TYPE {metric} gauge")
            for host, value in samples:
                lines.append(f'{metric}{{host="{host}"}} {value}')
        return "\\n".join(lines) + "\\n"


    def main():
        parser = argparse.ArgumentParser()
        parser.add_argument("--prom-out")
        args = parser.parse_args()
        Path(args.prom_out).write_text(prometheus([]))
    '''


def test_python_collision_positive_control(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    write(repo / "scripts" / "exporter.py", PROMBUILDER_EMITTER)
    write(repo / "scripts" / "audit.py", FSTRING_LOOP_EMITTER)
    code, data = run_json("--repo", str(repo))
    assert code == 1
    collisions = {e["metric"]: e for e in data["repo"]["errors"] if e["code"] == "METRIC-COLLISION"}
    assert set(collisions) == {"demo_sync_synchronized", "demo_sync_stratum"}
    assert collisions["demo_sync_stratum"]["scripts"] == ["scripts/audit.py", "scripts/exporter.py"]
    assert data["repo"]["outcome"] == "FOUND 2"


def test_python_namespaced_negative_control(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    write(repo / "scripts" / "exporter.py", PROMBUILDER_EMITTER)
    write(repo / "scripts" / "audit.py", FSTRING_LOOP_EMITTER.replace("demo_sync_{field}", "demo_sync_fleet_{field}"))
    code, data = run_json("--repo", str(repo))
    assert code == 0, data["repo"]["errors"]
    metrics = {e["script"]: set(e["metrics"]) for e in data["repo"]["emitters"]}
    assert metrics["scripts/audit.py"] == {
        "demo_sync_fleet_offset_seconds", "demo_sync_fleet_synchronized", "demo_sync_fleet_stratum",
    }
    assert metrics["scripts/exporter.py"] == {"demo_sync_synchronized", "demo_sync_stratum"}


def test_shell_collision_positive_control(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    write(repo / "bin" / "emit-a.sh", '''\
        #!/usr/bin/env bash
        OUT=/var/lib/node_exporter/textfile_collector/a.prom
        cat <<EOF > "$OUT.tmp"
        # HELP demo_shell_up Probe up.
        # TYPE demo_shell_up gauge
        demo_shell_up 1
        EOF
        mv "$OUT.tmp" "$OUT"
        ''', executable=True)
    write(repo / "bin" / "emit-b", '''\
        #!/bin/sh
        printf '# TYPE demo_shell_up gauge\\ndemo_shell_up{site="b"} 1\\n' > /var/lib/node_exporter/textfile_collector/b.prom
        ''', executable=True)
    code, data = run_json("--repo", str(repo))
    assert code == 1
    collision = next(e for e in data["repo"]["errors"] if e["code"] == "METRIC-COLLISION")
    assert collision["metric"] == "demo_shell_up"
    assert collision["scripts"] == ["bin/emit-a.sh", "bin/emit-b"]
    assert "a.prom" in collision["message"] and "b.prom" in collision["message"]


def test_repo_negative_control(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    write(repo / "harness" / "bin" / "exporter.py", PROMBUILDER_EMITTER)
    (repo / "bin").mkdir(parents=True)
    os.symlink("../harness/bin/exporter.py", repo / "bin" / "exporter.py")
    write(repo / "scripts" / "audit.py", FSTRING_LOOP_EMITTER.replace("demo_sync_{field}", "demo_other_{field}"))
    # Reader of a .prom file: not an emitter.
    write(repo / "scripts" / "reader.py", '''\
        from pathlib import Path

        SRC = Path("/dev/shm/fleet.prom")


        def main():
            for line in SRC.read_text().splitlines():
                if line.startswith("# HELP demo_sync_synchronized"):
                    print(line)
        ''')
    # HTTP-only /metrics server emitting the same family: not a textfile emitter.
    write(repo / "scripts" / "http_metrics.py", '''\
        from http.server import BaseHTTPRequestHandler


        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                body = "# TYPE demo_sync_synchronized gauge\\ndemo_sync_synchronized 1\\n"
                self.wfile.write(body.encode())
        ''')
    # Tests dir and the guard itself are skipped even if they would collide.
    write(repo / "bin" / "tests" / "fixture.py", PROMBUILDER_EMITTER)
    write(repo / "scripts" / "prom_namespace_guard.py", PROMBUILDER_EMITTER)
    code, data = run_json("--repo", str(repo))
    assert code == 0, data["repo"]["errors"]
    emitters = {e["script"]: e for e in data["repo"]["emitters"]}
    assert set(emitters) == {"harness/bin/exporter.py", "scripts/audit.py"}
    assert emitters["harness/bin/exporter.py"]["aliases"] == ["bin/exporter.py"]


def test_target_clobber_and_invalid_name(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    write(repo / "scripts" / "one.py", '''\
        from pathlib import Path

        Path("/tmp/shared.prom").write_text("# TYPE demo_one gauge\\ndemo_one 1\\n")
        ''')
    write(repo / "scripts" / "two.py", '''\
        from pathlib import Path

        Path("/tmp/shared.prom").write_text("# TYPE demo-two gauge\\n")
        ''')
    code, data = run_json("--repo", str(repo))
    assert code == 1
    codes = error_codes(data["repo"])
    assert "TARGET-CLOBBER" in codes
    assert "INVALID-METRIC-DECLARATION" in codes


def test_emitter_without_metrics_fails_closed(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    source = '''\
        import argparse
        from pathlib import Path


        def main(rows):
            parser = argparse.ArgumentParser()
            parser.add_argument("--prom-out")
            args = parser.parse_args()
            Path(args.prom_out).write_text("".join(rows))
        '''
    write(repo / "scripts" / "opaque.py", source)
    code, data = run_json("--repo", str(repo))
    assert code == 1
    assert "NO-METRICS-EXTRACTED" in error_codes(data["repo"])
    # Explicit pragma downgrades to a warning.
    write(repo / "scripts" / "opaque.py", "# prom-namespace-guard: dynamic-metrics\n" + textwrap.dedent(source))
    code, data = run_json("--repo", str(repo))
    assert code == 0, data["repo"]["errors"]
    assert any("dynamic-metrics" in w for w in data["repo"]["warnings"])


def test_unparseable_candidate_fails_closed(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    write(repo / "scripts" / "broken.py", 'OUT = "/tmp/x.prom"\ndef broken(:\n')
    code, data = run_json("--repo", str(repo))
    assert code == 1
    assert data["repo"]["outcome"] == "COULD NOT LOOK"
    assert "SCRIPT-PARSE-ERROR" in error_codes(data["repo"])


def test_repo_valid_short_uppercase_and_variable_mode(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    write(repo / "scripts" / "a.py", '''\
        mode = "w"
        open("/tmp/dir/a.prom", mode).write("up 1\\nUP_status 1\\n")
        ''')
    write(repo / "scripts" / "b.py", '''\
        from pathlib import Path

        Path("/tmp/dir/b.prom").write_text("up 2\\nUP_status 2\\n")
        ''')
    code, data = run_json("--repo", str(repo))
    assert code == 1
    collisions = {e["metric"] for e in data["repo"]["errors"] if e["code"] == "METRIC-COLLISION"}
    assert {"up", "UP_status"} <= collisions


def test_repo_unresolved_dynamic_metric_alongside_static_fails(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    source = '''\
        import os
        from pathlib import Path


        def main():
            dyn = os.environ["METRIC"]
            Path("/tmp/a.prom").write_text("demo_static 1\\n" + f"{dyn} 2\\n")
        '''
    write(repo / "scripts" / "mixed.py", source)
    code, data = run_json("--repo", str(repo))
    assert code == 1
    assert "UNRESOLVED-DYNAMIC-METRIC" in error_codes(data["repo"])
    assert data["repo"]["outcome"] == "COULD NOT LOOK"
    write(repo / "scripts" / "mixed.py", "# prom-namespace-guard: dynamic-metrics\n" + textwrap.dedent(source))
    code, data = run_json("--repo", str(repo))
    assert code == 0, data["repo"]["errors"]
    assert any("dynamic-metrics" in w for w in data["repo"]["warnings"])


def test_repo_derived_ownership_and_single_script_same_dir_collision(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    # Incomplete histogram in A owns _count/_sum even when only _bucket is emitted.
    write(repo / "scripts" / "a.py", '''\
        from pathlib import Path

        Path("/tmp/d/a.prom").write_text('# TYPE demo_h histogram\\ndemo_h_bucket{le="+Inf"} 1\\n')
        ''')
    write(repo / "scripts" / "b.py", '''\
        from pathlib import Path

        Path("/tmp/d/b.prom").write_text("demo_h_count 1\\n")
        ''')
    code, data = run_json("--repo", str(repo))
    assert code == 1
    collisions = {e["metric"] for e in data["repo"]["errors"] if e["code"] == "METRIC-COLLISION"}
    assert "demo_h_count" in collisions

    # Counter base vs _total across emitters.
    repo2 = tmp_path / "repo2"
    write(repo2 / "scripts" / "c1.py", '''\
        from pathlib import Path

        Path("/tmp/d/c1.prom").write_text("# TYPE demo_req counter\\ndemo_req 1\\n")
        ''')
    write(repo2 / "scripts" / "c2.py", '''\
        from pathlib import Path

        Path("/tmp/d/c2.prom").write_text("# TYPE demo_req_total counter\\ndemo_req_total 2\\n")
        ''')
    code2, data2 = run_json("--repo", str(repo2))
    assert code2 == 1
    assert "METRIC-COLLISION" in error_codes(data2["repo"])

    # Single script writing same family to two files in the same collector directory must fail.
    repo3 = tmp_path / "repo3"
    write(repo3 / "scripts" / "multi.py", '''\
        from pathlib import Path

        Path("/var/lib/node_exporter/textfile_collector/one.prom").write_text("demo_dup 1\\n")
        Path("/var/lib/node_exporter/textfile_collector/two.prom").write_text("demo_dup 2\\n")
        ''')
    code3, data3 = run_json("--repo", str(repo3))
    assert code3 == 1
    assert "METRIC-COLLISION" in error_codes(data3["repo"])

    # Positive control vs negative control: same script writing disjoint metrics in same dir passes.
    repo4 = tmp_path / "repo4"
    write(repo4 / "scripts" / "multi_ok.py", '''\
        from pathlib import Path

        Path("/var/lib/node_exporter/textfile_collector/one.prom").write_text("demo_alpha 1\\n")
        Path("/var/lib/node_exporter/textfile_collector/two.prom").write_text("demo_beta 2\\n")
        ''')
    code4, data4 = run_json("--repo", str(repo4))
    assert code4 == 0, data4["repo"]["errors"]


@pytest.mark.parametrize(
    ("name", "source"),
    [
        ("bad_type.py", 'from pathlib import Path\nPath("/tmp/t1.prom").write_text("# TYPE demo_ok gauge extra\\ndemo_ok 1\\n")\n'),
        ("bad_label_syntax.py", 'from pathlib import Path\nPath("/tmp/t2a.prom").write_text(\'demo_bad{tag="x} 1\\ndemo_ok 1\\n\')\n'),
        ("bad_value.py", 'from pathlib import Path\nPath("/tmp/t2b.prom").write_text("demo_bad nope\\ndemo_ok 1\\n")\n'),
        ("dup_type.py", 'from pathlib import Path\nPath("/tmp/t3.prom").write_text("# TYPE demo_d gauge\\n# TYPE demo_d counter\\ndemo_d 1\\n")\n'),
        ("crlf.py", 'from pathlib import Path\nPath("/tmp/t4.prom").write_text("demo_crlf 1\\r\\n")\n'),
        ("no_lf.py", 'from pathlib import Path\nPath("/tmp/t5.prom").write_text("demo_nolf 1")\n'),
        ("orphan_help.py", 'from pathlib import Path\nPath("/tmp/t6.prom").write_text("# HELP ghost doc\\ndemo_ok 1\\n")\n'),
    ],
)
def test_repo_invalid_payloads_individually(tmp_path: Path, name: str, source: str) -> None:
    repo = tmp_path / "repo"
    write(repo / "scripts" / name, source)
    code, data = run_json("--repo", str(repo))
    assert code == 1
    assert error_codes(data["repo"]) == ["INVALID-METRIC-DECLARATION"]
    assert data["repo"]["outcome"] == "COULD NOT LOOK"


def test_repo_external_and_unreadable_scan_roots(tmp_path: Path) -> None:
    # External symlink scan root with no other scan roots fails closed as EXTERNAL-SCAN-ROOT.
    outside = tmp_path / "outside"
    write(outside / "emit.py", PROMBUILDER_EMITTER)
    repo_ext = tmp_path / "repo_ext"
    repo_ext.mkdir()
    os.symlink(str(outside), repo_ext / "scripts")
    code_ext, data_ext = run_json("--repo", str(repo_ext))
    assert code_ext == 1
    assert error_codes(data_ext["repo"]) == ["EXTERNAL-SCAN-ROOT"]
    assert data_ext["repo"]["outcome"] == "COULD NOT LOOK"

    # External scan root alongside an empty internal scan root still fails (not FOUND NONE).
    repo_mixed = tmp_path / "repo_mixed"
    (repo_mixed / "scripts").mkdir(parents=True)
    os.symlink(str(outside), repo_mixed / "bin")
    code_mix, data_mix = run_json("--repo", str(repo_mixed))
    assert code_mix == 1
    assert error_codes(data_mix["repo"]) == ["EXTERNAL-SCAN-ROOT"]
    assert data_mix["repo"]["outcome"] == "COULD NOT LOOK"

    # Broken symlink scan root alongside an empty internal scan root fails SCAN-ROOT-UNREADABLE.
    repo_broken = tmp_path / "repo_broken"
    (repo_broken / "scripts").mkdir(parents=True)
    os.symlink(str(tmp_path / "nonexistent_root"), repo_broken / "bin")
    code_brk, data_brk = run_json("--repo", str(repo_broken))
    assert code_brk == 1
    assert error_codes(data_brk["repo"]) == ["SCAN-ROOT-UNREADABLE"]
    assert data_brk["repo"]["outcome"] == "COULD NOT LOOK"


def test_repo_r3_payload_scoping_and_sink_isolation(tmp_path: Path) -> None:
    # Wildcard metric suffix alongside a known metric fails closed (not silently dropped).
    r_wild = tmp_path / "wild"
    write(r_wild / "scripts" / "wild.py", '''\
        from pathlib import Path

        name = get_prefix()
        Path("/tmp/w.prom").write_text(f"demo_known 1\\n{name}_total 2\\n")
        ''')
    c_wild, d_wild = run_json("--repo", str(r_wild))
    assert c_wild == 1
    assert "UNRESOLVED-DYNAMIC-METRIC" in error_codes(d_wild["repo"])

    # Opaque helper writing into a .prom sink alongside a known metric fails UNRESOLVED-DYNAMIC-METRIC.
    r_opaque = tmp_path / "opaque"
    write(r_opaque / "scripts" / "opaque.py", '''\
        with open("/tmp/o.prom", "w") as f:
            f.write("demo_known 1\\n")
            f.write(render_runtime())
        ''')
    c_op, d_op = run_json("--repo", str(r_opaque))
    assert c_op == 1
    assert "UNRESOLVED-DYNAMIC-METRIC" in error_codes(d_op["repo"])

    # Local helper tracing catches invalid payload passed to a .prom sink.
    r_wrap_bad = tmp_path / "wrap_bad"
    write(r_wrap_bad / "scripts" / "wrap.py", '''\
        from pathlib import Path

        def publish(path: str, data: str) -> None:
            Path(path).write_text(data)

        publish("/tmp/a.prom", "demo_bad nope\\n")
        ''')
    c_wb, d_wb = run_json("--repo", str(r_wrap_bad))
    assert c_wb == 1
    assert "INVALID-METRIC-DECLARATION" in error_codes(d_wb["repo"])

    # Non-.prom sibling write does not pollute .prom payload validation.
    r_nonprom = tmp_path / "nonprom"
    write(r_nonprom / "scripts" / "ok.py", '''\
        from pathlib import Path

        Path("/tmp/a.prom").write_text("known 1\\n")
        Path("/tmp/status.txt").write_text("hello world\\n")
        ''')
    c_np, d_np = run_json("--repo", str(r_nonprom))
    assert c_np == 0, d_np["repo"]["errors"]
    assert d_np["repo"]["emitters"][0]["metrics"] == ["known"]

    # Normalized intra-emitter paths (/d/a.prom vs /d/./b.prom) collide in the same dir.
    r_norm = tmp_path / "norm"
    write(r_norm / "scripts" / "norm.py", '''\
        from pathlib import Path

        Path("/d/a.prom").write_text("demo_norm 1\\n")
        Path("/d/./b.prom").write_text("demo_norm 2\\n")
        ''')
    c_norm, d_norm = run_json("--repo", str(r_norm))
    assert c_norm == 1
    assert error_codes(d_norm["repo"]) == ["METRIC-COLLISION"]
    assert d_norm["repo"]["outcome"] == "FOUND 1"

    # Two separate with-open blocks in the same function with disjoint targets/metrics pass cleanly.
    r_blocks = tmp_path / "blocks"
    write(r_blocks / "scripts" / "blocks.py", '''\
        def run() -> None:
            with open("/d/one.prom", "w") as f:
                f.write("demo_one 1\\n")
            with open("/d/two.prom", "w") as f:
                f.write("demo_two 2\\n")
        ''')
    c_blk, d_blk = run_json("--repo", str(r_blocks))
    assert c_blk == 0, d_blk["repo"]["errors"]


def test_repo_os_open_kw_and_dynamic_flags(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    write(repo / "scripts" / "kw_open.py", '''\
        import os

        fd = os.open(path="/d/kw.prom", flags=os.O_WRONLY | os.O_CREAT, mode=0o644)
        os.write(fd, b"m_kw 1\\n")
        os.close(fd)
        ''')
    write(repo / "scripts" / "dyn_open.py", '''\
        import os

        fd = os.open("/d/dyn.prom", get_flags())
        os.write(fd, b"m_dyn 1\\n")
        os.close(fd)
        ''')
    code, data = run_json("--repo", str(repo))
    assert code == 0, data["repo"]["errors"]
    by_script = {e["script"]: e["metrics"] for e in data["repo"]["emitters"]}
    assert by_script == {"scripts/dyn_open.py": ["m_dyn"], "scripts/kw_open.py": ["m_kw"]}

    # Positive control: colliding metric across os.open variants fails METRIC-COLLISION.
    write(repo / "scripts" / "collide.py", '''\
        import os

        fd = os.open("/d/other.prom", get_flags())
        os.write(fd, b"m_dyn 2\\n")
        os.close(fd)
        ''')
    c_col, d_col = run_json("--repo", str(repo))
    assert c_col == 1
    assert "METRIC-COLLISION" in error_codes(d_col["repo"])


def test_repo_shell_redirection_and_heredoc_boundaries(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    write(repo / "scripts" / "clean.sh", '''\
        #!/usr/bin/env bash
        set -euo pipefail
        printf 'sh_up 1\\n' > "/tmp/a.prom"
        printf '%s\\n' "sh_pct 1" > "/tmp/b.prom"
        cat <<'EOF' > "/tmp/c.prom.tmp"
        # HELP sh_hd clean heredoc
        # TYPE sh_hd gauge
        sh_hd 1
        EOF
        mv "/tmp/c.prom.tmp" "/tmp/c.prom"
        ''', executable=True)
    code, data = run_json("--repo", str(repo))
    assert code == 0, data["repo"]["errors"]
    assert data["repo"]["emitters"][0]["metrics"] == ["sh_hd", "sh_pct", "sh_up"]

    # Positive control 1: unquoted heredoc with duplicate HELP/TYPE fails.
    r_bad_hd = tmp_path / "bad_hd"
    write(r_bad_hd / "scripts" / "bad_hd.sh", '''\
        #!/usr/bin/env bash
        cat <<EOF > "/tmp/bad.prom"
        # TYPE sh_dup gauge
        # TYPE sh_dup gauge
        sh_dup 1
        EOF
        ''', executable=True)
    c_bhd, d_bhd = run_json("--repo", str(r_bad_hd))
    assert c_bhd == 1
    assert "INVALID-METRIC-DECLARATION" in error_codes(d_bhd["repo"])

    # Positive control 2: normalized shell intra-script multi-target collision fails.
    r_norm_sh = tmp_path / "norm_sh"
    write(r_norm_sh / "scripts" / "norm.sh", '''\
        #!/usr/bin/env bash
        printf 'sh_col 1\\n' > "/d/a.prom"
        printf 'sh_col 2\\n' > "/d/./b.prom"
        ''', executable=True)
    c_nsh, d_nsh = run_json("--repo", str(r_norm_sh))
    assert c_nsh == 1
    assert error_codes(d_nsh["repo"]) == ["METRIC-COLLISION"]

    # Negative control: same-line disjoint redirects & sequentially reused staging path pass.
    r_sh_iso = tmp_path / "sh_iso"
    write(r_sh_iso / "scripts" / "iso.sh", '''\
        #!/usr/bin/env bash
        printf 'sh_same_a 1\\n' > "/d/a.prom"; printf 'sh_same_b 1\\n' > "/d/b.prom"
        printf 'sh_stage_1 1\\n' > "/tmp/stage.tmp"
        mv "/tmp/stage.tmp" "/d/s1.prom"
        printf 'sh_stage_2 1\\n' > "/tmp/stage.tmp"
        mv "/tmp/stage.tmp" "/d/s2.prom"
        ''', executable=True)
    c_sh_iso, d_sh_iso = run_json("--repo", str(r_sh_iso))
    assert c_sh_iso == 0, d_sh_iso["repo"]["errors"]
    assert d_sh_iso["repo"]["emitters"][0]["metrics"] == ["sh_same_a", "sh_same_b", "sh_stage_1", "sh_stage_2"]

    # Positive control 3: single printf with duplicate TYPE arguments fails.
    r_sh_printf_dup = tmp_path / "sh_printf_dup"
    write(r_sh_printf_dup / "scripts" / "dup_printf.sh", '''\
        #!/usr/bin/env bash
        printf '%s\\n' '# TYPE sh_pdup gauge' '# TYPE sh_pdup gauge' 'sh_pdup 1' > "/tmp/dup.prom"
        ''', executable=True)
    c_pd, d_pd = run_json("--repo", str(r_sh_printf_dup))
    assert c_pd == 1
    assert "INVALID-METRIC-DECLARATION" in error_codes(d_pd["repo"])


def test_repo_r4_atomic_staging_and_ntp_incident_replay(tmp_path: Path) -> None:
    # NTP-incident replay through write_textfile_atomic + os.replace MUST fail closed.
    r_ntp = tmp_path / "ntp_atomic"
    write(r_ntp / "scripts" / "exporter.py", '''\
        from pathlib import Path
        Path("/var/lib/node_exporter/textfile_collector/custom.prom").write_text(
            "# TYPE demo_ntp_synchronized gauge\\ndemo_ntp_synchronized 1\\n"
        )
        ''')
    write(r_ntp / "scripts" / "atomic_ntp.py", '''\
        import argparse, os
        from pathlib import Path
        import mod

        def render():
            lines = []
            for field in mod.fields():
                lines.append(f"demo_ntp_{field} 1")
            return "\\n".join(lines) + "\\n"

        def write_textfile_atomic(target: Path, content: str) -> None:
            tmp = target.parent / f".{target.name}.{os.getpid()}.tmp"
            tmp.write_text(content, encoding="utf-8")
            os.replace(tmp, target)

        p = argparse.ArgumentParser()
        p.add_argument("--prom-out")
        args = p.parse_args()
        write_textfile_atomic(Path(args.prom_out), render())
        ''')
    c_ntp, d_ntp = run_json("--repo", str(r_ntp))
    assert c_ntp == 1
    assert "NO-METRICS-EXTRACTED" in error_codes(d_ntp["repo"])

    # NamedTemporaryFile with forbidden client timestamp + os.replace fails closed.
    r_ts = tmp_path / "atomic_ts"
    write(r_ts / "scripts" / "ts.py", '''\
        import os, tempfile
        from pathlib import Path

        target = Path("/tmp/final.prom")
        with tempfile.NamedTemporaryFile(mode="w", dir=target.parent, delete=False) as tf:
            tmp = Path(tf.name)
            tf.write("demo_x 1 1700000000000\\n")
        os.replace(tmp, target)
        ''')
    c_ts, d_ts = run_json("--repo", str(r_ts))
    assert c_ts == 1
    assert "INVALID-METRIC-DECLARATION" in error_codes(d_ts["repo"])

    # Path.replace from staged tmp carrying invalid metric fails closed.
    r_bad = tmp_path / "atomic_bad"
    write(r_bad / "scripts" / "bad.py", '''\
        from pathlib import Path

        tmp = Path("/tmp/final.prom.tmp")
        tmp.write_text("demo_ok 1\\ndemo_bad nope\\n")
        tmp.replace(Path("/tmp/final.prom"))
        ''')
    c_bad, d_bad = run_json("--repo", str(r_bad))
    assert c_bad == 1
    assert "INVALID-METRIC-DECLARATION" in error_codes(d_bad["repo"])

    # mkstemp + os.fdopen + os.replace with opaque payload fails closed.
    r_mk = tmp_path / "atomic_mkstemp"
    write(r_mk / "scripts" / "mk.py", '''\
        import os, tempfile

        fd, tmp = tempfile.mkstemp(dir="/tmp")
        with os.fdopen(fd, "w") as f:
            f.write("demo_mk_known 1\\n")
            f.write(render_runtime())
        os.replace(tmp, "/tmp/mk.prom")
        ''')
    c_mk, d_mk = run_json("--repo", str(r_mk))
    assert c_mk == 1
    assert "UNRESOLVED-DYNAMIC-METRIC" in error_codes(d_mk["repo"])

    # Valid atomic write passes with exact metric & target attribution.
    r_ok = tmp_path / "atomic_ok"
    write(r_ok / "scripts" / "ok.py", '''\
        import os
        from pathlib import Path

        def write_textfile_atomic(target: Path, content: str) -> None:
            tmp = target.parent / f".{target.name}.tmp"
            tmp.write_text(content, encoding="utf-8")
            os.replace(tmp, target)

        write_textfile_atomic(Path("/d/ok.prom"), "# TYPE demo_atom gauge\\ndemo_atom 1\\n")
        ''')
    c_ok, d_ok = run_json("--repo", str(r_ok))
    assert c_ok == 0, d_ok["repo"]["errors"]
    assert d_ok["repo"]["emitters"][0]["metrics"] == ["demo_atom"]
    assert d_ok["repo"]["emitters"][0]["targets"] == ["/d/ok.prom"]


def test_repo_r4_chunked_writes_and_print_file(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    write(repo / "scripts" / "split_write.py", '''\
        v = get_val()
        with open("/d/split.prom", "w") as f:
            f.write("# HELP demo_up up\\n")
            f.write("# TYPE demo_up gauge\\n")
            f.write(f"demo_up {v}\\n")
        ''')
    write(repo / "scripts" / "print_write.py", '''\
        with open("/d/print.prom", "w") as f:
            print("# TYPE demo_p gauge", file=f)
            print("demo_p 1", file=f)
        ''')
    write(repo / "scripts" / "fd_chunks.py", '''\
        import os

        fd = os.open("/d/fd.prom", os.O_WRONLY | os.O_CREAT)
        os.write(fd, b"# TYPE demo_fd gauge\\n")
        os.write(fd, b"demo_fd 1\\n")
        os.close(fd)
        ''')
    write(repo / "scripts" / "open_kw.py", '''\
        with open(file="/d/kw.prom", mode="w") as f:
            f.write("demo_kwo 1\\n")
        ''')
    rc, data = run_json("--repo", str(repo))
    assert rc == 0, data["repo"]["errors"]
    by_script = {e["script"]: e["metrics"] for e in data["repo"]["emitters"]}
    assert by_script == {
        "scripts/fd_chunks.py": ["demo_fd"],
        "scripts/open_kw.py": ["demo_kwo"],
        "scripts/print_write.py": ["demo_p"],
        "scripts/split_write.py": ["demo_up"],
    }

    # Positive controls: orphan metadata and missing trailing LF across chunks still fail.
    r_orphan = tmp_path / "orphan_chunks"
    write(r_orphan / "scripts" / "orphan.py", '''\
        with open("/d/o.prom", "w") as f:
            f.write("# TYPE ghost gauge\\n")
            f.write("demo_a 1\\n")
        ''')
    c_o, d_o = run_json("--repo", str(r_orphan))
    assert c_o == 1
    assert "INVALID-METRIC-DECLARATION" in error_codes(d_o["repo"])

    r_nolf = tmp_path / "nolf_chunks"
    write(r_nolf / "scripts" / "nolf.py", '''\
        with open("/d/nolf.prom", "w") as f:
            f.write("# TYPE demo_a gauge\\n")
            f.write("demo_a 1")
        ''')
    c_nlf, d_nlf = run_json("--repo", str(r_nolf))
    assert c_nlf == 1
    assert "INVALID-METRIC-DECLARATION" in error_codes(d_nlf["repo"])


@pytest.mark.parametrize(
    ("name", "source", "expected_code"),
    [
        (
            "fstr_call.py",
            'with open("/tmp/f1.prom", "w") as f:\n    f.write("demo_known 1\\n")\n    f.write(f"{render_runtime()}")\n',
            "UNRESOLVED-DYNAMIC-METRIC",
        ),
        (
            "fstr_line.py",
            'with open("/tmp/f2.prom", "w") as f:\n    f.write("demo_known 1\\n")\n    for line in mod.lines():\n        f.write(f"{line}\\n")\n',
            "UNRESOLVED-DYNAMIC-METRIC",
        ),
        (
            "format_call.py",
            'with open("/tmp/f3.prom", "w") as f:\n    f.write("demo_known 1\\n")\n    f.write("{}\\n".format(mod.blob()))\n',
            "UNRESOLVED-DYNAMIC-METRIC",
        ),
        (
            "fstr_prefix.py",
            'with open("/tmp/f4.prom", "w") as f:\n    f.write("demo_known 1\\n")\n    f.write(f"demo_{unknown()} 1\\n")\n',
            "UNRESOLVED-DYNAMIC-METRIC",
        ),
        (
            "non_builder_render.py",
            'class PromBuilder:\n    def add(self, n, t, h, v): pass\n    def render(self): return ""\n\nwith open("/tmp/f5.prom", "w") as f:\n    f.write("demo_known 1\\n")\n    f.write(mod.render())\n',
            "UNRESOLVED-DYNAMIC-METRIC",
        ),
        (
            "write_bytes_kw.py",
            'from pathlib import Path\nPath("/tmp/f6.prom").write_bytes(data="demo_bad nope\\n".encode())\n',
            "INVALID-METRIC-DECLARATION",
        ),
        (
            "utf16_encode.py",
            'from pathlib import Path\nPath("/tmp/f7.prom").write_bytes("demo_a 1\\n".encode("utf-16"))\n',
            "INVALID-METRIC-DECLARATION",
        ),
        (
            "non_utf8_bytes_join.py",
            'from pathlib import Path\nlines = [b"demo_a 1\\n", b"\\xff"]\nPath("/tmp/f8.prom").write_bytes(b"".join(lines))\n',
            "INVALID-METRIC-DECLARATION",
        ),
    ],
)
def test_repo_r4_whole_line_interpolation_and_bytes_encodings(
    tmp_path: Path, name: str, source: str, expected_code: str,
) -> None:
    repo = tmp_path / "repo"
    write(repo / "scripts" / name, source)
    code, data = run_json("--repo", str(repo))
    assert code == 1
    assert expected_code in error_codes(data["repo"]), data["repo"]["errors"]


def test_repo_r4_helper_isolation_and_readonly_os_open_modifiers(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    write(repo / "scripts" / "shared_publish.py", '''\
        from pathlib import Path

        def publish(path: str, data: str) -> None:
            Path(path).write_text(data)

        publish("/d/a.prom", "demo_iso_a 1\\n")
        publish("/d/b.prom", "demo_iso_b 1\\n")
        publish("/tmp/status.txt", "hello non-prom world\\n")
        ''')
    write(repo / "scripts" / "ro_modifiers.py", '''\
        import os

        fd = os.open("/tmp/readonly.prom", os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
        os.close(fd)
        ''')
    code, data = run_json("--repo", str(repo))
    assert code == 0, data["repo"]["errors"]
    assert [e["script"] for e in data["repo"]["emitters"]] == ["scripts/shared_publish.py"]
    assert data["repo"]["emitters"][0]["metrics"] == ["demo_iso_a", "demo_iso_b"]
    assert data["repo"]["emitters"][0]["targets"] == ["/d/a.prom", "/d/b.prom"]

    # Positive control: shared helper emitting same metric to two files in same dir fails.
    r_col = tmp_path / "shared_col"
    write(r_col / "scripts" / "col.py", '''\
        from pathlib import Path

        def publish(path: str, data: str) -> None:
            Path(path).write_text(data)

        publish("/d/a.prom", "demo_dup 1\\n")
        publish("/d/b.prom", "demo_dup 2\\n")
        ''')
    c_col, d_col = run_json("--repo", str(r_col))
    assert c_col == 1
    assert error_codes(d_col["repo"]) == ["METRIC-COLLISION"]


def test_repo_r5_copy_and_link_keep_the_source_sink(tmp_path: Path) -> None:
    # Copy/link is not a rename -- the source .prom write must stay a sink.
    other = 'from pathlib import Path\nPath("/d/b.prom").write_text("dup_m 2\\n")\n'
    copies = {
        "copy_archive": 'shutil.copy("/d/a.prom", mod.archive_dir)\n',
        "copy2_named": 'shutil.copy2(Path("/d/a.prom"), Path(mod.archive_dir) / "a.prom.bak")\n',
        "copyfile_prev": 'shutil.copyfile("/d/a.prom", "/d/a.prom" + ".prev")\n',
        "link_runtime": 'os.link("/d/a.prom", mod.dst())\n',
    }
    for label, tail in copies.items():
        r = tmp_path / label
        write(r / "scripts" / "b.py", other)
        write(r / "scripts" / "a.py", (
            'import os, shutil\nfrom pathlib import Path\nimport mod\n'
            'Path("/d/a.prom").write_text("dup_m 1\\n")\n' + tail
        ))
        code, data = run_json("--repo", str(r))
        assert code == 1, label
        assert data["repo"]["outcome"] == "FOUND 1", (label, data["repo"]["errors"])
        assert "METRIC-COLLISION" in error_codes(data["repo"]), label

    # Invalid payload is still validated when the file is only backed up.
    r_bak = tmp_path / "copy_bak_invalid"
    write(r_bak / "scripts" / "a.py", '''\
        import shutil
        from pathlib import Path
        Path("/d/a.prom").write_text("demo_x notnum\\n")
        shutil.copy("/d/a.prom", "/d/a.bak")
        ''')
    c_bak, d_bak = run_json("--repo", str(r_bak))
    assert c_bak == 1
    assert "INVALID-METRIC-DECLARATION" in error_codes(d_bak["repo"])

    # Same-dir hardlink alias: both .prom files carry the metric (repo twin of the live alias control).
    r_alias = tmp_path / "link_alias"
    write(r_alias / "scripts" / "a.py", '''\
        import os
        from pathlib import Path
        Path("/d/a.prom").write_text("demo_x 1\\n")
        os.link("/d/a.prom", "/d/b.prom")
        ''')
    c_alias, d_alias = run_json("--repo", str(r_alias))
    assert c_alias == 1
    assert d_alias["repo"]["outcome"] == "FOUND 1"

    # Rename of a .prom to an unresolvable destination fails closed (source write kept).
    r_ren = tmp_path / "rename_unresolved"
    write(r_ren / "scripts" / "b.py", other)
    write(r_ren / "scripts" / "a.py", '''\
        import os
        from pathlib import Path
        import mod
        Path("/d/a.prom").write_text("dup_m 1\\n")
        os.replace("/d/a.prom", mod.dst())
        ''')
    c_ren, d_ren = run_json("--repo", str(r_ren))
    assert c_ren == 1
    assert d_ren["repo"]["outcome"] == "FOUND 1"

    # Negative controls: copying or renaming a valid staged tmp onto a .prom passes.
    r_ok = tmp_path / "copy_ok"
    write(r_ok / "scripts" / "a.py", '''\
        import os, shutil
        from pathlib import Path
        t = Path("/d/x.tmp")
        t.write_text("# TYPE demo_c gauge\\ndemo_c 1\\n")
        shutil.copy(t, "/d/x.prom")
        u = Path("/d/y.tmp")
        u.write_text("demo_r 1\\n")
        os.replace(u, "/d/y.prom")
        ''')
    c_ok, d_ok = run_json("--repo", str(r_ok))
    assert c_ok == 0, d_ok["repo"]["errors"]
    assert d_ok["repo"]["emitters"][0]["metrics"] == ["demo_c", "demo_r"]
    assert d_ok["repo"]["emitters"][0]["targets"] == ["/d/x.prom", "/d/y.prom"]


def test_repo_r5_append_reopen_accumulates_staged_writes(tmp_path: Path) -> None:
    # Every write still in the staging file reaches the move destination.
    r_col = tmp_path / "append_collision"
    write(r_col / "scripts" / "a.py", '''\
        import os
        from pathlib import Path
        with open("/d/a.tmp", "w") as f:
            f.write("demo_overlap 1\\n")
        with open("/d/a.tmp", "a") as f:
            f.write("demo_append 1\\n")
        os.replace("/d/a.tmp", "/d/a.prom")
        Path("/d/b.prom").write_text("demo_overlap 2\\n")
        ''')
    c_col, d_col = run_json("--repo", str(r_col))
    assert c_col == 1
    assert d_col["repo"]["outcome"] == "FOUND 1"

    r_bad = tmp_path / "append_invalid_first"
    write(r_bad / "scripts" / "a.py", '''\
        import os
        with open("/d/a.tmp", "w") as f:
            f.write("demo_ok 1\\ndemo_bad notnum\\n")
        with open("/d/a.tmp", "a") as f:
            f.write("demo_append 1\\n")
        os.replace("/d/a.tmp", "/d/a.prom")
        ''')
    c_bad, d_bad = run_json("--repo", str(r_bad))
    assert c_bad == 1
    assert "INVALID-METRIC-DECLARATION" in error_codes(d_bad["repo"])

    # Negative controls: valid append chain, and a reused staging path over two cycles.
    r_ok = tmp_path / "append_ok"
    write(r_ok / "scripts" / "a.py", '''\
        import os
        with open("/d/a.tmp", "w") as f:
            f.write("# TYPE demo_ok gauge\\ndemo_ok 1\\n")
        with open("/d/a.tmp", "a") as f:
            f.write("demo_append 1\\n")
        os.replace("/d/a.tmp", "/d/a.prom")
        with open("/d/s.tmp", "w") as f:
            f.write("demo_one 1\\n")
        os.replace("/d/s.tmp", "/d/one.prom")
        with open("/d/s.tmp", "w") as f:
            f.write("demo_two 1\\n")
        os.replace("/d/s.tmp", "/d/two.prom")
        ''')
    c_ok, d_ok = run_json("--repo", str(r_ok))
    assert c_ok == 0, d_ok["repo"]["errors"]
    assert d_ok["repo"]["emitters"][0]["metrics"] == ["demo_append", "demo_ok", "demo_one", "demo_two"]


def test_repo_r5_sibling_non_prom_files_are_not_prom_sinks(tmp_path: Path) -> None:
    head = '''\
        import argparse, json
        from pathlib import Path
        import mod
        p = argparse.ArgumentParser()
        p.add_argument("--prom-out")
        args = p.parse_args()
        out = Path(args.prom_out)
        out.write_text("# TYPE demo_up gauge\\ndemo_up 1\\n")
        '''
    siblings = {
        "status_json": '(out.parent / "status.json").write_text(json.dumps(mod.report()))\n',
        "status_txt": '(out.parent / "status.txt").write_text("all good: 3 hosts ok\\n")\n',
        "path_ctor": 'Path(Path(args.prom_out).parent, "r.json").write_text(mod.blob())\n',
    }
    for label, tail in siblings.items():
        r = tmp_path / label
        write(r / "scripts" / "a.py", textwrap.dedent(head) + tail)
        code, data = run_json("--repo", str(r))
        assert code == 0, (label, data["repo"]["errors"])
    # Positive controls: a derived .prom sibling and the file itself are still prom sinks.
    for label, tail in {
        "other_prom": '(out.parent / "other.prom").write_text(mod.blob())\n',
        "parent_name": '(out.parent / out.name).write_text(mod.blob())\n',
    }.items():
        r = tmp_path / label
        write(r / "scripts" / "a.py", textwrap.dedent(head) + tail)
        code, data = run_json("--repo", str(r))
        assert code == 1, label
        assert "UNRESOLVED-DYNAMIC-METRIC" in error_codes(data["repo"]), label


def test_repo_r5_try_except_finally_handle_writes(tmp_path: Path) -> None:
    for label, body in {
        "finally_dynamic": 'try:\n        f.write("# TYPE demo_t gauge\\ndemo_t 1\\n")\n    finally:\n        f.write(f"{mod.n()} 1\\n")\n',
        "except_dynamic": 'try:\n        f.write("demo_t 1\\n")\n    except OSError:\n        f.write(f"{mod.n()} 1\\n")\n',
    }.items():
        r = tmp_path / label
        write(r / "scripts" / "a.py", 'import mod\nwith open("/d/a.prom", "w") as f:\n    ' + body)
        code, data = run_json("--repo", str(r))
        assert code == 1, label
        assert "UNRESOLVED-DYNAMIC-METRIC" in error_codes(data["repo"]), label
    # Negative control: TYPE in try, its sample in finally is not an orphan.
    r_ok = tmp_path / "type_try_sample_finally"
    write(r_ok / "scripts" / "a.py", '''\
        with open("/d/a.prom", "w") as f:
            try:
                f.write("# TYPE demo_t gauge\\n")
            finally:
                f.write("demo_t 1\\n")
        ''')
    c_ok, d_ok = run_json("--repo", str(r_ok))
    assert c_ok == 0, d_ok["repo"]["errors"]


@pytest.mark.parametrize(
    ("name", "payload", "expected"),
    [
        ("orphan_beside_wild_value", 'f"# TYPE demo_orphan gauge\\ndemo_x {v}\\n"', 1),
        ("label_missing_brace", 'f\'demo_k 1\\ndemo_x{{host="{v}" 1\\n\'', 1),
        ("label_missing_equals", 'f\'demo_k 1\\ndemo_x{{host "{v}"}} 1\\n\'', 1),
        ("ok_declared_wild_value", 'f"# TYPE demo_x gauge\\ndemo_x {v}\\n"', 0),
        ("ok_quoted_label_value", 'f\'# TYPE demo_x gauge\\ndemo_x{{host="{v}"}} 1\\n\'', 0),
        ("ok_runtime_label_set", 'f"# TYPE demo_x gauge\\ndemo_x{{{v}}} 1\\n"', 0),
    ],
)
def test_repo_r5_wildcards_do_not_suppress_validation(
    tmp_path: Path, name: str, payload: str, expected: int
) -> None:
    write(tmp_path / "scripts" / f"{name}.py", (
        'import mod\nfrom pathlib import Path\nv = mod.v()\n'
        f'Path("/d/a.prom").write_text({payload})\n'
    ))
    code, data = run_json("--repo", str(tmp_path))
    assert code == expected, data["repo"]["errors"]
    if expected:
        assert "INVALID-METRIC-DECLARATION" in error_codes(data["repo"])


@pytest.mark.parametrize(
    ("name", "source", "expected", "code_name"),
    [
        ("encode_kwargs_utf16",
         'Path("/d/a.prom").write_bytes("demo_x 1\\n".encode(**{"encoding": "utf-16"}))\n',
         1, "INVALID-METRIC-DECLARATION"),
        ("encode_kwargs_utf8",
         'Path("/d/a.prom").write_bytes("demo_x 1\\n".encode(**{"encoding": "utf-8"}))\n', 0, None),
        ("format_unicode_digit_field",
         'Path("/d/a.prom").write_text("demo_k 1\\ndemo_x {\\u00b2}\\n".format(**{"\\u00b2": 1}))\n', 0, None),
        ("percent_whole_line",
         ('with open("/d/a.prom", "w") as f:\n    f.write("demo_k 1\\n")\n'
         '    for line in mod.lines():\n        f.write("%s\\n" % line)\n'),
         1, "UNRESOLVED-DYNAMIC-METRIC"),
        ("percent_whole_line_tuple",
         ('with open("/d/a.prom", "w") as f:\n    f.write("demo_k 1\\n")\n'
         '    for line in mod.lines():\n        f.write("%s\\n" % (line,))\n'),
         1, "UNRESOLVED-DYNAMIC-METRIC"),
        ("percent_value_only",
         'with open("/d/a.prom", "w") as f:\n    f.write("demo_k %s\\n" % mod.v())\n', 0, None),
    ],
)
def test_repo_r5_encoding_kwargs_format_fields_and_percent(
    tmp_path: Path, name: str, source: str, expected: int, code_name: str | None
) -> None:
    write(tmp_path / "scripts" / f"{name}.py", "import mod\nfrom pathlib import Path\n" + source)
    code, data = run_json("--repo", str(tmp_path))
    assert "internal_error" not in data
    assert code == expected, data["repo"]["errors"]
    if code_name:
        assert code_name in error_codes(data["repo"])


def test_repo_hashseed_determinism_on_type_conflicts(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    write(repo / "scripts" / "conflict.py", '''\
        from pathlib import Path

        def emit(cond: bool) -> None:
            mtype = "gauge" if cond else "counter"
            Path("/tmp/c.prom").write_text(f"# TYPE demo_c {mtype}\\ndemo_c 1\\n")

        emit(True)
        emit(False)
        ''')
    # Sweep PYTHONHASHSEED values 0-7 plus 123 to prove deterministic output ordering.
    json_out: set[str] = set()
    human_out: set[str] = set()
    for seed in (*range(8), 123):
        env = {**os.environ, "PYTHONHASHSEED": str(seed)}
        pj = run_guard("--repo", str(repo), "--json", env=env)
        ph = run_guard("--repo", str(repo), env=env)
        assert pj.returncode == 1 and ph.returncode == 1, seed
        json_out.add(pj.stdout)
        human_out.add(ph.stdout)
    assert len(json_out) == 1
    assert len(human_out) == 1


def test_repo_rule6_incomplete_outcome_overrides_collision(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    write(repo / "scripts" / "a.py", 'from pathlib import Path\nPath("/tmp/a.prom").write_text("dup_m 1\\n")\n')
    write(repo / "scripts" / "b.py", 'from pathlib import Path\nPath("/tmp/b.prom").write_text("dup_m 2\\n")\n')
    write(repo / "scripts" / "broken.py", 'from pathlib import Path\nPath("/tmp/c.prom").write_text(\n')
    code, data = run_json("--repo", str(repo))
    assert code == 1
    codes = set(error_codes(data["repo"]))
    assert {"METRIC-COLLISION", "SCRIPT-PARSE-ERROR"} <= codes
    assert data["repo"]["collisions"] == 1
    assert data["repo"]["outcome"] == "COULD NOT LOOK"


def test_repo_rule116_redaction_and_deterministic_json(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    write(repo / "scripts" / "flag_secret.sh", '''\
        #!/usr/bin/env bash
        # TOKEN_SECRET_VAL_XYZ
        case "$1" in --prom-out) echo TOKEN_SECRET_VAL_XYZ >/dev/null ;; esac
        printf '# TYPE demo_sh gauge\\ndemo_sh 1\\n' > /tmp/sh.prom
        ''', executable=True)
    proc1 = run_guard("--repo", str(repo), "--json")
    proc2 = run_guard("--repo", str(repo), "--json")
    assert proc1.returncode == 0
    assert proc1.stdout == proc2.stdout
    assert "TOKEN_SECRET_VAL_XYZ" not in proc1.stdout


def test_repo_missing_and_not_dir(tmp_path: Path) -> None:
    code, data = run_json("--repo", str(tmp_path / "absent"))
    assert code == 1
    assert data["repo"]["outcome"] == "COULD NOT LOOK"
    assert error_codes(data["repo"]) == ["REPO-MISSING"]
    target = write(tmp_path / "file.txt", "x")
    code, data = run_json("--repo", str(target))
    assert code == 1
    assert error_codes(data["repo"]) == ["REPO-NOT-DIR"]
    code, data = run_json("--repo", str(tmp_path))
    assert code == 1
    assert error_codes(data["repo"]) == ["NO-SCAN-ROOTS"]


# --------------------------------------------------------------------------------------
# --live-dir controls.
# --------------------------------------------------------------------------------------

CLEAN_PROM = """\
# HELP demo_up Whether the probe is up (path C:\\\\ and\\nnewline).
# TYPE demo_up gauge
demo_up{host="a"} 1
demo_up{host="b",} NaN
demo_up{ host = "c" , path="C:\\\\tmp\\"x\\"\\nnext" } +Inf
demo_up{host="d"} -Inf
# a free-form comment
# TYPE demo_latency_seconds histogram
demo_latency_seconds_bucket{le="0.1"} 1
demo_latency_seconds_bucket{le="+Inf"} 2
demo_latency_seconds_sum 0.15
demo_latency_seconds_count 2

# TYPE demo_rpc_seconds summary
demo_rpc_seconds{quantile="0.5"} 1.5e-3
demo_rpc_seconds_sum .5
demo_rpc_seconds_count 3
demo_untyped_total 7
"""


@pytest.fixture()
def live_dir(tmp_path: Path) -> Path:
    directory = tmp_path / "textfile_collector"
    directory.mkdir()
    (directory / "clean.prom").write_text(CLEAN_PROM, encoding="utf-8")
    (directory / "other.prom").write_text("# HELP demo_other Path C:\\\\\n# TYPE demo_other gauge   \ndemo_other 0\n", encoding="utf-8")
    # Staging files that node_exporter ignores (no .prom suffix).
    (directory / ".clean.ab12cd34").write_text("garbage {{{\n", encoding="utf-8")
    (directory / "clean.prom.tmp").write_text("garbage {{{\n", encoding="utf-8")
    return directory


def test_live_negative_control(live_dir: Path) -> None:
    code, data = run_json("--live-dir", str(live_dir))
    assert code == 0, data["live"]["errors"]
    live = data["live"]
    assert live["status"] == "PASS"
    assert live["outcome"] == "FOUND NONE"
    files = {f["file"]: f for f in live["files"]}
    assert set(files) == {"clean.prom", "other.prom"}
    assert files["clean.prom"]["families"] == [
        "demo_latency_seconds", "demo_rpc_seconds", "demo_untyped_total", "demo_up",
    ]
    assert files["clean.prom"]["samples"] == 12


@pytest.mark.parametrize(
    ("content", "code"),
    [
        ("# HELP demo_a one\n# HELP demo_a two\ndemo_a 1\n", "DUPLICATE-HELP"),
        ("# HELP demo_a bad\\q\ndemo_a 1\n", "INVALID-HELP-ESCAPE"),
        ("# HELP demo_a dangling\\\ndemo_a 1\n", "INVALID-HELP-ESCAPE"),
        ("# TYPE demo_a gauge\n# TYPE demo_a gauge\ndemo_a 1\n", "DUPLICATE-TYPE"),
        ("# TYPE demo_a gauge\n# TYPE demo_a counter\ndemo_a 1\n", "CONFLICTING-TYPE"),
        ("# TYPE demo_a bogus\ndemo_a 1\n", "INVALID-TYPE"),
        ("# TYPE demo_a Gauge\ndemo_a 1\n", "INVALID-TYPE"),
        ("# TYPE demo_a\n", "MALFORMED-TYPE"),
        ("1demo 1\n", "INVALID-METRIC-NAME"),
        ("demo-a 1\n", "INVALID-METRIC-NAME"),
        ('demo_a{host="a} 1\n', "BAD-LABELS"),
        ('demo_a{host="a"\n', "BAD-LABELS"),
        ('demo_a{1host="a"} 1\n', "BAD-LABELS"),
        ('demo_a{host="a",host="b"} 1\n', "BAD-LABELS"),
        ('demo_a{host="a\\q"} 1\n', "BAD-LABELS"),
        ("demo_a not_a_number\n", "BAD-VALUE"),
        ("demo_a inf\n", "BAD-VALUE"),
        ("demo_a 1e9999\n", "BAD-VALUE"),
        ("demo_a \u0661\n", "BAD-VALUE"),
        ("\u00a0\ndemo_a 1\n", "INVALID-METRIC-NAME"),
        ("demo_a 1 1700000000000\n", "CLIENT-TIMESTAMP"),
        ("demo_a 1 12.5\n", "EXTRA-TOKENS"),
        ("demo_a 1 2 3\n", "EXTRA-TOKENS"),
        ('demo_a{host="a"}1\n', "MISSING-WHITESPACE"),
        ("demo_a\n", "MISSING-VALUE"),
        ("# TYPE demo_a gauge\r\ndemo_a 1\r\n", "CRLF"),
        ('demo_a{host="a"} 1\ndemo_a{host="a"} 2\n', "DUPLICATE-SERIES"),
        ('demo_a{b="1",a="2"} 1\ndemo_a{a="2",b="1"} 2\n', "DUPLICATE-SERIES"),
        ("demo_a 1", "NO-FINAL-NEWLINE"),
        ('# TYPE demo_h histogram\ndemo_h_bucket 1\n', "BAD-HISTOGRAM"),
        ("# TYPE ghost gauge\ndemo_a 1\n", "ORPHAN-METADATA"),
        ("# HELP ghost doc\ndemo_a 1\n", "ORPHAN-METADATA"),
        ("", "EMPTY-FILE"),
        ("   \n", "EMPTY-FILE"),
    ],
)
def test_live_positive_controls(tmp_path: Path, content: str, code: str) -> None:
    directory = tmp_path / "live"
    directory.mkdir()
    (directory / "bad.prom").write_bytes(content.encode("utf-8"))
    rc, data = run_json("--live-dir", str(directory))
    assert rc == 1
    assert code in error_codes(data["live"]), data["live"]["errors"]
    assert data["live"]["outcome"] == "COULD NOT LOOK"
    assert all(e["file"] == "bad.prom" for e in data["live"]["errors"])


def test_live_cross_file_collision(live_dir: Path) -> None:
    (live_dir / "dup.prom").write_text("# TYPE demo_up gauge\ndemo_up{host=\"z\"} 1\n", encoding="utf-8")
    rc, data = run_json("--live-dir", str(live_dir))
    assert rc == 1
    collision = next(e for e in data["live"]["errors"] if e["code"] == "METRIC-COLLISION")
    assert collision["metric"] == "demo_up"
    assert collision["files"] == ["clean.prom", "dup.prom"]
    assert data["live"]["outcome"] == "FOUND 1"
    human = run_guard("--live-dir", str(live_dir))
    assert human.returncode == 1
    assert "demo_up" in human.stdout and "dup.prom" in human.stdout


def test_live_histogram_derived_name_collides_across_files(live_dir: Path) -> None:
    (live_dir / "dup.prom").write_text("demo_latency_seconds_count 3\n", encoding="utf-8")
    rc, data = run_json("--live-dir", str(live_dir))
    assert rc == 1
    assert "METRIC-COLLISION" in error_codes(data["live"])


def test_live_incomplete_histogram_summary_counter_ownership_and_links(tmp_path: Path) -> None:
    # Incomplete histogram (no _count line in a.prom) still owns _count against b.prom.
    d1 = tmp_path / "d1"
    d1.mkdir()
    (d1 / "a.prom").write_text('# TYPE demo_h2 histogram\ndemo_h2_bucket{le="+Inf"} 1\n', encoding="utf-8")
    (d1 / "b.prom").write_text("demo_h2_count 1\n", encoding="utf-8")
    rc1, data1 = run_json("--live-dir", str(d1))
    assert rc1 == 1
    assert "METRIC-COLLISION" in error_codes(data1["live"])

    # Incomplete summary (no _sum line in a.prom) still owns _sum against b.prom.
    d2 = tmp_path / "d2"
    d2.mkdir()
    (d2 / "a.prom").write_text('# TYPE demo_s summary\ndemo_s{quantile="0.5"} 1\n', encoding="utf-8")
    (d2 / "b.prom").write_text("demo_s_sum 1\n", encoding="utf-8")
    rc2, data2 = run_json("--live-dir", str(d2))
    assert rc2 == 1
    assert "METRIC-COLLISION" in error_codes(data2["live"])

    # Counter base vs _total across files.
    d3 = tmp_path / "d3"
    d3.mkdir()
    (d3 / "a.prom").write_text("# TYPE demo_c counter\ndemo_c 1\n", encoding="utf-8")
    (d3 / "b.prom").write_text("# TYPE demo_c_total counter\ndemo_c_total 1\n", encoding="utf-8")
    rc3, data3 = run_json("--live-dir", str(d3))
    assert rc3 == 1
    assert "METRIC-COLLISION" in error_codes(data3["live"])

    # Hardlink / symlink alias inside --live-dir triggers cross-file collision.
    d4 = tmp_path / "d4"
    d4.mkdir()
    (d4 / "orig.prom").write_text("# TYPE demo_x gauge\ndemo_x 1\n", encoding="utf-8")
    os.link(d4 / "orig.prom", d4 / "hardlink.prom")
    rc4, data4 = run_json("--live-dir", str(d4))
    assert rc4 == 1
    assert "METRIC-COLLISION" in error_codes(data4["live"])


def test_live_rule116_redacts_secret_values(tmp_path: Path) -> None:
    directory = tmp_path / "live"
    directory.mkdir()
    (directory / "bad.prom").write_text(
        'demo_a{secret="MY_SECRET_TOKEN_1"} 1\n'
        'demo_a{secret="MY_SECRET_TOKEN_1"} 2\n'
        'demo_b MY_SECRET_VAL_2\n'
        'demo_c{BAD-SECRET-LNAME="1"} 1\n'
        'demo_d{ok="bad\\Q_SECRET_ESC"} 1\n'
        'demo_e{MISSING_EQ_SECRET_TOK} 1\n',
        encoding="utf-8",
    )
    proc_json = run_guard("--live-dir", str(directory), "--json")
    proc_human = run_guard("--live-dir", str(directory))
    assert proc_json.returncode == 1 and proc_human.returncode == 1
    for out in (proc_json.stdout, proc_human.stdout):
        assert "MY_SECRET_TOKEN_1" not in out
        assert "MY_SECRET_VAL_2" not in out
        assert "BAD-SECRET-LNAME" not in out
        assert "Q_SECRET_ESC" not in out
        assert "MISSING_EQ_SECRET_TOK" not in out


def test_live_fifo_does_not_hang_and_fails_nonregular(tmp_path: Path) -> None:
    directory = tmp_path / "live"
    directory.mkdir()
    os.mkfifo(directory / "pipe.prom")
    rc, data = run_json("--live-dir", str(directory), timeout=10)
    assert rc == 1
    assert error_codes(data["live"]) == ["NOT-REGULAR-FILE"]
    assert data["live"]["outcome"] == "COULD NOT LOOK"


def test_live_rule6_incomplete_outcome_overrides_collision(tmp_path: Path) -> None:
    directory = tmp_path / "live"
    directory.mkdir()
    (directory / "a.prom").write_text("dup_m 1\n", encoding="utf-8")
    (directory / "b.prom").write_text("dup_m 2\n", encoding="utf-8")
    os.symlink(str(tmp_path / "missing.prom"), directory / "dangling.prom")
    rc, data = run_json("--live-dir", str(directory))
    assert rc == 1
    assert set(error_codes(data["live"])) == {"DANGLING-SYMLINK", "METRIC-COLLISION"}
    assert data["live"]["collisions"] == 1
    assert data["live"]["outcome"] == "COULD NOT LOOK"


def test_live_bad_entries(tmp_path: Path) -> None:
    directory = tmp_path / "live"
    directory.mkdir()
    os.symlink(str(tmp_path / "missing.prom"), directory / "dangling.prom")
    (directory / "subdir.prom").mkdir()
    (directory / "latin1.prom").write_bytes(b"# HELP demo_a caf\xe9\ndemo_a 1\n")
    rc, data = run_json("--live-dir", str(directory))
    assert rc == 1
    codes = set(error_codes(data["live"]))
    assert {"DANGLING-SYMLINK", "NOT-REGULAR-FILE", "INVALID-UTF8"} <= codes


@pytest.mark.skipif(os.geteuid() == 0, reason="root can read 0000 files")
def test_live_unreadable_file(tmp_path: Path) -> None:
    directory = tmp_path / "live"
    directory.mkdir()
    target = directory / "secret.prom"
    target.write_text("demo_a 1\n", encoding="utf-8")
    target.chmod(0)
    try:
        rc, data = run_json("--live-dir", str(directory))
    finally:
        target.chmod(0o600)
    assert rc == 1
    assert "UNREADABLE" in error_codes(data["live"])


def test_live_dir_missing_and_not_dir(tmp_path: Path) -> None:
    rc, data = run_json("--live-dir", str(tmp_path / "absent"))
    assert rc == 1
    assert data["live"]["outcome"] == "COULD NOT LOOK"
    assert error_codes(data["live"]) == ["LIVE-DIR-MISSING"]
    target = write(tmp_path / "file.prom", "demo_a 1\n")
    rc, data = run_json("--live-dir", str(target))
    assert rc == 1
    assert error_codes(data["live"]) == ["LIVE-DIR-NOT-DIR"]


# --------------------------------------------------------------------------------------
# CLI contract.
# --------------------------------------------------------------------------------------


def test_cli_requires_a_mode() -> None:
    proc = run_guard()
    assert proc.returncode == 2
    assert "--repo" in proc.stderr
    assert run_guard("--json").returncode == 2
    secret_cli = run_guard("--unknown-flag=CLI_ARG_SECRET_XYZ")
    assert secret_cli.returncode == 2
    assert "CLI_ARG_SECRET_XYZ" not in secret_cli.stderr
    assert "CLI_ARG_SECRET_XYZ" not in secret_cli.stdout
    # Every argparse path that echoes argv is redacted, not only `unrecognized`.
    for argv in ("--json=CLI_ARG_SECRET_XYZ", "--j=CLI_ARG_SECRET_XYZ", "--=CLI_ARG_SECRET_XYZ"):
        leak = run_guard(argv)
        assert leak.returncode == 2, argv
        assert "CLI_ARG_SECRET_XYZ" not in leak.stderr + leak.stdout, argv
        assert "(redacted)" in leak.stderr, argv
    # Positive control: value-free diagnostics stay informative.
    missing = run_guard("--repo")
    assert missing.returncode == 2
    assert "argument --repo: expected one argument" in missing.stderr


def test_cli_json_schema_both_modes(tmp_path: Path, live_dir: Path) -> None:
    repo = tmp_path / "repo"
    write(repo / "scripts" / "exporter.py", PROMBUILDER_EMITTER)
    rc, data = run_json("--repo", str(repo), "--live-dir", str(live_dir))
    assert rc == 0
    assert data["tool"] == "prom-namespace-guard"
    assert data["schema_version"] == 1
    assert data["status"] == "PASS"
    assert data["exit_code"] == 0
    assert {"root", "status", "outcome", "scanned_files", "emitters", "metric_count", "errors", "warnings"} \
        <= set(data["repo"])
    emitter = data["repo"]["emitters"][0]
    assert {"script", "aliases", "language", "evidence", "targets", "metrics", "metric_count",
            "dynamic_name_sites", "pragma_dynamic"} <= set(emitter)
    assert {"dir", "status", "outcome", "files", "family_count", "errors", "warnings"} <= set(data["live"])


def test_cli_one_failing_mode_fails_overall(tmp_path: Path, live_dir: Path) -> None:
    repo = tmp_path / "repo"
    write(repo / "scripts" / "exporter.py", PROMBUILDER_EMITTER)
    rc, data = run_json("--repo", str(repo), "--live-dir", str(tmp_path / "absent"))
    assert rc == 1
    assert data["status"] == "FAIL"
    assert data["repo"]["status"] == "PASS"
    assert data["live"]["status"] == "FAIL"
    proc = run_guard("--repo", str(repo), "--live-dir", str(live_dir))
    assert proc.returncode == 0
    assert proc.stdout.startswith("prom-namespace-guard: PASS")


# --------------------------------------------------------------------------------------
# Evaluator memoization: shared bindings must not re-evaluate exponentially.
# --------------------------------------------------------------------------------------


def _load_guard_module():
    import importlib.util

    spec = importlib.util.spec_from_file_location("bd_prom_namespace_guard_memo_test", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def _chained_rebind_emitter(levels: int) -> str:
    # Every `pN` has two bindings that both read `pN-1`: 2**levels paths without memoization.
    chain = "".join(f"    p{i} = p{i - 1}\n    p{i} = p{i - 1} + \"\"\n" for i in range(1, levels + 1))
    return (
        "import argparse\n"
        "from pathlib import Path\n\n"
        "FIELDS = (\"up\", \"errors_total\")\n\n\n"
        "def render(rows):\n"
        "    p0 = \"demo_memo\"\n"
        f"{chain}"
        f"    prefix = p{levels}\n"
        "    lines = []\n"
        "    for field in FIELDS:\n"
        "        metric = f\"{prefix}_{field}\"\n"
        "        lines.append(f\"# TYPE {metric} gauge\")\n"
        "        lines.extend([f'{metric}{{host=\"{host}\"}} {value}' for host, value in rows])\n"
        "    return \"\\n\".join(lines) + \"\\n\"\n\n\n"
        "def main():\n"
        "    parser = argparse.ArgumentParser()\n"
        "    parser.add_argument(\"--prom-out\")\n"
        "    args = parser.parse_args()\n"
        "    Path(args.prom_out).write_text(render([]))\n"
    )


def test_chained_rebinds_and_comprehensions_do_not_blow_up() -> None:
    import ast
    import time

    guard = _load_guard_module()
    source = _chained_rebind_emitter(16)
    analyzer = guard.PyAnalyzer(ast.parse(source))
    start = time.perf_counter()
    flags = analyzer.cli_flags()
    extraction = analyzer.extract_metrics()
    elapsed = time.perf_counter() - start
    assert elapsed < 0.5, f"evaluator took {elapsed:.2f}s on a 16-level rebind chain"
    assert flags == ["--prom-out (line 52)"]
    assert sorted(extraction.names) == ["demo_memo_errors_total", "demo_memo_up"]
    assert extraction.types == {"demo_memo_errors_total": "gauge", "demo_memo_up": "gauge"}
    assert extraction.invalid == []
    assert extraction.dynamic_sites == 0
    # Cycle `p0 -> p12 -> ... -> p0` hits the cycle sentinel: same families, plus the
    # unresolved (cyclic) variants counted as dynamic sites -- exactly as before memoization.
    cyclic = _chained_rebind_emitter(12).replace('    p0 = "demo_memo"\n', '    p0 = "demo_memo"\n    p0 = p12\n')
    cyc = guard.PyAnalyzer(ast.parse(cyclic))
    start = time.perf_counter()
    cyc_extraction = cyc.extract_metrics()
    elapsed = time.perf_counter() - start
    assert elapsed < 0.5, f"evaluator took {elapsed:.2f}s on a cyclic rebind chain"
    assert sorted(cyc_extraction.names) == ["demo_memo_errors_total", "demo_memo_up"]
    assert cyc_extraction.dynamic_sites == 8
    assert cyc_extraction.unresolved_sites == 8
