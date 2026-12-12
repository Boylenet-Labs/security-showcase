"""Tests for AppArmor confinement profile and bubblewrap sandbox policy enforcement."""

from __future__ import annotations

from pathlib import Path

import pytest

from containment import bwrap_sandbox as bs

PROFILE_PATH = Path(__file__).resolve().parents[1] / "apparmor-sandbox.profile"


def test_shipped_apparmor_profile_passes_policy_audit():
    text = PROFILE_PATH.read_text(encoding="utf-8")
    assert bs.audit_apparmor_profile(text) == []


@pytest.mark.parametrize(
    "mutator",
    [
        lambda t: t.replace("/usr/bin/bwrap", "/usr/bin/**"),
        lambda t: t.replace("/usr/bin/bwrap", "/usr/bin/unshare"),
        lambda t: t.replace("flags=(enforce)", "flags=(unconfined)"),
        lambda t: t.replace("  userns,\n", ""),
        lambda t: t.replace("  deny /etc/shadow rwlx,\n", ""),
        lambda t: t.replace("  deny @{HOME}/.ssh/** rwlx,\n", ""),
        lambda t: t + "\nkernel.apparmor_restrict_unprivileged_userns = 0\n",
        lambda t: t + "\nprofile extra /usr/bin/python3 {\n  userns,\n}\n",
        lambda t: t.rstrip().removesuffix("}"),
    ],
    ids=[
        "wildcard-attach",
        "wrong-binary",
        "unconfined-flag",
        "missing-userns",
        "missing-shadow-deny",
        "missing-ssh-deny",
        "sysctl-zero",
        "extra-profile",
        "unbalanced-braces",
    ],
)
def test_apparmor_profile_mutants_fail_closed(mutator):
    text = PROFILE_PATH.read_text(encoding="utf-8")
    assert bs.audit_apparmor_profile(mutator(text)) != []


def test_build_bwrap_command_enforces_hermetic_isolation(tmp_path: Path):
    ws = tmp_path / "work"
    ws.mkdir()
    asset = tmp_path / "ro_assets"
    asset.mkdir()

    cmd = bs.build_bwrap_command(
        ["python3", "-m", "pytest", "-q"],
        workspace=ws,
        extra_ro_binds=[(asset, "/assets")],
    )
    assert cmd[0] == "/usr/bin/bwrap"
    for flag in ("--unshare-all", "--die-with-parent", "--new-session", "--clearenv", "--unshare-net"):
        assert flag in cmd
    sep = cmd.index("--")
    assert cmd[sep + 1 :] == ["python3", "-m", "pytest", "-q"]
    assert ["--bind", str(ws), "/workspace"] == cmd[cmd.index("--bind") : cmd.index("--bind") + 3]
    assert ["--ro-bind", str(asset), "/assets"] == [
        cmd[i] for i in range(cmd.index(str(asset)) - 1, cmd.index(str(asset)) + 2)
    ]


@pytest.mark.parametrize(
    "bad_path",
    [
        "/etc/shadow",
        "/etc/gshadow",
        "/etc/sudoers.d/local",
        "/var/opt/.ssh/id_ed25519",
        "/var/opt/my_vault/data.json",
        "/var/opt/secrets.json",
        "/var/opt/../etc/passwd",
        "relative/dir",
    ],
)
def test_sensitive_paths_and_traversal_refused(tmp_path: Path, bad_path: str):
    ws = tmp_path / "work"
    ws.mkdir()
    with pytest.raises(bs.SandboxPolicyError):
        bs.build_bwrap_command(
            ["true"],
            workspace=ws,
            extra_ro_binds=[(bad_path, "/mnt/input")],
            check_filesystem=False,
        )


def test_symlink_workspace_and_symlink_to_sensitive_target_refused(tmp_path: Path):
    real_ws = tmp_path / "real"
    real_ws.mkdir()
    sym_ws = tmp_path / "sym_ws"
    sym_ws.symlink_to(real_ws)

    with pytest.raises(bs.SandboxPolicyError, match="symlink"):
        bs.build_bwrap_command(["true"], workspace=sym_ws)

    # Symlink mount pointing into .ssh directory is caught even if link name looks benign.
    ssh_dir = tmp_path / ".ssh"
    ssh_dir.mkdir()
    benign_link = tmp_path / "benign"
    benign_link.symlink_to(ssh_dir)
    with pytest.raises(bs.SandboxPolicyError, match="symlink|restricted"):
        bs.build_bwrap_command(
            ["true"],
            workspace=real_ws,
            extra_ro_binds=[(benign_link, "/mnt/data")],
        )


def test_command_argv_flag_injection_and_env_validation(tmp_path: Path):
    ws = tmp_path / "work"
    ws.mkdir()
    with pytest.raises(bs.SandboxPolicyError):
        bs.build_bwrap_command(["--bind", "/", "/"], workspace=ws)
    with pytest.raises(bs.SandboxPolicyError):
        bs.build_bwrap_command(["true"], workspace=ws, env={"BAD-NAME": "1"})


@pytest.mark.parametrize(
    "bad_cmd",
    [
        ["/usr/bin/python3", "-c", "print(1)"],
        ["bwrap", "--unshare-all", "--die-with-parent", "--new-session", "--clearenv", "true"],
        ["bwrap", "--die-with-parent", "--new-session", "--clearenv", "--", "true"],
        ["bwrap", "--unshare-all", "--new-session", "--clearenv", "--", "true"],
        ["bwrap", "--unshare-all", "--die-with-parent", "--clearenv", "--", "true"],
        ["bwrap", "--unshare-all", "--die-with-parent", "--new-session", "--", "true"],
        ["bwrap", "--unshare-all", "--die-with-parent", "--new-session", "--clearenv", "--bind", "/", "/", "--", "true"],
        ["bwrap", "--unshare-all", "--die-with-parent", "--new-session", "--clearenv", "--ro-bind", "/", "/", "--", "true"],
        ["bwrap", "--unshare-all", "--die-with-parent", "--new-session", "--clearenv", "--ro-bind", "/etc/shadow", "/x", "--", "true"],
        ["bwrap", "--unshare-all", "--die-with-parent", "--new-session", "--clearenv", "--", ],
    ],
)
def test_validate_bwrap_command_rejects_policy_regressions(bad_cmd: list[str]):
    with pytest.raises(bs.SandboxPolicyError):
        bs.validate_bwrap_command(bad_cmd)
