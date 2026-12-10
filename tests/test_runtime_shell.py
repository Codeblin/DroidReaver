"""Runtime PATH/shell helpers."""

from pathlib import Path
from unittest.mock import patch

from droidreaver.runtime import (
    _detect_shell_kind,
    build_run_env,
    can_launch_interactive_shell,
    pick_user_shell,
    print_dispatch_hint,
    shell_path_hint,
)
from droidreaver.registry import get_tool


def test_shell_path_hint_empty_and_populated(tmp_path):
    cfg = {"settings": {"install_dir": str(tmp_path / "droidreaver-tools")}}
    empty = shell_path_hint(cfg)
    assert "No DroidReaver tools" in empty or "Install some" in empty

    with patch(
        "droidreaver.runtime.collect_tool_bin_paths",
        return_value=[Path("/tmp/tools/adb/bin")],
    ):
        hint = shell_path_hint(cfg)
    assert "PATH" in hint
    assert "droidreaver shell" in hint


def test_detect_shell_kind_override(monkeypatch):
    monkeypatch.setenv("DROIDREAVER_SHELL_EXE", "pwsh.exe")
    with patch("droidreaver.runtime.detect_platform", return_value="windows"):
        assert _detect_shell_kind() == "pwsh"
    monkeypatch.setenv("DROIDREAVER_SHELL_EXE", "cmd.exe")
    with patch("droidreaver.runtime.detect_platform", return_value="windows"):
        assert _detect_shell_kind() == "cmd"
    with patch("droidreaver.runtime.detect_platform", return_value="linux"):
        assert _detect_shell_kind() == "posix"


def test_pick_user_shell_windows_cmd(monkeypatch):
    monkeypatch.setenv("COMSPEC", "cmd.exe")
    with patch("droidreaver.runtime._detect_shell_kind", return_value="cmd"):
        argv = pick_user_shell()
    assert argv[0] == "cmd.exe"
    assert "/K" in argv


def test_pick_user_shell_posix(monkeypatch):
    monkeypatch.setenv("SHELL", "/bin/zsh")
    with patch("droidreaver.runtime._detect_shell_kind", return_value="posix"):
        assert pick_user_shell() == ["/bin/zsh"]


def test_can_launch_interactive_shell():
    assert can_launch_interactive_shell() in (True, False)


def test_build_run_env_sets_marker(tmp_path):
    cfg = {"settings": {"install_dir": str(tmp_path / "tools"), "java_path": "java"}}
    env = build_run_env(cfg)
    assert env["DROIDREAVER_SHELL"] == "1"


def test_print_dispatch_hint():
    from droidreaver.runtime import lookup_invocation

    inv = lookup_invocation("frida-kill")
    assert inv is not None
    print_dispatch_hint(inv)
