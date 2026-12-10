"""Frida version helpers and report rendering."""

from pathlib import Path
from unittest.mock import patch

from droidreaver.versions import (
    PinGroupSyncError,
    SyncStep,
    _venv_bin_dir,
    _venv_python,
    env_shell_hint,
    frida_runtime_ready,
    frida_venv_path,
    get_active_frida_version,
    print_sync_error,
    print_versions_report,
    venvs_root,
)


def test_venv_paths_and_active_version(tmp_path, monkeypatch):
    monkeypatch.setattr("droidreaver.versions.venvs_root", lambda: tmp_path)
    path = frida_venv_path("17.11.0")
    assert path.name == "frida-17.11.0"
    win = _venv_python(tmp_path / "v")
    bindir = _venv_bin_dir(tmp_path / "v")
    assert "Scripts" in str(win) or "bin" in str(win)
    assert bindir.name in {"Scripts", "bin"}

    assert get_active_frida_version({"active": {"frida": "17.0.0"}}) == "17.0.0"
    assert get_active_frida_version({"active": {}, "pins": {}}) in (None, )


def test_frida_runtime_ready_false():
    with patch("droidreaver.versions.pypi_version_exists", return_value=False):
        assert frida_runtime_ready("17.0.0") is False
    with patch("droidreaver.versions.pypi_version_exists", return_value=True):
        assert frida_runtime_ready("17.0.0") is False


def test_env_shell_hint_no_version_and_with_version(monkeypatch):
    assert "No active frida" in env_shell_hint({"active": {}, "pins": {}})
    hint = env_shell_hint({"active": {"frida": "17.11.0"}, "pins": {}})
    assert "17.11.0" in hint
    assert "PATH" in hint


def test_print_sync_error_and_versions_report():
    err = PinGroupSyncError(
        "sync failed",
        target_frida="17.11.0",
        cause="pip error",
        steps=[SyncStep("frida", "failed", "boom", "17.0.0", None)],
    )
    assert str(err) == "sync failed"
    print_sync_error(err)

    cfg = {"pins": {"frida": "17.11.0"}, "active": {"frida": "17.11.0"}}
    with patch("droidreaver.installer.get_latest_version", return_value="17.25.2"), patch(
        "droidreaver.installer.get_tool_version", return_value="17.11.0"
    ), patch("droidreaver.versions.list_frida_venvs", return_value=["17.11.0"]), patch(
        "droidreaver.versions.fetch_frida_pypi_versions", return_value=["17.25.2", "17.11.0"]
    ):
        print_versions_report(cfg)
