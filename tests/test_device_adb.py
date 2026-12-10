"""ADB helper coverage without a device."""

from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from droidreaver.device import (
    DeviceError,
    _adb_cmd,
    adb_path,
    force_stop_app,
    launch_app,
    list_installed_packages,
)


CFG = {"settings": {"adb_path": "adb", "install_dir": "/tmp/dr-tools"}}


def test_adb_path_custom_and_path():
    with patch("droidreaver.device.which", return_value="/usr/bin/adb"):
        assert adb_path({"settings": {"adb_path": "adb"}}) == "adb"


def test_adb_path_managed(tmp_path):
    bin_dir = tmp_path / "adb" / "bin"
    bin_dir.mkdir(parents=True)
    exe = bin_dir / ("adb.exe" if True else "adb")
    # Create both names so Windows and POSIX resolve.
    (bin_dir / "adb").write_text("", encoding="utf-8")
    (bin_dir / "adb.exe").write_bytes(b"x")
    cfg = {"settings": {"adb_path": "missing-adb-binary", "install_dir": str(tmp_path)}}
    with patch("droidreaver.device.which", return_value=None), patch(
        "droidreaver.device.install_dir", return_value=tmp_path
    ):
        path = adb_path(cfg)
    assert "adb" in path


def test_adb_path_missing():
    cfg = {"settings": {"adb_path": "no-adb", "install_dir": "/no/tools"}}
    with patch("droidreaver.device.which", return_value=None), patch(
        "droidreaver.device.install_dir", return_value=Path("/no/tools")
    ):
        with pytest.raises(DeviceError, match="adb not found"):
            adb_path(cfg)


def test_list_installed_packages():
    proc = SimpleNamespace(
        returncode=0,
        stdout="package:com.android.settings\npackage:com.example.app\n",
        stderr="",
    )
    with patch("droidreaver.device.adb_path", return_value="adb"), patch(
        "droidreaver.device.run_cmd", return_value=proc
    ):
        pkgs = list_installed_packages(CFG, query="example")
    assert "com.example.app" in pkgs
    assert "com.android.settings" in pkgs


def test_list_installed_packages_failure():
    proc = SimpleNamespace(returncode=1, stdout="", stderr="error")
    with patch("droidreaver.device.adb_path", return_value="adb"), patch(
        "droidreaver.device.run_cmd", return_value=proc
    ):
        assert list_installed_packages(CFG) == []


def test_launch_app_uses_component_then_monkey():
    calls = []

    def fake_run(cmd, **kwargs):
        calls.append(cmd)
        if "resolve-activity" in cmd:
            return SimpleNamespace(
                returncode=0,
                stdout="priority=0\ncom.example/.Main\n",
                stderr="",
            )
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    with patch("droidreaver.device.adb_path", return_value="adb"), patch(
        "droidreaver.device.run_cmd", side_effect=fake_run
    ):
        launch_app(CFG, "com.example")
    assert any("am" in c and "start" in c for c in calls)

    calls.clear()

    def no_component(cmd, **kwargs):
        calls.append(cmd)
        return SimpleNamespace(returncode=0, stdout="nothing\n", stderr="")

    with patch("droidreaver.device.adb_path", return_value="adb"), patch(
        "droidreaver.device.run_cmd", side_effect=no_component
    ):
        launch_app(CFG, "com.example")
    assert any("monkey" in c for c in calls)


def test_force_stop_app():
    with patch("droidreaver.device.adb_path", return_value="adb"), patch(
        "droidreaver.device.run_cmd"
    ) as run:
        force_stop_app(CFG, "com.example", serial="emulator-5554")
    run.assert_called_once()
    argv = run.call_args[0][0]
    assert "-s" in argv
    assert "force-stop" in argv
    assert "com.example" in argv
