"""Doctor health-check unit tests (no real device)."""

from types import SimpleNamespace
from unittest.mock import patch

from droidreaver.device import DeviceError
from droidreaver.doctor import (
    _binary_resolvable,
    _tool_installed_fast,
    check_adb,
    check_frida_pin_group,
    check_frida_server_match,
    check_java,
    check_nodejs,
    check_python,
)
from droidreaver.registry import get_tool


def test_check_python_ok():
    result = check_python()
    assert result.status == "ok"
    assert result.name == "Python"


def test_check_java_missing():
    with patch("droidreaver.doctor.which", return_value=None):
        result = check_java()
    assert result.status == "warn"
    assert result.automated is False


def test_check_java_ok():
    proc = SimpleNamespace(returncode=0, stdout="", stderr='java version "17.0.1"')
    with patch("droidreaver.doctor.which", return_value="java"), patch(
        "droidreaver.doctor.run_cmd", return_value=proc
    ):
        result = check_java()
    assert result.status == "ok"
    assert "17" in (result.message or "")


def test_check_adb_states():
    cfg = {"settings": {}, "pins": {}, "ignored": {"tools": []}}
    with patch("droidreaver.doctor.list_devices", return_value=["emulator-5554"]):
        assert check_adb(cfg).status == "ok"
    with patch("droidreaver.doctor.list_devices", return_value=[]):
        assert check_adb(cfg).status == "warn"
    with patch("droidreaver.doctor.list_devices", side_effect=DeviceError("no adb")):
        fail = check_adb(cfg)
        assert fail.status == "fail"
        assert "install adb" in (fail.fix or "")


def test_check_nodejs_missing_and_ok():
    with patch("droidreaver.doctor.which", return_value=None):
        assert check_nodejs().status == "warn"
    proc = SimpleNamespace(returncode=0, stdout="v20.10.0", stderr="")
    with patch("droidreaver.doctor.which", return_value="node"), patch(
        "droidreaver.doctor.run_cmd", return_value=proc
    ):
        result = check_nodejs()
    assert result.status == "ok"
    assert "20" in result.message


def test_check_frida_pin_group_missing_runtime():
    cfg = {"pins": {}, "active": {}, "settings": {}, "ignored": {"tools": []}}
    with patch("droidreaver.doctor.get_tool_version", return_value=None):
        result = check_frida_pin_group(cfg)
    assert result.status == "warn"
    assert "not installed" in result.message


def test_check_frida_pin_group_pin_mismatch():
    cfg = {
        "pins": {"frida": "16.1.4"},
        "active": {"frida": "17.0.0"},
        "settings": {},
        "ignored": {"tools": []},
    }

    def versions(tool, config=None):
        if tool.name == "frida":
            return "17.0.0"
        return "1.0.0"

    with patch("droidreaver.doctor.get_tool_version", side_effect=versions):
        result = check_frida_pin_group(cfg)
    assert result.status == "fail"
    assert "16.1.4" in result.message


def test_check_frida_pin_group_ok():
    cfg = {
        "pins": {"frida": "17.0.0"},
        "active": {"frida": "17.0.0"},
        "settings": {},
        "ignored": {"tools": []},
    }

    def versions(tool, config=None):
        mapping = {"frida": "17.0.0", "frida-tools": "14.0.0", "objection": "1.12.0"}
        return mapping.get(tool.name)

    with patch("droidreaver.doctor.get_tool_version", side_effect=versions):
        result = check_frida_pin_group(cfg)
    assert result.status == "ok"
    assert "17.0.0" in result.message


def test_check_frida_server_skipped_without_adb():
    cfg = {"settings": {}, "pins": {}, "ignored": {"tools": []}}
    with patch("droidreaver.doctor.list_devices", side_effect=RuntimeError("no adb")):
        assert check_frida_server_match(cfg).status == "info"
    with patch("droidreaver.doctor.list_devices", return_value=[]):
        assert check_frida_server_match(cfg).status == "info"


def test_binary_resolvable_and_fast_install():
    assert _binary_resolvable("definitely-not-on-path-xyz", []) is False
    with patch("droidreaver.doctor.which", return_value="/usr/bin/adb"):
        assert _binary_resolvable("adb", []) is True

    cfg = {"settings": {"install_dir": "/tmp/x"}, "pins": {}, "ignored": {"tools": []}}
    pip_ok, ver = _tool_installed_fast(get_tool("frida"), cfg, {"frida": "17.0.0"})
    assert pip_ok is True
    assert ver == "17.0.0"
    missing, _ = _tool_installed_fast(get_tool("frida"), cfg, {})
    assert missing is False
