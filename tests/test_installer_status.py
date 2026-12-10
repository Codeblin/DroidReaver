"""Installer status and latest-version cache."""

from unittest.mock import patch

from droidreaver.installer import get_latest_version, get_tool_status
from droidreaver.registry import get_tool


def test_get_latest_version_manual_and_cache():
    from droidreaver import installer as inst

    inst._latest_version_cache.clear()
    try:
        ghidra = get_tool("ghidra")
        assert get_latest_version(ghidra, fetch=False) is None
        assert get_latest_version(ghidra) is None

        frida = get_tool("frida")
        with patch("droidreaver.installer.fetch_pypi_latest_version", return_value="17.25.2"):
            first = get_latest_version(frida, fetch=True)
            second = get_latest_version(frida, fetch=True)
        assert first == "17.25.2"
        assert second == "17.25.2"
    finally:
        inst._latest_version_cache.clear()


def test_get_tool_status_manual_missing_ok_outdated():
    cfg = {"pins": {}, "ignored": {"tools": []}, "settings": {"install_dir": "/tmp"}}
    ghidra = get_tool("ghidra")
    status = get_tool_status(ghidra, cfg, fetch_latest=False)
    assert status["status"] == "manual"

    adb = get_tool("adb")
    with patch("droidreaver.installer.get_tool_version", return_value=None), patch(
        "droidreaver.installer._tool_has_install_artifacts", return_value=False
    ):
        missing = get_tool_status(adb, cfg, fetch_latest=False)
    assert missing["status"] == "missing"

    with patch("droidreaver.installer.get_tool_version", return_value="1.0.0"), patch(
        "droidreaver.installer.get_latest_version", return_value="2.0.0"
    ), patch("droidreaver.installer.get_pinned_version", return_value=None):
        outdated = get_tool_status(adb, cfg, fetch_latest=True)
    assert outdated["status"] == "outdated"

    with patch("droidreaver.installer.get_tool_version", return_value="2.0.0"), patch(
        "droidreaver.installer.get_latest_version", return_value="2.0.0"
    ), patch("droidreaver.installer.get_pinned_version", return_value=None), patch(
        "droidreaver.installer._tool_has_install_artifacts", return_value=True
    ):
        ok = get_tool_status(adb, cfg, fetch_latest=True)
    assert ok["status"] == "ok"

    with patch("droidreaver.installer.get_tool_version", return_value="1.0.0"), patch(
        "droidreaver.installer.get_latest_version", return_value="1.0.0"
    ), patch("droidreaver.installer.get_pinned_version", return_value="1.0.0"):
        pinned = get_tool_status(adb, cfg, fetch_latest=True)
    assert pinned["status"] == "pinned"
