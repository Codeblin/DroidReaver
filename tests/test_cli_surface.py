"""CLI command surface tests (mocked installs, no device)."""

from pathlib import Path
from unittest.mock import MagicMock, patch

from click.testing import CliRunner

from droidreaver.cli import (
    _print_info_catalog,
    _registry_tool_name,
    _resolve_tool_name,
    _suggest_tools,
    main,
)
from droidreaver.installer import InstallError
from droidreaver.registry import get_tool


def _toml() -> str:
    return (
        '[settings]\nadb_path = "adb"\ninstall_dir = ".droidreaver/tools"\n\n'
        "[pins]\n\n[ignored]\ntools = []\n"
    )


def test_resolve_and_suggest_tool_names():
    assert _resolve_tool_name("frida") == "frida"
    assert _resolve_tool_name("FRIDA") == "frida"
    assert _resolve_tool_name("no-such-tool-xyz") is None
    assert "frida" in _suggest_tools("fri")
    assert _suggest_tools("zzzzzzzz") == []


def test_registry_tool_name_from_alias():
    assert _registry_tool_name("frida-ps") == "frida-tools"
    assert _registry_tool_name("adb") == "adb"


def test_print_info_catalog_empty_category():
    _print_info_catalog("not_a_category")


def test_version_and_no_banner():
    runner = CliRunner()
    result = runner.invoke(main, ["--version"])
    assert result.exit_code == 0
    result = runner.invoke(main, ["--no-banner"])
    assert result.exit_code == 0
    assert "droidreaver --help" in result.output


def test_info_unknown_and_catalog():
    runner = CliRunner()
    with runner.isolated_filesystem():
        Path("droidreaver.toml").write_text(_toml(), encoding="utf-8")
        unknown = runner.invoke(main, ["info", "zzzz-not-a-tool"])
        assert unknown.exit_code == 1
        catalog = runner.invoke(main, ["info"])
        assert catalog.exit_code == 0
        assert "frida" in catalog.output.lower() or "Frida" in catalog.output


def test_info_frida_offline_network(monkeypatch):
    runner = CliRunner()
    with runner.isolated_filesystem():
        Path("droidreaver.toml").write_text(_toml(), encoding="utf-8")
        with patch("droidreaver.cli.get_latest_version", return_value="17.25.2"), patch(
            "droidreaver.cli.get_tool_version", return_value="17.25.2"
        ):
            result = runner.invoke(main, ["info", "frida"])
        assert result.exit_code == 0
        assert "Frida" in result.output or "frida" in result.output


def test_install_unknown_and_missing_name():
    runner = CliRunner()
    with runner.isolated_filesystem():
        Path("droidreaver.toml").write_text(_toml(), encoding="utf-8")
        missing = runner.invoke(main, ["install"])
        assert missing.exit_code == 1
        unknown = runner.invoke(main, ["install", "not-a-tool"])
        assert unknown.exit_code == 1


def test_install_tool_success():
    runner = CliRunner()
    with runner.isolated_filesystem():
        Path("droidreaver.toml").write_text(_toml(), encoding="utf-8")
        with patch("droidreaver.cli.install_tools", return_value=[]):
            result = runner.invoke(main, ["install", "adb"])
        assert result.exit_code == 0
        assert "adb" in result.output


def test_install_tool_error():
    runner = CliRunner()
    with runner.isolated_filesystem():
        Path("droidreaver.toml").write_text(_toml(), encoding="utf-8")
        with patch("droidreaver.cli.install_tools", side_effect=InstallError("boom")):
            result = runner.invoke(main, ["install", "adb"])
        assert result.exit_code == 1
        assert "boom" in result.output


def test_uninstall_unknown():
    runner = CliRunner()
    with runner.isolated_filesystem():
        Path("droidreaver.toml").write_text(_toml(), encoding="utf-8")
        result = runner.invoke(main, ["uninstall", "nope", "-y"])
        assert result.exit_code == 1


def test_uninstall_ok():
    runner = CliRunner()
    removed = MagicMock(removed=["/tmp/gitleaks"], notes=["done"])
    with runner.isolated_filesystem():
        Path("droidreaver.toml").write_text(_toml(), encoding="utf-8")
        with patch("droidreaver.cli.uninstall_tool", return_value=removed):
            result = runner.invoke(main, ["uninstall", "gitleaks", "-y"])
        assert result.exit_code == 0
        assert "gitleaks" in result.output.lower() or "Removed" in result.output


def test_status_offline(monkeypatch):
    runner = CliRunner()

    def fake_status(tool, cfg, *, fetch_latest=True):
        return {
            "tool": tool,
            "installed": None,
            "latest": None,
            "pinned": None,
            "status": "manual" if tool.install_method == "manual" else "missing",
            "ignored": False,
        }

    with runner.isolated_filesystem():
        Path("droidreaver.toml").write_text(_toml(), encoding="utf-8")
        with patch("droidreaver.cli.get_tool_status", side_effect=fake_status), patch(
            "droidreaver.cli.get_tool_version", return_value=None
        ), patch("droidreaver.cli.warm_version_cache"):
            result = runner.invoke(main, ["status", "--offline"])
        assert result.exit_code == 0
        assert "Offline" in result.output
        assert "Frida not installed" in result.output


def test_env_and_profile_and_versions():
    runner = CliRunner()
    with runner.isolated_filesystem():
        Path("droidreaver.toml").write_text(_toml(), encoding="utf-8")
        env = runner.invoke(main, ["env"])
        assert env.exit_code == 0
        profiles = runner.invoke(main, ["profile"])
        assert profiles.exit_code == 0
        with patch("droidreaver.cli.print_versions_report"):
            versions = runner.invoke(main, ["versions"])
        assert versions.exit_code == 0
        versions_other = runner.invoke(main, ["versions", "jadx"])
        assert versions_other.exit_code == 0
        assert "frida" in versions_other.output.lower()


def test_profile_show():
    runner = CliRunner()
    with runner.isolated_filesystem():
        Path("droidreaver.toml").write_text(_toml(), encoding="utf-8")
        with patch("droidreaver.cli.get_tool_version", return_value=None), patch(
            "droidreaver.cli.warm_version_cache"
        ):
            result = runner.invoke(main, ["profile", "show", "minimal"])
        assert result.exit_code == 0


def test_lock_and_restore_missing():
    runner = CliRunner()
    with runner.isolated_filesystem():
        Path("droidreaver.toml").write_text(_toml(), encoding="utf-8")
        with patch("droidreaver.cli.write_lock", return_value=Path("droidreaver.lock.toml")):
            locked = runner.invoke(main, ["lock"])
        assert locked.exit_code == 0
        with patch("droidreaver.cli.read_lock", return_value=None):
            restore = runner.invoke(main, ["restore", "-y"])
        assert restore.exit_code == 1


def test_doctor_and_fix_dry_run():
    runner = CliRunner()
    with runner.isolated_filesystem():
        Path("droidreaver.toml").write_text(_toml(), encoding="utf-8")
        with patch("droidreaver.cli.print_doctor_report", return_value=0):
            doctor = runner.invoke(main, ["doctor"])
        assert doctor.exit_code == 0
        with patch("droidreaver.cli.run_fix", return_value=0):
            fix = runner.invoke(main, ["fix", "--dry-run"])
        assert fix.exit_code == 0


def test_shell_without_tools_or_tty():
    runner = CliRunner()
    with runner.isolated_filesystem():
        Path("droidreaver.toml").write_text(_toml(), encoding="utf-8")
        empty = runner.invoke(main, ["shell"])
        assert empty.exit_code == 1
        with patch("droidreaver.cli.collect_tool_bin_paths", return_value=[Path("bin")]), patch(
            "droidreaver.cli.can_launch_interactive_shell", return_value=False
        ):
            no_tty = runner.invoke(main, ["shell"])
        assert no_tty.exit_code == 1
        assert "interactive" in no_tty.output.lower()


def test_update_requires_tool():
    runner = CliRunner()
    with runner.isolated_filesystem():
        Path("droidreaver.toml").write_text(_toml(), encoding="utf-8")
        result = runner.invoke(main, ["update"])
        assert result.exit_code == 1


def test_pin_unpin():
    runner = CliRunner()
    with runner.isolated_filesystem():
        Path("droidreaver.toml").write_text(_toml(), encoding="utf-8")
        pinned = runner.invoke(main, ["pin", "frida", "17.11.0"])
        assert pinned.exit_code == 0
        unpinned = runner.invoke(main, ["unpin", "frida"])
        assert unpinned.exit_code == 0
