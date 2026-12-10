"""Small remaining-surface tests: config, registry, lockfile, medusa, help, main."""

from pathlib import Path
from unittest.mock import patch

import pytest
from click.testing import CliRunner

from droidreaver.cli import main
from droidreaver.config import META_KEY, ensure_config, is_ignored
from droidreaver.lockfile import _read_install_metadata
from droidreaver.medusa_modules import parse_med_module, resolve_bypass_script
from droidreaver.registry import get_pin_group_leader, get_tool, list_tools


def test_ensure_config_creates_file(tmp_path):
    path = tmp_path / "nested" / "droidreaver.toml"
    created = ensure_config(path)
    assert created == path
    assert path.is_file()
    again = ensure_config(path)
    assert again == path


def test_is_ignored():
    cfg = {"ignored": {"tools": ["ghidra"]}}
    assert is_ignored(cfg, "ghidra") is True
    assert is_ignored(cfg, "frida") is False


def test_get_tool_unknown_and_list_category():
    with pytest.raises(KeyError):
        get_tool("not-registered")
    static = list_tools("static_analysis")
    assert static
    assert all(t.category == "static_analysis" for t in static)


def test_pin_group_leader_without_frida():
    assert get_pin_group_leader({"jadx", "apktool"}) == "apktool"


def test_read_install_metadata(tmp_path):
    cfg = {
        "settings": {"install_dir": str(tmp_path)},
        META_KEY: {"root": str(tmp_path), "path": str(tmp_path / "t.toml")},
    }
    assert _read_install_metadata(cfg, "adb") is None
    meta = tmp_path / "adb" / ".droidreaver-install.json"
    meta.parent.mkdir(parents=True)
    meta.write_text("{not json", encoding="utf-8")
    assert _read_install_metadata(cfg, "adb") is None
    meta.write_text('{"sha256": "abc", "verified": true}', encoding="utf-8")
    data = _read_install_metadata(cfg, "adb")
    assert data["sha256"] == "abc"


def test_parse_med_module_requires_code(tmp_path):
    med = tmp_path / "x.med"
    med.write_text('{"Code": ""}', encoding="utf-8")
    with pytest.raises(ValueError):
        parse_med_module(med)


def test_resolve_bypass_script_bundled(tmp_path):
    scripts = tmp_path / "scripts"
    scripts.mkdir()
    js = scripts / "ssl_pinning_bypass.js"
    js.write_text("// ok\n", encoding="utf-8")
    cfg = {"settings": {"install_dir": str(tmp_path)}}
    path = resolve_bypass_script(cfg, "ssl_pinning_bypass.js", scripts)
    assert path == js
    with pytest.raises(FileNotFoundError):
        resolve_bypass_script(cfg, "missing.js", scripts)


def test_help_unknown_command_no_fuzzy():
    runner = CliRunner()
    result = runner.invoke(main, ["definitely-not-a-command-zzzz"])
    assert result.exit_code != 0


def test_main_module_imports():
    import droidreaver.__main__ as mod

    assert mod.main is main
