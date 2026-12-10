"""Extra coverage for utils helpers (no live GitHub)."""

import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest
import requests

from droidreaver import utils
from droidreaver.utils import (
    detect_cpu_arch,
    detect_platform,
    detect_system_package_manager,
    extract_release_version,
    get_github_default_branch,
    get_installed_version,
    get_latest_github_release,
    github_get,
    github_headers,
    human_category,
    npm_show_version,
    parse_version,
    pip_show_version,
    run_cmd,
)


def test_parse_version_empty():
    assert parse_version(None) is None
    assert parse_version("") is None
    assert parse_version("no version here") is None


def test_github_headers_with_token(monkeypatch):
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    assert "Authorization" not in github_headers()
    monkeypatch.setenv("GITHUB_TOKEN", "ghp_test")
    assert github_headers()["Authorization"] == "Bearer ghp_test"


def test_github_get_uses_cache(tmp_path, monkeypatch):
    cache = tmp_path / "c.json"
    monkeypatch.setattr(utils, "_cache_key", lambda url: cache)
    cache.write_text(
        json.dumps({"body": {"ok": True}, "_cached_at": 9_999_999_999}),
        encoding="utf-8",
    )
    assert github_get("https://example.invalid") == {"ok": True}


def test_github_get_writes_cache(tmp_path, monkeypatch):
    cache = tmp_path / "c.json"
    monkeypatch.setattr(utils, "_cache_key", lambda url: cache)

    class Resp:
        def raise_for_status(self):
            return None

        def json(self):
            return {"tag_name": "v1.0.0"}

    with patch("droidreaver.utils.requests.get", return_value=Resp()):
        body = github_get("https://api.github.com/repos/x/y", use_cache=True)
    assert body["tag_name"] == "v1.0.0"
    assert cache.is_file()


def test_get_latest_github_release_falls_back_to_tags():
    http = requests.HTTPError()
    http.response = SimpleNamespace(status_code=404)

    def fake_get(url, **kwargs):
        if url.endswith("/releases/latest"):
            raise http
        return [{"name": "v9.9.9"}]

    with patch("droidreaver.utils.github_get", side_effect=fake_get):
        release = get_latest_github_release("owner/repo")
    assert release["tag_name"] == "v9.9.9"
    assert extract_release_version(release) == "9.9.9"


def test_get_github_default_branch():
    with patch("droidreaver.utils.github_get", return_value={"default_branch": "develop"}):
        assert get_github_default_branch("o/r") == "develop"
    with patch("droidreaver.utils.github_get", return_value=[]):
        assert get_github_default_branch("o/r") == "main"


def test_get_installed_version_from_cmd():
    proc = SimpleNamespace(returncode=0, stdout="gitleaks version 8.30.1\n", stderr="")
    with patch("droidreaver.utils.run_cmd", return_value=proc):
        assert get_installed_version("gitleaks version") == "8.30.1"


def test_detect_platform_and_arch(monkeypatch):
    monkeypatch.setattr(utils.sys, "platform", "win32")
    assert detect_platform() == "windows"
    monkeypatch.setattr(utils.sys, "platform", "darwin")
    assert detect_platform() == "macos"
    monkeypatch.setattr(utils.sys, "platform", "linux")
    assert detect_platform() == "linux"

    monkeypatch.setattr(utils.platform, "machine", lambda: "AMD64")
    assert detect_cpu_arch() == "x64"
    monkeypatch.setattr(utils.platform, "machine", lambda: "aarch64")
    assert detect_cpu_arch() == "arm64"
    monkeypatch.setattr(utils.platform, "machine", lambda: "i686")
    assert detect_cpu_arch() == "x86"


def test_detect_system_package_manager(monkeypatch):
    monkeypatch.setattr(utils.shutil, "which", lambda name: "brew" if name == "brew" else None)
    assert detect_system_package_manager() == "brew"
    monkeypatch.setattr(
        utils.shutil, "which", lambda name: "/usr/bin/apt" if name == "apt" else None
    )
    assert detect_system_package_manager() == "apt"
    monkeypatch.setattr(utils.shutil, "which", lambda name: None)
    assert detect_system_package_manager() is None


def test_human_category():
    assert human_category("dynamic_analysis") == "Dynamic Analysis"


def test_npm_and_pip_show_version():
    npm = SimpleNamespace(returncode=0, stdout="`-- apk-mitm@1.2.3\n", stderr="")
    with patch("droidreaver.utils.run_cmd", return_value=npm):
        assert npm_show_version("apk-mitm") == "1.2.3"
    pip = SimpleNamespace(returncode=0, stdout="Name: frida\nVersion: 17.1.0\n", stderr="")
    with patch("droidreaver.utils.load_pip_package_versions", return_value={}), patch(
        "droidreaver.utils.run_cmd", return_value=pip
    ):
        assert pip_show_version("frida") == "17.1.0"


def test_run_cmd_timeout():
    with patch(
        "droidreaver.utils.subprocess.run",
        side_effect=utils.subprocess.TimeoutExpired(cmd="sleep", timeout=0.01),
    ):
        result = run_cmd(["sleep", "99"], timeout=0.01)
    assert result.returncode == 124
