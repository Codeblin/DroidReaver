"""Tests for the console bridge (M9.2): ConsoleSession and the console.exec adapter."""

from __future__ import annotations

import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

from droidreaver import console_session as cs
from droidreaver.assessment.adapters import console_bridge as cb
from droidreaver.assessment.gateway import ToolGateway
from droidreaver.assessment.models import Depth, ErrorCategory, Scope, SessionStatus, ToolStatus
from droidreaver.assessment.store import SessionStore, sha256_file
from tests.axml_builder import fixture_apk

PKG = "com.example.app"
SERIAL = "emulator-5554"
PNG = b"\x89PNG\r\n\x1a\n" + b"fake-image-bytes"


def _ok_prereqs(_name: str) -> bool:
    return True


@pytest.fixture(autouse=True)
def _stub_console(monkeypatch):
    """Keep the bridge off any real adb/config."""
    monkeypatch.setattr(cb, "_config", lambda: {})
    monkeypatch.setattr(cs, "adb_path", lambda cfg: "adb")
    monkeypatch.setattr(cs, "build_run_env", lambda cfg: {})
    monkeypatch.setattr(cs, "get_active_frida_version", lambda cfg: "16.0.0")
    monkeypatch.setattr(cs, "check_frida_server_running", lambda cfg, serial: True)


@pytest.fixture
def store(tmp_path: Path) -> SessionStore:
    return SessionStore(tmp_path / "sessions")


@pytest.fixture
def state(store: SessionStore, tmp_path: Path):
    apk = tmp_path / "app.apk"
    apk.write_bytes(fixture_apk())
    s = store.create(apk, Scope(sha256_file(apk), PKG, "lab", permitted_devices=(SERIAL,), confirmed_at="t"),
                     depth=Depth.BASIC, droidreaver_version="t")
    with store.open(s.id) as st:
        st.set_status(SessionStatus.RUNNING, actor="system")
        yield st


# -- ConsoleSession ----------------------------------------------------------


def test_console_session_devices_and_status(monkeypatch) -> None:
    monkeypatch.setattr(cs, "list_devices", lambda cfg: [SERIAL])
    sess = cs.ConsoleSession({}, serial=SERIAL, package=PKG)
    assert sess.devices() == [SERIAL]
    st = sess.status()
    assert st["serial"] == SERIAL and st["frida_version"] == "16.0.0" and st["frida_server_running"] is True


def test_console_session_apps_maps_fields(monkeypatch) -> None:
    fake = [SimpleNamespace(identifier="com.a", name="A", pid=42),
            SimpleNamespace(identifier="com.b", name="B", pid=None)]
    monkeypatch.setattr(cs, "list_android_apps", lambda cfg, serial=None, query=None: fake)
    apps = cs.ConsoleSession({}, serial=SERIAL).apps()
    assert [a.identifier for a in apps] == ["com.a", "com.b"]
    assert apps[0].running is True and apps[1].running is False


def test_console_session_screenshot_returns_png(monkeypatch) -> None:
    monkeypatch.setattr(cs.subprocess, "run",
                        lambda *a, **k: SimpleNamespace(returncode=0, stdout=PNG, stderr=b""))
    assert cs.ConsoleSession({}, serial=SERIAL).screenshot() == PNG


def test_console_session_screenshot_needs_a_device() -> None:
    with pytest.raises(cs.ConsoleBridgeError, match="no device"):
        cs.ConsoleSession({}, serial=None).screenshot()


def test_console_session_screenshot_reports_failure(monkeypatch) -> None:
    monkeypatch.setattr(cs.subprocess, "run",
                        lambda *a, **k: SimpleNamespace(returncode=1, stdout=b"", stderr=b"no device"))
    with pytest.raises(cs.ConsoleBridgeError, match="screencap failed"):
        cs.ConsoleSession({}, serial=SERIAL).screenshot()


# -- console.exec adapter ----------------------------------------------------


def test_exec_devices(state, monkeypatch) -> None:
    monkeypatch.setattr(cs, "list_devices", lambda cfg: [SERIAL])
    r = ToolGateway(state, prereq_check=_ok_prereqs).invoke("console.exec", {"verb": "devices"})
    assert r.status is ToolStatus.OK and r.data["devices"] == [SERIAL]


def test_exec_apps_filters_and_counts(state, monkeypatch) -> None:
    fake = [SimpleNamespace(identifier="com.a", name="A", pid=7),
            SimpleNamespace(identifier="com.b", name="B", pid=None)]
    monkeypatch.setattr(cs, "list_android_apps", lambda cfg, serial=None, query=None: fake)
    r = ToolGateway(state, prereq_check=_ok_prereqs).invoke("console.exec", {"verb": "apps"})
    assert r.status is ToolStatus.OK and r.data["total"] == 2
    assert r.data["apps"][0] == {"package": "com.a", "name": "A", "pid": 7, "running": True}


def test_exec_status_uses_the_scope_device(state) -> None:
    r = ToolGateway(state, prereq_check=_ok_prereqs).invoke("console.exec", {"verb": "status"})
    assert r.status is ToolStatus.OK and r.data["serial"] == SERIAL and r.data["package"] == PKG


def test_exec_screenshot_stores_a_png_artifact(state, monkeypatch) -> None:
    monkeypatch.setattr(cs.subprocess, "run",
                        lambda *a, **k: SimpleNamespace(returncode=0, stdout=PNG, stderr=b""))
    r = ToolGateway(state, prereq_check=_ok_prereqs).invoke("console.exec", {"verb": "screenshot"})
    assert r.status is ToolStatus.OK and r.data["bytes"] == len(PNG)
    [art] = r.artifacts
    assert state.artifact(art).kind == cb.SCREENSHOT_KIND


def test_exec_rejects_unknown_verb(state) -> None:
    r = ToolGateway(state, prereq_check=_ok_prereqs).invoke("console.exec", {"verb": "hook"})
    assert r.status is ToolStatus.ERROR and r.error_category is ErrorCategory.INVALID_PARAMS


def test_exec_denies_a_device_outside_scope(state) -> None:
    r = ToolGateway(state, prereq_check=_ok_prereqs).invoke(
        "console.exec", {"verb": "status", "device": "attacker-phone"})
    assert r.status is ToolStatus.DENIED and r.error_category is ErrorCategory.OUT_OF_SCOPE


def test_exec_needs_a_device_when_none_in_scope(store, tmp_path, monkeypatch) -> None:
    apk = tmp_path / "nodev.apk"
    apk.write_bytes(fixture_apk())
    s = store.create(apk, Scope(sha256_file(apk), PKG, "lab", confirmed_at="t"),
                     depth=Depth.BASIC, droidreaver_version="t")
    with store.open(s.id) as st:
        st.set_status(SessionStatus.RUNNING, actor="system")
        r = ToolGateway(st, prereq_check=_ok_prereqs).invoke("console.exec", {"verb": "screenshot"})
    assert r.status is ToolStatus.ERROR and r.error_category is ErrorCategory.INVALID_PARAMS
