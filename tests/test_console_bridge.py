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


# -- ConsoleSession.ready ----------------------------------------------------


def _stub_ready(monkeypatch, *, running=True, rooted=True, user="root") -> dict:
    """Make ConsoleSession.ready() hit fakes, not a real device. Returns a call recorder."""
    calls: dict = {}
    monkeypatch.setattr(cs, "push_frida_server",
                        lambda cfg, *, serial=None, start=True: calls.update(serial=serial, start=start))
    monkeypatch.setattr("droidreaver.device.frida_server_status",
                        lambda cfg, serial: SimpleNamespace(running=running, device_rooted=rooted,
                                                            user=user, runs_as_root=(user == "root")))
    return calls


def test_console_session_ready_pushes_and_reports_root(monkeypatch) -> None:
    calls = _stub_ready(monkeypatch)
    st = cs.ConsoleSession({}, serial=SERIAL, package=PKG).ready()
    assert calls == {"serial": SERIAL, "start": True}
    assert st["frida_server_running"] is True and st["runs_as_root"] is True
    assert st["frida_version"] == "16.0.0"


def test_console_session_ready_needs_a_device() -> None:
    with pytest.raises(cs.ConsoleBridgeError, match="no device"):
        cs.ConsoleSession({}, serial=None).ready()


def test_console_session_ready_needs_a_frida_runtime(monkeypatch) -> None:
    monkeypatch.setattr(cs, "get_active_frida_version", lambda cfg: None)
    with pytest.raises(cs.ConsoleBridgeError, match="no active Frida runtime"):
        cs.ConsoleSession({}, serial=SERIAL).ready()


def test_console_session_ready_wraps_push_failure(monkeypatch) -> None:
    def boom(cfg, *, serial=None, start=True):
        raise RuntimeError("adb exploded")
    monkeypatch.setattr(cs, "push_frida_server", boom)
    with pytest.raises(cs.ConsoleBridgeError, match="ready failed: adb exploded"):
        cs.ConsoleSession({}, serial=SERIAL).ready()


# -- console.ready adapter (consequential, lab-auto) -------------------------


def _lab_state(store: SessionStore, tmp_path: Path, *, lab_auto: bool):
    apk = tmp_path / "ready.apk"
    apk.write_bytes(fixture_apk())
    scope = Scope(sha256_file(apk), PKG, "lab", permitted_devices=(SERIAL,),
                  confirmed_at="t", lab_auto=lab_auto)
    s = store.create(apk, scope, depth=Depth.BASIC, droidreaver_version="t")
    with store.open(s.id) as st:
        st.set_status(SessionStatus.RUNNING, actor="system")
        yield st


@pytest.fixture
def lab_state(store, tmp_path):
    yield from _lab_state(store, tmp_path, lab_auto=True)


@pytest.fixture
def manual_state(store, tmp_path):
    yield from _lab_state(store, tmp_path, lab_auto=False)


def test_ready_is_consequential_and_lab_auto() -> None:
    from droidreaver.assessment.gateway import get_spec
    from droidreaver.assessment.models import Risk
    spec = get_spec("console.ready")
    assert spec.risk is Risk.CONSEQUENTIAL and spec.lab_auto is True


def test_ready_runs_under_lab_auto_and_reports_root(lab_state, monkeypatch) -> None:
    _stub_ready(monkeypatch)
    r = ToolGateway(lab_state, prereq_check=_ok_prereqs).invoke("console.ready", {})
    assert r.status is ToolStatus.OK
    assert r.data["verb"] == "ready" and r.data["runs_as_root"] is True
    assert "frida-ready" in r.summary


def test_ready_warns_when_not_running_as_root(lab_state, monkeypatch) -> None:
    _stub_ready(monkeypatch, running=True, rooted=True, user="uid_2000")
    r = ToolGateway(lab_state, prereq_check=_ok_prereqs).invoke("console.ready", {})
    assert r.status is ToolStatus.OK and r.data["runs_as_root"] is False
    assert "NOT running as root" in r.summary


def test_ready_is_queued_without_lab_auto(manual_state, monkeypatch) -> None:
    _stub_ready(monkeypatch)
    r = ToolGateway(manual_state, prereq_check=_ok_prereqs).invoke("console.ready", {})
    assert r.status is ToolStatus.PENDING


def test_ready_denies_a_device_outside_scope(lab_state, monkeypatch) -> None:
    _stub_ready(monkeypatch)
    r = ToolGateway(lab_state, prereq_check=_ok_prereqs).invoke(
        "console.ready", {"device": "attacker-phone"})
    assert r.status is ToolStatus.DENIED and r.error_category is ErrorCategory.OUT_OF_SCOPE


# -- console.setup_frida adapter (host install, consequential, lab-auto) ------


def _stub_setup(monkeypatch, *, active="16.1.4") -> dict:
    """Make console.setup_frida hit fakes instead of downloading Frida. Returns a recorder."""
    calls: dict = {}
    monkeypatch.setattr("droidreaver.versions.use_frida_version",
                        lambda cfg, version, *, pin=True: calls.update(version=version, pin=pin) or Path("/venv"))
    monkeypatch.setattr("droidreaver.versions.get_active_frida_version", lambda cfg: active)
    return calls


def test_setup_frida_is_consequential_and_lab_auto() -> None:
    from droidreaver.assessment.gateway import get_spec
    from droidreaver.assessment.models import Risk
    spec = get_spec("console.setup_frida")
    assert spec.risk is Risk.CONSEQUENTIAL and spec.lab_auto is True


def test_setup_frida_installs_latest_by_default(lab_state, monkeypatch) -> None:
    calls = _stub_setup(monkeypatch)
    r = ToolGateway(lab_state, prereq_check=_ok_prereqs).invoke("console.setup_frida", {})
    assert r.status is ToolStatus.OK
    assert calls == {"version": "latest", "pin": True}
    assert r.data["frida_version"] == "16.1.4"


def test_setup_frida_passes_a_specific_version(lab_state, monkeypatch) -> None:
    calls = _stub_setup(monkeypatch, active="16.0.0")
    r = ToolGateway(lab_state, prereq_check=_ok_prereqs).invoke(
        "console.setup_frida", {"version": "16.0.0"})
    assert r.status is ToolStatus.OK and calls["version"] == "16.0.0"


def test_setup_frida_errors_when_no_runtime_results(lab_state, monkeypatch) -> None:
    _stub_setup(monkeypatch, active=None)
    r = ToolGateway(lab_state, prereq_check=_ok_prereqs).invoke("console.setup_frida", {})
    assert r.status is ToolStatus.ERROR and r.error_category is ErrorCategory.TOOL_ERROR


def test_setup_frida_is_queued_without_lab_auto(manual_state, monkeypatch) -> None:
    _stub_setup(monkeypatch)
    r = ToolGateway(manual_state, prereq_check=_ok_prereqs).invoke("console.setup_frida", {})
    assert r.status is ToolStatus.PENDING
