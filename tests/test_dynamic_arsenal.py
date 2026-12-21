"""Tests for M9.3: script.write (author scripts as artifacts) and arsenal.run_dynamic
(consequential, scope-bound execution of Frida/objection/medusa)."""

from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest

from droidreaver.assessment import gateway as gw
from droidreaver.assessment.adapters import arsenal
from droidreaver.assessment.gateway import ToolGateway, get_spec
from droidreaver.assessment.models import Depth, ErrorCategory, Risk, Scope, SessionStatus, ToolStatus
from droidreaver.assessment.store import SessionStore, sha256_file
from tests.axml_builder import fixture_apk

PKG = "com.example.app"
SERIAL = "emulator-5554"


def _ok_prereqs(_name: str) -> bool:
    return True


@pytest.fixture
def store(tmp_path: Path) -> SessionStore:
    return SessionStore(tmp_path / "sessions")


def _open_state(store: SessionStore, tmp_path: Path, *, device: bool, lab_auto: bool):
    apk = tmp_path / "app.apk"
    apk.write_bytes(fixture_apk())
    scope = Scope(sha256_file(apk), PKG, "lab", confirmed_at="t",
                  permitted_devices=(SERIAL,) if device else (), lab_auto=lab_auto)
    s = store.create(apk, scope, depth=Depth.BASIC, droidreaver_version="t")
    with store.open(s.id) as st:
        st.set_status(SessionStatus.RUNNING, actor="system")
        yield st


@pytest.fixture
def static_state(store, tmp_path):
    yield from _open_state(store, tmp_path, device=False, lab_auto=False)


@pytest.fixture
def lab_state(store, tmp_path):
    yield from _open_state(store, tmp_path, device=True, lab_auto=True)


@pytest.fixture
def manual_state(store, tmp_path):
    yield from _open_state(store, tmp_path, device=True, lab_auto=False)


# a fake dynamic tool that just echoes its argv, so we can see placeholder substitution
def _fake_dynamic(monkeypatch) -> None:
    monkeypatch.setitem(arsenal.AGENT_RUNNABLE_DYNAMIC, "faketool",
                        {"risk": "test", "needs_device": True})
    monkeypatch.setattr(arsenal, "_resolve",
                        lambda name: ([sys.executable, "-c", "import sys; print(' '.join(sys.argv[1:]))"],
                                      os.environ.copy()))


# -- script.write ------------------------------------------------------------


def test_script_write_stores_an_artifact_and_runs_nothing(static_state) -> None:
    g = ToolGateway(static_state, prereq_check=_ok_prereqs)
    r = g.invoke("script.write", {"name": "hook.js", "language": "frida-js",
                                  "content": "Java.perform(function(){});"})
    assert r.status is ToolStatus.OK
    assert r.artifacts, "the script is stored as an artifact"
    aid = r.artifacts[0]
    ref = static_state.artifact(aid)
    assert ref is not None and ref.kind == "agent-script"
    assert static_state.artifact_path(ref).read_text() == "Java.perform(function(){});"


def test_script_write_is_read_only_and_bounded(static_state) -> None:
    assert get_spec("script.write").risk is Risk.READ_ONLY
    g = ToolGateway(static_state, prereq_check=_ok_prereqs)
    # a default name is filled in when none is given
    assert g.invoke("script.write", {"language": "frida-js", "content": "x"}).status is ToolStatus.OK
    too_big = "x" * (64 * 1024 + 1)
    r = g.invoke("script.write", {"name": "big.js", "language": "js", "content": too_big})
    assert r.error_category is ErrorCategory.INVALID_PARAMS  # bounded (gateway or handler)


@pytest.mark.parametrize("params", [
    {"name": "../escape.js", "language": "js", "content": "x"},   # path traversal in the name
    {"name": "a/b.js", "language": "js", "content": "x"},         # path separator
    {"name": "ok.js", "language": "martian", "content": "x"},     # unknown language
    {"name": "ok.js", "language": "js", "content": ""},           # empty content
])
def test_script_write_rejects_bad_inputs(static_state, params) -> None:
    g = ToolGateway(static_state, prereq_check=_ok_prereqs)
    r = g.invoke("script.write", params)
    assert r.error_category is ErrorCategory.INVALID_PARAMS


# -- arsenal.run_dynamic -----------------------------------------------------


def test_run_dynamic_is_consequential_and_lab_auto() -> None:
    spec = get_spec("arsenal.run_dynamic")
    assert spec.risk is Risk.CONSEQUENTIAL and spec.lab_auto is True


def test_run_dynamic_refuses_a_tool_not_enabled_for_dynamic(lab_state) -> None:
    g = ToolGateway(lab_state, prereq_check=_ok_prereqs)
    r = g.invoke("arsenal.run_dynamic", {"tool": "jadx", "device": SERIAL})
    assert r.status is not ToolStatus.OK and r.error_category is ErrorCategory.POLICY_DENIED


def test_run_dynamic_is_queued_for_approval_without_lab_auto(manual_state, monkeypatch) -> None:
    _fake_dynamic(monkeypatch)
    g = ToolGateway(manual_state, prereq_check=_ok_prereqs)
    r = g.invoke("arsenal.run_dynamic", {"tool": "faketool", "device": SERIAL, "args": "-p {package}"})
    assert r.status is ToolStatus.PENDING  # not run; waits for the operator


def test_run_dynamic_runs_under_lab_auto_and_binds_scope(lab_state, monkeypatch) -> None:
    _fake_dynamic(monkeypatch)
    # a script to expose as {script}
    g = ToolGateway(lab_state, prereq_check=_ok_prereqs)
    sid = g.invoke("script.write", {"name": "h.js", "language": "frida-js", "content": "x"}).artifacts[0]
    r = g.invoke("arsenal.run_dynamic",
                 {"tool": "faketool", "device": SERIAL, "script": sid,
                  "args": "run -f {package} -s {device} -l {script}"})
    assert r.status is ToolStatus.OK
    # the fake tool echoes its argv to stdout; the run log's [stdout] shows scope-bound
    # substitutions (the command-line header still echoes the raw args, by design).
    log = next(lab_state.artifact_path(lab_state.artifact(a))
               for a in r.artifacts if lab_state.artifact(a).kind == "arsenal-log").read_text()
    stdout = log.split("[stdout]", 1)[1]
    assert f"-f {PKG}" in stdout and f"-s {SERIAL}" in stdout
    assert "{package}" not in stdout and "{device}" not in stdout and "{script}" not in stdout
    assert "h.js" in stdout  # {script} resolved to the script artifact path


def test_run_dynamic_refuses_a_device_outside_scope(lab_state, monkeypatch) -> None:
    _fake_dynamic(monkeypatch)
    g = ToolGateway(lab_state, prereq_check=_ok_prereqs)
    r = g.invoke("arsenal.run_dynamic", {"tool": "faketool", "device": "attacker-phone", "args": "x"})
    assert r.status is ToolStatus.DENIED and r.error_category is ErrorCategory.OUT_OF_SCOPE


# -- time-boxing: a live hook never exits on its own --------------------------


def test_run_dynamic_is_time_boxed_shorter_than_static() -> None:
    from droidreaver.assessment.adapters.arsenal import DYNAMIC_RUN_TIMEOUT_S, RUN_TIMEOUT_S
    spec = get_spec("arsenal.run_dynamic")
    assert spec.timeout_s == DYNAMIC_RUN_TIMEOUT_S
    assert DYNAMIC_RUN_TIMEOUT_S < RUN_TIMEOUT_S  # a hook is time-boxed; a static tool may run long


def _fake_timed_out_run(monkeypatch, *, stdout="hook: loaded\nhook: event A") -> None:
    """Make run_argv report a process that hit its time box (like a live Frida hook)."""
    import types
    proc = types.SimpleNamespace(stdout=stdout, stderr="", timed_out=True, duration_s=120.0, returncode=None)
    monkeypatch.setattr(arsenal, "run_argv", lambda *a, **k: proc)


def test_run_dynamic_timeout_returns_the_log_not_an_error(lab_state, monkeypatch) -> None:
    _fake_dynamic(monkeypatch)
    _fake_timed_out_run(monkeypatch)
    g = ToolGateway(lab_state, prereq_check=_ok_prereqs)
    r = g.invoke("arsenal.run_dynamic", {"tool": "faketool", "device": SERIAL, "args": "-p {package}"})
    assert r.status is ToolStatus.OK  # the window elapsing is the normal end of a live hook
    assert any("instrumentation window" in w for w in r.warnings)
    assert r.data["timed_out"] is True
    log = next(lab_state.artifact_path(lab_state.artifact(a))
               for a in r.artifacts if lab_state.artifact(a).kind == "arsenal-log").read_text()
    assert "hook: event A" in log  # the captured hook output survives the time box


def test_static_run_timeout_is_still_an_error(static_state, monkeypatch) -> None:
    # a read-only static tool that hangs is a real failure, not a time-boxed hook
    monkeypatch.setitem(arsenal.AGENT_RUNNABLE, "faketool", {"risk": "test"})
    monkeypatch.setattr(arsenal, "_resolve", lambda name: (["x"], {}))
    _fake_timed_out_run(monkeypatch)
    g = ToolGateway(static_state, prereq_check=_ok_prereqs)
    r = g.invoke("arsenal.run", {"tool": "faketool", "args": "--version"})
    assert r.status is not ToolStatus.OK and r.error_category is ErrorCategory.TIMEOUT


def test_arsenal_list_marks_dynamic_runnable_tools(static_state) -> None:
    g = ToolGateway(static_state, prereq_check=_ok_prereqs)
    r = g.invoke("arsenal.list", {})
    assert r.status is ToolStatus.OK
    assert "frida" in r.data["agent_runnable_dynamic"]
    frida = next(t for t in r.data["tools"] if t["name"] == "frida")
    assert frida["agent_runnable_dynamic"] is True and frida["agent_runnable"] is False


# -- arsenal.console (the interactive-console form) ---------------------------


# a fake console tool: print its argv, then echo whatever it reads from stdin (the fed commands)
def _fake_console(monkeypatch) -> None:
    monkeypatch.setitem(arsenal.CONSOLE_PROFILES, "faketool",
                        {"risk": "test", "needs_device": True,
                         "launch": ("-p", "{package}", "-d", "{device}"),
                         "prelude": ("PRELUDE",), "exit_cmd": "EXIT"})
    repl = "import sys; print('ARGV ' + ' '.join(sys.argv[1:])); sys.stdout.write(sys.stdin.read())"
    monkeypatch.setattr(arsenal, "_resolve",
                        lambda name: ([sys.executable, "-c", repl], os.environ.copy()))


def test_console_is_consequential_and_lab_auto() -> None:
    spec = get_spec("arsenal.console")
    assert spec.risk is Risk.CONSEQUENTIAL and spec.lab_auto is True
    assert spec.timeout_s == arsenal.DYNAMIC_RUN_TIMEOUT_S


def test_console_refuses_a_tool_without_a_console(lab_state) -> None:
    g = ToolGateway(lab_state, prereq_check=_ok_prereqs)
    r = g.invoke("arsenal.console", {"tool": "jadx", "device": SERIAL, "commands": "x"})
    assert r.status is not ToolStatus.OK and r.error_category is ErrorCategory.POLICY_DENIED


def test_console_is_queued_for_approval_without_lab_auto(manual_state, monkeypatch) -> None:
    _fake_console(monkeypatch)
    g = ToolGateway(manual_state, prereq_check=_ok_prereqs)
    r = g.invoke("arsenal.console", {"tool": "faketool", "device": SERIAL, "commands": "do_a\ndo_b"})
    assert r.status is ToolStatus.PENDING  # not run; waits for the operator


def test_console_refuses_a_device_outside_scope(lab_state, monkeypatch) -> None:
    _fake_console(monkeypatch)
    g = ToolGateway(lab_state, prereq_check=_ok_prereqs)
    r = g.invoke("arsenal.console", {"tool": "faketool", "device": "attacker-phone", "commands": "x"})
    assert r.status is ToolStatus.DENIED and r.error_category is ErrorCategory.OUT_OF_SCOPE


@pytest.mark.parametrize("commands", ["", "   \n  \n"])
def test_console_rejects_empty_commands(lab_state, monkeypatch, commands) -> None:
    _fake_console(monkeypatch)
    g = ToolGateway(lab_state, prereq_check=_ok_prereqs)
    r = g.invoke("arsenal.console", {"tool": "faketool", "device": SERIAL, "commands": commands})
    assert r.error_category is ErrorCategory.INVALID_PARAMS


def test_console_bounds_the_command_count(lab_state, monkeypatch) -> None:
    _fake_console(monkeypatch)
    g = ToolGateway(lab_state, prereq_check=_ok_prereqs)
    too_many = "\n".join(f"c{i}" for i in range(arsenal.MAX_CONSOLE_COMMANDS + 1))
    r = g.invoke("arsenal.console", {"tool": "faketool", "device": SERIAL, "commands": too_many})
    assert r.error_category is ErrorCategory.INVALID_PARAMS


def test_console_runs_under_lab_auto_feeds_commands_and_binds_scope(lab_state, monkeypatch) -> None:
    _fake_console(monkeypatch)
    g = ToolGateway(lab_state, prereq_check=_ok_prereqs)
    r = g.invoke("arsenal.console",
                 {"tool": "faketool", "device": SERIAL, "commands": "frida_cmd_one\nfrida_cmd_two"})
    assert r.status is ToolStatus.OK
    log = next(lab_state.artifact_path(lab_state.artifact(a))
               for a in r.artifacts if lab_state.artifact(a).kind == "arsenal-log").read_text()
    stdout = log.split("[stdout]", 1)[1]
    # launch argv bound to scope, placeholders resolved
    assert f"-p {PKG}" in stdout and f"-d {SERIAL}" in stdout
    assert "{package}" not in stdout and "{device}" not in stdout
    # the fed REPL script: prelude, both commands in order, then a clean exit
    assert "PRELUDE" in stdout and "EXIT" in stdout
    one = stdout.index("frida_cmd_one")
    two = stdout.index("frida_cmd_two")
    assert stdout.index("PRELUDE") < one < two < stdout.index("EXIT")


def test_console_offered_only_with_a_device() -> None:
    from droidreaver.assessment.agent import default_tools

    static = default_tools(Scope("h", PKG, "lab", confirmed_at="t", permitted_devices=()))
    with_device = default_tools(Scope("h", PKG, "lab", confirmed_at="t", permitted_devices=(SERIAL,)))
    assert "arsenal.console" not in static
    assert "arsenal.console" in with_device


def test_arsenal_list_marks_console_tools(static_state) -> None:
    g = ToolGateway(static_state, prereq_check=_ok_prereqs)
    r = g.invoke("arsenal.list", {})
    assert "frida" in r.data["agent_console"]
    frida = next(t for t in r.data["tools"] if t["name"] == "frida")
    assert frida["agent_console"] is True
