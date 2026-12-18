"""Tests for the arsenal execution plane (M9.1): arsenal.list and arsenal.run."""

from __future__ import annotations

import os
import sys
from dataclasses import replace
from pathlib import Path

import pytest

from droidreaver.assessment import gateway as gw
from droidreaver.assessment.adapters import arsenal
from droidreaver.assessment.gateway import ToolGateway, get_spec
from droidreaver.assessment.models import ErrorCategory, Scope, SessionStatus, ToolStatus
from droidreaver.assessment.store import SessionStore, sha256_file
from droidreaver.assessment.models import Depth
from tests.axml_builder import fixture_apk

PKG = "com.example.app"

# A stand-in for a real arsenal tool: writes a file into {out} and prints a line.
_WRITER = (
    "import sys, pathlib; d = pathlib.Path(sys.argv[1]); d.mkdir(parents=True, exist_ok=True); "
    "(d / 'result.txt').write_text('decompiled'); print('ran ok')"
)
_SLEEPER = "import time; time.sleep(30)"


def _ok_prereqs(_name: str) -> bool:
    return True


@pytest.fixture
def store(tmp_path: Path) -> SessionStore:
    return SessionStore(tmp_path / "sessions")


@pytest.fixture
def state(store: SessionStore, tmp_path: Path):
    apk = tmp_path / "app.apk"
    apk.write_bytes(fixture_apk())
    s = store.create(apk, Scope(sha256_file(apk), PKG, "lab", confirmed_at="t"),
                     depth=Depth.BASIC, droidreaver_version="t")
    with store.open(s.id) as st:
        st.set_status(SessionStatus.RUNNING, actor="system")
        yield st


def _fake_tool(monkeypatch, program: str, *, needs_apk: bool = False) -> None:
    monkeypatch.setitem(arsenal.AGENT_RUNNABLE, "faketool", {"risk": "test", "needs_apk": needs_apk})
    monkeypatch.setattr(arsenal, "_resolve",
                        lambda name: ([sys.executable, "-c", program], os.environ.copy()))


def _apk_id(state) -> str:
    return state.artifacts(kind="apk")[0].id


# -- arsenal.list ------------------------------------------------------------


def test_list_reports_tools_and_what_is_runnable(state) -> None:
    r = ToolGateway(state, prereq_check=_ok_prereqs).invoke("arsenal.list")
    assert r.status is ToolStatus.OK
    names = {t["name"]: t for t in r.data["tools"]}
    assert "jadx" in names and names["jadx"]["agent_runnable"] is True
    # a dynamic tool exists but is not yet runnable by the agent
    assert names["frida"]["agent_runnable"] is False
    assert "jadx" in r.data["agent_runnable"]


def test_list_filters_by_category(state) -> None:
    r = ToolGateway(state, prereq_check=_ok_prereqs).invoke("arsenal.list", {"category": "static_analysis"})
    assert r.status is ToolStatus.OK
    assert r.data["tools"] and all(t["category"] == "static_analysis" for t in r.data["tools"])


# -- arsenal.run -------------------------------------------------------------


def test_run_rejects_a_tool_not_enabled_for_the_agent(state) -> None:
    r = ToolGateway(state, prereq_check=_ok_prereqs).invoke("arsenal.run", {"tool": "frida", "args": "--version"})
    assert r.status is ToolStatus.ERROR
    assert r.error_category is ErrorCategory.POLICY_DENIED
    assert "not enabled" in r.summary


def test_run_executes_and_stores_output_and_log(state, monkeypatch) -> None:
    _fake_tool(monkeypatch, _WRITER)
    r = ToolGateway(state, prereq_check=_ok_prereqs).invoke("arsenal.run", {"tool": "faketool", "args": "{out}"})
    assert r.status is ToolStatus.OK, r.summary
    assert r.data["returncode"] == 0 and r.data["output_files"] == 1
    assert "ran ok" in r.summary
    kinds = {state.artifact(a).kind for a in r.artifacts}
    assert arsenal.LOG_KIND in kinds and arsenal.OUTPUT_KIND in kinds


def test_run_times_out_and_is_killed(state, monkeypatch) -> None:
    _fake_tool(monkeypatch, _SLEEPER)
    fast = replace(get_spec("arsenal.run"), timeout_s=1.0)
    monkeypatch.setitem(gw._SPECS, "arsenal.run", fast)
    r = ToolGateway(state, prereq_check=_ok_prereqs).invoke("arsenal.run", {"tool": "faketool"})
    assert r.status is ToolStatus.TIMEOUT
    assert r.error_category is ErrorCategory.TIMEOUT


def test_run_apk_placeholder_needs_the_artifact(state, monkeypatch) -> None:
    _fake_tool(monkeypatch, _WRITER)
    r = ToolGateway(state, prereq_check=_ok_prereqs).invoke("arsenal.run", {"tool": "faketool", "args": "{apk}"})
    assert r.status is ToolStatus.ERROR
    assert r.error_category is ErrorCategory.INVALID_PARAMS and "{apk}" in r.summary


def test_run_substitutes_the_in_scope_apk_path(state, monkeypatch) -> None:
    # A program that echoes its argv so we can see the substituted path.
    _fake_tool(monkeypatch, "import sys; print(sys.argv[1])", needs_apk=True)
    r = ToolGateway(state, prereq_check=_ok_prereqs).invoke(
        "arsenal.run", {"tool": "faketool", "args": "{apk}", "apk": _apk_id(state)})
    assert r.status is ToolStatus.OK, r.summary
    assert r.data["returncode"] == 0


def test_run_denies_an_apk_from_another_session(state, store, tmp_path, monkeypatch) -> None:
    _fake_tool(monkeypatch, _WRITER, needs_apk=True)
    other_apk = tmp_path / "other.apk"
    other_apk.write_bytes(fixture_apk())
    other = store.create(other_apk, Scope(sha256_file(other_apk), PKG, "lab", confirmed_at="t"),
                         depth=Depth.BASIC, droidreaver_version="t")
    with store.open(other.id) as ost:
        foreign = ost.artifacts(kind="apk")[0].id
    r = ToolGateway(state, prereq_check=_ok_prereqs).invoke(
        "arsenal.run", {"tool": "faketool", "args": "{apk}", "apk": foreign})
    assert r.status is ToolStatus.DENIED and r.error_category is ErrorCategory.OUT_OF_SCOPE
