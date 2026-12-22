"""Agent-triggered install of a registry-vetted tool: gated, curated, operator-approved."""

from __future__ import annotations

from pathlib import Path

import pytest

from droidreaver.assessment.adapters import arsenal_install as AI
from droidreaver.assessment.agent import INSTALL_TOOLS, default_tools
from droidreaver.assessment.gateway import ToolFailure, ToolGateway
from droidreaver.assessment.models import (
    Depth,
    ErrorCategory,
    NetworkPolicy,
    Scope,
    SessionStatus,
    ToolStatus,
)
from droidreaver.assessment.store import SessionStore, sha256_file
from tests.axml_builder import fixture_apk

PKG = "com.example.app"


def _scope(apk: Path, *, allow: bool) -> Scope:
    return Scope(
        apk_sha256=sha256_file(apk), package_name=PKG, authorized_by="me", confirmed_at="t",
        network=NetworkPolicy.NONE, allow_tool_install=allow,
    )


# -- installable_problem: the three gates --------------------------------------------------

class _Sc:
    def __init__(self, allow: bool = True) -> None:
        self.allow_tool_install = allow


def test_install_refused_when_session_did_not_opt_in() -> None:
    problem = AI.installable_problem("radare2", _Sc(allow=False))
    assert problem and "not enabled" in problem


def test_unknown_tool_is_refused() -> None:
    assert AI.installable_problem("not-a-real-tool", _Sc()) is not None


def test_manual_install_tool_is_refused() -> None:
    # ilspy/apksigner are manual/SDK installs — not auto-installable.
    problem = AI.installable_problem("apksigner", _Sc())
    assert problem and "manual" in problem


def test_device_mutating_tools_are_refused() -> None:
    for name in ("frida", "objection", "adb", "scrcpy"):
        problem = AI.installable_problem(name, _Sc())
        assert problem and "device-mutating" in problem, name


def test_analysis_and_decoder_tools_are_installable() -> None:
    # The decoders and analysis tooling the agent actually needs.
    for name in ("radare2", "hermes-dec", "reflutter", "il2cppdumper", "jadx", "apktool", "nuclei",
                 "ghidra"):
        assert AI.installable_problem(name, _Sc()) is None, name


def test_installable_categories_exclude_device_and_network() -> None:
    assert "static_analysis" in AI.INSTALLABLE_CATEGORIES
    assert "apk_manipulation" in AI.INSTALLABLE_CATEGORIES
    assert "device_adb" not in AI.INSTALLABLE_CATEGORIES
    assert "dynamic_analysis" not in AI.INSTALLABLE_CATEGORIES


# -- offering gate -------------------------------------------------------------------------

def test_await_approvals_disabled_returns_immediately() -> None:
    from droidreaver.assessment.agent import SupervisedAgent

    class _A:
        wait_for_approvals = False
    out = SupervisedAgent._await_approvals(_A(), [])
    assert out == (False, None)


def test_await_approvals_runs_approved_and_continues() -> None:
    from droidreaver.assessment.agent import SupervisedAgent
    from droidreaver.assessment.models import ApprovalStatus, SessionStatus
    from droidreaver.providers import Message  # noqa: F401  (ensure import path exists)

    class _Result:
        invocation_id = "inv-1"
        status = type("S", (), {"value": "ok"})()
        summary = "Installed radare2"
        ok = True
        data = {"tool": "radare2"}

    class _State:
        def approvals(self, status=None):
            if status == ApprovalStatus.PENDING.value:
                return []
            return [{"id": "ap-1", "tool": "radare2", "status": ApprovalStatus.APPROVED.value}]

        def session(self):
            return type("Sess", (), {"status": SessionStatus.RUNNING})()

    class _Gateway:
        def run_approved(self, actor):
            return [({"id": "ap-1", "tool": "arsenal.install"}, _Result())]

    class _Cancel:
        cancelled = False

    class _Agent:
        wait_for_approvals = True
        state = _State()
        gateway = _Gateway()
        cancel = _Cancel()
        _inactive = ""
        _result = type("R", (), {"steps": 0})()
        limits = type("L", (), {"max_steps": 40})()
        def _event(self, *a, **k):
            pass
        def _clear_failed_dependents(self, installed):
            return f"{installed}: earlier calls can run again"

    messages: list = []
    keep_going, stop = SupervisedAgent._await_approvals(_Agent(), messages)
    assert keep_going is True and stop is None
    assert "Installed radare2" in messages[0].content
    # Calls refused earlier for lack of the tool are unblocked by an approved install too.
    assert messages[-1].content == "radare2: earlier calls can run again"


def test_await_approvals_stops_when_cancelled() -> None:
    from droidreaver.assessment.agent import StopReason, SupervisedAgent
    from droidreaver.assessment.models import ApprovalStatus

    class _State:
        def approvals(self, status=None):
            return [{"id": "ap-1", "tool": "radare2", "status": ApprovalStatus.PENDING.value}]

    class _Cancel:
        cancelled = True

    class _Agent:
        wait_for_approvals = True
        state = _State()
        cancel = _Cancel()
        _inactive = ""

    keep_going, stop = SupervisedAgent._await_approvals(_Agent(), [])
    assert keep_going is False and stop is StopReason.CANCELLED


def test_approval_banner_names_count_and_keys() -> None:
    from droidreaver.assessment import tui

    snap = {"pending_approvals": [
        {"id": "ap-1", "tool": "arsenal.install", "preview": "install radare2", "device": ""},
        {"id": "ap-2", "tool": "arsenal.install", "preview": "install il2cppdumper", "device": ""},
    ]}
    text = tui._approval_banner_renderable(snap).plain
    assert "APPROVAL" in text.upper()
    assert "2 waiting" in text
    assert "install radare2" in text
    assert "Ctrl+A" in text and "Ctrl+D" in text


def test_every_param_type_has_a_json_schema_mapping() -> None:
    # The agent builds a JSON schema for each offered tool's params; a param type with no
    # mapping KeyErrors a whole run (this regressed net.http's "host" and arsenal.install's "tool").
    from droidreaver.assessment.agent import _JSON_TYPES
    from droidreaver.assessment.gateway import PARAM_TYPES

    missing = set(PARAM_TYPES) - set(_JSON_TYPES)
    assert not missing, f"param types with no JSON-schema mapping: {sorted(missing)}"


def test_install_offered_only_when_opted_in() -> None:
    off = Scope(apk_sha256="a" * 64, package_name=PKG, authorized_by="me", confirmed_at="t")
    on = Scope(apk_sha256="a" * 64, package_name=PKG, authorized_by="me", confirmed_at="t",
               allow_tool_install=True)
    assert "arsenal.install" not in default_tools(off)
    assert "arsenal.install" in default_tools(on)
    assert INSTALL_TOOLS == ("arsenal.install",)


# -- scope persistence ---------------------------------------------------------------------

def test_scope_roundtrips_allow_tool_install() -> None:
    s = Scope(apk_sha256="a" * 64, package_name=PKG, authorized_by="me", confirmed_at="t",
              allow_tool_install=True)
    assert Scope.from_dict(s.to_dict()).allow_tool_install is True
    # Default (older sessions) migrates to False.
    assert Scope.from_dict({"apk_sha256": "a" * 64, "package_name": PKG,
                            "authorized_by": "me"}).allow_tool_install is False


# -- gateway enforcement (end to end) ------------------------------------------------------

@pytest.fixture
def _state_factory(tmp_path: Path):
    opened = []

    def make(allow: bool):
        apk = tmp_path / "app.apk"
        apk.write_bytes(fixture_apk())
        store = SessionStore(tmp_path / f"sessions-{allow}")
        s = store.create(apk, _scope(apk, allow=allow), depth=Depth.EXTENDED, droidreaver_version="t")
        cm = store.open(s.id)
        st = cm.__enter__()
        opened.append(cm)
        st.set_status(SessionStatus.RUNNING, actor="system")
        return st

    yield make
    for cm in opened:
        cm.__exit__(None, None, None)


def test_gateway_denies_install_when_not_opted_in(_state_factory) -> None:
    st = _state_factory(allow=False)
    r = ToolGateway(st, prereq_check=lambda n: True).invoke(
        "arsenal.install", {"tool": "radare2"}, actor="root")
    assert r.status is ToolStatus.DENIED and r.error_category is ErrorCategory.OUT_OF_SCOPE


def test_gateway_denies_device_tool_even_when_opted_in(_state_factory) -> None:
    st = _state_factory(allow=True)
    r = ToolGateway(st, prereq_check=lambda n: True).invoke(
        "arsenal.install", {"tool": "frida"}, actor="root")
    assert r.status is ToolStatus.DENIED and r.error_category is ErrorCategory.OUT_OF_SCOPE


def test_gateway_queues_allowed_install_for_approval(_state_factory) -> None:
    # Consequential + opted in + allowed tool => queued, never auto-run.
    st = _state_factory(allow=True)
    r = ToolGateway(st, prereq_check=lambda n: True).invoke(
        "arsenal.install", {"tool": "radare2"}, actor="root")
    assert r.status is ToolStatus.PENDING


def test_ghidra_install_waits_for_the_operator_even_in_lab_auto(tmp_path: Path) -> None:
    apk = tmp_path / "app.apk"
    apk.write_bytes(fixture_apk())
    scope = Scope(apk_sha256=sha256_file(apk), package_name=PKG, authorized_by="me", confirmed_at="t",
                  permitted_devices=("emulator-5554",),
                  allow_tool_install=True, lab_auto=True)
    store = SessionStore(tmp_path / "sessions")
    s = store.create(apk, scope, depth=Depth.EXTENDED, droidreaver_version="t")
    with store.open(s.id) as st:
        st.set_status(SessionStatus.RUNNING, actor="system")
        r = ToolGateway(st, prereq_check=lambda n: True).invoke(
            "arsenal.install", {"tool": "ghidra"}, actor="root")
        assert r.status is ToolStatus.PENDING


# -- handler (with a fake installer) -------------------------------------------------------

def test_handler_installs_and_reports(monkeypatch, _state_factory) -> None:
    calls = []
    monkeypatch.setattr(AI, "installable_problem", lambda name, scope: None)

    import droidreaver.assessment.gateway as gateway
    import droidreaver.installer as installer
    monkeypatch.setattr(installer, "install_tool",
                        lambda name, cfg, **kw: calls.append(name))
    # Success is defined by the tool being runnable, verified with the same check arsenal.list uses.
    monkeypatch.setattr(gateway, "_default_prereq_check", lambda n: True)
    monkeypatch.setattr(installer, "get_tool_version", lambda tool, cfg: "6.2.4")

    st = _state_factory(allow=True)
    session = st.session()

    class _Ctx:
        def __init__(self, s):
            self.session = s
    out = AI._handler(_Ctx(session), {"tool": "radare2"})
    assert calls == ["radare2"]
    assert out.data["tool"] == "radare2" and out.data["version"] == "6.2.4"
    assert out.data["satisfied"] is True
    assert "Installed radare2" in out.summary and "runnable through the arsenal" in out.summary
    assert any(f.kind == "install-record" for f in out.files)


def test_handler_reports_not_runnable_when_no_wrapper(monkeypatch, _state_factory) -> None:
    # The install runs without error but links no runnable wrapper: must be a precise error, never a
    # silent success that arsenal.list later contradicts.
    monkeypatch.setattr(AI, "installable_problem", lambda name, scope: None)
    import droidreaver.assessment.gateway as gateway
    import droidreaver.installer as installer
    monkeypatch.setattr(installer, "install_tool", lambda name, cfg, **kw: None)
    monkeypatch.setattr(gateway, "_default_prereq_check", lambda n: False)

    st = _state_factory(allow=True)

    class _Ctx:
        def __init__(self, s):
            self.session = s
    with pytest.raises(ToolFailure) as ei:
        AI._handler(_Ctx(st.session()), {"tool": "il2cppdumper"})
    assert ei.value.category is ErrorCategory.UNAVAILABLE
    msg = str(ei.value)
    assert "not runnable" in msg and "Il2CppDumper" in msg and "detection looks for" in msg


def test_handler_surfaces_install_failure(monkeypatch, _state_factory) -> None:
    monkeypatch.setattr(AI, "installable_problem", lambda name, scope: None)
    import droidreaver.installer as installer
    from droidreaver.installer import InstallError

    def boom(name, cfg, **kw):
        raise InstallError("network down")
    monkeypatch.setattr(installer, "install_tool", boom)

    st = _state_factory(allow=True)

    class _Ctx:
        def __init__(self, s):
            self.session = s
    with pytest.raises(ToolFailure) as ei:
        AI._handler(_Ctx(st.session()), {"tool": "radare2"})
    assert ei.value.category is ErrorCategory.UNAVAILABLE
