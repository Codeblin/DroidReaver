"""Lab auto mode: pre-approved consequential device actions (maintainer decision 2026-12-16).

In a session whose scope has ``lab_auto`` set, a consequential tool marked
``lab_auto`` runs when called on an in-scope device, without a per-action
operator prompt. The audit trail is the same as a manual approval: a request,
an operator decision naming lab auto mode, a consumption and an execution.
Anything not marked lab_auto, an out-of-scope device, or an exact call the
operator already denied is still refused/queued.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from droidreaver.assessment import gateway as gw
from droidreaver.assessment.budget import Ledger
from droidreaver.assessment.gateway import ParamSpec, ToolGateway, ToolOutcome, ToolSpec
from droidreaver.assessment.models import (
    OPERATOR_ACTOR,
    ApprovalStatus,
    Depth,
    ErrorCategory,
    Risk,
    Scope,
    ScopeError,
    SessionStatus,
    ToolStatus,
)
from droidreaver.assessment.store import SessionStore, sha256_file
from tests.axml_builder import fixture_apk

PKG = "com.example.app"
SERIAL = "emulator-5554"
TOOL = "test.start_activity"


@pytest.fixture
def store(tmp_path: Path) -> SessionStore:
    return SessionStore(tmp_path / "sessions")


def _session(store, tmp_path, *, lab_auto: bool):
    apk = tmp_path / "app.apk"
    apk.write_bytes(fixture_apk())
    s = store.create(
        apk,
        Scope(sha256_file(apk), PKG, "lab", permitted_devices=(SERIAL,), confirmed_at="t", lab_auto=lab_auto),
        depth=Depth.BASIC, droidreaver_version="t",
    )
    with store.open(s.id) as st:
        Ledger(st).set_limits(max_cost_micros=None, max_tokens=2_000_000)
    return s.id


class FakeDevice:
    def __init__(self) -> None:
        self.runs: list[dict] = []

    def handler(self, ctx, params):
        self.runs.append(dict(params))
        return ToolOutcome(summary=f"started {params['component']}", data={"component": params["component"]})


@pytest.fixture
def device(monkeypatch) -> FakeDevice:
    fake = FakeDevice()
    spec = ToolSpec(
        TOOL, "1", "Start an exported activity", Risk.CONSEQUENTIAL, fake.handler, lab_auto=True,
        params={"device": ParamSpec("device", description="serial"),
                "component": ParamSpec("str", description="activity")},
        preview=lambda p: f"adb -s {p['device']} shell am start -n {PKG}/{p['component']}",
    )
    monkeypatch.setitem(gw._SPECS, TOOL, spec)
    return fake


def _gateway(state) -> ToolGateway:
    return ToolGateway(state, prereq_check=lambda name: True)


def _running(state) -> None:
    if state.session().status is not SessionStatus.RUNNING:
        state.set_status(SessionStatus.RUNNING, actor="system")


def test_scope_requires_a_device_for_lab_auto(tmp_path) -> None:
    with pytest.raises(ScopeError):
        Scope("a" * 64, PKG, "lab", confirmed_at="t", lab_auto=True).validate()


def test_lab_auto_runs_a_marked_action_without_a_prompt_and_leaves_a_full_audit_trail(store, tmp_path, device) -> None:
    sid = _session(store, tmp_path, lab_auto=True)
    with store.open(sid) as st:
        _running(st)
        r = _gateway(st).invoke(TOOL, {"device": SERIAL, "component": ".MainActivity"}, actor="root")
        assert r.status is ToolStatus.OK and device.runs == [{"device": SERIAL, "component": ".MainActivity"}]
        # The invocation is a real, citable result.
        assert st.invocation(r.invocation_id)["status"] == "ok"
        assert st.check_evidence([r.invocation_id]) is None  # a successful, citable result
        # One approval, approved by the operator (lab auto reason) and consumed once.
        [a] = st.approvals()
        assert a["status"] == ApprovalStatus.CONSUMED.value
        actions = {e.action for e in st.events()}
        assert {"approval.requested", "approval.approved", "approval.consumed", "approval.executed"} <= actions
        approved = st.events(action="approval.approved")[0]
        assert approved.actor == OPERATOR_ACTOR
        # The approve decision records the operator as actor.
        assert a["decisions"][0]["actor"] == OPERATOR_ACTOR
        assert "lab auto" in a["decisions"][0]["reason"].lower()


def test_without_lab_auto_the_same_action_is_queued(store, tmp_path, device) -> None:
    sid = _session(store, tmp_path, lab_auto=False)
    with store.open(sid) as st:
        _running(st)
        r = _gateway(st).invoke(TOOL, {"device": SERIAL, "component": ".MainActivity"}, actor="root")
        assert r.status is ToolStatus.PENDING and device.runs == []


def test_lab_auto_still_refuses_an_out_of_scope_device(store, tmp_path, device) -> None:
    sid = _session(store, tmp_path, lab_auto=True)
    with store.open(sid) as st:
        _running(st)
        r = _gateway(st).invoke(TOOL, {"device": "not-mine", "component": ".A"}, actor="root")
        assert r.status is ToolStatus.DENIED and r.error_category is ErrorCategory.OUT_OF_SCOPE
        assert device.runs == [] and st.approvals() == []


def test_lab_auto_does_not_cover_an_unmarked_tool(store, tmp_path, device, monkeypatch) -> None:
    from dataclasses import replace
    monkeypatch.setitem(gw._SPECS, TOOL, replace(gw._SPECS[TOOL], lab_auto=False))
    sid = _session(store, tmp_path, lab_auto=True)
    with store.open(sid) as st:
        _running(st)
        r = _gateway(st).invoke(TOOL, {"device": SERIAL, "component": ".A"}, actor="root")
        assert r.status is ToolStatus.PENDING and device.runs == []


def test_lab_auto_honours_an_earlier_denial_of_the_exact_call(store, tmp_path, device) -> None:
    sid = _session(store, tmp_path, lab_auto=True)
    with store.open(sid) as st:
        _running(st)
        # Queue the identical call once (as if from a non-lab path) and deny it.
        from droidreaver.assessment.models import params_hash
        rec = st.request_approval(
            session_id=sid, tool=TOOL, tool_version="1", risk="consequential",
            params={"device": SERIAL, "component": ".A"},
            params_hash=params_hash({"device": SERIAL, "component": ".A"}),
            device=SERIAL, preview="x", actor="root", invocation_id="i-x",
        )
        st.decide_approval(rec["id"], actor=OPERATOR_ACTOR, approve=False, reason="no")
        r = _gateway(st).invoke(TOOL, {"device": SERIAL, "component": ".A"}, actor="root")
        assert r.status is ToolStatus.DENIED and device.runs == []
