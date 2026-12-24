"""M6 slice 3: queued per-action approvals for consequential tools (decision D12)."""

from __future__ import annotations

import json
import sqlite3
from dataclasses import replace
from datetime import timedelta
from pathlib import Path

import pytest
from click.testing import CliRunner

from droidreaver.assessment import gateway as gw
from droidreaver.assessment import store as store_mod
from droidreaver.assessment.agent import AgentLimits, StopReason, SupervisedAgent
from droidreaver.assessment.budget import Ledger
from droidreaver.assessment.gateway import ParamSpec, ToolGateway, ToolOutcome, ToolSpec
from droidreaver.assessment.llm import AccountedModel
from droidreaver.assessment.models import (
    APPROVAL_TTL_MINUTES,
    OPERATOR_ACTOR,
    ApprovalStatus,
    Depth,
    ErrorCategory,
    Risk,
    Scope,
    SessionStatus,
    ToolStatus,
    params_hash,
)
from droidreaver.assessment.report import build_report, render_markdown
from droidreaver.assessment.store import SCHEMA_VERSION, SessionStore, StoreError, sha256_file
from droidreaver.providers import Role, ToolCall
from droidreaver.providers.mock import MockProvider, Reply
from tests.axml_builder import fixture_apk

PKG = "com.example.app"
SERIAL = "emulator-5554"
TOOL = "test.start_activity"
WIRE = "test_start_activity"


@pytest.fixture
def store(tmp_path: Path) -> SessionStore:
    return SessionStore(tmp_path / "sessions")


@pytest.fixture
def sid(store: SessionStore, tmp_path: Path) -> str:
    apk = tmp_path / "app.apk"
    apk.write_bytes(fixture_apk())
    s = store.create(apk, Scope(sha256_file(apk), PKG, "lab", permitted_devices=(SERIAL,), confirmed_at="t"),
                     depth=Depth.BASIC, droidreaver_version="t")
    with store.open(s.id) as st:
        Ledger(st).set_limits(max_cost_micros=None, max_tokens=2_000_000)
    return s.id


@pytest.fixture
def state(store, sid):
    with store.open(sid) as st:
        yield st


class FakeDevice:
    """A fake consequential tool: records every run and what the store said at that moment."""

    def __init__(self) -> None:
        self.runs: list[dict] = []
        self.state = None
        self.fail_with: BaseException | None = None

    def handler(self, ctx, params):
        consumed = [a["id"] for a in ctx.state.approvals(status=ApprovalStatus.CONSUMED.value)]
        self.runs.append({"params": dict(params), "consumed_at_run": consumed})
        if self.fail_with is not None:
            raise self.fail_with
        return ToolOutcome(summary=f"started {params['component']} on {params['device']}",
                           data={"component": params["component"]})


@pytest.fixture
def device(monkeypatch) -> FakeDevice:
    fake = FakeDevice()
    spec = ToolSpec(
        TOOL, "1", "Start an exported activity of the target on a device", Risk.CONSEQUENTIAL, fake.handler,
        params={"device": ParamSpec("device", description="serial"),
                "component": ParamSpec("str", description="activity"),
                "wait": ParamSpec("bool", required=False, default=False)},
        preview=lambda p: f"adb -s {p['device']} shell am start -n {PKG}/{p['component']}",
    )
    monkeypatch.setitem(gw._SPECS, TOOL, spec)
    return fake


def _gateway(state) -> ToolGateway:
    return ToolGateway(state, prereq_check=lambda name: True)


def _running(state) -> None:
    if state.session().status is not SessionStatus.RUNNING:
        state.set_status(SessionStatus.RUNNING, actor="system")


def _request(state, component: str = ".MainActivity", **extra):
    _running(state)
    return _gateway(state).invoke(TOOL, {"device": SERIAL, "component": component, **extra}, actor="root")


def _shift_clock(monkeypatch, minutes: float) -> None:
    real = store_mod._clock
    monkeypatch.setattr(store_mod, "_clock", lambda: real() + timedelta(minutes=minutes))


# -- requests ---------------------------------------------------------------------------


def test_a_consequential_call_is_queued_bound_to_the_exact_call_and_not_run(state, device) -> None:
    r = _request(state)
    assert r.status is ToolStatus.PENDING and device.runs == []
    assert "has not run" in r.summary
    a = state.approval(r.data["approval_id"])
    assert a["status"] == "pending" and a["tool"] == TOOL and a["tool_version"] == "1"
    assert a["risk"] == "consequential" and a["device"] == SERIAL and a["requested_by"] == "root"
    # Bound to the normalized parameters: the omitted default is part of what is approved.
    assert a["params"] == {"device": SERIAL, "component": ".MainActivity", "wait": False}
    assert a["params_hash"] == params_hash(a["params"])
    assert a["preview"] == f"adb -s {SERIAL} shell am start -n {PKG}/.MainActivity"
    assert a["request_invocation"] == r.invocation_id
    # The pending invocation is recorded but is not evidence.
    assert state.invocation(r.invocation_id)["status"] == "pending"
    assert "did not succeed" in state.check_evidence([r.invocation_id])
    [ev] = state.events(action="approval.requested")
    assert ev.correlation_id == a["id"] and ev.data["params_hash"] == a["params_hash"]


def test_identical_requests_share_one_approval_and_different_ones_do_not(state, device) -> None:
    first = _request(state).data["approval_id"]
    assert _request(state).data["approval_id"] == first
    assert _request(state, wait=False).data["approval_id"] == first  # default spelled out: same call
    other = _request(state, component=".Other").data["approval_id"]
    assert other != first
    assert len(state.approvals()) == 2


def test_out_of_scope_device_and_missing_tools_are_refused_before_any_request(state, device, monkeypatch) -> None:
    _running(state)
    r = _gateway(state).invoke(TOOL, {"device": "someone-elses-phone", "component": ".A"})
    assert r.status is ToolStatus.DENIED and r.error_category is ErrorCategory.OUT_OF_SCOPE
    r = _gateway(state).invoke(TOOL, {"component": ".A"})
    assert r.error_category is ErrorCategory.INVALID_PARAMS
    monkeypatch.setitem(gw._SPECS, TOOL, replace(gw._SPECS[TOOL], requires=("frida",)))
    r = ToolGateway(state, prereq_check=lambda name: False).invoke(TOOL, {"device": SERIAL, "component": ".A"})
    assert r.status is ToolStatus.ERROR and r.error_category is ErrorCategory.UNAVAILABLE
    assert state.approvals() == [] and device.runs == []


def test_inactive_session_queues_nothing(state, device) -> None:
    r = _gateway(state).invoke(TOOL, {"device": SERIAL, "component": ".A"})  # session is initializing: fine
    assert r.status is ToolStatus.PENDING
    state.set_status(SessionStatus.RUNNING)
    state.set_status(SessionStatus.PAUSED)
    r = _gateway(state).invoke(TOOL, {"device": SERIAL, "component": ".B"})
    assert r.status is ToolStatus.DENIED and len(state.approvals()) == 1


# -- decisions --------------------------------------------------------------------------


def test_only_the_operator_can_decide(state, device) -> None:
    aid = _request(state).data["approval_id"]
    for actor in ("root", "system", "w-20260101T000000-abcdef"):
        with pytest.raises(StoreError, match="only the operator"):
            state.decide_approval(aid, actor=actor, approve=True)
    assert state.approval(aid)["status"] == "pending"


def test_approval_expires_sixty_minutes_after_it_is_granted(state, device, monkeypatch) -> None:
    aid = _request(state).data["approval_id"]
    a = state.decide_approval(aid, actor=OPERATOR_ACTOR, approve=True, reason="lab emulator")
    assert a["status"] == "approved" and APPROVAL_TTL_MINUTES == 60
    [d] = a["decisions"]
    assert d["actor"] == "operator" and d["reason"] == "lab emulator"
    _shift_clock(monkeypatch, 59)
    assert state.approval(aid)["status"] == "approved"
    _shift_clock(monkeypatch, 61)
    assert state.approval(aid)["status"] == "expired"
    assert _gateway(state).run_approved() == [] and device.runs == []
    with pytest.raises(StoreError, match="expired"):
        state.decide_approval(aid, actor=OPERATOR_ACTOR, approve=True)
    # Expired is not a refusal: the agent may ask again, and that is a new request.
    again = _request(state).data["approval_id"]
    assert again != aid and state.approval(again)["status"] == "pending"


def test_denial_needs_a_reason_is_final_and_refuses_the_same_call_later(state, device) -> None:
    aid = _request(state).data["approval_id"]
    with pytest.raises(StoreError, match="needs a reason"):
        state.decide_approval(aid, actor=OPERATOR_ACTOR, approve=False)
    a = state.decide_approval(aid, actor=OPERATOR_ACTOR, approve=False, reason="not on this build")
    assert a["status"] == "denied" and not a["revoked"]
    with pytest.raises(StoreError, match="denied"):
        state.decide_approval(aid, actor=OPERATOR_ACTOR, approve=True)
    r = _request(state)
    assert r.status is ToolStatus.DENIED and "not on this build" in r.summary
    assert len(state.approvals()) == 1
    # A different call is still a new request.
    assert _request(state, component=".Other").status is ToolStatus.PENDING


def test_an_unused_approval_can_be_revoked(state, device) -> None:
    aid = _request(state).data["approval_id"]
    state.decide_approval(aid, actor=OPERATOR_ACTOR, approve=True)
    a = state.decide_approval(aid, actor=OPERATOR_ACTOR, approve=False, reason="changed my mind")
    assert a["status"] == "denied" and a["revoked"]
    assert _gateway(state).run_approved() == [] and device.runs == []
    assert state.events(action="approval.denied")[-1].data["revoked"] is True


def test_approvals_are_per_session(store, sid, tmp_path, device) -> None:
    apk = tmp_path / "other.apk"
    apk.write_bytes(fixture_apk())
    other = store.create(apk, Scope(sha256_file(apk), PKG, "lab", permitted_devices=(SERIAL,), confirmed_at="t"),
                         depth=Depth.BASIC, droidreaver_version="t")
    with store.open(sid) as st:
        aid = _request(st).data["approval_id"]
    with store.open(other.id) as st:
        with pytest.raises(StoreError, match="no approval request"):
            st.decide_approval(aid, actor=OPERATOR_ACTOR, approve=True)
        assert st.approval(aid) is None


def test_no_approval_on_a_finished_session(state, device) -> None:
    aid = _request(state).data["approval_id"]
    state.set_status(SessionStatus.COMPLETED)
    with pytest.raises(StoreError, match="nothing will run"):
        state.decide_approval(aid, actor=OPERATOR_ACTOR, approve=True)


# -- execution --------------------------------------------------------------------------


def test_an_approved_action_runs_once_and_is_consumed_before_it_runs(state, device) -> None:
    aid = _request(state).data["approval_id"]
    state.decide_approval(aid, actor=OPERATOR_ACTOR, approve=True)
    [(rec, result)] = _gateway(state).run_approved()
    assert result.ok and result.data == {"component": ".MainActivity"}
    assert device.runs == [{"params": {"device": SERIAL, "component": ".MainActivity", "wait": False},
                            "consumed_at_run": [aid]}]
    a = state.approval(aid)
    assert a["status"] == "consumed" and a["consumed"]["invocation_id"] == result.invocation_id
    assert a["result"]["status"] == "ok"
    inv = state.invocation(result.invocation_id)
    assert inv["actor"] == "system"
    assert state.check_evidence([result.invocation_id]) is None  # system-run results are evidence
    # Single use: nothing runs a second time, and it cannot be consumed again.
    assert _gateway(state).run_approved() == [] and len(device.runs) == 1
    with pytest.raises(StoreError, match="consumed"):
        state.consume_approval(aid, actor="system", invocation_id="i-20260101T000000-abcdef")
    actions = [e.action for e in state.events() if e.correlation_id == aid]
    assert actions == ["approval.requested", "approval.approved", "approval.consumed", "approval.executed"]


def test_a_crash_while_running_never_replays_the_action(state, device) -> None:
    aid = _request(state).data["approval_id"]
    state.decide_approval(aid, actor=OPERATOR_ACTOR, approve=True)
    device.fail_with = KeyboardInterrupt()  # escapes the gateway like a hard stop
    with pytest.raises(KeyboardInterrupt):
        _gateway(state).run_approved()
    device.fail_with = None
    assert _gateway(state).run_approved() == []
    assert len(device.runs) == 1
    a = state.approval(aid)
    assert a["status"] == "consumed" and a["result"] is None  # taken, never finished: reported as not run


def test_a_handler_error_still_consumes_the_approval(state, device) -> None:
    aid = _request(state).data["approval_id"]
    state.decide_approval(aid, actor=OPERATOR_ACTOR, approve=True)
    device.fail_with = RuntimeError("adb went away")
    [(_, result)] = _gateway(state).run_approved()
    assert result.status is ToolStatus.ERROR and state.approval(aid)["status"] == "consumed"


@pytest.mark.parametrize("change, fragment", [
    ({"version": "2"}, "now version 2"),
    ({"risk": Risk.READ_ONLY}, "now read-only"),
])
def test_the_binding_is_checked_again_before_running(state, device, monkeypatch, change, fragment) -> None:
    aid = _request(state).data["approval_id"]
    state.decide_approval(aid, actor=OPERATOR_ACTOR, approve=True)
    monkeypatch.setitem(gw._SPECS, TOOL, replace(gw._SPECS[TOOL], **change))
    [(_, result)] = _gateway(state).run_approved()
    assert result.status is ToolStatus.DENIED and fragment in result.summary
    assert device.runs == [] and state.approval(aid)["status"] == "consumed"


def test_changed_defaults_do_not_match_the_approved_hash(state, device, monkeypatch) -> None:
    aid = _request(state).data["approval_id"]
    state.decide_approval(aid, actor=OPERATOR_ACTOR, approve=True)
    params = dict(gw._SPECS[TOOL].params)
    params["extra"] = ParamSpec("str", required=False, default="new")
    monkeypatch.setitem(gw._SPECS, TOOL, replace(gw._SPECS[TOOL], params=params))
    [(_, result)] = _gateway(state).run_approved()
    assert result.status is ToolStatus.DENIED and "parameters differ" in result.summary
    assert device.runs == []


def test_approval_records_are_append_only(state, device) -> None:
    aid = _request(state).data["approval_id"]
    state.decide_approval(aid, actor=OPERATOR_ACTOR, approve=True)
    _gateway(state).run_approved()
    db = sqlite3.connect(state.dir / "state.db")
    try:
        for sql in ("UPDATE approvals SET params_json = '{}'", "DELETE FROM approvals",
                    "UPDATE approval_decisions SET decision = 'approved'", "DELETE FROM approval_decisions",
                    "UPDATE approval_consumptions SET invocation_id = 'x'", "DELETE FROM approval_consumptions"):
            with pytest.raises(sqlite3.IntegrityError):
                db.execute(sql)
        with pytest.raises(sqlite3.IntegrityError):  # one consumption per request, at the database level
            db.execute("INSERT INTO approval_consumptions VALUES (?, 's', 'x', 'i', 't')", (aid,))
    finally:
        db.close()


def test_schema_has_the_approval_and_exploit_tables(state) -> None:
    assert SCHEMA_VERSION == 12
    db = sqlite3.connect(state.dir / "state.db")
    try:
        tables = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
    finally:
        db.close()
    assert {"approvals", "approval_decisions", "approval_consumptions", "exploits"} <= tables


# -- agent --------------------------------------------------------------------------------


def _call(name: str, n: int = 0, **args) -> ToolCall:
    return ToolCall(f"c{n}-{name}", name, args)


def _agent(state, script, **kw):
    provider = MockProvider(script)
    model = AccountedModel(state, provider, pricing=None, max_retries=0)
    agent = SupervisedAgent(state, model, gateway=_gateway(state),
                            tools=("apk.manifest", TOOL), **kw)
    return agent, provider


def test_agent_run_pauses_for_approval_and_the_system_runs_it_on_resume(state, device) -> None:
    script = [
        Reply(tool_calls=(_call(WIRE, 1, device=SERIAL, component=".MainActivity"),)),
        Reply(tool_calls=(_call("finish", 2, summary="asked to start the activity"),)),
    ]
    agent, provider = _agent(state, script)
    result = agent.run()
    assert result.reason is StopReason.AWAITING_APPROVAL and result.status is SessionStatus.PAUSED
    assert device.runs == []
    [a] = state.approvals()
    assert a["requested_by"] == "root" and a["id"] in result.detail
    # The model saw a pending result, and the tool is described as consequential.
    sent = provider.requests[0]
    assert any("Consequential" in d.description for d in sent.tools if d.name == WIRE)
    assert "Consequential tools" in sent.messages[0].content
    tool_msgs = [json.loads(m.content) for m in provider.requests[1].messages if m.role is Role.TOOL]
    assert tool_msgs[-1]["status"] == "pending"

    # Resuming with nothing decided runs nothing and pauses again.
    agent, provider = _agent(state, [Reply(tool_calls=(_call("finish", 3, summary="still waiting"),))])
    assert agent.run().reason is StopReason.AWAITING_APPROVAL and device.runs == []
    assert a["id"] in provider.requests[0].messages[1].content

    state.decide_approval(a["id"], actor=OPERATOR_ACTOR, approve=True)

    def observe(req):
        briefing = req.messages[1].content
        assert "Approved actions run by the system" in briefing
        inv = state.approval(a["id"])["result"]["invocation_id"]
        assert inv in briefing
        return Reply(tool_calls=(_call("record_observation", 4, title="Activity starts without login",
                                       detail="The approved start succeeded.", component=".MainActivity",
                                       evidence=[inv]),
                                 _call("finish", 5, summary="validated")))

    agent, _ = _agent(state, [observe])
    result = agent.run()
    assert len(device.runs) == 1 and device.runs[0]["consumed_at_run"] == [a["id"]]
    assert result.reason is StopReason.FINISHED and result.status is SessionStatus.COMPLETED
    assert len(result.observations) == 1
    [ev] = [e for e in state.events(action="approvals.resumed") if e.data["executed"]]
    assert ev.data["executed"][0]["approval"] == a["id"] and ev.actor == "root"


def test_a_denied_request_is_shown_and_the_run_can_complete(state, device) -> None:
    aid = _request(state).data["approval_id"]
    state.set_status(SessionStatus.PAUSED)
    state.decide_approval(aid, actor=OPERATOR_ACTOR, approve=False, reason="production device")

    def check(req):
        assert "production device" in req.messages[1].content
        return Reply(tool_calls=(_call(WIRE, 1, device=SERIAL, component=".MainActivity"),
                                 _call("finish", 2, summary="done")))

    agent, provider = _agent(state, [check])
    result = agent.run()
    assert result.reason is StopReason.FINISHED and result.status is SessionStatus.COMPLETED
    assert device.runs == [] and len(state.approvals()) == 1


def test_the_agent_has_no_way_to_approve(state, device) -> None:
    agent, provider = _agent(state, [Reply(tool_calls=(_call("finish", 1, summary="x"),))])
    agent.run()
    names = {d.name for d in provider.requests[0].tools}
    assert not {n for n in names if "approv" in n or "deny" in n or "consume" in n}
    # Without a consequential tool on offer, the system prompt has no approval rules.
    plain = SupervisedAgent(state, AccountedModel(state, MockProvider([]), pricing=None), tools=("apk.manifest",))
    assert "Consequential tools" not in plain._system_prompt()


def test_a_worker_request_is_recorded_under_the_worker(state, device) -> None:
    def delegate(req):
        return Reply(tool_calls=(_call("delegate", 1, objective="start the main activity", areas=[],
                                       max_steps=2),))

    script = [
        delegate,
        Reply(tool_calls=(_call(WIRE, 2, device=SERIAL, component=".MainActivity"),)),
        Reply(tool_calls=(_call("finish", 3, summary="asked"),)),
        Reply(tool_calls=(_call("finish", 4, summary="root done"),)),
    ]
    agent, provider = _agent(state, script, limits=AgentLimits(max_workers=1, worker_min_calls=0))
    result = agent.run()
    [a] = state.approvals()
    assert a["requested_by"].startswith("w-")
    assert "Consequential tools" in provider.requests[1].messages[0].content
    assert result.reason is StopReason.AWAITING_APPROVAL and device.runs == []


# -- report and CLI ----------------------------------------------------------------------


def test_report_lists_every_request_with_its_decisions_and_result(state, device) -> None:
    ran = _request(state).data["approval_id"]
    state.decide_approval(ran, actor=OPERATOR_ACTOR, approve=True, reason="lab")
    _gateway(state).run_approved()
    waiting = _request(state, component=".Waiting").data["approval_id"]
    denied = _request(state, component=".Denied").data["approval_id"]
    state.decide_approval(denied, actor=OPERATOR_ACTOR, approve=False, reason="out of rules")
    report = build_report(state)
    assert report["format_version"] == "12"
    assert report["counts"]["approvals"] == 3
    assert report["counts"]["approvals_by_status"] == {"consumed": 1, "denied": 1, "pending": 1}
    text = " ".join(report["limitations"])
    assert ran in text and waiting in text and denied in text
    md = render_markdown(report)
    assert "## Approvals" in md and "am start -n" in md and "out of rules" in md
    assert next(a for a in report["approvals"] if a["id"] == ran)["result"]["status"] == "ok"


def test_report_without_approvals_has_no_section(state) -> None:
    report = build_report(state)
    assert report["counts"]["approvals"] == 0 and "## Approvals" not in render_markdown(report)


@pytest.fixture
def cli_env(store, monkeypatch):
    from droidreaver import session_cli

    monkeypatch.setattr(session_cli, "_store", lambda: (store, {"settings": {}}))
    return store


def _cli(*args: str, input: str | None = None):
    from droidreaver.cli import main

    return CliRunner().invoke(main, ["--no-banner", "session", *args], input=input)


def _init_scope(cli_env, tmp_path: Path, *extra: str):
    """Run `session init` through the CLI and return the stored scope of the new session."""
    apk = tmp_path / "app.apk"
    apk.write_bytes(fixture_apk())
    r = _cli("init", str(apk), "--package", PKG, "--authorized-by", "lab", "--yes", *extra)
    assert r.exit_code == 0, r.output
    sid = cli_env.list_ids()[-1]
    with cli_env.open(sid) as st:
        return st.session().scope


def test_init_enables_lab_auto_by_default_with_a_device(cli_env, tmp_path) -> None:
    scope = _init_scope(cli_env, tmp_path, "--device", SERIAL)
    assert scope.lab_auto is True


def test_init_no_lab_auto_flag_queues_actions(cli_env, tmp_path) -> None:
    scope = _init_scope(cli_env, tmp_path, "--device", SERIAL, "--no-lab-auto")
    assert scope.lab_auto is False


def test_init_without_a_device_leaves_lab_auto_off(cli_env, tmp_path) -> None:
    scope = _init_scope(cli_env, tmp_path)
    assert scope.permitted_devices == () and scope.lab_auto is False


def test_init_lab_auto_without_a_device_is_an_error(cli_env, tmp_path) -> None:
    apk = tmp_path / "app.apk"
    apk.write_bytes(fixture_apk())
    r = _cli("init", str(apk), "--package", PKG, "--authorized-by", "lab", "--yes", "--lab-auto")
    assert r.exit_code != 0
    assert "needs at least one --device" in r.output


def test_init_records_additional_packages(cli_env, tmp_path) -> None:
    scope = _init_scope(cli_env, tmp_path, "--also-package", "com.example.helper",
                        "--also-package", "com.example.sdk")
    assert scope.permitted_packages == ("com.example.helper", "com.example.sdk")
    assert scope.permits_package("com.example.helper")
    assert not scope.permits_package("com.other.app")


def test_cli_lists_approves_and_denies(cli_env, sid, device) -> None:
    with cli_env.open(sid) as st:
        aid = _request(st).data["approval_id"]
        other = _request(st, component=".Other").data["approval_id"]

    r = _cli("approvals", sid)
    assert r.exit_code == 0, r.output
    assert aid in r.output and "pending" in r.output
    [listed, _] = json.loads(_cli("approvals", sid, "--json").output)
    assert listed["id"] == aid and "am start -n" in listed["preview"]

    r = _cli("approve", aid, "--session", sid)
    assert r.exit_code == 2 and "must be confirmed" in r.output
    r = _cli("approve", aid, "--session", sid, "--yes", "--reason", "lab emulator")
    assert r.exit_code == 0, r.output
    assert "Approved" in r.output and "session run" in r.output
    assert _cli("approve", aid, "--session", sid, "--yes").exit_code == 1  # not pending any more

    r = _cli("deny", other, "--session", sid)
    assert r.exit_code == 2 and "--reason" in r.output
    r = _cli("deny", other, "--session", sid, "--reason", "not needed")
    assert r.exit_code == 0 and "Denied" in r.output
    r = _cli("deny", aid, "--session", sid, "--reason", "revoke")
    assert r.exit_code == 0 and "Revoked" in r.output

    r = _cli("approvals", sid)
    assert "No approval requests waiting" in r.output
    r = _cli("approvals", sid, "--all", "--json")
    assert {a["status"] for a in json.loads(r.output)} == {"denied"}
    r = _cli("show", sid)
    assert r.exit_code == 0 and "Approval requests" in r.output
    assert _cli("approve", "ap-20260101T000000-abcdef", "--session", sid, "--yes").exit_code == 1


def test_cli_tool_command_queues_a_consequential_tool(cli_env, sid, device, monkeypatch) -> None:
    monkeypatch.setattr(gw, "_default_prereq_check", lambda name: True)
    r = _cli("tool", sid, TOOL, "-p", f"device={SERIAL}", "-p", "component=.A")
    assert r.exit_code == 1 and "PENDING" in r.output and "session approvals" in r.output
    assert device.runs == []
