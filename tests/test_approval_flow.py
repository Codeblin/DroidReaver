"""Approved actions run during the run, and open requests are never mistaken for no progress."""

from __future__ import annotations

import json
import threading
from dataclasses import replace
from pathlib import Path

import pytest

from droidreaver.assessment import agent as agent_mod
from droidreaver.assessment import gateway as gw
from droidreaver.assessment import live
from droidreaver.assessment.agent import OPERATOR_INSTRUCTION, AgentLimits, StopReason, SupervisedAgent
from droidreaver.assessment.budget import Ledger
from droidreaver.assessment.gateway import ToolGateway, ToolOutcome
from droidreaver.assessment.llm import AccountedModel
from droidreaver.assessment.models import OPERATOR_ACTOR, Depth, Event, Scope, SessionStatus
from droidreaver.assessment.store import SessionState, SessionStore, sha256_file
from droidreaver.providers import CancelToken, Role, ToolCall
from droidreaver.providers.mock import MockProvider, Reply
from tests.axml_builder import fixture_apk

TOOLS = ("apk.inventory", "arsenal.install", "code.decompile")


class World:
    """A session where JADX is missing until the (fake) install has run."""

    def __init__(self, state: SessionState, monkeypatch) -> None:
        self.state = state
        self.apk = state.artifacts(kind="apk")[0].id
        self.have: set[str] = set()
        self.installs: list[str] = []
        self.install_started = threading.Event()
        self.install_gate: threading.Event | None = None
        gw.get_spec("arsenal.install")  # loads the adapters
        for name, handler in (("arsenal.install", self._install),
                              ("code.decompile", lambda c, p: ToolOutcome(summary="decompiled"))):
            monkeypatch.setitem(gw._SPECS, name, replace(gw.get_spec(name), handler=handler))
        monkeypatch.setattr(agent_mod, "APPROVAL_POLL_S", 0.01)

    def _install(self, ctx, params) -> ToolOutcome:
        self.install_started.set()
        if self.install_gate is not None:
            assert self.install_gate.wait(10)
        self.installs.append(params["tool"])
        self.have.add(params["tool"])
        return ToolOutcome(summary=f"Installed {params['tool']}", data={"tool": params["tool"]})

    def agent(self, script, *, wait=True, **limits) -> tuple[SupervisedAgent, MockProvider]:
        provider = MockProvider(script)
        model = AccountedModel(self.state, provider, pricing=None, max_retries=0)
        a = SupervisedAgent(
            self.state, model, gateway=ToolGateway(self.state, prereq_check=lambda n: n in self.have),
            tools=TOOLS, limits=AgentLimits(worker_min_calls=0, **limits), wait_for_approvals=wait,
        )
        return a, provider

    def decide(self, approve: bool = True) -> None:
        with SessionState(self.state.dir) as st:
            for a in st.approvals(status="pending"):
                st.decide_approval(a["id"], actor=OPERATOR_ACTOR, approve=approve,
                                   reason="" if approve else "not on this machine")

    def on_waiting(self, action) -> threading.Thread:
        """Run ``action`` once the agent reports that it waits for the operator."""
        def watch() -> None:
            with SessionState(self.state.dir) as st:
                for _ in range(1000):
                    if st.events(action="agent.waiting"):
                        return action()
                    threading.Event().wait(0.01)

        t = threading.Thread(target=watch, daemon=True)
        t.start()
        return t

    def runs(self, tool: str) -> list[str]:
        return [i["status"] for i in self.state.invocations() if i["tool"] == tool]


@pytest.fixture
def world(tmp_path: Path, monkeypatch):
    apk = tmp_path / "app.apk"
    apk.write_bytes(fixture_apk())
    store = SessionStore(tmp_path / "sessions")
    s = store.create(apk, Scope(sha256_file(apk), "com.example.app", "lab", confirmed_at="t",
                                allow_tool_install=True), depth=Depth.BASIC, droidreaver_version="t")
    with store.open(s.id) as st:
        Ledger(st).set_limits(max_cost_micros=None, max_tokens=5_000_000)
        yield World(st, monkeypatch)


_n = iter(range(10**6))


def call(name: str, **args) -> ToolCall:
    return ToolCall(f"c{next(_n)}", name, args)


def turn(*calls: ToolCall) -> Reply:
    return Reply(tool_calls=calls)


def then(action, *calls: ToolCall):
    """A model turn during which the operator does ``action``."""
    def step(_request):
        action()
        return turn(*calls)
    return step


def install() -> ToolCall:
    return call("arsenal_install", tool="jadx")


def finish() -> ToolCall:
    return call("finish", summary="done")


def user_text(request) -> str:
    return "\n".join(m.content for m in request.messages if m.role is Role.USER)


def test_an_approved_action_runs_at_the_next_step_and_unblocks_the_failed_call(world) -> None:
    decompile = {"apk": world.apk}
    a, provider = world.agent([
        turn(call("code_decompile", **decompile), install()),
        then(world.decide, call("code_decompile", **decompile)),  # refused: same call, still no JADX
        turn(call("code_decompile", **decompile)),
        turn(finish()),
    ])
    result = a.run()
    assert result.reason is StopReason.FINISHED
    assert world.installs == ["jadx"]
    assert world.runs("code.decompile") == ["error", "ok"]
    # The result, with its citable ID, reached the model before its next turn.
    assert "Installed jadx" not in user_text(provider.requests[1])
    text = user_text(provider.requests[2])
    ran = world.state.approvals()[0]["result"]["invocation_id"]
    assert "Installed jadx" in text and ran in text and "can be made again" in text


def test_it_also_runs_mid_run_without_a_live_view(world) -> None:
    a, _ = world.agent([turn(install()), then(world.decide, call("apk_inventory", apk=world.apk)),
                        turn(finish())], wait=False)
    assert a.run().reason is StopReason.FINISHED and world.installs == ["jadx"]


@pytest.mark.parametrize("parallel", [1, 2])
def test_workers_run_approved_actions_and_all_agents_can_retry(world, parallel) -> None:
    """The reported run: the install is approved while the workers start; both need JADX."""
    failed_root = call("code_decompile", apk=world.apk)

    def model(request):
        texts = user_text(request)
        tools = [json.loads(m.content) for m in request.messages if m.role is Role.TOOL]
        if "Your task (" in texts:
            if any(t.get("tool") == "code.decompile" and t["status"] == "ok" for t in tools):
                return turn(finish())
            return turn(call("code_decompile", apk=world.apk))
        if not tools:
            return turn(failed_root, install())
        if len(tools) == 2:
            world.decide()
            return turn(*(call("delegate", objective=o, areas=[]) for o in ("components", "storage")))
        return turn(finish())

    a, _ = world.agent([model] * 20, max_workers=2, max_parallel_workers=parallel)
    result = a.run()
    assert result.reason is StopReason.FINISHED
    assert [w["status"] for w in world.state.workers()] == ["completed", "completed"]
    assert world.installs == ["jadx"]  # once, whoever got to it first
    assert world.runs("code.decompile") == ["error", "ok"]  # and the retry is shared


def test_a_worker_that_starts_after_the_install_can_make_the_failed_call(world) -> None:
    """It never hears of the install, so the root's old failure must not be handed to it or block it."""
    decompile = {"apk": world.apk}
    root, _ = world.agent([], max_workers=2)
    assert root._dispatch(call("code_decompile", **decompile), closing=False)[0]["status"] == "error"
    root._dispatch(install(), closing=False)
    world.decide()
    assert root._run_approved() and world.installs == ["jadx"]  # and no agent has cleared the failure yet
    ledger = Ledger(world.state)
    late, other = (agent_mod.WorkerAgent(root, ledger.create_worker(
        objective=o, areas=[], skills=[], context=[], max_steps=5, share_pct=10)) for o in ("late", "other"))
    payload, made = late._dispatch(call("code_decompile", **decompile), closing=False)
    assert payload["status"] == "ok" and made
    shared, _ = other._dispatch(call("code_decompile", **decompile), closing=False)
    assert shared["reused"] and shared["invocation_id"] == payload["invocation_id"]
    assert world.runs("code.decompile") == ["error", "ok"]


def test_an_agent_gets_a_newer_result_than_the_failure_it_has_seen(world) -> None:
    decompile = {"apk": world.apk}
    root, _ = world.agent([], max_workers=2)
    ledger = Ledger(world.state)
    one, two = (agent_mod.WorkerAgent(root, ledger.create_worker(
        objective=o, areas=[], skills=[], context=[], max_steps=5, share_pct=10)) for o in ("one", "two"))
    assert one._dispatch(call("code_decompile", **decompile), closing=False)[0]["status"] == "error"
    world.have.add("jadx")
    root._calls.drop(next(iter(root._calls.snapshot())))  # what an agent that heard of the install does
    assert two._dispatch(call("code_decompile", **decompile), closing=False)[0]["status"] == "ok"
    again, made = one._dispatch(call("code_decompile", **decompile), closing=False)
    assert again["status"] == "ok" and again["reused"] and made


def test_running_out_of_other_work_waits_for_the_operator(world) -> None:
    a, _ = world.agent([turn(install()), Reply("hm"), Reply("hm"),
                        turn(call("code_decompile", apk=world.apk)), turn(finish())])
    seen = {}

    def act() -> None:
        with SessionState(world.state.dir) as st:
            seen.update(live.snapshot(st))
        world.decide()

    t = world.on_waiting(act)
    result = a.run()
    t.join(10)
    assert result.reason is StopReason.FINISHED and world.runs("code.decompile") == ["ok"]
    assert seen["waiting"] is True and len(seen["pending_approvals"]) == 1


def test_a_denial_ends_the_wait_and_real_dead_ends_still_stop(world) -> None:
    a, provider = world.agent([turn(install())] + [Reply("hm")] * 10)
    t = world.on_waiting(lambda: world.decide(False))
    result = a.run()
    t.join(10)
    assert result.reason is StopReason.NO_PROGRESS and world.installs == []
    assert result.steps == 6  # three idle turns, the denial, three more
    assert "not on this machine" in user_text(provider.requests[3])


def test_an_operator_message_ends_the_wait(world) -> None:
    def tell() -> None:
        with SessionState(world.state.dir) as st:
            st.add_event(Event(session_id=st.session().id, actor=OPERATOR_ACTOR, action=OPERATOR_INSTRUCTION,
                               result="root", data={"text": "look at the inventory instead"}))

    a, provider = world.agent([turn(install()), Reply("hm"), Reply("hm"),
                               then(world.decide, call("apk_inventory", apk=world.apk)), turn(finish())])
    t = world.on_waiting(tell)
    assert a.run().reason is StopReason.FINISHED
    t.join(10)
    assert "look at the inventory instead" in user_text(provider.requests[3])


def test_pause_and_cancel_end_the_wait_and_keep_the_request(world) -> None:
    def pause() -> None:
        with SessionState(world.state.dir) as st:
            st.set_status(SessionStatus.PAUSED, reason="operator")

    a, _ = world.agent([turn(install()), Reply("hm"), Reply("hm")])
    t = world.on_waiting(pause)
    result = a.run()
    t.join(10)
    assert result.reason is StopReason.SESSION_INACTIVE and result.status is SessionStatus.PAUSED

    a, _ = world.agent([turn(finish())])
    a.cancel = CancelToken()
    before = len(world.state.events(action="agent.waiting"))

    def cancel_when_waiting() -> None:
        with SessionState(world.state.dir) as st:
            for _ in range(1000):
                if len(st.events(action="agent.waiting")) > before:
                    break
                threading.Event().wait(0.01)
        a.cancel.cancel("ctrl+c")

    t = threading.Thread(target=cancel_when_waiting, daemon=True)
    t.start()
    assert a.run().reason is StopReason.CANCELLED
    t.join(10)
    assert [x["status"] for x in world.state.approvals()] == ["pending"]


def test_without_a_live_view_it_pauses_as_awaiting_approval(world) -> None:
    a, _ = world.agent([turn(install()), Reply("hm"), Reply("hm")], wait=False)
    result = a.run()
    assert result.reason is StopReason.AWAITING_APPROVAL and result.status is SessionStatus.PAUSED


def test_without_open_requests_three_idle_turns_still_stop(world) -> None:
    a, _ = world.agent([Reply("hm")] * 5)
    result = a.run()
    assert result.reason is StopReason.NO_PROGRESS and result.steps == 3


def test_an_idle_agent_waits_for_an_action_another_agent_is_running(world) -> None:
    a, _ = world.agent([Reply("hm")] * 3 + [turn(finish())])
    world.state.set_status(SessionStatus.RUNNING, actor="system")
    ToolGateway(world.state).invoke("arsenal.install", {"tool": "jadx"}, actor="root")
    world.decide()
    a._decisions_seen = set()
    world.install_gate = threading.Event()

    def other() -> None:
        with SessionState(world.state.dir) as st:
            with a._calls.running([x["id"] for x in st.approvals()]):
                ToolGateway(st).run_approved()

    t = threading.Thread(target=other, daemon=True)
    t.start()
    assert world.install_started.wait(10)
    done: list = []

    def stalled() -> None:
        with SessionState(world.state.dir) as st:
            b = SupervisedAgent(st, a.model, gateway=ToolGateway(st), tools=TOOLS, calls=a._calls)
            done.append(b._stalled())

    s = threading.Thread(target=stalled, daemon=True)
    s.start()
    s.join(0.2)
    assert s.is_alive() and not done  # not a dead end: the install is still running
    world.install_gate.set()
    t.join(10)
    s.join(10)
    assert done == [(True, StopReason.NO_PROGRESS)]


def test_a_stop_leaves_the_remaining_approvals_unused(world) -> None:
    world.state.set_status(SessionStatus.RUNNING, actor="system")
    g = ToolGateway(world.state)
    for tool in ("jadx", "apktool"):
        assert g.invoke("arsenal.install", {"tool": tool}, actor="root").status.value == "pending"
    world.decide()
    assert len(g.run_approved(stop=lambda: bool(world.installs))) == 1
    assert [x["status"] for x in world.state.approvals()] == ["consumed", "approved"]


def test_the_live_view_shows_approved_actions_and_the_stop_reason_in_words(world) -> None:
    a, _ = world.agent([turn(install()), Reply("hm"), Reply("hm")], wait=False)
    a.run()
    world.decide()
    snap = live.snapshot(world.state)
    assert snap["pending_approvals"] == [] and snap["waiting"] is False
    assert "1 approved, not run yet" in live.approved_text(snap) and "resume" in live.approved_text(snap)
    assert set(live.STOP_TEXT) == {r.value for r in StopReason}
    assert "need your approval" in live.stop_text(snap["run"]["reason"])
    tui = pytest.importorskip("droidreaver.assessment.tui")
    assert "1 approved, not run yet" in "".join(
        getattr(r, "plain", "") for r in tui._target_renderable(snap).renderables)
