"""Runs end when the work is exhausted or a set budget is used up, and the operator can restart any agent."""

from __future__ import annotations

import threading
import time

import pytest

from droidreaver.assessment.agent import OPERATOR_INSTRUCTION, AgentLimits, StopReason, SupervisedAgent
from droidreaver.assessment.budget import Ledger
from droidreaver.assessment.gateway import ToolGateway
from droidreaver.assessment.live import snapshot, steps_text
from droidreaver.assessment.llm import AccountedModel
from droidreaver.assessment.models import OPERATOR_ACTOR, Event, SessionStatus
from droidreaver.assessment.store import SessionState
from droidreaver.providers import ToolCall
from droidreaver.providers.base import Role
from droidreaver.providers.mock import MockProvider, Reply
from tests.test_exploits import _cover_all_areas, _hyp_finding, _prove_agent, sid, store  # noqa: F401 - fixtures


@pytest.fixture
def state(store, sid):  # noqa: F811
    """A session without any budget."""
    with store.open(sid) as st:
        Ledger(st).set_limits(max_cost_micros=None, max_tokens=None)
        yield st


def _call(name: str, n: int, **args) -> Reply:
    return Reply(tool_calls=(ToolCall(f"c{n}", name, args),))


def _question(n: int) -> Reply:
    return _call("add_question", n, question=f"question {n}")


def _finish(n: int, **kw) -> Reply:
    return _call("finish", n, summary=f"done {n}", **kw)


def _agent(state, script, **limits):
    provider = MockProvider(script)
    agent = SupervisedAgent(state, AccountedModel(state, provider, pricing=None, max_retries=0),
                            gateway=ToolGateway(state, prereq_check=lambda n: True), tools=("apk.manifest",),
                            limits=AgentLimits(**limits))
    return agent, provider


def _text(request) -> str:
    return "\n".join(m.content or "" for m in request.messages)


def _write(st: SessionState, target: str, text: str) -> None:
    st.add_event(Event(session_id=st.session().id, actor=OPERATOR_ACTOR, action=OPERATOR_INSTRUCTION, result=target,
                       data={"text": text}))


class _ByAgent(MockProvider):
    """Workers run next to the root, so each kind of request gets its own script."""

    def __init__(self, root: list, side: list, workers: dict[str, list]) -> None:
        super().__init__(())
        self.root, self.side, self.workers = root, side, workers
        self.lock = threading.Lock()

    def complete(self, request, cancel=None):
        text = _text(request)
        with self.lock:
            key = next((k for k in self.workers if f"from the root agent:\n{k}" in text), None)
            script = self.workers[key] if key else self.side if "Text only." in text else self.root
            step = script.pop(0)
            self.requests.append(request)
        reply = step(request) if callable(step) else step
        return MockProvider([reply]).complete(request)


class _Dashboard:
    """Runs the agent on a thread like the dashboard does, with its own database connection."""

    def __init__(self, agent) -> None:
        self.agent, self.result = agent, None
        agent.stay_open = True

    def __enter__(self):
        self.view = SessionState(self.agent.state.dir)
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()
        return self

    def _run(self) -> None:
        # SQLite connections stay on the thread that made them.
        with SessionState(self.agent.state.dir) as st:
            self.agent.state = st
            self.agent.model = self.agent.model.for_actor("root", st)
            self.agent.gateway = self.agent.gateway.with_state(st)
            self.result = self.agent.run()

    def wait_idle(self, times: int = 1) -> dict:
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline:
            idle = [e for e in self.view.events() if e.action == "agent.idle"]
            if len(idle) >= times and (snap := snapshot(self.view))["idle"]:
                return snap
            time.sleep(0.02)
        raise AssertionError("the run did not become idle: " + str([e.action for e in self.view.events()][-12:]))

    def __exit__(self, *_exc) -> None:
        self.agent.cancel.cancel("operator quit (live view)")
        self.thread.join(20)
        self.view.close()
        assert not self.thread.is_alive()


# -- nothing but the work and the budget ends a run --------------------------------------


def test_a_run_has_no_step_limit_and_needs_no_budget(state) -> None:
    agent, _ = _agent(state, [_question(i) for i in range(90)] + [_finish(90)])
    result = agent.run()
    assert result.reason is StopReason.FINISHED and result.steps == 91


def test_an_explicit_step_limit_still_works(state) -> None:
    agent, _ = _agent(state, [_question(i) for i in range(5)], max_steps=2)
    assert agent.run().reason is StopReason.MAX_STEPS


def test_a_refused_finish_is_not_a_lack_of_progress(state) -> None:
    agent = _prove_agent(state, {"app-actions"})
    _cover_all_areas(agent, state)
    _hyp_finding(state)
    agent.model.provider = MockProvider([_finish(i) for i in range(5)])
    result = agent.run()
    assert (result.reason, result.steps) == (StopReason.FINISHED, 4)  # refused 3 times, then accepted


def test_an_agent_that_only_talks_still_stops(state) -> None:
    agent, _ = _agent(state, [Reply(content="thinking") for _ in range(5)])
    assert agent.run().reason is StopReason.NO_PROGRESS


def test_workers_are_unlimited_and_have_no_step_limit(state) -> None:
    script: list = []
    for i in range(10):
        script += [_call("delegate", 100 + i, objective=f"task {i}"), *[_question(1000 + 20 * i + k) for k in range(15)],
                   _finish(200 + i)]
    agent, provider = _agent(state, [*script, _finish(999)], max_workers=None)
    result = agent.run()
    workers = state.workers()
    assert result.reason is StopReason.FINISHED and len(workers) == 10
    assert {w["status"] for w in workers} == {"completed"} and {w["steps"] for w in workers} == {16}
    assert "max_steps" not in next(t for t in provider.requests[0].tools if t.name == "delegate").parameters["properties"]
    assert "Workers available this run: as many as the work needs." in _text(provider.requests[0])
    assert "at most" not in provider.requests[1].messages[1].content.splitlines()[-1]
    assert steps_text(16, workers[0]["max_steps"]) == "16"


def test_finish_questions_each_shallow_area_once(state) -> None:
    agent, _ = _agent(state, [], exhaust_scope=True)
    session = state.session().id
    state.add_coverage(session_id=session, actor="root", area="crypto", status="gap", note="out of steps", evidence=[])
    refused, made = agent._dispatch(ToolCall("c1", "finish", {"summary": "s"}), closing=False)
    assert not made and "crypto [gap]: out of steps" in refused["error"]
    assert agent._shallow_block() is None  # the same record is not questioned again
    state.add_coverage(session_id=session, actor="root", area="crypto", status="gap", note="no JADX", evidence=[])
    assert "no JADX" in agent._shallow_block()


def test_a_long_conversation_restarts_from_the_records(state) -> None:
    script = [_call("add_question", i, question=f"question {i} " + "x" * 900) for i in range(40)]
    agent, provider = _agent(state, [*script, _finish(99)], context_chars=30_000)
    assert agent.run().reason is StopReason.FINISHED
    assert any(e.action == "agent.context_renewed" for e in state.events())
    last = provider.requests[-1].messages
    assert sum(len(m.content or "") for m in last) < 40_000 and len(last) < 60
    assert "too long and was replaced by this briefing" in _text(provider.requests[-1])
    asked: set[str] = set()
    for m in last:  # every tool result still follows the call it answers
        asked |= {c.id for c in m.tool_calls}
        assert m.role is not Role.TOOL or m.tool_call_id in asked


# -- after the work ended ------------------------------------------------------------------


def test_a_message_to_the_orchestrator_restarts_the_run(state) -> None:
    agent, provider = _agent(state, [_finish(1), Reply(content="I will look again.", tool_calls=(
        ToolCall("c2", "add_question", {"question": "what about crypto?"}),)), _finish(3)])
    with _Dashboard(agent) as d:
        snap = d.wait_idle()
        assert snap["active"] and snap["agents"][0]["status"] == "done"
        assert d.view.session().status is SessionStatus.RUNNING  # not closed yet
        _write(d.view, "root", "Look at the crypto again")
        snap = d.wait_idle(2)
        assert "Look at the crypto again" in _text(provider.requests[1]) and "done 1" not in snap["agents"][0]["status"]
        assert any(e.action == "operator.reply" and "look again" in e.data["text"] for e in d.view.events())
    assert d.result.reason is StopReason.FINISHED and d.result.status is SessionStatus.COMPLETED
    assert len(state.questions()) == 1


def test_a_message_to_an_ended_worker_restarts_its_task(state) -> None:
    provider = _ByAgent(
        [_call("delegate", 1, objective="Read the storage code"), _call("wait_for_workers", 2), _finish(3), _finish(6)], [],
        {"Read the storage code": [_finish(2, follow_ups=["check the cache"])],
         "The operator wrote to you": [Reply(content="Checking the cache now.", tool_calls=(
             ToolCall("c4", "add_question", {"question": "cache?"}),)), _finish(5)]})
    agent, _ = _agent(state, [], max_workers=None)
    agent.model.provider = provider
    with _Dashboard(agent) as d:
        d.wait_idle()
        [first] = d.view.workers()
        _write(d.view, first["id"], "Did you check the cache?")
        d.wait_idle(2)
        _first, second = d.view.workers()
        assert second["context"] == [first["id"]] and second["status"] == "completed"
        briefing = next(t for t in map(_text, provider.requests) if "Your task" in t and "The operator wrote" in t)
        assert "Did you check the cache?" in briefing and "You take over from worker" in briefing
        [reply] = [e for e in d.view.events() if e.action == "operator.reply"]
        assert (reply.actor, reply.data["text"]) == (second["id"], "Checking the cache now.")
        # The orchestrator learns the result and decides what follows.
        assert f"The operator wrote to worker {first['id']}" in _text(provider.requests[-1])


def test_a_paused_run_continues_with_a_message(state) -> None:
    started = threading.Event()
    go = threading.Event()

    def slow(_request) -> Reply:
        started.set()
        go.wait(20)
        return _question(1)

    agent, _ = _agent(state, [slow, _finish(2)])
    with _Dashboard(agent) as d:
        assert started.wait(20)
        d.view.set_status(SessionStatus.PAUSED, reason="paused by operator (live view)")
        go.set()
        d.wait_idle()
        _write(d.view, "root", "go on")
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline and len([e for e in d.view.events() if e.action == "agent.idle"]) < 2:
            time.sleep(0.02)
        assert d.view.session().status is SessionStatus.RUNNING
    assert d.result.reason is StopReason.FINISHED


def test_stopping_the_session_ends_an_idle_run(state) -> None:
    agent, _ = _agent(state, [_finish(1)])
    with _Dashboard(agent) as d:
        d.wait_idle()
        d.view.set_status(SessionStatus.STOPPING, reason="stopped by operator (live view)")
        d.thread.join(20)
        assert not d.thread.is_alive()


def test_a_run_without_a_dashboard_does_not_wait(state) -> None:
    agent, _ = _agent(state, [_finish(1)])
    assert agent.run().reason is StopReason.FINISHED
    assert not any(e.action == "agent.idle" for e in state.events())


def test_a_completed_session_can_be_run_again(state) -> None:
    assert _agent(state, [_finish(1)])[0].run().status is SessionStatus.COMPLETED
    assert _agent(state, [_question(1), _finish(2)])[0].run().status is SessionStatus.COMPLETED
    assert len(state.questions()) == 1


def test_the_open_dashboard_says_how_to_continue_and_restarts_a_worker(state) -> None:
    pytest.importorskip("textual")
    import asyncio

    from droidreaver.assessment import tui
    from droidreaver.providers import CancelToken

    provider = _ByAgent(
        [_call("delegate", 1, objective="Read the storage code", areas=["data-storage"]), _call("wait_for_workers", 2),
         _finish(3), _finish(5)], [],
        {"Read the storage code": [_finish(2)],
         "The operator wrote to you": [Reply(content="Checking now.", tool_calls=(
             ToolCall("c4", "finish", {"summary": "cache is clean"}),))]})
    cancel = CancelToken()
    path = state.dir

    def work():
        with SessionState(path) as st:
            agent = SupervisedAgent(st, AccountedModel(st, provider, pricing=None, max_retries=0), cancel=cancel,
                                    gateway=ToolGateway(st, prereq_check=lambda n: True), tools=("apk.manifest",),
                                    limits=AgentLimits(max_workers=None))
            agent.stay_open = True
            return agent.run()

    async def until(pilot, ready) -> None:
        for _ in range(200):
            await pilot.pause(0.05)
            if ready():
                return
        raise AssertionError("timed out")

    async def drive() -> tuple[str, str, int]:
        source = tui.RealSource(path)
        app = tui.EngageApp(source, worker=work, cancel=cancel, close_when_worker_done=False, poll_interval=0.05)
        async with app.run_test(size=(140, 40)) as pilot:
            await until(pilot, lambda: app._last_snap.get("idle") and len(app._agents) == 2)
            line = str(app.query_one("#activity").render())
            app.selected = 1
            app.query_one("#message").text = "Did you check the cache?"
            app._send()
            await until(pilot, lambda: len(app._agents) == 3 and app._last_snap.get("idle"))
            notes = " ".join(str(n.message) for n in app._notifications)
            agents = len(app._agents)
            app.action_quit_view()
            await until(pilot, lambda: app._worker_done)
        source.close()
        return line, notes, agents

    line, notes, agents = asyncio.run(drive())
    assert "Write to any agent to start again" in line and "Ctrl+Q" in line
    assert "a new worker takes over its task" in notes and agents == 3
    assert state.session().status is SessionStatus.COMPLETED
