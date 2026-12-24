"""The operator gets an answer while workers run, and an answer that was cut off is continued."""

from __future__ import annotations

import threading

from droidreaver.assessment.agent import MAX_CUT_OFF, StopReason
from droidreaver.assessment.budget import Ledger
from droidreaver.assessment.gateway import ToolGateway
from droidreaver.assessment.live import snapshot
from droidreaver.assessment.models import SessionStatus
from droidreaver.providers import ToolCall
from droidreaver.providers.base import Capabilities
from droidreaver.providers.mock import Reply
from tests.test_open_ended_runs import (  # noqa: F401 (fixtures)
    _agent,
    _ByAgent,
    _call,
    _Dashboard,
    _finish,
    _question,
    _text,
    _write,
    sid,
    state,
    store,
)


def _wait_event(view, action: str, seconds: float = 10):
    done = threading.Event()
    for _ in range(int(seconds / 0.02)):
        if found := [e for e in view.events() if e.action == action]:
            return found[0]
        done.wait(0.02)
    raise AssertionError(f"no {action}: {[e.action for e in view.events()][-12:]}")


def _delegating(state, provider_args, **limits):
    agent, _ = _agent(state, [], max_workers=None, **limits)
    provider = _ByAgent(*provider_args)
    agent.model.provider = provider
    return agent, provider


def test_the_orchestrator_starts_an_agent_while_another_one_runs(state) -> None:
    release = threading.Event()

    def attend(request):
        assert "Operator instruction (follow it within scope): start one for login" in _text(request)
        return Reply(content="Starting it.", tool_calls=_call("delegate", 2, objective="Test login").tool_calls)

    # One worker at a time, and that place is taken: the one the operator asked for starts anyway.
    agent, provider = _delegating(state, (
        [_call("delegate", 1, objective="Slow task"), _call("wait_for_workers", 9), attend,
         _call("wait_for_workers", 3), _call("wait_for_workers", 4), _finish(5)], [],
        {"Slow task": [lambda _r: (release.wait(15), _finish(6))[1]],
         "Test login": [_finish(7)]}), max_parallel_workers=1)
    with _Dashboard(agent) as d:
        _wait_event(d.view, "worker.started")
        _write(d.view, "root", "start one for login")
        assert _wait_event(d.view, "operator.reply").data["text"] == "Starting it."
        _wait_event(d.view, "worker.ended")
        slow, login = d.view.workers()
        assert not release.is_set() and not slow["ended_at"] and login["status"] == "completed"
        release.set()
        d.wait_idle()
    last = _text(provider.requests[-1])
    assert f"Worker {login['id']} ended" in last and f"Worker {slow['id']} ended" in last


def test_a_message_interrupts_an_agent_that_is_thinking(state) -> None:
    thinking, release = threading.Event(), threading.Event()

    def think(_request):
        thinking.set()
        release.wait(15)
        return _question(1)

    agent, provider = _agent(state, [think, Reply(content="Yes.", tool_calls=_finish(2).tool_calls)])
    with _Dashboard(agent) as d:
        assert thinking.wait(10)
        _write(d.view, "root", "are you there?")
        assert _wait_event(d.view, "operator.reply").data["text"] == "Yes."
        assert not release.is_set()
        release.set()
        d.wait_idle()
    assert "are you there?" in _text(provider.requests[1])
    assert not state.questions()  # what it was going to do is dropped
    # The interrupted call is billed by the provider, so it is accounted for as well.
    assert [r["status"] for r in state._conn.execute("SELECT status FROM usage_ledger")] == ["settled"] * 2


def test_an_interrupted_call_that_never_ends_is_charged_at_its_maximum(state, monkeypatch) -> None:
    monkeypatch.setattr("droidreaver.assessment.agent.SETTLE_WAIT_S", 0.05)
    thinking, release = threading.Event(), threading.Event()
    agent, _ = _agent(state, [lambda _r: (thinking.set(), release.wait(15), _question(1))[2], _finish(2)])
    with _Dashboard(agent) as d:
        assert thinking.wait(10)
        _write(d.view, "root", "stop")
        d.wait_idle()
    release.set()
    first, second = state._conn.execute("SELECT status, charged_tokens, reserved_tokens FROM usage_ledger"
                                        " ORDER BY reserved_at").fetchall()
    assert first["status"] == "failed" and first["charged_tokens"] == first["reserved_tokens"]
    assert second["status"] == "settled"


def test_a_message_during_a_tool_call_is_answered_at_once_and_acted_on_after(state, monkeypatch) -> None:
    started, release = threading.Event(), threading.Event()
    real = ToolGateway.invoke

    def slow(self, tool, args, *, actor):
        started.set()
        release.wait(15)
        return real(self, tool, args, actor=actor)

    monkeypatch.setattr(ToolGateway, "invoke", slow)
    agent, provider = _agent(state, [
        Reply(tool_calls=(ToolCall("a", "apk_manifest", {"apk": "a-1"}), ToolCall("b", "apk_manifest", {"apk": "a-2"}))),
        Reply(content="Reading the manifest, then login."), _finish(2)])
    with _Dashboard(agent) as d:
        assert started.wait(10)
        _write(d.view, "root", "look at login too")
        assert _wait_event(d.view, "operator.reply").data["text"] == "Reading the manifest, then login."
        assert not release.is_set()
        release.set()
        d.wait_idle()
    last = _text(provider.requests[-1])
    assert last.count("the operator wrote: look at login too") == 1 and "Operator instruction (follow" not in last
    assert "the operator wrote to you meanwhile" in last  # the second call of the turn did not start


def test_a_message_that_could_not_be_answered_is_read_after_the_tool(state, monkeypatch) -> None:
    started, release = threading.Event(), threading.Event()
    real = ToolGateway.invoke
    monkeypatch.setattr(ToolGateway, "invoke", lambda self, tool, args, *, actor: (
        started.set(), release.wait(15), real(self, tool, args, actor=actor))[2])
    agent, _ = _agent(state, [_call("apk_manifest", 1, apk="a-1"), Reply(content=""),
                              Reply(content="On it.", tool_calls=_finish(2).tool_calls)])
    with _Dashboard(agent) as d:
        assert started.wait(10)
        _write(d.view, "root", "look at login too")
        _wait_event(d.view, "operator.instruction_received")
        release.set()
        d.wait_idle()
        assert [e.data["text"] for e in d.view.events() if e.action == "operator.reply"] == ["On it."]


def test_finish_waits_for_running_workers(state) -> None:
    agent, provider = _delegating(state, (
        [_call("delegate", 1, objective="Read it"), _finish(2), _finish(3)], [], {"Read it": [_question(4), _finish(5)]}))
    with _Dashboard(agent) as d:
        d.wait_idle()
        assert [w["status"] for w in d.view.workers()] == ["completed"]
    assert "ended and returned this" in _text(provider.requests[-1])


def test_an_ended_worker_is_taken_over_while_another_one_runs(state) -> None:
    release = threading.Event()
    agent, provider = _delegating(state, (
        [Reply(tool_calls=(ToolCall("a", "delegate", {"objective": "Slow task"}),
                           ToolCall("b", "delegate", {"objective": "Quick task"}))), *[
            _call("wait_for_workers", n) for n in (10, 11, 12)], _finish(2)], [],
        {"Slow task": [lambda _r: (release.wait(15), _finish(3))[1]], "Quick task": [_finish(4)],
         "The operator wrote to you: continue trying": [Reply(content="I go on.", tool_calls=_finish(5).tool_calls)]},
    ), max_parallel_workers=2)
    with _Dashboard(agent) as d:
        ended = _wait_event(d.view, "worker.ended").correlation_id
        _write(d.view, ended, "continue trying")
        _wait_event(d.view, "operator.reply")
        assert not release.is_set()
        # The answer is shown where the operator wrote, not only with the new worker.
        [asked] = [a for a in snapshot(d.view)["agents"] if a["id"] == ended]
        texts = [line["text"] for line in asked["timeline"]]
        assert texts[-1] == "replies: I go on." and "a new one continues its task" in texts[-2]
        release.set()
        d.wait_idle()
    assert f"The operator wrote to worker {ended}" in _text(provider.requests[-1])


def test_a_paused_session_stops_the_workers_that_run_next_to_the_root(state) -> None:
    release = threading.Event()
    agent, _ = _delegating(state, (
        [_call("delegate", 1, objective="Slow task"), _call("wait_for_workers", 2)], [],
        {"Slow task": [lambda _r: (release.wait(15), _question(3))[1]]}))
    with _Dashboard(agent) as d:
        _wait_event(d.view, "worker.started")
        d.view.set_status(SessionStatus.PAUSED, reason="test")
        _wait_event(d.view, "worker.cancel_requested")
        release.set()
        d.wait_idle()
        assert [w["status"] for w in d.view.workers()] == ["cancelled"]


def test_workers_without_shares_spend_from_the_session_budget(state) -> None:
    Ledger(state).set_limits(max_cost_micros=None, max_tokens=100_000)
    agent, provider = _agent(state, [
        _call("delegate", 1, objective="Read it"),
        # More than the quarter of the budget a worker used to get.
        Reply(tool_calls=_question(2).tool_calls, input_tokens=40_000), _question(3), _finish(4), _finish(5),
    ], max_workers=None, worker_max_share_pct=None)
    assert agent.run().reason is StopReason.FINISHED
    [worker] = state.workers()
    assert worker["status"] == "completed" and worker["alloc_tokens"] is None
    delegate = next(t for t in provider.requests[0].tools if t.name == "delegate")
    assert "budget_share_pct" not in delegate.parameters["properties"]
    assert "fixed budget allocation" not in _text(provider.requests[1])


def test_tools_left_in_the_turn_wait_when_the_operator_writes(state) -> None:
    def two_calls(_request):
        return Reply(tool_calls=(ToolCall("a", "add_question", {"question": "q"}),
                                 ToolCall("b", "apk_manifest", {"apk": "a-x"})))

    agent, provider = _agent(state, [two_calls, _finish(2)])
    real = agent._dispatch

    def dispatch(call, *, closing):
        out = real(call, closing=closing)
        if call.name == "add_question":
            _write(state, "root", "stop that")
        return out

    agent._dispatch = dispatch
    agent.run()
    assert "the operator wrote to you meanwhile" in _text(provider.requests[1])
    assert not state.invocations()


def test_a_cut_off_answer_is_continued_with_more_room(state) -> None:
    cut = Reply(reasoning="The root agent's", content="I", finish_reason="length")
    agent, provider = _agent(state, [cut] * MAX_CUT_OFF + [_question(1), _finish(2)])
    provider.caps = Capabilities(tool_calls=True, max_output_tokens=20_000)
    result = agent.run()
    assert result.reason is StopReason.FINISHED  # three answers without a tool call used to end the run
    assert [r.max_output_tokens for r in provider.requests][:3] == [4096, 16_384, 20_000]
    assert "was cut off" in _text(provider.requests[1])


def test_answers_that_are_always_cut_off_still_end_the_run(state) -> None:
    agent, provider = _agent(state, [Reply(content="hm", finish_reason="length")] * 20)
    assert agent.run().reason is StopReason.NO_PROGRESS
    assert len(provider.requests) == MAX_CUT_OFF + 3


def test_a_worker_is_told_the_id_of_the_apk(state, tmp_path) -> None:
    apk = tmp_path / "x.apk"
    apk.write_bytes(b"x")
    ref = state.store_file(apk, kind="apk", origin="operator", session_id=state.session().id)
    agent, provider = _agent(state, [_call("delegate", 1, objective="Read it"),
                                     _call("apk_manifest", 2, apk="a-guess"), _finish(3), _finish(4)], max_workers=1)
    agent.run()
    assert ref.id in _text(provider.requests[1]).split("Your task")[0]
    assert "the target APK is" in _text(provider.requests[2]).split("a-guess")[-1]
