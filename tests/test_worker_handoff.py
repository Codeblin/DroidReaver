"""The coordinator hands deep work to workers and can continue one that stopped."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from droidreaver.assessment import agent as agent_mod
from droidreaver.assessment.agent import AgentLimits, StopReason, SupervisedAgent
from droidreaver.assessment.budget import Ledger
from droidreaver.assessment.llm import AccountedModel
from droidreaver.assessment.models import Depth, Scope
from droidreaver.assessment.report import build_report
from droidreaver.assessment.store import SessionStore, sha256_file
from droidreaver.providers import Role, ToolCall
from droidreaver.providers.mock import MockProvider, Reply
from tests.axml_builder import fixture_apk


@pytest.fixture
def state(tmp_path: Path):
    store = SessionStore(tmp_path / "sessions")
    apk = tmp_path / "app.apk"
    apk.write_bytes(fixture_apk())
    s = store.create(apk, Scope(sha256_file(apk), "com.example.app", "lab", confirmed_at="t"),
                     depth=Depth.EXTENDED, droidreaver_version="t")
    with store.open(s.id) as st:
        Ledger(st).set_limits(max_cost_micros=None, max_tokens=5_000_000)
        yield st


def _call(name: str, n: int = 0, **args) -> ToolCall:
    return ToolCall(f"c{n}-{name}", name, args)


def _one(name: str, n: int = 0, **args) -> Reply:
    return Reply(tool_calls=(_call(name, n, **args),))


def _last(request) -> dict:
    return json.loads([m for m in request.messages if m.role is Role.TOOL][-1].content)


def _agent(state, script, *, workers: int = 1, steps: int = 2, nudges: int = 0, **kw) -> SupervisedAgent:
    model = AccountedModel(state, MockProvider(script), pricing=None, max_retries=0)
    limits = AgentLimits(max_workers=workers, worker_max_steps=steps, max_finish_nudges=nudges,
                         enforce_delegation=True, **kw)
    agent = SupervisedAgent(state, model, limits=limits)
    return agent


def _deep(agent: SupervisedAgent) -> dict:
    """What the root is told when it tries to read code itself."""
    agent._gateway_tools.setdefault("code_read", "code.read")
    payload, _made = agent._dispatch(_call("code_read", 1, path="A.java"), closing=False)
    return payload


def _cut_off_worker(n: int = 0) -> list:
    """A worker that uses its two steps on questions, then lists its lead in the closing call."""
    return [_one("add_question", 100 + n, question=f"first {n}"),
            _one("add_question", 200 + n, question=f"second {n}"),
            _one("finish", 300 + n, summary=f"Got half way {n}.", follow_ups=[f"Read RichTextWebView {n}"])]


def test_worker_tools_are_real_tools_and_leave_triage_to_the_root() -> None:
    assert all(agent_mod.get_spec(t) is not None for t in agent_mod.WORKER_TOOLS)
    assert not agent_mod.WORKER_TOOLS & {"apk.inventory", "apk.manifest", "apk.network_config", "arsenal.install"}


def test_root_deep_work_is_refused_while_a_worker_can_take_it(state) -> None:
    agent = _agent(state, [], workers=2)
    refused = _deep(agent)
    assert refused["status"] == "refused" and "start a new worker with delegate (2 left)" in refused["error"]
    assert state.invocations() == []  # refused before the gateway


def test_root_may_do_deep_work_when_no_worker_can(state) -> None:
    solo = SupervisedAgent(state, AccountedModel(state, MockProvider([]), pricing=None, max_retries=0),
                           limits=AgentLimits(enforce_delegation=True))
    assert solo._handoff_block("code.read") is None  # workers are off
    agent = _agent(state, [], workers=1)
    agent._workers_run = 1
    assert agent._handoff_block("code.read") is None  # limit used and nobody to continue
    agent = _agent(state, [], workers=1)
    Ledger(state).set_limits(max_cost_micros=None, max_tokens=5_000)
    refused, _ = agent._dispatch(_call("delegate", 1, objective="Read the code."), closing=False)
    assert refused["status"] == "refused" and "budget" in refused["error"]
    assert agent._handoff_block("code.read") is None  # the budget has no room for a worker


def test_a_stopped_worker_is_continued_with_its_evidence_and_leads(state) -> None:
    seen: dict = {}

    def cont(request):
        first = _last(request)
        seen["first"] = first
        return _one("delegate", 2, continue_worker=first["worker_id"], objective="Drive the web view lead.")

    def second_worker(request):
        seen["briefing"] = request.messages[1].content
        return _one("finish", 3, summary="Refuted.")

    script = [_one("delegate", 1, objective="Examine the web views.", areas=["webviews"]), *_cut_off_worker(),
              cont, second_worker, _one("finish", 9, summary="done")]
    result = _agent(state, script).run()

    assert result.reason is StopReason.FINISHED
    w1, w2 = state.workers()  # max_workers is 1: a continuation does not count against it
    assert w1["status"] == "incomplete" and w2["areas"] == ["webviews"]
    brief = seen["briefing"]
    assert f"You take over from worker {w1['id']}" in brief and "after 2 steps" in brief
    assert "Drive the web view lead." in brief and "Examine the web views." in brief
    assert "- Read RichTextWebView 0" in brief and "first 0" in brief and "Got half way 0." in brief
    run = build_report(state)["runs"][-1]
    assert (run["workers_used"], run["workers_allowed"]) == (1, 1)


def test_continuations_are_bounded_and_one_at_a_time(state) -> None:
    ids: list[str] = []
    refusals: list[dict] = []

    def cont(n: int):
        def step(request):
            ids.append(_last(request)["worker_id"])
            return _one("delegate", n, continue_worker=ids[-1])
        return step

    def again(request):
        refusals.append(_last(request))
        return _one("delegate", 53, continue_worker=ids[0])

    def end(request):
        refusals.append(_last(request))
        return _one("finish", 54, summary="done")

    script = [_one("delegate", 50, objective="Task."), *_cut_off_worker(0), cont(51), *_cut_off_worker(1),
              cont(52), *_cut_off_worker(2), cont(55), again, end]
    agent = _agent(state, script)
    agent.run()
    assert len(state.workers()) == 1 + agent_mod.MAX_CONTINUATIONS
    assert "already continued 2 times" in refusals[0]["error"]
    assert "continue the worker that took over" in refusals[1]["error"]
    assert agent._handoff_block("code.read") is None  # nobody left: the root may step in


def test_unknown_worker_cannot_be_continued(state) -> None:
    agent = _agent(state, [])
    payload, _ = agent._dispatch(_call("delegate", 1, continue_worker="w-nope"), closing=False)
    assert payload["status"] == "rejected" and "not a worker of this session" in payload["error"]


def test_finish_is_refused_while_a_cut_off_worker_left_leads(state) -> None:
    seen: list[dict] = []

    def after(request):
        seen.append(_last(request))
        return _one("finish", 21, summary="The lead is library code, not worth following.")

    areas = tuple(_call("record_coverage", 60 + i, area=a, status="gap", note="n")
                  for i, a in enumerate(agent_mod.profile_for(Depth.EXTENDED).areas))
    script = [_one("delegate", 1, objective="Task."), *_cut_off_worker(), Reply(tool_calls=areas),
              _one("finish", 20, summary="done"), after]
    result = _agent(state, script, nudges=1).run()
    assert "Read RichTextWebView 0" in seen[0]["error"] and "continue_worker" in seen[0]["error"]
    assert result.reason is StopReason.FINISHED  # bounded: the second finish is accepted


def test_refused_deep_calls_do_not_end_the_run_as_a_stall_at_once(state) -> None:
    agent = _agent(state, [])
    agent._gateway_tools.setdefault("code_read", "code.read")
    made = [agent._dispatch(_call("code_read", i, path="A"), closing=False)[1] for i in range(7)]
    assert made == [True] * 5 + [False] * 2


def test_workers_are_not_blocked(state) -> None:
    ledger = Ledger(state)
    w = ledger.create_worker(objective="o", areas=[], skills=[], context=[], max_steps=5, share_pct=10)
    worker = agent_mod.WorkerAgent(_agent(state, []), w)
    assert all(worker._handoff_block(t) is None for t in agent_mod.WORKER_TOOLS)
