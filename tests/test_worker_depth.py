"""Workers go deep: they follow their leads, are warned before the step limit, and save their work at the end."""

from __future__ import annotations

from pathlib import Path

import pytest

from droidreaver.assessment.agent import AgentLimits, StopReason, SupervisedAgent
from droidreaver.assessment.budget import BudgetExhausted, Ledger, Purpose
from droidreaver.assessment.depth import profile_for
from droidreaver.assessment.llm import AccountedModel
from droidreaver.assessment.models import Depth, Scope
from droidreaver.assessment.store import SessionStore, sha256_file
from droidreaver.providers import ToolCall
from droidreaver.providers.base import Usage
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


def _question(n: int) -> Reply:
    return Reply(tool_calls=(_call("add_question", n, question=f"question {n}"),))


def _run(state, worker_script, *, steps: int, nudges: int = 3):
    """Delegate one task, play ``worker_script`` as the worker, then finish the root."""
    script = [
        Reply(tool_calls=(_call("delegate", 900, objective="Examine the components.", areas=["component-code"]),)),
        *worker_script,
        Reply(tool_calls=(_call("finish", 901, summary="done"),)),
    ]
    provider = MockProvider(script)
    model = AccountedModel(state, provider, pricing=None, max_retries=0)
    limits = AgentLimits(max_workers=1, worker_max_steps=steps, max_finish_nudges=nudges)
    result = SupervisedAgent(state, model, limits=limits).run()
    return result, provider, state.workers()[0]


def _text(request) -> str:
    return "\n".join(m.content or "" for m in request.messages)


def test_deeper_profiles_give_workers_more_steps() -> None:
    assert [profile_for(d).worker_steps for d in (Depth.BASIC, Depth.EXTENDED, Depth.DEEP)] == [20, 40, 60]


def test_worker_is_warned_once_before_its_steps_run_out(state) -> None:
    script = [_question(i) for i in range(11)] + [
        Reply(tool_calls=(_call("record_coverage", 49, area="component-code", status="gap", note="No decompiler."),
                          _call("finish", 50, summary="wrapped up")))]
    _result, provider, worker = _run(state, script, steps=12)
    workers = provider.requests[1:13]
    assert "steps left. Bring the lead" not in _text(workers[6])
    assert "You have 5 steps left. Bring the lead" in _text(workers[7])
    assert _text(workers[-1]).count("steps left. Bring the lead") == 1
    assert worker["status"] == "completed"


def test_worker_at_the_step_limit_records_its_work_and_leads(state) -> None:
    def closing(request):
        assert "step limit is reached" in _text(request) and "follow_ups" in request.messages[-1].content
        names = {t.name for t in request.tools}
        assert "finish" in names and "record_observation" in names
        assert not names & {"apk_inventory", "delegate", "load_skill"}  # recording only
        return Reply(tool_calls=(
            _call("add_question", 60, question="Does the bridge check its caller?"),
            _call("finish", 61, summary="Read half of the web view.", follow_ups=["Read RichTextWebView.loadUrl"])))

    _result, _provider, worker = _run(state, [_question(1), _question(2), _question(3), closing], steps=3)
    assert worker["result"]["follow_ups"] == ["Read RichTextWebView.loadUrl"]
    assert "Does the bridge check its caller?" in {q["text"] for q in state.questions()}
    assert worker["stop_reason"] == StopReason.MAX_STEPS.value  # still reported as unfinished


def test_worker_with_steps_left_must_follow_its_own_leads(state) -> None:
    def after_refusal(request):
        assert "Check the token in SplashActivity" in request.messages[-1].content
        assert "starting point" in request.messages[-1].content
        return _question(5)

    _result, _provider, worker = _run(state, [
        Reply(tool_calls=(_call("record_coverage", 1, area="component-code", status="gap", note="No decompiler."),)),
        Reply(tool_calls=(_call("finish", 2, summary="s", follow_ups=["Check the token in SplashActivity"]),)),
        after_refusal,
        Reply(tool_calls=(_call("finish", 6, summary="Followed the lead."),)),
    ], steps=30)
    assert worker["status"] == "completed" and worker["result"]["follow_ups"] == []


def test_lead_reminders_are_bounded(state) -> None:
    finish = [Reply(tool_calls=(_call("finish", 10 + i, summary="s", follow_ups=["out of my scope"]),))
              for i in range(3)]
    coverage = Reply(tool_calls=(
        _call("record_coverage", 1, area="component-code", status="gap", note="No decompiler."),))
    _result, _provider, worker = _run(state, [coverage, *finish], steps=30, nudges=2)
    assert worker["status"] == "completed" and worker["result"]["follow_ups"] == ["out of my scope"]


def test_worker_keeps_enough_of_its_allocation_for_a_closing_call(state) -> None:
    ledger = Ledger(state)
    ledger.set_limits(max_cost_micros=None, max_tokens=40_000, closing_reserve_pct=0)
    wid = ledger.create_worker(objective="w", areas=[], skills=[], context=[], max_steps=50, share_pct=10)["id"]
    state.start_worker(wid, actor="root")

    def reserve(purpose: Purpose):
        return ledger.reserve(actor=wid, provider="m", model="m", pricing=None, input_tokens=700,
                              max_output_tokens=300, purpose=purpose)

    calls = 0
    with pytest.raises(BudgetExhausted, match="kept to close"):
        while True:
            ledger.settle(reserve(Purpose.WORK), Usage(700, 300))
            calls += 1
    assert calls == 3  # 4,000 allocated: three calls of work, one left
    ledger.settle(reserve(Purpose.CLOSING), Usage(700, 300))
