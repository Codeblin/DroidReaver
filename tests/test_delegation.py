"""M5 gate: dynamic flat delegation.

Follow-up delegation works on fixture data; workers cannot spawn workers or
exceed their allocation; no duplicated spend and no lost evidence.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from droidreaver.assessment.agent import (
    DELEGATE_TOOL,
    SYSTEM_PROMPT,
    WORKER_SYSTEM_PROMPT,
    AgentLimits,
    StopReason,
    SupervisedAgent,
)
from droidreaver.assessment.budget import BudgetExhausted, Ledger, LedgerError
from droidreaver.assessment.llm import AccountedModel
from droidreaver.assessment.models import Depth, Scope, SessionStatus, WorkerStatus
from droidreaver.assessment.report import build_report, render_markdown
from droidreaver.assessment.store import SessionStore, sha256_file
from droidreaver.providers import CancelToken, Role, ToolCall
from droidreaver.providers.mock import MockProvider, Reply
from tests.axml_builder import fixture_apk

PKG = "com.example.app"


@pytest.fixture
def store(tmp_path: Path) -> SessionStore:
    return SessionStore(tmp_path / "sessions")


@pytest.fixture
def state(store: SessionStore, tmp_path: Path):
    apk = tmp_path / "app.apk"
    apk.write_bytes(fixture_apk())
    s = store.create(apk, Scope(sha256_file(apk), PKG, "lab", confirmed_at="t"),
                     depth=Depth.EXTENDED, droidreaver_version="t")
    with store.open(s.id) as st:
        Ledger(st).set_limits(max_cost_micros=None, max_tokens=2_000_000)
        yield st


def _apk(state) -> str:
    return state.artifacts(kind="apk")[0].id


def _call(name: str, n: int = 0, **args) -> ToolCall:
    return ToolCall(f"c{n}-{name}", name, args)


def _payloads(request) -> list[dict]:
    out = []
    for m in request.messages:
        if m.role is Role.TOOL:
            try:
                out.append(json.loads(m.content))
            except ValueError:
                pass
    return out


def _inv(request, tool: str) -> str:
    return next(p["invocation_id"] for p in reversed(_payloads(request))
                if p.get("tool") == tool and p["status"] == "ok")


def _last(request) -> dict:
    return _payloads(request)[-1]


def _agent(state, script, *, workers: int = 3, **kw) -> tuple[SupervisedAgent, MockProvider]:
    provider = MockProvider(script)
    model = AccountedModel(state, provider, pricing=None, max_retries=0)
    limits = kw.pop("limits", None) or AgentLimits(max_workers=workers)
    return SupervisedAgent(state, model, limits=limits, **kw), provider


def _tool_names(request) -> set[str]:
    return {t.name for t in request.tools}


# -- the main flow ------------------------------------------------------------------


def _delegation_script(apk_id: str, seen: dict):
    def root_delegates_followup(req):
        first = _last(req)
        seen["first"] = first
        obs = first["observations"][0]["id"]
        return Reply(tool_calls=(_call(
            "delegate", 20, objective="Follow up: check which code handles the exported provider.",
            areas=["component-code"], context=[obs], max_steps=3, budget_share_pct=20),))

    def worker2(req):
        seen["worker2_request"] = req
        return Reply(tool_calls=(_call("add_question", 21,
                                       question="Does DataProvider return user data? Needs dynamic testing."),
                                 _call("record_coverage", 22, area="component-code", status="gap",
                                       note="Decompiler not used in this fixture."),
                                 _call("finish", 23, summary="Recorded the gap and a question.")))

    return [
        # root: inventory, then delegate manifest review
        Reply(tool_calls=(_call("apk_inventory", 1, apk=apk_id),)),
        lambda req: Reply(tool_calls=(_call(
            "delegate", 2, objective="Review the manifest flags and exported components.",
            areas=["app-flags", "exported-components"], skills=["manifest-components"],
            context=[_inv(req, "apk.inventory")], max_steps=4),)),
        # worker 1
        lambda req: (seen.__setitem__("worker1_request", req),
                     Reply(tool_calls=(_call("apk_manifest", 3, apk=apk_id),)))[1],
        lambda req: Reply(tool_calls=(
            _call("record_observation", 4, title="Content provider exported without permission",
                  detail="DataProvider is exported and declares no permission.",
                  component=f"{PKG}.DataProvider", evidence=[_inv(req, "apk.manifest")]),
            _call("record_coverage", 5, area="exported-components", status="covered",
                  note="All components listed.", evidence=[_inv(req, "apk.manifest")]),
            _call("finish", 6, summary="Manifest reviewed.",
                  follow_ups=["Check the code behind DataProvider."]),
        )),
        # root: follow-up delegation based on worker 1's result
        root_delegates_followup,
        worker2,
        lambda req: (seen.__setitem__("second", _last(req)),
                     Reply(tool_calls=(_call("finish", 30, summary="Done."),)))[1],
    ]


def test_root_delegates_and_follows_up_with_a_second_worker(state) -> None:
    seen: dict = {}
    agent, provider = _agent(state, _delegation_script(_apk(state), seen))
    result = agent.run()

    assert result.reason is StopReason.FINISHED and result.status is SessionStatus.COMPLETED
    assert len(result.workers) == 2
    assert result.follow_ups == ["Check the code behind DataProvider."]

    w1, w2 = state.workers()
    assert w1["status"] == WorkerStatus.COMPLETED.value and w2["status"] == WorkerStatus.COMPLETED.value
    assert w1["steps"] == 2 and w2["steps"] == 1
    assert w1["result"]["follow_ups"] == ["Check the code behind DataProvider."]

    # Structured results reached the root.
    first = seen["first"]
    assert first["status"] == "completed" and first["observations"][0]["title"].startswith("Content provider")
    assert {"area": "exported-components", "status": "covered"} in first["coverage"]
    assert seen["second"]["questions"] and seen["second"]["coverage"][0]["status"] == "gap"

    # Records are attributed to the worker that made them.
    obs = state.observations()
    assert [o["actor"] for o in obs] == [w1["id"]]
    assert state.questions()[0]["actor"] == w2["id"]
    assert state.coverage()["component-code"]["actor"] == w2["id"]

    # Spend is accounted per worker.
    by_actor = Ledger(state).summary()["by_actor"]
    assert by_actor["root"]["calls"] == 4
    assert by_actor[w1["id"]]["calls"] == 2 and by_actor[w2["id"]]["calls"] == 1
    assert len(provider.requests) == 7

    actions = [e.action for e in state.events()]
    assert actions.count("worker.created") == 2 and actions.count("worker.ended") == 2


def test_workers_get_a_task_local_context_and_no_delegate_tool(state) -> None:
    seen: dict = {}
    agent, _ = _agent(state, _delegation_script(_apk(state), seen))
    agent.run()

    req = seen["worker1_request"]
    assert [m.role for m in req.messages] == [Role.SYSTEM, Role.USER]  # not the root's history
    assert req.messages[0].content == WORKER_SYSTEM_PROMPT
    briefing = req.messages[1].content
    assert "Review the manifest flags" in briefing and "apk.inventory" in briefing
    assert "manifest-components v1.0.0 (suggested by the root)" in briefing
    assert "delegate" not in _tool_names(req)

    briefing2 = seen["worker2_request"].messages[1].content
    obs_id = state.observations()[0]["id"]
    assert obs_id in briefing2 and "Review the manifest" not in briefing2


def test_delegation_is_off_by_default_and_changes_nothing(state) -> None:
    provider = MockProvider([Reply(tool_calls=(_call("finish", 1, summary="x"),))])
    agent = SupervisedAgent(state, AccountedModel(state, provider, pricing=None))
    agent.run()
    req = provider.requests[0]
    assert "delegate" not in _tool_names(req)
    assert req.messages[0].content == SYSTEM_PROMPT


def test_delegate_is_refused_when_disabled(state) -> None:
    agent, _ = _agent(state, [
        Reply(tool_calls=(_call("delegate", 1, objective="x"),)),
        Reply(tool_calls=(_call("finish", 2, summary="x"),)),
    ], workers=0)
    agent.run()
    assert state.workers() == []
    assert any(e.action == "worker.spawn_refused" for e in state.events())


# -- one layer only -------------------------------------------------------------------


def test_workers_cannot_spawn_workers(state) -> None:
    seen: dict = {}

    def root_after(req):
        seen["result"] = _last(req)
        return Reply(tool_calls=(_call("finish", 9, summary="x"),))

    agent, _ = _agent(state, [
        Reply(tool_calls=(_call("delegate", 1, objective="Look around.", max_steps=2),)),
        Reply(tool_calls=(_call("delegate", 2, objective="Nested task"),)),  # worker tries to delegate
        lambda req: (seen.__setitem__("refusal", _last(req)),
                     Reply(tool_calls=(_call("finish", 3, summary="Could not delegate."),)))[1],
        root_after,
    ])
    agent.run()

    assert seen["refusal"]["status"] == "refused" and "cannot delegate" in seen["refusal"]["error"]
    assert len(state.workers()) == 1  # no grandchild
    refused = [e for e in state.events() if e.action == "worker.spawn_refused"]
    assert refused and refused[0].actor == state.workers()[0]["id"]


def test_worker_limit_per_run(state) -> None:
    script = [Reply(tool_calls=(_call("delegate", 1, objective="A"),)),
              Reply(tool_calls=(_call("finish", 2, summary="a"),)),
              Reply(tool_calls=(_call("delegate", 3, objective="B"),)),
              Reply(tool_calls=(_call("finish", 4, summary="done"),))]  # root again: B never ran
    agent, _ = _agent(state, script, workers=1)
    agent.run()
    assert len(state.workers()) == 1
    assert any(e.action == "worker.refused" and "limit" in e.data["reason"] for e in state.events())


@pytest.mark.parametrize("args, error", [
    ({}, "objective"),
    ({"objective": "x", "areas": ["no-such-area"]}, "areas"),
    ({"objective": "x", "skills": ["no-such-skill"]}, "skills"),
    ({"objective": "x", "context": ["a-20260101T000000-abcdef"]}, "not an invocation"),
    ({"objective": "x", "budget_share_pct": 90}, "budget_share_pct"),
    ({"objective": "x", "budget_share_pct": "many"}, "integer"),
])
def test_invalid_delegations_are_rejected(state, args, error) -> None:
    seen: dict = {}
    agent, _ = _agent(state, [
        Reply(tool_calls=(_call("delegate", 1, **args),)),
        lambda req: (seen.__setitem__("r", _last(req)), Reply(tool_calls=(_call("finish", 2, summary="x"),)))[1],
    ])
    agent.run()
    assert seen["r"]["status"] == "rejected" and error in seen["r"]["error"]
    assert state.workers() == []


# -- budget: allocations, earmarks, no duplicated spend ---------------------------------


def test_allocations_are_earmarked_and_cannot_overlap(state) -> None:
    ledger = Ledger(state)
    ledger.set_limits(max_cost_micros=None, max_tokens=100_000, closing_reserve_pct=10)
    w1 = ledger.create_worker(objective="a", areas=[], skills=[], context=[], max_steps=1, share_pct=50)
    assert w1["alloc_tokens"] == 45_000  # half of the 90,000 work budget
    w2 = ledger.create_worker(objective="b", areas=[], skills=[], context=[], max_steps=1, share_pct=100)
    assert w2["alloc_tokens"] == 45_000  # only what w1 has not earmarked
    with pytest.raises(BudgetExhausted, match="no work budget"):
        ledger.create_worker(objective="c", areas=[], skills=[], context=[], max_steps=1, share_pct=10)
    assert ledger.summary()["earmarked_tokens"] == 90_000

    # The root cannot reserve earmarked budget.
    with pytest.raises(BudgetExhausted):
        ledger.reserve(actor="root", provider="m", model="m", pricing=None, input_tokens=10, max_output_tokens=10)

    # A worker spends only its own allocation, and only while running.
    with pytest.raises(BudgetExhausted, match="queued"):
        ledger.reserve(actor=w1["id"], provider="m", model="m", pricing=None, input_tokens=10, max_output_tokens=10)
    state.start_worker(w1["id"], actor="root")
    res = ledger.reserve(actor=w1["id"], provider="m", model="m", pricing=None,
                         input_tokens=40_000, max_output_tokens=5_000)
    with pytest.raises(BudgetExhausted, match="worker allocation"):
        ledger.reserve(actor=w1["id"], provider="m", model="m", pricing=None, input_tokens=1, max_output_tokens=1)
    ledger.release(res)

    # Ending a worker frees its unspent allocation.
    state.end_worker(w1["id"], actor="root", status=WorkerStatus.COMPLETED, stop_reason="finished", steps=0,
                     summary="", result={})
    state.end_worker(w2["id"], actor="root", status=WorkerStatus.CANCELLED, stop_reason="cancelled", steps=0,
                     summary="", result={})
    assert ledger.summary()["earmarked_tokens"] == 0
    ledger.reserve(actor="root", provider="m", model="m", pricing=None, input_tokens=10, max_output_tokens=10)


def test_money_allocations(state) -> None:
    ledger = Ledger(state)
    ledger.set_limits(max_cost_micros=1_000_000, max_tokens=None, closing_reserve_pct=0)
    w = ledger.create_worker(objective="a", areas=[], skills=[], context=[], max_steps=1, share_pct=25)
    assert w["alloc_cost_micros"] == 250_000 and w["alloc_tokens"] is None
    with pytest.raises(LedgerError, match="share"):
        ledger.create_worker(objective="a", areas=[], skills=[], context=[], max_steps=1, share_pct=0)


def _alloc_left(state) -> int:
    """Allocation not yet charged by settled calls (the call in flight is not counted)."""
    w = state.workers()[-1]
    settled = sum(e["charged_tokens"] or 0 for e in Ledger(state).entries()
                  if e["actor"] == w["id"] and e["status"] != "reserved")
    return w["alloc_tokens"] - settled


def test_worker_out_of_allocation_keeps_its_evidence_and_the_root_continues(state) -> None:
    Ledger(state).set_limits(max_cost_micros=None, max_tokens=400_000, closing_reserve_pct=10)
    apk = _apk(state)
    seen: dict = {}
    agent, _ = _agent(state, [
        Reply(tool_calls=(_call("delegate", 1, objective="Inventory and note what you find.",
                                max_steps=5, budget_share_pct=10),)),
        Reply(tool_calls=(_call("apk_inventory", 2, apk=apk),)),
        # worker: an expensive turn that leaves less than one call's worth of its allocation ...
        lambda req: Reply(tool_calls=(_call("record_observation", 3, title="Native libraries present",
                                            detail="The inventory lists native libraries.", component="package",
                                            evidence=[_inv(req, "apk.inventory")]),),
                          input_tokens=_alloc_left(state) - 1100),
        # ... the next worker call would exceed the allocation and is refused before it is sent
        lambda req: (seen.__setitem__("r", _last(req)), Reply(tool_calls=(_call("finish", 9, summary="ok"),)))[1],
    ], limits=AgentLimits(max_workers=2, max_output_tokens=1024))
    result = agent.run()

    w = state.workers()[0]
    assert w["status"] == WorkerStatus.BUDGET_EXHAUSTED.value
    assert seen["r"]["status"] == "budget-exhausted" and len(seen["r"]["observations"]) == 1
    assert state.observations()[0]["actor"] == w["id"]  # evidence kept
    _, tokens = Ledger(state).worker_usage(w["id"])
    assert tokens <= w["alloc_tokens"]
    assert result.reason is StopReason.FINISHED


def test_identical_tool_calls_are_reused_across_actors_not_rerun(state) -> None:
    apk = _apk(state)
    seen: dict = {}
    agent, _ = _agent(state, [
        Reply(tool_calls=(_call("apk_inventory", 1, apk=apk),)),
        Reply(tool_calls=(_call("delegate", 2, objective="Inventory again.", max_steps=3),)),
        Reply(tool_calls=(_call("apk_inventory", 3, apk=apk),)),  # worker: same call as the root
        lambda req: (seen.__setitem__("reused", _last(req)),
                     Reply(tool_calls=(_call("apk_inventory", 4, apk=apk),)))[1],  # same worker repeats
        lambda req: (seen.__setitem__("refused", _last(req)),
                     Reply(tool_calls=(_call("finish", 5, summary="x"),)))[1],
        Reply(tool_calls=(_call("finish", 6, summary="x"),)),
    ], limits=AgentLimits(max_workers=1))
    agent.run()

    assert [r["tool"] for r in state.invocations()] == ["apk.inventory"]  # ran once
    assert seen["reused"]["reused"] is True and seen["reused"]["status"] == "ok"
    assert seen["refused"]["status"] == "refused"
    assert any(e.action == "agent.tool_reused" for e in state.events())


# -- cancellation and crash recovery -----------------------------------------------------


def test_cancelling_during_a_worker_stops_the_worker_and_the_root(state) -> None:
    cancel = CancelToken()

    def interrupt(req):
        cancel.cancel("operator interrupt")
        return Reply(tool_calls=(_call("add_question", 2, question="ignored"),))

    agent, _ = _agent(state, [
        Reply(tool_calls=(_call("delegate", 1, objective="Something long.", max_steps=5),)),
        interrupt,
    ], cancel=cancel)
    result = agent.run()

    assert state.workers()[0]["status"] == WorkerStatus.CANCELLED.value
    assert result.reason is StopReason.CANCELLED and result.status is SessionStatus.PAUSED
    assert state.questions() == []
    s = Ledger(state).summary()
    assert s["reserved_tokens"] == 0 and s["earmarked_tokens"] == 0  # nothing left outstanding


def test_crash_leaves_workers_that_are_failed_on_the_next_run(state) -> None:
    ledger = Ledger(state)
    w = ledger.create_worker(objective="a", areas=[], skills=[], context=[], max_steps=1, share_pct=10)
    state.start_worker(w["id"], actor="root")
    ledger.reserve(actor=w["id"], provider="m", model="m", pricing=None, input_tokens=10, max_output_tokens=10)

    agent, _ = _agent(state, [Reply(tool_calls=(_call("finish", 1, summary="x"),))])
    agent.run()
    w = state.worker(w["id"])
    assert w["status"] == WorkerStatus.FAILED.value and w["stop_reason"] == "interrupted"
    assert Ledger(state).summary()["earmarked_tokens"] == 0
    started = [e for e in state.events() if e.action == "agent.started"][-1]
    assert started.data["stale_workers"] == [w["id"]] and started.data["reconciled_reservations"] == 1


def test_worker_records_are_kept(state) -> None:
    w = Ledger(state).create_worker(objective="a", areas=[], skills=[], context=[], max_steps=1, share_pct=10)
    with pytest.raises(Exception, match="kept"):
        state._conn.execute("DELETE FROM workers WHERE id = ?", (w["id"],))


# -- report ------------------------------------------------------------------------------


def test_report_lists_workers_and_their_records(state) -> None:
    seen: dict = {}
    agent, _ = _agent(state, _delegation_script(_apk(state), seen))
    agent.run()
    report = build_report(state)
    assert report["counts"]["workers"] == 2
    assert [w["status"] for w in report["workers"]] == ["completed", "completed"]
    assert report["workers"][0]["observations"] == 1
    md = render_markdown(report)
    assert "## Workers" in md and "Review the manifest flags" in md


def test_delegate_tool_schema_is_strict() -> None:
    assert DELEGATE_TOOL.parameters["additionalProperties"] is False
    assert DELEGATE_TOOL.parameters["required"] == ["objective"]


def test_delegate_tool_advertises_the_full_worker_toolset() -> None:
    # the old description wrongly said workers had "read-only tools"; a worker has the full toolset
    desc = DELEGATE_TOOL.description.lower()
    assert "same tools" in desc
    assert "arsenal.run_dynamic" in desc  # dynamic work can be delegated
    assert "read-only tools" not in desc


def test_delegation_rules_make_the_root_a_coordinator_that_delegates_dynamic_work() -> None:
    from droidreaver.assessment.agent import DELEGATION_RULES

    low = " ".join(DELEGATION_RULES.lower().split())
    assert "coordinator" in low
    # a dedicated worker owns the dynamic/Frida flow
    assert "dedicated worker" in low and "frida" in low
    assert "console.setup_frida" in low and "arsenal.run_dynamic" in low


# -- soft delegation gate (M5 hybrid) ----------------------------------------------------

from droidreaver.assessment.depth import profile_for  # noqa: E402

_EXTENDED_AREAS = profile_for(Depth.EXTENDED).areas  # 9 areas, above the nudge threshold


def _cover_all(start: int, areas=_EXTENDED_AREAS):
    """One Reply recording a gap for every expected area, numbered from ``start``."""
    return Reply(tool_calls=tuple(
        _call("record_coverage", start + i, area=a, status="gap", note="needs review")
        for i, a in enumerate(areas)
    ))


def test_undelegated_multi_area_run_is_nudged_then_may_justify_solo(state) -> None:
    # The root covers every area itself and never delegates: finish is refused once to steer it to
    # its workers, then the gate opens so a justified solo run still completes.
    script = [
        _cover_all(1),
        Reply(tool_calls=(_call("finish", 20, summary="all areas covered solo"),)),  # refused: never delegated
        Reply(tool_calls=(_call("finish", 21, summary="app is a single-purpose stub; solo was right"),)),
    ]
    agent, provider = _agent(state, script, workers=3, limits=AgentLimits(max_workers=3, max_finish_nudges=1))
    result = agent.run()
    assert result.reason is StopReason.FINISHED and result.status is SessionStatus.COMPLETED
    assert result.workers == []
    nudges = state.events(action="agent.delegation_nudge")
    assert len(nudges) == 1
    refused = _payloads(provider.requests[2])[-1]
    assert refused["status"] == "refused" and "used none" in refused["error"] and "delegate" in refused["error"]


def test_delegating_clears_the_gate(state) -> None:
    # Once the root has delegated, finishing is not blocked by the delegation gate.
    def worker(req):
        return Reply(tool_calls=(_call("record_coverage", 11, area="app-flags", status="gap", note="n"),
                                 _call("finish", 12, summary="done")))

    script = [
        _cover_all(1),
        Reply(tool_calls=(_call("delegate", 20, objective="Review the manifest.", areas=["app-flags"],
                                max_steps=2, budget_share_pct=20),)),
        worker,
        Reply(tool_calls=(_call("finish", 30, summary="delegated and done"),)),
    ]
    agent, _ = _agent(state, script, workers=3, limits=AgentLimits(max_workers=3, max_finish_nudges=3))
    result = agent.run()
    assert result.reason is StopReason.FINISHED and len(result.workers) == 1
    assert state.events(action="agent.delegation_nudge") == []


def test_small_target_is_not_nudged_to_delegate(state) -> None:
    # A few-area engagement (basic depth = 4 areas, below the threshold) can finish solo with no nudge.
    basic = profile_for(Depth.BASIC).areas
    script = [
        _cover_all(1, basic),
        Reply(tool_calls=(_call("finish", 20, summary="small app, solo"),)),
    ]
    agent, _ = _agent(state, script, workers=3, limits=AgentLimits(max_workers=3, max_finish_nudges=3))
    agent.profile = profile_for(Depth.BASIC)  # a few-area engagement, below the nudge threshold
    result = agent.run()
    assert result.reason is StopReason.FINISHED
    assert state.events(action="agent.delegation_nudge") == []


def test_no_delegation_gate_when_workers_disabled(state) -> None:
    # With no workers allowed there is nothing to delegate to, so finish is never refused for it.
    script = [
        _cover_all(1),
        Reply(tool_calls=(_call("finish", 20, summary="root only, no workers allowed"),)),
    ]
    agent, _ = _agent(state, script, workers=0, limits=AgentLimits(max_workers=0, max_finish_nudges=3))
    result = agent.run()
    assert result.reason is StopReason.FINISHED
    assert state.events(action="agent.delegation_nudge") == []


# -- CLI ---------------------------------------------------------------------------------


def test_cli_run_with_workers(monkeypatch, tmp_path: Path) -> None:
    from click.testing import CliRunner

    from droidreaver import session_cli
    from droidreaver.cli import main
    from droidreaver.providers import factory

    store = SessionStore(tmp_path / "cli-sessions")
    cfg = {"settings": {}, "agent": {"provider": "mock", "model": "m"}}
    monkeypatch.setattr(session_cli, "_store", lambda: (store, cfg))
    apk = tmp_path / "cli.apk"
    apk.write_bytes(fixture_apk())

    def cli(*args: str):
        return CliRunner().invoke(main, ["--no-banner", "session", *args])

    assert cli("init", str(apk), "--package", PKG, "--authorized-by", "lab", "--yes").exit_code == 0
    [sid] = store.list_ids()
    assert cli("budget", sid, "--tokens", "1000000", "--yes").exit_code == 0
    script = [
        Reply(tool_calls=(_call("delegate", 1, objective="Look at the package layout."),)),
        # The worker is sent back to its own lead up to 3 times before it may hand it over.
        *[Reply(tool_calls=(_call("finish", 10 + i, summary="w", follow_ups=["Decompile the app."]),)) for i in range(4)],
        Reply(tool_calls=(_call("finish", 3, summary="done"),)),
    ]
    monkeypatch.setattr(factory, "build_provider", lambda settings, env=None: MockProvider(script))
    r = cli("run", sid, "--yes", "--workers", "2")
    assert r.exit_code == 0, r.output
    assert "up to 2 worker(s)" in r.output and "workers: 1" in r.output
    r = cli("show", sid)
    assert r.exit_code == 0 and "Workers" in r.output and "Decompile" in r.output
    assert cli("run", sid, "--yes", "--workers", "-1").exit_code == 2
