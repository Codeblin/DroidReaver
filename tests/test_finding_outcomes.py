"""Every medium or higher finding ends with a live outcome: proven, tried or blocked with a reason."""

from __future__ import annotations

import pytest
from rich.console import Console

from droidreaver.assessment import agent as agent_mod
from droidreaver.assessment.budget import Ledger
from droidreaver.assessment.client_report import build_document, for_audience
from droidreaver.assessment.live import snapshot
from droidreaver.assessment.report import build_report, render_markdown
from droidreaver.assessment.store import StoreError
from droidreaver.assessment.tui import _finding_renderable
from droidreaver.providers import ToolCall
from tests.test_exploits import _hyp_finding, _live_inv, _prove_agent, sid, state, store  # noqa: F401 - fixtures

REASON = "The screen needs a customer login that the operator did not provide."


def _exploit(st, fid: str, outcome: str, **kw) -> str:
    return st.add_exploit(session_id=st.session().id, actor="root", title="t", technique="am start", claim="c",
                          finding_ids=[fid], evidence=[_live_inv(st)], state=outcome, **kw)


def _block(agent, fid: str, reason: str = REASON, *, closing: bool = False):
    return agent._dispatch(ToolCall("c1", "exploit_blocked", {"finding_id": fid, "reason": reason}), closing=closing)


def test_a_blocked_finding_settles_the_finish_gate(state) -> None:  # noqa: F811
    agent = _prove_agent(state, {"app-actions"})
    fid = _hyp_finding(state, "high")
    refused = agent._prove_block()
    assert fid in refused and "exploit_blocked" in refused
    out, made = _block(agent, fid)
    assert made and out == {"status": "recorded", "finding_id": fid, "outcome": "blocked"}
    assert agent._prove_block() is None
    assert state.exploit_outcomes()[fid]["reason"] == REASON


def test_blocked_needs_a_reason_a_real_finding_and_no_earlier_try(state) -> None:  # noqa: F811
    agent = _prove_agent(state, {"app-actions"})
    fid = _hyp_finding(state)
    for bad_id, reason in ((fid, " "), ("f-20260101T000000-abcdef", REASON), ("nonsense", REASON), ("", REASON)):
        out, made = _block(agent, bad_id, reason)
        assert not made and out["status"] == "rejected"
    assert state.exploit_outcomes() == {}
    _exploit(state, fid, "attempted")
    with pytest.raises(StoreError, match="already tried"):
        state.block_exploit(fid, actor="root", reason=REASON)


def test_running_out_of_steps_is_not_an_obstacle(state) -> None:  # noqa: F811
    agent = _prove_agent(state, {"app-actions"})
    fid = _hyp_finding(state)
    out, made = _block(agent, fid, closing=True)
    assert not made and out["status"] == "refused" and state.exploit_outcomes() == {}
    assert "exploit_blocked" not in {d.name for d in agent._closing_defs()}


def test_the_best_current_exploit_decides_the_outcome(state) -> None:  # noqa: F811
    fid = _hyp_finding(state)
    state.block_exploit(fid, actor="root", reason=REASON)
    tried = _exploit(state, fid, "attempted")
    assert state.exploit_outcomes()[fid]["status"] == "attempted"  # a real try replaces the reason
    proven = _exploit(state, fid, "proven", supersedes=tried)
    _exploit(state, fid, "inconclusive")
    assert (state.exploit_outcomes()[fid]["status"], state.exploit_outcomes()[fid]["exploit"]) == ("proven", proven)


def test_a_finding_confirmed_from_static_evidence_still_needs_an_outcome(state) -> None:  # noqa: F811
    agent = _prove_agent(state, {"app-actions"})
    fid = _hyp_finding(state)
    support = [i["invocation_id"] for i in state.invocations()]
    state.update_finding(fid, actor="root", reason="seen in the manifest", state="confirmed", supporting=support)
    assert fid in agent._prove_block()


def test_a_rejected_finding_needs_no_outcome(state) -> None:  # noqa: F811
    agent = _prove_agent(state, {"app-actions"})
    fid = _hyp_finding(state)
    refuting = [i["invocation_id"] for i in state.invocations()]
    state.update_finding(fid, actor="root", reason="wrong", state="rejected", refuting=refuting)
    assert agent._prove_block() is None


def test_a_worker_answers_for_its_own_findings_only(state) -> None:  # noqa: F811
    root = _prove_agent(state, {"app-actions"})
    other, own = _hyp_finding(state, title="other"), _hyp_finding(state, title="own")
    Ledger(state).set_limits(max_cost_micros=None, max_tokens=1_000_000)
    w = Ledger(state).create_worker(objective="Look", areas=[], skills=[], context=[], max_steps=20, share_pct=10)
    worker = agent_mod.WorkerAgent(root, w)
    worker._available_methods = lambda: {"app-actions"}
    assert worker._prove_block() is None
    worker._result.findings.append(own)
    block = worker._prove_block()
    assert own in block and other not in block
    assert _block(worker, own)[1] and worker._prove_block() is None
    assert state.exploit_outcomes()[own]["actor"] == w["id"]
    assert other in root._prove_block()  # the root still answers for the rest


def test_the_dashboard_shows_the_outcome_of_each_finding(state) -> None:  # noqa: F811
    blocked, proven, untouched = (_hyp_finding(state, title=t) for t in ("one", "two", "three"))
    state.block_exploit(blocked, actor="root", reason=REASON)
    _exploit(state, proven, "proven")
    snap = snapshot(state)
    rows = {f["id"]: f for f in snap["finding_list"]}
    assert [rows[i]["exploit"] for i in (blocked, proven, untouched)] == ["blocked", "proven", "none"]
    assert rows[blocked]["exploit_reason"] == REASON
    said = "\n".join(e["text"] for e in snap["agents"][0]["timeline"])
    assert f"exploit proven for finding {proven}" in said and REASON in said

    console = Console(width=120)
    with console.capture() as cap:
        for row in rows.values():
            console.print(_finding_renderable(row))
    text = cap.get()
    assert "proven live" in text and "not tried" in text and f"blocked - {REASON}" in text


def test_reports_say_what_blocked_a_finding(state) -> None:  # noqa: F811
    fid = _hyp_finding(state)
    state.block_exploit(fid, actor="root", reason=REASON)
    report = build_report(state)
    assert report["findings"][0]["exploit_status"] == "blocked" and report["counts"]["findings_proven_live"] == 0
    for text in (render_markdown(report), str(build_document(for_audience(report)))):
        assert "could not be tried live" in text and REASON.rstrip(".") in text
