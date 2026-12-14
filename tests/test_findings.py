"""M6 slice 1: findings lifecycle, append-only revisions, questions and the report."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

import pytest
from click.testing import CliRunner

from droidreaver.assessment.agent import AgentLimits, StopReason, SupervisedAgent
from droidreaver.assessment.budget import Ledger
from droidreaver.assessment.gateway import ToolGateway
from droidreaver.assessment.llm import AccountedModel
from droidreaver.assessment.models import (
    FINDING_TRANSITIONS,
    Depth,
    FindingState,
    Scope,
    SessionStatus,
    ToolStatus,
)
from droidreaver.assessment.report import build_report, render_markdown
from droidreaver.assessment.store import SCHEMA_VERSION, SessionState, SessionStore, StoreError, sha256_file
from droidreaver.providers import ToolCall
from droidreaver.providers.mock import MockProvider, Reply
from tests.axml_builder import fixture_apk

PKG = "com.example.app"


@pytest.fixture
def store(tmp_path: Path) -> SessionStore:
    return SessionStore(tmp_path / "sessions")


@pytest.fixture
def sid(store: SessionStore, tmp_path: Path) -> str:
    apk = tmp_path / "app.apk"
    apk.write_bytes(fixture_apk())
    s = store.create(apk, Scope(sha256_file(apk), PKG, "lab", confirmed_at="t"),
                     depth=Depth.EXTENDED, droidreaver_version="t")
    with store.open(s.id) as st:
        Ledger(st).set_limits(max_cost_micros=None, max_tokens=2_000_000)
    return s.id


@pytest.fixture
def state(store, sid):
    with store.open(sid) as st:
        yield st


def _apk(state) -> str:
    return state.artifacts(kind="apk")[0].id


def _running(state) -> None:
    state.set_status(SessionStatus.RUNNING, actor="system")


def _manifest(state) -> str:
    _running(state)
    result = ToolGateway(state).invoke("apk.manifest", {"apk": _apk(state)})
    assert result.ok
    return result.invocation_id


def _inventory(state) -> str:
    result = ToolGateway(state).invoke("apk.inventory", {"apk": _apk(state)})
    assert result.ok
    return result.invocation_id


def _failed_invocation(state) -> str:
    result = ToolGateway(state).invoke("artifact.read", {"artifact": "a-20260101T000000-000000"})
    assert result.status is not ToolStatus.OK
    return result.invocation_id


def _obs(state, inv: str, title: str = "Application is debuggable") -> str:
    return state.add_observation(session_id=state.session().id, actor="root", title=title,
                                 detail="android:debuggable is true", component="manifest", evidence=[inv])


def _propose(state, obs: list[str], **kw) -> str:
    args = {"session_id": state.session().id, "actor": "root", "title": "Debuggable release build",
            "claim": "The app can be debugged on any device.", "observations": obs, "confidence": "high",
            "component": "manifest", "validation": "Check android:debuggable in the manifest."}
    args.update(kw)
    return state.propose_finding(**args)


# -- model -----------------------------------------------------------------------------


def test_transitions_follow_d14() -> None:
    hyp = FindingState.HYPOTHESIS
    assert FINDING_TRANSITIONS[hyp] == frozenset(FindingState)
    for closed in set(FindingState) - {hyp}:
        assert FINDING_TRANSITIONS[closed] == {closed, hyp}


# -- store: proposals ----------------------------------------------------------------------


def test_proposed_finding_is_a_hypothesis_linked_to_observations(state) -> None:
    o = _obs(state, _manifest(state))
    fid = _propose(state, [o])
    f = state.finding(fid)
    assert f["state"] == "hypothesis" and f["rev"] == 1 and f["observations"] == [o]
    assert f["proposed_by"] == "root" and f["confidence"] == "high" and f["supporting"] == []
    assert [e.correlation_id for e in state.events(action="finding.proposed")] == [fid]
    assert state.findings() == [f] and state.findings(state="confirmed") == []


@pytest.mark.parametrize("change, fragment", [
    ({"observations": []}, "at least one observation"),
    ({"observations": ["o-20260101T000000-abcdef"]}, "does not exist"),
    ({"observations": ["i-20260101T000000-abcdef"]}, "not an observation ID"),
    ({"confidence": "certain"}, "confidence must be"),
    ({"title": " "}, "title and claim are required"),
    ({"supporting": ["a-20260101T000000-abcdef"]}, "supporting evidence"),
])
def test_proposal_rules(state, change, fragment) -> None:
    o = _obs(state, _manifest(state))
    with pytest.raises(StoreError, match=fragment):
        _propose(state, [o], **change)
    assert state.findings() == []


# -- store: lifecycle ----------------------------------------------------------------------


def test_confirm_with_observation_evidence_and_keep_history(state) -> None:
    inv = _manifest(state)
    o = _obs(state, inv)
    fid = _propose(state, [o])
    assert state.update_finding(fid, actor="root", state="confirmed", reason="manifest shows it",
                                supporting=[inv]) == 2
    f = state.finding(fid)
    assert f["state"] == "confirmed" and f["supporting"] == [inv] and f["actor"] == "root"
    history = state.finding_history(fid)
    assert [h["state"] for h in history] == ["hypothesis", "confirmed"]
    ev = state.events(action="finding.revised")[-1]
    assert ev.result == "confirmed" and ev.data["from"] == "hypothesis" and ev.data["added"]["supporting"] == [inv]


def test_confirm_refuses_failed_tool_work(state) -> None:
    o = _obs(state, _manifest(state))
    fid = _propose(state, [o])
    with pytest.raises(StoreError, match="did not succeed"):
        state.update_finding(fid, actor="root", state="confirmed", reason="x", supporting=[_failed_invocation(state)])
    assert state.finding(fid)["state"] == "hypothesis" and len(state.finding_history(fid)) == 1


def test_reject_needs_refuting_evidence(state) -> None:
    inv = _manifest(state)
    fid = _propose(state, [_obs(state, inv)])
    with pytest.raises(StoreError, match="refuting evidence"):
        state.update_finding(fid, actor="root", state="rejected", reason="not true")
    state.update_finding(fid, actor="root", state="rejected", reason="flag is false", refuting=[_inventory(state)])
    assert state.finding(fid)["state"] == "rejected"


def test_inconclusive_needs_only_a_reason(state) -> None:
    fid = _propose(state, [_obs(state, _manifest(state))])
    with pytest.raises(StoreError, match="reason is required"):
        state.update_finding(fid, actor="root", state="inconclusive", reason=" ")
    state.update_finding(fid, actor="root", state="inconclusive", reason="needs a device")
    assert state.finding(fid)["state"] == "inconclusive"


def test_closed_findings_reopen_only_with_new_evidence(state) -> None:
    inv = _manifest(state)
    fid = _propose(state, [_obs(state, inv)])
    state.update_finding(fid, actor="root", state="inconclusive", reason="needs a device")
    with pytest.raises(StoreError, match="reopen it as hypothesis first"):
        state.update_finding(fid, actor="root", state="confirmed", reason="x", supporting=[inv])
    with pytest.raises(StoreError, match="needs new evidence"):
        state.update_finding(fid, actor="root", state="hypothesis", reason="look again")
    state.update_finding(fid, actor="root", state="hypothesis", reason="new data", supporting=[_inventory(state)])
    state.update_finding(fid, actor="root", state="confirmed", reason="now shown")
    assert [h["state"] for h in state.finding_history(fid)] == ["hypothesis", "inconclusive", "hypothesis",
                                                                 "confirmed"]


def test_revision_must_change_something(state) -> None:
    fid = _propose(state, [_obs(state, _manifest(state))])
    with pytest.raises(StoreError, match="changes nothing"):
        state.update_finding(fid, actor="root", reason="same", confidence="high")
    state.update_finding(fid, actor="root", reason="weaker than thought", confidence="low")
    assert state.finding(fid)["confidence"] == "low" and state.finding(fid)["state"] == "hypothesis"


def test_references_accumulate_and_are_never_dropped(state) -> None:
    inv = _manifest(state)
    o1 = _obs(state, inv)
    o2 = _obs(state, _inventory(state), title="Second")
    fid = _propose(state, [o1])
    state.update_finding(fid, actor="root", reason="related", observations=[o2, o1])
    assert state.finding(fid)["observations"] == [o1, o2]
    assert state.finding_history(fid)[0]["observations"] == [o1]


def test_duplicates(state) -> None:
    inv = _manifest(state)
    o = _obs(state, inv)
    a, b, c = (_propose(state, [o], title=t) for t in ("A", "B", "C"))
    with pytest.raises(StoreError, match="cannot duplicate itself"):
        state.update_finding(a, actor="root", state="duplicate", reason="x", duplicate_of=a)
    with pytest.raises(StoreError, match="another finding"):
        state.update_finding(a, actor="root", state="duplicate", reason="x", duplicate_of="f-20260101T000000-abcdef")
    with pytest.raises(StoreError, match="only allowed with state duplicate"):
        state.update_finding(a, actor="root", state="inconclusive", reason="x", duplicate_of=b)
    state.update_finding(b, actor="root", state="duplicate", reason="same as A", duplicate_of=a)
    with pytest.raises(StoreError, match="itself a duplicate"):
        state.update_finding(c, actor="root", state="duplicate", reason="x", duplicate_of=b)
    assert state.finding(b)["duplicate_of"] == a and state.finding(b)["observations"] == [o]


def test_unknown_finding_and_bad_state(state) -> None:
    fid = _propose(state, [_obs(state, _manifest(state))])
    with pytest.raises(StoreError, match="no such finding"):
        state.update_finding("f-20260101T000000-abcdef", actor="root", reason="x", state="confirmed")
    with pytest.raises(StoreError, match="state must be one of"):
        state.update_finding(fid, actor="root", reason="x", state="exploited")


def test_findings_and_revisions_are_append_only(state) -> None:
    fid = _propose(state, [_obs(state, _manifest(state))])
    for sql in ("UPDATE findings SET actor = 'x'", "DELETE FROM findings",
                "UPDATE finding_revisions SET state = 'confirmed'", "DELETE FROM finding_revisions"):
        with pytest.raises(sqlite3.IntegrityError):
            state._conn.execute(sql)
    assert state.finding(fid)["state"] == "hypothesis"


# -- questions -----------------------------------------------------------------------------


def test_resolve_question_records_who_and_evidence(state) -> None:
    inv = _manifest(state)
    sid = state.session().id
    q1 = state.add_question(session_id=sid, actor="root", text="Is it debuggable?")
    q2 = state.add_question(session_id=sid, actor="root", text="Who owns the backend?")
    with pytest.raises(StoreError, match="not an invocation or artifact"):
        state.resolve_question(q1, actor="root", resolution="yes", evidence=["i-20260101T000000-abcdef"])
    state.resolve_question(q1, actor="root", resolution="yes", evidence=[inv])
    state.resolve_question(q2, actor="operator", resolution="Out of scope")
    with pytest.raises(StoreError, match="already resolved"):
        state.resolve_question(q2, actor="operator", resolution="again")
    with pytest.raises(StoreError, match="no such question"):
        state.resolve_question("q-bad", actor="operator", resolution="x")
    with pytest.raises(StoreError, match="resolution is required"):
        state.resolve_question(q1, actor="operator", resolution="")
    done = {q["id"]: q for q in state.questions(status="resolved")}
    assert done[q1]["resolved_by"] == "root" and done[q1]["resolution_evidence"] == [inv]
    assert done[q2]["resolved_by"] == "operator" and done[q2]["resolution_evidence"] == []
    assert state.questions(status="open") == []


# -- migration -----------------------------------------------------------------------------


def test_schema_v6_databases_upgrade_to_current(state) -> None:
    sid = state.session().id
    q = state.add_question(session_id=sid, actor="root", text="old question")
    db = state.dir / "state.db"
    raw = sqlite3.connect(db)
    raw.executescript(
        "DROP TABLE finding_revisions; DROP TABLE findings;"
        " CREATE TABLE old AS SELECT id, session_id, actor, text, status, created_at, resolved_at, resolution"
        " FROM questions; DROP TABLE questions; ALTER TABLE old RENAME TO questions;"
        " UPDATE meta SET value = '6' WHERE key = 'schema_version';"
    )
    raw.close()
    for _ in range(2):  # idempotent
        with SessionState(state.dir) as reopened:
            version = reopened._conn.execute("SELECT value FROM meta WHERE key = 'schema_version'").fetchone()[0]
            assert version == str(SCHEMA_VERSION)
            [old] = reopened.questions()
            assert old["id"] == q and old["resolved_by"] is None and old["resolution_evidence"] == []
            assert reopened.findings() == []
    with SessionState(state.dir) as reopened:
        reopened.resolve_question(q, actor="operator", resolution="done")


# -- agent -----------------------------------------------------------------------------------


def _call(name: str, n: int = 0, **args) -> ToolCall:
    return ToolCall(f"c{n}-{name}", name, args)


def _agent(state, script, **kw):
    provider = MockProvider(script)
    model = AccountedModel(state, provider, pricing=None, max_retries=0)
    return SupervisedAgent(state, model, **kw), provider


def _tool_payloads(req) -> list[dict]:
    out = []
    for m in req.messages:
        if m.role.value == "tool":
            try:
                out.append(json.loads(m.content))
            except ValueError:
                pass
    return out


def _last(req, key: str) -> str:
    return next(p[key] for p in reversed(_tool_payloads(req)) if key in p)


def test_agent_proposes_confirms_and_resolves(state) -> None:
    sid = state.session().id
    q = state.add_question(session_id=sid, actor="operator", text="Is the app debuggable?")
    apk = _apk(state)
    script = [
        Reply(tool_calls=(_call("apk_manifest", 1, apk=apk),)),
        lambda req: Reply(tool_calls=(
            _call("record_observation", 2, title="Debuggable", detail="debuggable=true", component="manifest",
                  evidence=[_last(req, "invocation_id")]),)),
        lambda req: Reply(tool_calls=(
            _call("propose_finding", 3, title="Debuggable build", claim="Anyone can attach a debugger.",
                  observations=[_last(req, "observation_id")], confidence="high", severity="critical"),
            _call("propose_finding", 4, title="Provider leaks data", claim="DataProvider returns secrets.",
                  observations=[_last(req, "observation_id")], confidence="low",
                  validation="Query the provider on a device."),
        )),
        lambda req: Reply(tool_calls=(
            _call("update_finding", 5, finding_id=[p for p in _tool_payloads(req) if "finding_id" in p][0]["finding_id"],
                  state="confirmed", reason="manifest attribute", supporting=[_last(req, "invocation_id")]),
            _call("update_finding", 6, finding_id=_last(req, "finding_id"), state="rejected", reason="no evidence"),
            _call("update_finding", 7, finding_id=_last(req, "finding_id"), state="inconclusive",
                  reason="needs dynamic testing"),
            _call("resolve_question", 8, question_id=q, resolution="Yes", evidence=[_last(req, "invocation_id")]),
        )),
        lambda req: Reply(tool_calls=(_call("finish", 9, summary="done"),)),
    ]
    agent, provider = _agent(state, script)
    result = agent.run()
    assert result.reason is StopReason.FINISHED, result.detail
    findings = {f["title"]: f for f in state.findings()}
    assert findings["Debuggable build"]["state"] == "confirmed"
    assert findings["Provider leaks data"]["state"] == "inconclusive"
    assert len(result.findings) == 2 and all(f["actor"] == "root" for f in findings.values())
    # The agent never sets severity, CVSS or a review verdict (D13, D14), even when it tries.
    for h in state.finding_history(findings["Debuggable build"]["id"]):
        assert (h["severity"], h["severity_rationale"], h["cvss"], h["review"]) == (None, "", None, "unreviewed")
    # The invalid rejection came back as an error and was logged; nothing changed.
    payloads = _tool_payloads(provider.requests[-1])
    assert any(p.get("status") == "rejected" and "refuting evidence" in p.get("error", "") for p in payloads)
    assert state.events(action="finding.rejected")
    [resolved] = state.questions(status="resolved")
    assert resolved["id"] == q and resolved["resolved_by"] == "root"
    stopped = state.events(action="agent.stopped")[-1]
    assert sorted(stopped.data["findings"]) == sorted(result.findings)
    # The system prompt carries the findings rules.
    assert "Never assign a final severity and never give a CVSS" in provider.requests[0].messages[0].content


def test_agent_needs_evidence_to_resolve_a_question(state) -> None:
    q = state.add_question(session_id=state.session().id, actor="operator", text="?")
    script = [
        Reply(tool_calls=(_call("resolve_question", 1, question_id=q, resolution="probably fine"),)),
        Reply(tool_calls=(_call("finish", 2, summary="done"),)),
    ]
    agent, provider = _agent(state, script)
    agent.run()
    assert state.questions(status="open")[0]["id"] == q
    assert "cite the evidence" in provider.requests[1].messages[-1].content


def test_briefing_lists_findings_and_resolved_questions(state) -> None:
    inv = _manifest(state)
    fid = _propose(state, [_obs(state, inv)])
    q = state.add_question(session_id=state.session().id, actor="root", text="Is the backend in scope?")
    state.resolve_question(q, actor="operator", resolution="No, never contact it")
    state.set_status(SessionStatus.PAUSED, actor="system")
    agent, provider = _agent(state, [Reply(tool_calls=(_call("finish", 1, summary="done"),))])
    agent.run()
    briefing = provider.requests[0].messages[1].content
    assert fid in briefing and "[hypothesis, high confidence]" in briefing
    assert "No, never contact it" in briefing and "by operator" in briefing


def test_worker_findings_are_reported_to_the_root(state) -> None:
    inv = _manifest(state)
    o = _obs(state, inv)
    script = [
        Reply(tool_calls=(_call("delegate", 1, objective="Assess the debuggable flag.", context=[o], max_steps=3),)),
        Reply(tool_calls=(_call("propose_finding", 2, title="Debuggable", claim="c", observations=[o],
                                confidence="medium"),)),
        Reply(tool_calls=(_call("finish", 3, summary="proposed one"),)),
        Reply(tool_calls=(_call("finish", 4, summary="done"),)),
    ]
    state.set_status(SessionStatus.PAUSED, actor="system")
    agent, provider = _agent(state, script, limits=AgentLimits(max_workers=1, worker_min_calls=0))
    result = agent.run()
    assert result.reason is StopReason.FINISHED, result.detail
    [f] = state.findings()
    [w] = state.workers()
    assert f["proposed_by"] == w["id"] and w["result"]["findings"] == [{"id": f["id"], "title": "Debuggable",
                                                                        "state": "hypothesis"}]
    assert o in provider.requests[1].messages[1].content


# -- report ----------------------------------------------------------------------------------


def test_report_separates_findings_by_state(state) -> None:
    inv = _manifest(state)
    o = _obs(state, inv)
    confirmed = _propose(state, [o], title="Confirmed one")
    state.update_finding(confirmed, actor="root", state="confirmed", reason="shown")
    hyp = _propose(state, [o], title="Open one")
    dup = _propose(state, [o], title="Dup one")
    state.update_finding(dup, actor="root", state="duplicate", reason="same", duplicate_of=confirmed)
    q = state.add_question(session_id=state.session().id, actor="root", text="Backend?")
    state.resolve_question(q, actor="operator", resolution="out of scope")

    report = build_report(state)
    c = report["counts"]
    assert c["confirmed_findings"] == 1 and c["findings"] == 3 and c["reviewed_findings"] == 0
    assert c["findings_by_state"] == {"confirmed": 1, "duplicate": 1, "hypothesis": 1}
    assert all(f["evidence_valid"] and not f["reviewed"] for f in report["findings"])
    assert any("No finding has been reviewed" in lim for lim in report["limitations"])

    md = render_markdown(report)
    sections = ["Confirmed by the agent (not yet reviewed)", "Hypotheses (unverified)", "Duplicates"]
    positions = [md.index(s) for s in sections]
    assert positions == sorted(positions)
    assert "Inconclusive" not in md.split("## Findings")[1].split("## Observations")[0]
    assert md.index("Confirmed one") < md.index("Open one") < md.index("Dup one")
    assert f"duplicate of `{confirmed}`" in md and hyp in md
    assert "Resolved questions" in md and "out of scope" in md


def test_report_without_findings(state) -> None:
    report = build_report(state)
    assert report["findings"] == [] and report["counts"]["confirmed_findings"] == 0
    md = render_markdown(report)
    assert "## Findings\n\nNone recorded." in md
    assert "No findings were recorded." in report["limitations"]


# -- CLI -------------------------------------------------------------------------------------


@pytest.fixture
def cli_env(monkeypatch, store, sid):
    from droidreaver import session_cli

    cfg = {"settings": {}, "agent": {"provider": "mock", "model": "m"}}
    monkeypatch.setattr(session_cli, "_store", lambda: (store, cfg))
    return store


def _cli(*args: str):
    from droidreaver.cli import main

    return CliRunner().invoke(main, ["--no-banner", "session", *args], env={"COLUMNS": "250"})


def test_cli_findings_and_resolve(cli_env, sid) -> None:
    with cli_env.open(sid) as st:
        inv = _manifest(st)
        fid = _propose(st, [_obs(st, inv)], title="Debuggable [bold]build[/]")
        st.update_finding(fid, actor="root", state="confirmed", reason="manifest")
        q = st.add_question(session_id=sid, actor="root", text="Backend in scope?")

    r = _cli("findings", sid)
    assert r.exit_code == 0, r.output
    assert fid in r.output and "confirmed" in r.output and "[bold]build[/]" in r.output and "resolves" in r.output
    assert "No findings in state rejected" in _cli("findings", sid, "--state", "rejected").output
    data = json.loads(_cli("findings", sid, "--json").output)
    assert [f["id"] for f in data] == [fid]
    r = _cli("findings", sid, "--history", fid)
    assert r.exit_code == 0 and "hypothesis" in r.output and "manifest" in r.output
    hist = json.loads(_cli("findings", sid, "--history", fid, "--json").output)
    assert [h["rev"] for h in hist] == [1, 2]
    assert _cli("findings", sid, "--history", "f-20260101T000000-abcdef").exit_code == 1

    r = _cli("show", sid)
    assert r.exit_code == 0 and "Findings" in r.output and "unreviewed" in r.output and fid in r.output

    r = _cli("resolve", q, "--resolution", "No", "--session", sid)
    assert r.exit_code == 0 and "resolved" in r.output
    r = _cli("resolve", q, "--resolution", "again", "--session", sid)
    assert r.exit_code == 1 and "already resolved" in r.output
    with cli_env.open(sid) as st:
        assert st.questions(status="resolved")[0]["resolved_by"] == "operator"
