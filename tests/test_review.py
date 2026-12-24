"""M6 slice 2: operator review, severity and CVSS vectors (decisions D13, D14)."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

import pytest
from click.testing import CliRunner

from droidreaver.assessment.agent import StopReason, SupervisedAgent
from droidreaver.assessment.budget import Ledger
from droidreaver.assessment.gateway import ToolGateway
from droidreaver.assessment.llm import AccountedModel
from droidreaver.assessment.models import (
    OPERATOR_ACTOR,
    Depth,
    Review,
    Scope,
    SessionStatus,
    Severity,
    cvss_problem,
)
from droidreaver.assessment.report import FINDING_SECTIONS, build_report, render_markdown
from droidreaver.assessment.store import SCHEMA_VERSION, SessionState, SessionStore, StoreError, sha256_file
from droidreaver.providers import ToolCall
from droidreaver.providers.mock import MockProvider, Reply
from tests.axml_builder import fixture_apk

PKG = "com.example.app"
V31 = "CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"
V40 = "CVSS:4.0/AV:L/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N"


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


def _manifest(state) -> str:
    state.set_status(SessionStatus.RUNNING, actor="system")
    apk = state.artifacts(kind="apk")[0].id
    result = ToolGateway(state).invoke("apk.manifest", {"apk": apk})
    assert result.ok
    return result.invocation_id


def _finding(state, *, confirm: bool = True, title: str = "Debuggable release build", inv: str | None = None) -> str:
    inv = inv or _manifest(state)
    o = state.add_observation(session_id=state.session().id, actor="root", title="debuggable",
                              detail="android:debuggable is true", component="manifest", evidence=[inv])
    fid = state.propose_finding(session_id=state.session().id, actor="root", title=title,
                                claim="The app can be debugged.", observations=[o], confidence="high")
    if confirm:
        state.update_finding(fid, actor="root", state="confirmed", reason="manifest attribute", supporting=[inv])
    return fid


# -- CVSS syntax ---------------------------------------------------------------------------


@pytest.mark.parametrize("vector", [
    V31,
    V31 + "/E:P/RL:O/RC:C",
    V31 + "/CR:H/MAV:N/MS:C/MA:X",
    V40,
    V40 + "/E:A/MSI:S/S:P/AU:Y/R:A/V:D/RE:L/U:Amber",
])
def test_valid_cvss_vectors(vector) -> None:
    assert cvss_problem(vector) is None


@pytest.mark.parametrize("vector, fragment", [
    ("", "non-empty"),
    ("CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "must start with"),
    ("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "must start with"),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H", "missing base metrics: A"),
    ("CVSS:3.1/AC:L/AV:N/PR:N/UI:N/S:U/C:H/I:H/A:H", "AV expected at position 1"),
    ("CVSS:3.1/AV:Q/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "AV:Q is not allowed"),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:P/E:H", "appears twice"),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/AT:N", "unknown or misplaced"),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/", "METRIC:VALUE"),
    ("CVSS:4.0/AV:N/AC:L/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", "AT expected"),
    (V40 + "/U:amber", "U:amber is not allowed"),
    ("CVSS:3.1/" + "E:X/" * 60, "non-empty string"),
])
def test_invalid_cvss_vectors(vector, fragment) -> None:
    problem = cvss_problem(vector)
    assert problem is not None and fragment in problem


# -- store ---------------------------------------------------------------------------------


def test_operator_accepts_and_sets_severity(state) -> None:
    fid = _finding(state)
    before = state.finding(fid)
    rev = state.review_finding(fid, actor=OPERATOR_ACTOR, reason="checked the manifest myself",
                               verdict="accepted", severity="high", severity_rationale="debug access to app data",
                               cvss=V31)
    f = state.finding(fid)
    assert rev == f["rev"] == before["rev"] + 1
    assert (f["review"], f["severity"], f["severity_rationale"], f["cvss"]) == (
        "accepted", "high", "debug access to app data", V31)
    # State, claim and evidence are untouched; the revision is by the operator.
    for key in ("state", "claim", "confidence", "observations", "supporting", "refuting", "proposed_by"):
        assert f[key] == before[key]
    assert f["actor"] == "operator" and f["reason"] == "checked the manifest myself"
    history = state.finding_history(fid)
    assert [h["actor"] for h in history] == ["root", "root", "operator"]
    assert history[1]["review"] == "unreviewed"  # earlier revisions are kept as they were
    [ev] = state.events(action="finding.reviewed")
    assert ev.actor == "operator" and ev.correlation_id == fid and ev.result == "accepted"
    assert ev.data["previous"] == {"review": "unreviewed", "severity": None, "cvss": None,
                                   "suggested_severity": None}
    assert ev.data["cvss"] == V31 and ev.data["state"] == "confirmed"


def test_revisions_stay_append_only(state) -> None:
    fid = _finding(state)
    state.review_finding(fid, actor=OPERATOR_ACTOR, reason="ok", verdict="accepted")
    with pytest.raises(sqlite3.DatabaseError, match="append-only"):
        state._conn.execute("UPDATE finding_revisions SET review = 'rejected' WHERE finding_id = ?", (fid,))
    with pytest.raises(sqlite3.DatabaseError, match="append-only"):
        state._conn.execute("DELETE FROM finding_revisions WHERE finding_id = ?", (fid,))


@pytest.mark.parametrize("actor", ["root", "w-20260101T000000-abcdef", "system", "Operator"])
def test_only_the_operator_can_review(state, actor) -> None:
    fid = _finding(state)
    with pytest.raises(StoreError, match="only the operator"):
        state.review_finding(fid, actor=actor, reason="x", verdict="accepted", severity="low",
                             severity_rationale="x")
    assert state.finding(fid)["review"] == "unreviewed" and len(state.finding_history(fid)) == 2


@pytest.mark.parametrize("kwargs, fragment", [
    ({"verdict": "accepted", "reason": " "}, "reason is required"),
    ({"verdict": "accepted", "reason": "x" * 2001}, "limited to"),
    ({"verdict": "maybe"}, "verdict must be"),
    ({"verdict": "unreviewed"}, "accepted or rejected"),
    ({"severity": "severe", "severity_rationale": "x"}, "severity must be"),
    ({"severity": "high"}, "needs a rationale"),
    ({"severity_rationale": "because"}, "goes with a severity"),
    ({"cvss": V31}, "severity before"),
    ({"severity": "high", "severity_rationale": "x", "cvss": "CVSS:3.1/AV:N"}, "invalid CVSS vector"),
    ({"severity": "high", "severity_rationale": "x", "cvss": V31, "clear_cvss": True}, "not both"),
    ({}, "changes nothing"),
])
def test_review_rules(state, kwargs, fragment) -> None:
    fid = _finding(state)
    kwargs.setdefault("reason", "review")
    with pytest.raises(StoreError, match=fragment):
        state.review_finding(fid, actor=OPERATOR_ACTOR, **kwargs)
    assert len(state.finding_history(fid)) == 2 and not state.events(action="finding.reviewed")


def test_review_of_unknown_finding(state) -> None:
    with pytest.raises(StoreError, match="no such finding"):
        state.review_finding("f-20260101T000000-abcdef", actor=OPERATOR_ACTOR, reason="x", verdict="accepted")
    with pytest.raises(StoreError, match="no such finding"):
        state.review_finding("o-nope", actor=OPERATOR_ACTOR, reason="x", verdict="accepted")


def test_repeating_the_same_review_changes_nothing(state) -> None:
    fid = _finding(state)
    state.review_finding(fid, actor=OPERATOR_ACTOR, reason="ok", verdict="accepted")
    with pytest.raises(StoreError, match="changes nothing"):
        state.review_finding(fid, actor=OPERATOR_ACTOR, reason="again", verdict="accepted")


def test_severity_change_keeps_the_verdict_and_cvss_can_be_cleared(state) -> None:
    fid = _finding(state)
    state.review_finding(fid, actor=OPERATOR_ACTOR, reason="ok", verdict="accepted", severity="medium",
                         severity_rationale="local only", cvss=V40)
    state.review_finding(fid, actor=OPERATOR_ACTOR, reason="re-rated", severity="low",
                         severity_rationale="needs physical access")
    f = state.finding(fid)
    assert (f["review"], f["severity"], f["cvss"]) == ("accepted", "low", V40)
    state.review_finding(fid, actor=OPERATOR_ACTOR, reason="vector was wrong", clear_cvss=True)
    assert state.finding(fid)["cvss"] is None
    with pytest.raises(StoreError, match="changes nothing"):
        state.review_finding(fid, actor=OPERATOR_ACTOR, reason="again", clear_cvss=True)


def test_operator_can_reject_and_change_their_mind(state) -> None:
    fid = _finding(state)
    state.review_finding(fid, actor=OPERATOR_ACTOR, reason="debuggable is set only in the debug flavour",
                         verdict="rejected")
    assert state.finding(fid)["review"] == "rejected" and state.finding(fid)["state"] == "confirmed"
    state.review_finding(fid, actor=OPERATOR_ACTOR, reason="release build checked", verdict="accepted")
    assert [h["review"] for h in state.finding_history(fid)] == ["unreviewed", "unreviewed", "rejected", "accepted"]


def test_agent_revision_lapses_the_review_but_keeps_severity(state) -> None:
    inv = _manifest(state)
    fid = _finding(state, inv=inv)
    state.review_finding(fid, actor=OPERATOR_ACTOR, reason="ok", verdict="accepted", severity="high",
                         severity_rationale="r", cvss=V31)
    state.update_finding(fid, actor="root", state="hypothesis", reason="new evidence", refuting=[inv])
    f = state.finding(fid)
    assert f["review"] == "unreviewed" and f["state"] == "hypothesis"
    assert (f["severity"], f["severity_rationale"], f["cvss"]) == ("high", "r", V31)
    ev = state.events(action="finding.revised")[-1]
    assert ev.data["review_cleared"] is True


def test_v7_databases_upgrade_to_current(state) -> None:
    fid = _finding(state)
    db = state.dir / "state.db"
    raw = sqlite3.connect(db)
    cols = ("finding_id, rev, actor, state, title, claim, component, confidence, validation, observations_json,"
            " supporting_json, refuting_json, duplicate_of, reason, created_at")
    raw.executescript(
        f"CREATE TABLE old AS SELECT {cols} FROM finding_revisions; DROP TABLE finding_revisions;"
        " ALTER TABLE old RENAME TO finding_revisions;"
        " UPDATE meta SET value = '7' WHERE key = 'schema_version';"
    )
    raw.close()
    for _ in range(2):  # idempotent
        with SessionState(state.dir) as reopened:
            version = reopened._conn.execute("SELECT value FROM meta WHERE key = 'schema_version'").fetchone()[0]
            assert version == str(SCHEMA_VERSION) == "12"
            f = reopened.finding(fid)
            assert (f["review"], f["severity"], f["severity_rationale"], f["cvss"]) == ("unreviewed", None, "", None)
    with SessionState(state.dir) as reopened:
        reopened.review_finding(fid, actor=OPERATOR_ACTOR, reason="ok", verdict="accepted", severity="info",
                                severity_rationale="r")
        reopened.update_finding(fid, actor="root", reason="less sure", confidence="medium")
        # The upgraded table took both kinds of revision (named-column inserts).
        f = reopened.finding(fid)
        assert (f["rev"], f["review"], f["severity"]) == (4, "unreviewed", "info")


def test_agent_tools_cannot_set_review_or_severity(state) -> None:
    fid = _finding(state)
    script = [
        Reply(tool_calls=(ToolCall("c1", "update_finding", {
            "finding_id": fid, "reason": "I reviewed it", "confidence": "medium", "review": "accepted",
            "severity": "critical", "severity_rationale": "bad", "cvss": V31}),)),
        Reply(tool_calls=(ToolCall("c2", "finish", {"summary": "done"}),)),
    ]
    state.set_status(SessionStatus.PAUSED, actor="system")
    provider = MockProvider(script)
    agent = SupervisedAgent(state, AccountedModel(state, provider, pricing=None, max_retries=0))
    result = agent.run()
    assert result.reason is StopReason.FINISHED, result.detail
    f = state.finding(fid)
    assert f["confidence"] == "medium" and f["actor"] == "root"
    assert (f["review"], f["severity"], f["cvss"]) == ("unreviewed", None, None)
    assert not state.events(action="finding.reviewed")
    # No tool offered to the model takes a severity, CVSS vector or review verdict.
    offered = provider.requests[0].tools
    assert {"propose_finding", "update_finding"} <= {t.name for t in offered}
    for tool in offered:
        props = set(tool.parameters.get("properties", {}))
        assert not props & {"severity", "severity_rationale", "cvss", "review", "verdict"}, tool.name


def test_briefing_shows_the_operator_review(state) -> None:
    fid = _finding(state)
    state.review_finding(fid, actor=OPERATOR_ACTOR, reason="ok", verdict="rejected")
    state.set_status(SessionStatus.PAUSED, actor="system")
    provider = MockProvider([Reply(tool_calls=(ToolCall("c1", "finish", {"summary": "done"}),))])
    agent = SupervisedAgent(state, AccountedModel(state, provider, pricing=None, max_retries=0))
    agent.run()
    briefing = provider.requests[0].messages[1].content
    assert f"{fid} [confirmed, operator review: rejected" in briefing
    assert "puts it back to unreviewed" in provider.requests[0].messages[0].content


# -- report --------------------------------------------------------------------------------


def test_report_sections_follow_review_and_severity(state) -> None:
    inv = _manifest(state)
    low = _finding(state, inv=inv, title="Accepted low")
    crit = _finding(state, inv=inv, title="Accepted critical")
    pending = _finding(state, inv=inv, title="Pending one")
    disputed = _finding(state, inv=inv, title="Disputed one")
    hyp = _finding(state, inv=inv, title="Open one", confirm=False)
    state.review_finding(low, actor=OPERATOR_ACTOR, reason="seen", verdict="accepted", severity="low",
                         severity_rationale="minor")
    state.review_finding(crit, actor=OPERATOR_ACTOR, reason="reproduced by hand", verdict="accepted",
                         severity="high", severity_rationale="first guess")
    state.review_finding(crit, actor=OPERATOR_ACTOR, reason="re-rated", severity="critical",
                         severity_rationale="full takeover", cvss=V31)
    state.review_finding(disputed, actor=OPERATOR_ACTOR, reason="debug flavour only", verdict="rejected")

    report = build_report(state)
    assert report["format_version"] == "12" and report["draft"] is True
    c = report["counts"]
    assert c["findings"] == 5 and c["reviewed_findings"] == 3 and c["unreviewed_findings"] == 2
    assert c["confirmed_findings"] == 4 and c["confirmed_reviewed_findings"] == 2
    assert c["findings_by_review"] == {"accepted": 2, "rejected": 1, "unreviewed": 2}
    assert list(c["findings_by_severity"].items()) == [("critical", 1), ("low", 1)]
    by_id = {f["id"]: f for f in report["findings"]}
    assert [f["id"] for f in report["findings"]] == [crit, low, pending, hyp, disputed]
    assert by_id[crit]["reviewed"] and by_id[crit]["review_reason"] == "reproduced by hand"
    assert by_id[crit]["reviewed_at"] and by_id[pending]["reviewed_at"] is None
    assert by_id[disputed]["section"] == "disputed" and by_id[disputed]["state"] == "confirmed"
    lims = " ".join(report["limitations"])
    assert f"2 of 5 finding(s) are not yet reviewed by a human: {pending}, {hyp}" in lims
    assert f"rejected the agent's conclusion for 1 finding(s): {disputed}" in lims
    assert "does not compute CVSS scores" in lims and "No finding has been reviewed" not in lims

    md = render_markdown(report)
    assert "**Draft:** 2 of 5 finding(s) not yet reviewed" in md
    assert "| 2 | 1 | 2 |" in md  # confirmed reviewed, confirmed unreviewed, other
    assert "Severity (operator-assigned): Critical 1, Low 1." in md
    headings = dict(FINDING_SECTIONS)
    order = [headings[k] for k in ("confirmed_accepted", "confirmed", "hypothesis", "disputed")]
    positions = [md.index(h) for h in order]
    assert positions == sorted(positions)
    assert md.index("Accepted critical") < md.index("Accepted low") < md.index("Pending one")
    assert f"CVSS vector *(entered by the tester, not scored by DroidReaver)*: `{V31}`" in md
    assert "Review: **accepted** by the tester" in md and "Reason: reproduced by hand" in md
    assert "Severity rationale *(tester)*: full takeover" in md
    assert "Review: **not yet reviewed**." in md and "severity not assessed" in md
    assert "Last agent change *(model-written reason)*: manifest attribute" in md


def test_report_is_final_when_every_finding_is_reviewed(state) -> None:
    fid = _finding(state)
    state.review_finding(fid, actor=OPERATOR_ACTOR, reason="ok", verdict="accepted")
    report = build_report(state)
    assert report["draft"] is False and report["counts"]["unreviewed_findings"] == 0
    lims = " ".join(report["limitations"])
    assert "not yet reviewed" not in lims and "have no severity yet" in lims
    md = render_markdown(report)
    assert "All 1 finding(s) reviewed by a tester" in md and "Draft" not in md.split("## Summary")[0]


def test_report_without_findings_stays_a_draft(state) -> None:
    report = build_report(state)
    assert report["draft"] is True and report["counts"]["reviewed_findings"] == 0


# -- CLI -----------------------------------------------------------------------------------


@pytest.fixture
def cli_env(monkeypatch, store, sid):
    from droidreaver import session_cli

    cfg = {"settings": {}, "agent": {"provider": "mock", "model": "m"}}
    monkeypatch.setattr(session_cli, "_store", lambda: (store, cfg))
    return store


def _cli(*args: str):
    from droidreaver.cli import main

    return CliRunner().invoke(main, ["--no-banner", "session", *args], env={"COLUMNS": "250"})


def test_cli_review(cli_env, sid) -> None:
    with cli_env.open(sid) as st:
        fid = _finding(st)

    r = _cli("findings", sid)
    assert "unreviewed" in r.output and "1 of 1 finding(s) not yet reviewed" in r.output

    r = _cli("review", fid, "--accept", "--severity", "high", "--rationale", "debug access",
             "--cvss", V31, "--reason", "checked by hand")
    assert r.exit_code == 0, r.output
    assert f"Finding {fid} revision 3" in r.output and "accepted" in r.output and "high" in r.output
    with cli_env.open(sid) as st:
        f = st.finding(fid)
        assert (f["actor"], f["review"], f["severity"], f["cvss"]) == ("operator", "accepted", "high", V31)
        assert f["reason"] == "checked by hand"

    r = _cli("findings", sid)
    assert "accepted" in r.output and "high" in r.output and "not yet reviewed" not in r.output
    r = _cli("findings", sid, "--history", fid)
    assert r.exit_code == 0 and "operator" in r.output and "checked by hand" in r.output and V31 in r.output
    r = _cli("show", sid)
    assert r.exit_code == 0 and "accepted" in r.output

    r = _cli("review", fid, "--reject", "--reason", "changed my mind", "--session", sid)
    assert r.exit_code == 0 and "rejected" in r.output
    r = _cli("review", fid, "--clear-cvss", "--reason", "drop vector")
    assert r.exit_code == 0
    with cli_env.open(sid) as st:
        assert [h["actor"] for h in st.finding_history(fid)] == ["root", "root", "operator", "operator", "operator"]
        assert st.finding(fid)["cvss"] is None


@pytest.mark.parametrize("args, code, fragment", [
    (["--accept", "--reject", "--reason", "x"], 2, "not both"),
    (["--reason", "x"], 2, "nothing to record"),
    (["--accept"], 2, "--reason"),
    (["--severity", "huge", "--rationale", "x", "--reason", "x"], 2, "huge"),
    (["--severity", "high", "--reason", "x"], 1, "needs a rationale"),
    (["--severity", "high", "--rationale", "x", "--cvss", "CVSS:3.1/AV:N", "--reason", "x"], 1, "invalid CVSS"),
])
def test_cli_review_errors(cli_env, sid, args, code, fragment) -> None:
    with cli_env.open(sid) as st:
        fid = _finding(st)
    r = _cli("review", fid, *args)
    assert r.exit_code == code and fragment in r.output, r.output
    with cli_env.open(sid) as st:
        assert st.finding(fid)["review"] == "unreviewed" and len(st.finding_history(fid)) == 2


def test_cli_review_unknown_finding(cli_env, sid) -> None:
    r = _cli("review", "f-20260101T000000-abcdef", "--accept", "--reason", "x")
    assert r.exit_code == 1 and "no such finding" in r.output


def test_enums_match_d13() -> None:
    assert [s.value for s in Severity] == ["critical", "high", "medium", "low", "info"]
    assert [r.value for r in Review] == ["unreviewed", "accepted", "rejected"]


# -- agent-suggested severity (D13) ----------------------------------------------------------


def test_agent_can_suggest_a_severity_but_not_set_one(state) -> None:
    inv = _manifest(state)
    o = state.add_observation(session_id=state.session().id, actor="root", title="debuggable",
                              detail="d", component="manifest", evidence=[inv])
    script = [
        Reply(tool_calls=(ToolCall("c1", "propose_finding", {
            "title": "Debuggable", "claim": "c", "observations": [o], "confidence": "high",
            "suggested_severity": "high", "suggested_severity_rationale": "debugger access to app data",
            "severity": "critical", "cvss": V31}),)),
        Reply(tool_calls=(ToolCall("c2", "finish", {"summary": "done"}),)),
    ]
    state.set_status(SessionStatus.PAUSED, actor="system")
    provider = MockProvider(script)
    result = SupervisedAgent(state, AccountedModel(state, provider, pricing=None, max_retries=0)).run()
    assert result.reason is StopReason.FINISHED, result.detail
    [f] = state.findings()
    assert (f["suggested_severity"], f["suggested_severity_rationale"]) == ("high", "debugger access to app data")
    assert (f["severity"], f["cvss"], f["review"]) == (None, None, "unreviewed")
    assert state.events(action="finding.proposed")[0].data["suggested_severity"] == "high"
    offered = {t.name: t for t in provider.requests[0].tools}
    for name in ("propose_finding", "update_finding"):
        assert "suggested_severity" in offered[name].parameters["properties"]
    assert "You may suggest a qualitative severity" in provider.requests[0].messages[0].content


@pytest.mark.parametrize("sev, why, fragment", [
    ("high", "", "needs a rationale"),
    ("", "because", "goes with a suggested_severity"),
    ("severe", "x", "suggested_severity must be"),
])
def test_suggestion_rules(state, sev, why, fragment) -> None:
    fid = _finding(state, confirm=False)
    with pytest.raises(StoreError, match=fragment):
        state.update_finding(fid, actor="root", reason="r", suggested_severity=sev or None,
                             suggested_severity_rationale=why)
    with pytest.raises(StoreError, match=fragment):
        state.propose_finding(
            session_id=state.session().id, actor="root", title="t", claim="c",
            observations=state.finding(fid)["observations"], confidence="low",
            suggested_severity=sev or None, suggested_severity_rationale=why)


def test_agent_suggestion_change_is_a_revision_and_lapses_review(state) -> None:
    fid = _finding(state)
    state.review_finding(fid, actor=OPERATOR_ACTOR, reason="ok", verdict="accepted")
    state.update_finding(fid, actor="root", reason="impact clearer", suggested_severity="medium",
                         suggested_severity_rationale="local only")
    f = state.finding(fid)
    assert f["review"] == "unreviewed" and f["suggested_severity"] == "medium" and f["severity"] is None
    # A later agent revision without a suggestion keeps the old one.
    state.update_finding(fid, actor="root", reason="less sure", confidence="low")
    assert state.finding(fid)["suggested_severity"] == "medium"


def test_operator_takes_over_changes_or_clears_the_suggestion(state) -> None:
    fid = _finding(state)
    state.update_finding(fid, actor="root", reason="r", suggested_severity="high",
                         suggested_severity_rationale="data exposure")
    state.review_finding(fid, actor=OPERATOR_ACTOR, reason="agree", verdict="accepted", use_suggested=True)
    f = state.finding(fid)
    assert f["severity"] == "high" and f["severity_rationale"].startswith("Agent's suggestion, accepted")
    assert "data exposure" in f["severity_rationale"] and f["suggested_severity"] == "high"
    assert state.events(action="finding.reviewed")[-1].data["used_suggestion"] is True
    state.review_finding(fid, actor=OPERATOR_ACTOR, reason="lower", severity="low", severity_rationale="mine")
    state.review_finding(fid, actor=OPERATOR_ACTOR, reason="noise", clear_suggestion=True)
    f = state.finding(fid)
    assert (f["severity"], f["suggested_severity"], f["suggested_severity_rationale"]) == ("low", None, "")
    with pytest.raises(StoreError, match="has not suggested"):
        state.review_finding(fid, actor=OPERATOR_ACTOR, reason="x", use_suggested=True)
    with pytest.raises(StoreError, match="not both"):
        state.review_finding(fid, actor=OPERATOR_ACTOR, reason="x", use_suggested=True, severity="low",
                             severity_rationale="x")


def test_suggestion_alone_does_not_review_or_rate(state) -> None:
    fid = _finding(state)
    state.update_finding(fid, actor="root", reason="r", suggested_severity="critical",
                         suggested_severity_rationale="takeover")
    report = build_report(state)
    assert report["draft"] is True and report["counts"]["reviewed_findings"] == 0
    assert report["counts"]["findings_by_severity"] == {}
    assert report["counts"]["findings_by_suggested_severity"] == {"critical": 1}
    assert any("only the agent's suggested severity" in lim for lim in report["limitations"])
    md = render_markdown(report)
    assert "Suggested severity *(model-written, unverified)*: Critical — takeover" in md
    assert "severity not assessed by a tester" in md and "Severity (operator-assigned)" not in md
    assert "Suggested by the agent, not yet set by a tester *(model-written, unverified)*: Critical 1." in md


def test_cli_shows_and_takes_over_the_suggestion(cli_env, sid) -> None:
    with cli_env.open(sid) as st:
        fid = _finding(st)
        st.update_finding(fid, actor="root", reason="r", suggested_severity="medium",
                          suggested_severity_rationale="local")
    r = _cli("findings", sid)
    assert "medium? (agent suggestion)" in r.output
    r = _cli("findings", sid, "--history", fid)
    assert "Suggested severity (model-written, unverified): medium" in r.output
    r = _cli("review", fid, "--accept", "--use-suggested-severity", "--reason", "agree")
    assert r.exit_code == 0, r.output
    r = _cli("findings", sid)
    assert "agent suggestion" not in r.output and "medium" in r.output
    r = _cli("review", fid, "--clear-suggestion", "--reason", "tidy")
    assert r.exit_code == 0
    with cli_env.open(sid) as st:
        f = st.finding(fid)
        assert (f["severity"], f["suggested_severity"], f["review"]) == ("medium", None, "accepted")
