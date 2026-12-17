"""M7 report gate: counts match records, evidence references resolve, interrupted runs render."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Iterator

import pytest

from droidreaver.assessment.agent import AgentLimits, StopReason, SupervisedAgent
from droidreaver.assessment.budget import Ledger
from droidreaver.assessment.depth import profile_for
from droidreaver.assessment.gateway import ToolGateway
from droidreaver.assessment.llm import AccountedModel
from droidreaver.assessment.models import OPERATOR_ACTOR, Depth, Scope, SessionStatus
from droidreaver.assessment.client_report import render_docx, render_html
from droidreaver.assessment.report import build_report, render_markdown
from droidreaver.assessment.store import SessionStore, sha256_file
from droidreaver.providers import ToolCall
from droidreaver.providers.mock import MockProvider, Reply
from tests.axml_builder import fixture_apk

PKG = "com.example.app"
EVIDENCE_TYPES = {"attachment", "invocation", "artifact", "unresolved"}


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


@pytest.fixture
def shot(tmp_path: Path) -> Path:
    path = tmp_path / "screenshot.png"
    path.write_bytes(b"\x89PNG fake screenshot bytes")
    return path


def _docx_text(data: bytes) -> str:
    import io
    import zipfile

    with zipfile.ZipFile(io.BytesIO(data)) as z:
        return z.read("word/document.xml").decode("utf-8")


def _render_all(report: dict[str, Any]) -> dict[str, str]:
    """Every report format, rendered from one report dict (DOCX as its document XML)."""
    return {"md": render_markdown(report), "json": json.dumps(report, indent=2, sort_keys=True) + "\n",
            "html": render_html(report), "docx": _docx_text(render_docx(report))}


def _running(state) -> None:
    if state.session().status is not SessionStatus.RUNNING:
        state.set_status(SessionStatus.RUNNING, actor="system")


def _manifest(state) -> str:
    _running(state)
    apk = state.artifacts(kind="apk")[0].id
    result = ToolGateway(state).invoke("apk.manifest", {"apk": apk})
    assert result.ok
    return result.invocation_id


def _finding(state, inv: str, title: str, *, to: str | None = None) -> str:
    o = state.add_observation(session_id=state.session().id, actor="root", title=f"obs for {title}",
                              detail="android:debuggable is true", component="manifest", evidence=[inv])
    fid = state.propose_finding(session_id=state.session().id, actor="root", title=title,
                                claim="The app can be debugged.", observations=[o], confidence="high")
    if to == "confirmed":
        state.update_finding(fid, actor="root", state="confirmed", reason="manifest", supporting=[inv])
    elif to == "rejected":
        state.update_finding(fid, actor="root", state="rejected", reason="not true", refuting=[inv])
    return fid


def _populated(state, shot: Path) -> dict[str, str]:
    """A session with findings in several states and reviews, a PoC with a result, coverage and questions."""
    inv = _manifest(state)
    sid = state.session().id
    ids = {
        "accepted": _finding(state, inv, "Accepted confirmed", to="confirmed"),
        "disputed": _finding(state, inv, "Disputed confirmed", to="confirmed"),
        "unreviewed": _finding(state, inv, "Unreviewed confirmed", to="confirmed"),
        "hypothesis": _finding(state, inv, "Open hypothesis"),
        "rejected": _finding(state, inv, "Rejected by agent", to="rejected"),
    }
    state.review_finding(ids["accepted"], actor=OPERATOR_ACTOR, reason="agree", verdict="accepted",
                         severity="high", severity_rationale="debuggable release")
    state.review_finding(ids["disputed"], actor=OPERATOR_ACTOR, reason="disagree", verdict="rejected")
    state.review_finding(ids["rejected"], actor=OPERATOR_ACTOR, reason="agree", verdict="accepted",
                         severity="info", severity_rationale="n/a")
    aid = state.attach_file(shot, session_id=sid, actor=OPERATOR_ACTOR, note="screen").id
    pid = state.add_poc(session_id=sid, actor=OPERATOR_ACTOR, finding_id=ids["accepted"], title="Attach jdb",
                        purpose="Shows the app is debuggable", expected="jdb attaches", steps="adb jdwp",
                        files=[aid])
    state.add_poc_result(pid, actor=OPERATOR_ACTOR, outcome="succeeded", observed="attached",
                         evidence=[aid, inv])
    state.add_poc(session_id=sid, actor=OPERATOR_ACTOR, finding_id=ids["unreviewed"], title="Not run yet",
                  purpose="p", expected="e", steps="s")
    areas = list(profile_for(Depth.EXTENDED).areas)
    state.add_coverage(session_id=sid, actor="root", area=areas[0], status="covered", note="read manifest",
                       evidence=[inv])
    state.add_coverage(session_id=sid, actor="root", area=areas[1], status="gap", note="no time", evidence=[])
    state.add_question(session_id=sid, actor="root", text="Is the backend in scope?")
    return {**ids, "inv": inv, "attachment": aid, "poc": pid}


def _evidence_dicts(report: dict[str, Any]) -> Iterator[tuple[str, dict[str, Any]]]:
    for o in report["observations"]:
        for e in o["evidence"]:
            yield f"observation {o['id']}", e
    for f in report["findings"]:
        for key in ("supporting", "refuting"):
            for e in f[key]:
                yield f"finding {f['id']} {key}", e
        for p in f["pocs"]:
            for e in p["files"]:
                yield f"poc {p['id']} files", e
            for r in p["results"]:
                for e in r["evidence"]:
                    yield f"poc result {r['id']}", e
    for c in report["coverage"]:
        for e in c["evidence"]:
            yield f"coverage {c['area']}", e


# -- counts match records --------------------------------------------------------------------


def test_counts_match_records(state, shot) -> None:
    _populated(state, shot)
    report = build_report(state)
    c = report["counts"]
    findings = state.findings()
    invocations = state.invocations()
    pocs = state.pocs()
    questions = state.questions()

    def tally(items, key):
        out: dict[str, int] = {}
        for i in items:
            if i[key]:
                out[i[key]] = out.get(i[key], 0) + 1
        return out

    assert c["findings"] == len(findings) == 5
    assert c["observations"] == len(state.observations()) == 5
    assert c["findings_by_state"] == tally(findings, "state")
    assert c["findings_by_review"] == tally(findings, "review")
    assert c["findings_by_severity"] == tally(findings, "severity") == {"high": 1, "info": 1}
    assert c["confirmed_findings"] == sum(f["state"] == "confirmed" for f in findings) == 3
    assert c["confirmed_reviewed_findings"] == sum(
        f["state"] == "confirmed" and f["review"] == "accepted" for f in findings) == 1
    assert c["reviewed_findings"] == sum(f["review"] != "unreviewed" for f in findings) == 3
    assert c["unreviewed_findings"] == sum(f["review"] == "unreviewed" for f in findings) == 2
    assert c["pocs"] == len(pocs) == 2
    assert c["pocs_by_outcome"] == tally([p for p in pocs if p["superseded_by"] is None], "outcome") \
        == {"not_run": 1, "succeeded": 1}
    assert c["findings_with_succeeded_poc"] == 1
    assert c["attachments"] == len(state.attachments()) == 1
    assert c["approvals"] == len(state.approvals()) == 0
    assert c["open_questions"] == sum(q["status"] == "open" for q in questions) == 1
    assert c["resolved_questions"] == len(questions) - c["open_questions"]
    assert c["tool_invocations"] == len(invocations)
    assert c["tool_invocations_by_status"] == tally(invocations, "status")
    assert c["agent_runs"] == 0 and c["workers"] == len(state.workers()) == 0
    expected = profile_for(Depth.EXTENDED).areas
    assert c["coverage_expected"] == len(expected)
    recorded = state.coverage()
    by_status: dict[str, int] = {}
    for a in expected:
        st = recorded[a]["status"] if a in recorded else "not_recorded"
        by_status[st] = by_status.get(st, 0) + 1
    assert c["coverage_by_status"] == by_status
    assert sum(c["coverage_by_status"].values()) == c["coverage_expected"]
    # Every finding in the records appears exactly once in the report, and vice versa.
    assert sorted(f["id"] for f in report["findings"]) == sorted(f["id"] for f in findings)
    assert report["draft"] is True


def test_rendered_formats_carry_the_counts(state, shot) -> None:
    ids = _populated(state, shot)
    report = build_report(state)
    out = _render_all(report)
    assert json.loads(out["json"])["counts"] == report["counts"]
    md = out["md"]
    for fid in (ids["accepted"], ids["disputed"], ids["unreviewed"], ids["hypothesis"], ids["rejected"]):
        assert md.count(f"`{fid}` ·") == 1
    assert f"Draft:** {report['counts']['unreviewed_findings']} of {report['counts']['findings']}" in md


# -- evidence references ---------------------------------------------------------------------


def test_every_evidence_reference_resolves_to_a_record(state, shot) -> None:
    _populated(state, shot)
    report = build_report(state)
    seen = list(_evidence_dicts(report))
    assert {where.split()[0] for where, _ in seen} >= {"observation", "finding", "poc", "coverage"}
    invocation_ids = {r["invocation_id"] for r in state.invocations()}
    attachment_ids = {a["id"] for a in state.attachments()}
    for where, e in seen:
        assert e["type"] in EVIDENCE_TYPES, where
        assert e["type"] != "unresolved", where
        if e["type"] == "invocation":
            assert e["id"] in invocation_ids, where
        elif e["type"] == "attachment":
            assert e["id"] in attachment_ids and e["intact"], where
        elif e["type"] == "artifact":
            assert state.artifact(e["id"]) is not None and e["intact"], where
    assert all(o["evidence_valid"] for o in report["observations"])
    assert all(f["evidence_valid"] for f in report["findings"])
    assert all(p["evidence_valid"] for f in report["findings"] for p in f["pocs"])
    assert all(c["evidence_valid"] for c in report["coverage"])


@pytest.mark.parametrize("damage", ["tamper", "delete"])
def test_damaged_attachment_is_flagged(state, shot, damage) -> None:
    ids = _populated(state, shot)
    path = state.artifact_path(state.artifact(ids["attachment"]))
    if damage == "tamper":
        path.write_bytes(b"changed after the fact")
    else:
        path.unlink()
    report = build_report(state)
    refs = [e for _, e in _evidence_dicts(report) if e["id"] == ids["attachment"]]
    assert refs and all(e["type"] == "attachment" and e["intact"] is False for e in refs)
    poc = next(p for f in report["findings"] for p in f["pocs"] if p["id"] == ids["poc"])
    assert poc["evidence_valid"] is False and poc["evidence_problem"]
    assert any(ids["poc"] in lim and "no longer resolve" in lim for lim in report["limitations"])
    out = _render_all(report)
    assert "MODIFIED OR MISSING" in out["md"] and "Evidence problem" in out["md"]


def test_cited_tool_output_artifact_shows_tampering(state, shot) -> None:
    ids = _populated(state, shot)
    art_id = state.invocation(ids["inv"])["artifacts"][0]
    oid = state.add_observation(session_id=state.session().id, actor="root", title="manifest xml",
                                detail="cited directly", component="manifest", evidence=[art_id])
    state.artifact_path(state.artifact(art_id)).write_bytes(b"tampered")
    report = build_report(state)
    obs = next(o for o in report["observations"] if o["id"] == oid)
    assert obs["evidence"][0]["type"] == "artifact" and obs["evidence"][0]["intact"] is False
    assert "MODIFIED OR MISSING" in _render_all(report)["md"]


def test_tampered_tool_output_invalidates_evidence(state, shot) -> None:
    ids = _populated(state, shot)
    art_id = state.invocation(ids["inv"])["artifacts"][0]
    state.artifact_path(state.artifact(art_id)).unlink()
    report = build_report(state)
    assert not all(o["evidence_valid"] for o in report["observations"])
    assert any("no longer resolves" in lim for lim in report["limitations"])


# -- interrupted runs render -----------------------------------------------------------------


def _check_renders(report: dict[str, Any], status: str) -> None:
    out = _render_all(report)
    assert json.loads(out["json"])["session"]["status"] == status
    assert out["md"].startswith("# Android assessment report")
    assert report["limitations"][0] == f"The assessment is not complete: session status is {status}."
    assert f"session status is {status}" in out["md"]
    for fmt in ("html", "docx"):
        assert f"session status is {status}" in out[fmt]
        assert "Executive summary" in out[fmt] and "Coverage and outstanding work" in out[fmt]


def test_paused_session_renders(state, shot) -> None:
    _populated(state, shot)
    state.set_status(SessionStatus.PAUSED, actor="operator", reason="lunch")
    _check_renders(build_report(state), "paused")


@pytest.mark.parametrize("final", [SessionStatus.PARTIAL, SessionStatus.CANCELLED])
def test_stopped_session_renders(state, shot, final) -> None:
    _populated(state, shot)
    state.set_status(SessionStatus.STOPPING, actor="operator", reason="stop")
    state.set_status(final, actor="system", reason="stopped")
    _check_renders(build_report(state), final.value)


def test_empty_initializing_session_renders(state) -> None:
    report = build_report(state)
    _check_renders(report, "initializing")
    assert "No agent run has been made in this session." in report["limitations"]
    assert "No findings were recorded." in report["limitations"]


def test_budget_exhausted_run_renders(state) -> None:
    Ledger(state).set_limits(max_cost_micros=None, max_tokens=10_000, closing_reserve_pct=50)
    script = [Reply(tool_calls=(ToolCall("c1", "add_question", {"question": "What remains?"}),
                                ToolCall("c2", "finish", {"summary": "s"})))]
    model = AccountedModel(state, MockProvider(script), pricing=None, max_retries=0)
    result = SupervisedAgent(state, model, limits=AgentLimits(max_output_tokens=4000)).run()
    assert result.reason is StopReason.BUDGET and result.status is SessionStatus.PAUSED
    report = build_report(state)
    _check_renders(report, "paused")
    assert report["runs"] and report["runs"][-1]["reason"] == StopReason.BUDGET.value
    assert report["limitations"][1] == f"The last agent run stopped because: {StopReason.BUDGET.value}."
    assert report["counts"]["agent_runs"] == 1
    assert report["counts"]["open_questions"] == len(state.questions()) == 1
