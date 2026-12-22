"""M6 slice 2b: operator attachments and PoC records with results (doc 07)."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

import pytest
from click.testing import CliRunner

from droidreaver.assessment import store as store_mod
from droidreaver.assessment.agent import StopReason, SupervisedAgent
from droidreaver.assessment.budget import Ledger
from droidreaver.assessment.gateway import ToolGateway
from droidreaver.assessment.llm import AccountedModel
from droidreaver.assessment.models import (
    ATTACHMENT_KIND,
    OPERATOR_ACTOR,
    Depth,
    PocOutcome,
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
UNKNOWN_FINDING = "f-20260101T000000-abcdef"
UNKNOWN_POC = "p-20260101T000000-abcdef"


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


def _manifest(state) -> str:
    if state.session().status is not SessionStatus.RUNNING:
        state.set_status(SessionStatus.RUNNING, actor="system")
    apk = state.artifacts(kind="apk")[0].id
    result = ToolGateway(state).invoke("apk.manifest", {"apk": apk})
    assert result.ok
    return result.invocation_id


def _finding(state, *, confirm: bool = True, title: str = "Exported activity opens without login",
             inv: str | None = None) -> str:
    inv = inv or _manifest(state)
    o = state.add_observation(session_id=state.session().id, actor="root", title="exported",
                              detail="activity is exported", component="manifest", evidence=[inv])
    fid = state.propose_finding(session_id=state.session().id, actor="root", title=title,
                                claim="Any app can open the activity.", observations=[o], confidence="high")
    if confirm:
        state.update_finding(fid, actor="root", state="confirmed", reason="manifest attribute", supporting=[inv])
    return fid


def _attach(state, path: Path, note: str = "") -> str:
    return state.attach_file(path, session_id=state.session().id, actor=OPERATOR_ACTOR, note=note).id


def _poc(state, fid: str, **kw) -> str:
    args = {"title": "Open the activity with am start", "purpose": "Shows the activity needs no login",
            "expected": "The account screen opens", "steps": "adb shell am start -n com.example.app/.Account"}
    args.update(kw)
    return state.add_poc(session_id=state.session().id, actor=OPERATOR_ACTOR, finding_id=fid, **args)


# -- attachments -----------------------------------------------------------------------------


def test_attach_copies_hashes_and_logs(state, shot) -> None:
    ref = state.attach_file(shot, session_id=state.session().id, actor=OPERATOR_ACTOR, note="account screen")
    assert ref.kind == ATTACHMENT_KIND and ref.origin == OPERATOR_ACTOR
    assert ref.sha256 == sha256_file(shot) and ref.size == shot.stat().st_size
    stored = state.artifact_path(ref)
    assert stored.read_bytes() == shot.read_bytes() and stored != shot
    att = state.attachment(ref.id)
    assert (att["filename"], att["note"], att["intact"], att["actor"]) == ("screenshot.png", "account screen",
                                                                           True, OPERATOR_ACTOR)
    assert [a["id"] for a in state.attachments()] == [ref.id]
    ev = state.events(action="attachment.added")
    assert len(ev) == 1 and ev[0].correlation_id == ref.id and ev[0].data["sha256"] == ref.sha256
    # Tampering is seen.
    stored.write_bytes(b"changed")
    assert state.attachment(ref.id)["intact"] is False


@pytest.mark.parametrize("actor", ["root", "w-20260101T000000-abcdef", "system"])
def test_only_the_operator_attaches(state, shot, actor) -> None:
    with pytest.raises(StoreError, match="only the operator"):
        state.attach_file(shot, session_id=state.session().id, actor=actor)
    assert state.attachments() == []


def test_attach_refuses_directories_and_large_files(state, tmp_path, shot, monkeypatch) -> None:
    with pytest.raises(StoreError, match="not a file"):
        _attach(state, tmp_path)
    monkeypatch.setattr(store_mod, "MAX_ATTACHMENT_BYTES", 4)
    with pytest.raises(StoreError, match="limited to"):
        _attach(state, shot)
    assert state.attachments() == [] and not state.artifacts(kind=ATTACHMENT_KIND)


def test_attachments_are_immutable(state, shot) -> None:
    aid = _attach(state, shot)
    for sql in ("UPDATE attachments SET note = 'x'", "DELETE FROM attachments"):
        with pytest.raises(sqlite3.DatabaseError, match="immutable"):
            state._conn.execute(sql)
    assert state.attachment(aid) is not None


def test_attachments_are_not_agent_evidence(state, shot) -> None:
    inv = _manifest(state)
    aid = _attach(state, shot)
    assert "not produced by a successful tool invocation" in state.check_evidence([aid])
    with pytest.raises(StoreError):
        state.add_observation(session_id=state.session().id, actor="root", title="t", detail="d",
                              component="c", evidence=[aid])
    fid = _finding(state, inv=inv, confirm=False)
    with pytest.raises(StoreError, match="supporting evidence"):
        state.update_finding(fid, actor="root", state="confirmed", reason="see screenshot", supporting=[aid])


def test_gateway_refuses_attachments_as_tool_input(state, shot) -> None:
    state.set_status(SessionStatus.RUNNING, actor="system")
    aid = _attach(state, shot)
    result = ToolGateway(state).invoke("artifact.read", {"artifact": aid})
    assert result.status is ToolStatus.DENIED and "operator attachment" in result.summary


def test_agent_is_not_told_about_attachments_or_pocs(state, shot) -> None:
    fid = _finding(state)
    aid = _attach(state, shot)
    _poc(state, fid, title="Secret PoC title", files=[aid])
    state.set_status(SessionStatus.PAUSED, actor="system")
    provider = MockProvider([Reply(tool_calls=(ToolCall("c1", "finish", {"summary": "done"}),))])
    agent = SupervisedAgent(state, AccountedModel(state, provider, pricing=None, max_retries=0))
    assert agent.run().reason is StopReason.FINISHED
    sent = json.dumps([m.content for m in provider.requests[0].messages])
    # the operator's PoC/attachment (its id and title) is never sent to the agent
    assert aid not in sent and "Secret PoC title" not in sent
    names = {t.name for t in provider.requests[0].tools}
    assert not {n for n in names if "poc" in n or "attach" in n}


# -- PoC records -----------------------------------------------------------------------------


def test_poc_record_is_separate_from_result_and_finding(state, shot) -> None:
    fid = _finding(state)
    before = state.finding(fid)
    aid = _attach(state, shot)
    pid = _poc(state, fid, files=[aid], prerequisites="emulator", environment="API 34", limitations="UI only")
    p = state.poc(pid)
    assert p["finding_id"] == fid and p["files"] == [aid] and p["actor"] == OPERATOR_ACTOR
    assert p["outcome"] == "not_run" and p["results"] == [] and p["superseded_by"] is None
    # Recording a PoC changes nothing about the finding.
    assert state.finding(fid) == before
    assert [e.correlation_id for e in state.events(action="poc.recorded")] == [pid]


@pytest.mark.parametrize("kw, fragment", [
    ({"title": " "}, "title is required"),
    ({"purpose": ""}, "purpose is required"),
    ({"expected": ""}, "expected result is required"),
    ({"steps": ""}, "give the steps"),
    ({"title": "x" * 201}, "limited to"),
    ({"steps": "x" * 4001}, "limited to"),
    ({"files": ["a-20260101T000000-abcdef"]}, "files:"),
    ({"files": ["not-an-id"]}, "files:"),
])
def test_poc_rules(state, kw, fragment) -> None:
    fid = _finding(state)
    with pytest.raises(StoreError, match=fragment):
        _poc(state, fid, **kw)
    assert state.pocs() == []


def test_poc_needs_a_finding_and_the_operator(state) -> None:
    fid = _finding(state)
    with pytest.raises(StoreError, match="no such finding"):
        _poc(state, UNKNOWN_FINDING)
    with pytest.raises(StoreError, match="only the operator"):
        state.add_poc(session_id=state.session().id, actor="root", finding_id=fid, title="t", purpose="p",
                      expected="e", steps="s")
    assert state.pocs() == []


def test_poc_steps_can_live_in_a_file_and_tool_output_counts(state, shot) -> None:
    fid = _finding(state)
    aid = _attach(state, shot)
    pid = _poc(state, fid, steps="", files=[aid])
    assert state.poc(pid)["steps"] == ""
    tool_art = [a for a in state.artifacts() if a.kind == "apk-manifest"][0].id
    pid2 = _poc(state, fid, files=[tool_art])
    assert state.poc(pid2)["files"] == [tool_art]
    # The original APK is not tool work and not an attachment.
    with pytest.raises(StoreError, match="files:"):
        _poc(state, fid, files=[state.artifacts(kind="apk")[0].id])


def test_poc_files_must_be_intact(state, shot) -> None:
    fid = _finding(state)
    aid = _attach(state, shot)
    state.artifact_path(state.artifact(aid)).write_bytes(b"tampered")
    with pytest.raises(StoreError, match="no longer matches"):
        _poc(state, fid, files=[aid])


def test_poc_records_are_immutable_and_supersede(state) -> None:
    fid = _finding(state)
    other = _finding(state, title="Another one")
    old = _poc(state, fid)
    for sql in ("UPDATE pocs SET title = 'x'", "DELETE FROM pocs"):
        with pytest.raises(sqlite3.DatabaseError, match="immutable"):
            state._conn.execute(sql)
    with pytest.raises(StoreError, match="no such PoC"):
        _poc(state, fid, supersedes=UNKNOWN_POC)
    with pytest.raises(StoreError, match="belongs to"):
        _poc(state, other, supersedes=old)
    new = _poc(state, fid, steps="corrected steps", supersedes=old)
    assert state.poc(old)["superseded_by"] == new and state.poc(new)["supersedes"] == old
    with pytest.raises(StoreError, match="already superseded"):
        _poc(state, fid, supersedes=old)
    assert [p["id"] for p in state.pocs(finding_id=fid)] == [old, new]
    assert state.pocs(finding_id=other) == []


# -- PoC results -----------------------------------------------------------------------------


def test_succeeded_needs_evidence(state, shot) -> None:
    fid = _finding(state)
    pid = _poc(state, fid)
    with pytest.raises(StoreError, match="needs evidence"):
        state.add_poc_result(pid, actor=OPERATOR_ACTOR, outcome="succeeded", observed="it opened")
    assert state.poc(pid)["outcome"] == "not_run"
    aid = _attach(state, shot)
    rid = state.add_poc_result(pid, actor=OPERATOR_ACTOR, outcome="succeeded", observed="it opened",
                               evidence=[aid], environment="emulator-5554")
    p = state.poc(pid)
    assert p["outcome"] == "succeeded" and p["results"][0]["id"] == rid
    assert p["results"][0]["evidence"] == [aid] and p["results"][0]["environment"] == "emulator-5554"
    ev = state.events(action="poc.result")
    assert ev[-1].result == "succeeded" and ev[-1].data["finding"] == fid


def test_tool_work_is_evidence_for_a_result(state) -> None:
    fid = _finding(state)
    inv = _manifest(state)
    pid = _poc(state, fid)
    state.add_poc_result(pid, actor=OPERATOR_ACTOR, outcome="succeeded", observed="manifest shows it",
                         evidence=[inv])
    assert state.poc(pid)["outcome"] == "succeeded"


@pytest.mark.parametrize("kw, fragment", [
    ({"outcome": "worked"}, "outcome must be one of"),
    ({"observed": " "}, "observed result is required"),
    ({"evidence": ["a-20260101T000000-abcdef"]}, "evidence:"),
    ({"actor": "root"}, "only the operator"),
])
def test_result_rules(state, kw, fragment) -> None:
    fid = _finding(state)
    pid = _poc(state, fid)
    args = {"actor": OPERATOR_ACTOR, "outcome": "failed", "observed": "nothing happened"}
    args.update(kw)
    with pytest.raises(StoreError, match=fragment):
        state.add_poc_result(pid, **args)
    with pytest.raises(StoreError, match="no such PoC"):
        state.add_poc_result(UNKNOWN_POC, actor=OPERATOR_ACTOR, outcome="failed", observed="x")
    assert state.poc(pid)["results"] == []


def test_results_append_and_latest_counts(state, shot) -> None:
    fid = _finding(state)
    pid = _poc(state, fid)
    aid = _attach(state, shot)
    state.add_poc_result(pid, actor=OPERATOR_ACTOR, outcome="failed", observed="login screen shown")
    state.add_poc_result(pid, actor=OPERATOR_ACTOR, outcome="succeeded", observed="opened after cold start",
                         evidence=[aid])
    p = state.poc(pid)
    assert [r["outcome"] for r in p["results"]] == ["failed", "succeeded"] and p["outcome"] == "succeeded"
    for sql in ("UPDATE poc_results SET outcome = 'failed'", "DELETE FROM poc_results"):
        with pytest.raises(sqlite3.DatabaseError, match="append-only"):
            state._conn.execute(sql)
    # Results never touch the finding.
    assert state.finding(fid)["state"] == "confirmed" and state.finding(fid)["review"] == "unreviewed"


def test_v8_databases_upgrade_to_v9(state) -> None:
    fid = _finding(state)
    raw = sqlite3.connect(state.dir / "state.db")
    raw.executescript("DROP TABLE poc_results; DROP TABLE pocs; DROP TABLE attachments;"
                      " UPDATE meta SET value = '8' WHERE key = 'schema_version';")
    raw.close()
    for _ in range(2):
        with SessionState(state.dir) as reopened:
            version = reopened._conn.execute("SELECT value FROM meta WHERE key = 'schema_version'").fetchone()[0]
            assert version == str(SCHEMA_VERSION) == "12"
            assert reopened.pocs() == [] and reopened.attachments() == []
            assert reopened.finding(fid)["state"] == "confirmed"


def test_enum_values() -> None:
    assert [o.value for o in PocOutcome] == ["succeeded", "failed", "inconclusive"]


# -- report ----------------------------------------------------------------------------------


def test_report_without_pocs_keeps_static_limitation(state) -> None:
    _finding(state)
    report = build_report(state)
    assert report["format_version"] == "12"
    assert report["counts"]["pocs"] == 0 and report["counts"]["attachments"] == 0
    assert any(lim.startswith("Static analysis of the APK only") for lim in report["limitations"])
    assert report["findings"][0]["poc_status"] == "none"
    assert "## Attachments" not in render_markdown(report)


def test_report_shows_pocs_results_and_limitations(state, shot) -> None:
    inv = _manifest(state)
    shown = _finding(state, inv=inv, title="Demonstrated one")
    failed = _finding(state, inv=inv, title="Failed one")
    waiting = _finding(state, inv=inv, title="Waiting one")
    aid = _attach(state, shot, note="account screen")
    p1 = _poc(state, shown, files=[aid])
    state.add_poc_result(p1, actor=OPERATOR_ACTOR, outcome="succeeded", observed="account screen opened",
                         evidence=[aid], environment="emulator-5554")
    p2 = _poc(state, failed)
    state.add_poc_result(p2, actor=OPERATOR_ACTOR, outcome="failed", observed="login screen shown")
    p3 = _poc(state, waiting)
    old = _poc(state, waiting, title="Old attempt")
    _poc(state, waiting, title="New attempt", supersedes=old)

    report = build_report(state)
    c = report["counts"]
    assert c["pocs"] == 5 and c["attachments"] == 1 and c["findings_with_succeeded_poc"] == 1
    assert c["pocs_by_outcome"] == {"failed": 1, "not_run": 2, "succeeded": 1}  # the superseded one is not counted
    by_id = {f["id"]: f for f in report["findings"]}
    assert (by_id[shown]["poc_status"], by_id[failed]["poc_status"], by_id[waiting]["poc_status"]) == (
        "succeeded", "failed", "not_run")
    poc1 = by_id[shown]["pocs"][0]
    assert poc1["files"][0]["type"] == "attachment" and poc1["files"][0]["intact"] is True
    assert poc1["results"][0]["evidence"][0]["filename"] == "screenshot.png"
    lims = "\n".join(report["limitations"])
    assert "carried out and recorded by the tester, not by DroidReaver" in lims
    assert "Static analysis of the APK only" not in lims
    assert "PoC records and results were entered by the tester" in lims
    assert "2 PoC(s) have no recorded result" in lims and p3 in lims
    assert f"PoC results disagree with the finding's state for 1 finding(s): {failed}" in lims
    assert report["attachments"][0]["note"] == "account screen"

    md = render_markdown(report)
    assert "PoC records *(tester)*: 5" in md and "Findings demonstrated by a PoC: 1" in md
    assert "PoC *(tester)*: demonstrated by the tester." in md
    assert "PoC *(tester)*: the tester's PoC failed." in md
    assert f"**PoC `{p1}`: Open the activity with am start** — latest result: **succeeded**" in md
    assert "Observed: account screen opened; evidence" in md and "screenshot.png" in md
    assert "No result recorded: this PoC has not been run." in md
    assert "superseded by" in md
    assert "## Attachments" in md and "never sent to the model provider" in md
    json.dumps(report)  # serialisable


def test_report_flags_succeeded_poc_on_rejected_finding_and_tampered_files(state, shot) -> None:
    inv = _manifest(state)
    fid = _finding(state, inv=inv, confirm=False)
    state.update_finding(fid, actor="root", state="rejected", reason="not reachable", refuting=[inv])
    aid = _attach(state, shot)
    pid = _poc(state, fid)
    state.add_poc_result(pid, actor=OPERATOR_ACTOR, outcome="succeeded", observed="it was reachable",
                         evidence=[aid])
    state.artifact_path(state.artifact(aid)).write_bytes(b"tampered")
    report = build_report(state)
    lims = "\n".join(report["limitations"])
    assert f"PoC results disagree with the finding's state for 1 finding(s): {fid}" in lims
    assert f"1 PoC record(s) cite files or evidence that no longer resolve or match their hash: {pid}" in lims
    md = render_markdown(report)
    assert "MODIFIED OR MISSING" in md and "**Evidence problem:**" in md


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


def test_cli_attach_and_poc_flow(cli_env, sid, shot, tmp_path) -> None:
    with cli_env.open(sid) as st:
        fid = _finding(st)
    script = tmp_path / "poc.sh"
    script.write_text("adb shell am start -n com.example.app/.Account\n")

    r = _cli("attach", str(shot), "--note", "before", "--session", sid)
    assert r.exit_code == 0, r.output
    first = r.output.strip().splitlines()[-1].split()[0]
    assert first.startswith("a-")

    r = _cli("poc", "add", fid, "--title", "am start", "--purpose", "no login needed",
             "--expected", "account screen", "--attach", str(script), "--file", first)
    assert r.exit_code == 0, r.output
    assert "not run yet" in r.output
    with cli_env.open(sid) as st:
        (p,) = st.pocs()
        assert len(p["files"]) == 2 and p["files"][0] == first and p["steps"] == ""
        assert st.attachment(p["files"][1])["filename"] == "poc.sh"
    pid = p["id"]

    r = _cli("poc", "list")
    assert r.exit_code == 0 and pid in r.output and "not run" in r.output
    r = _cli("findings", sid)
    assert "not run" in r.output

    r = _cli("poc", "result", pid, "--outcome", "succeeded", "--observed", "opened")
    assert r.exit_code == 1 and "needs evidence" in r.output

    r = _cli("poc", "result", pid, "--outcome", "succeeded", "--observed", "account screen opened",
             "--attach", str(shot), "--environment", "emulator-5554")
    assert r.exit_code == 0, r.output
    assert "succeeded" in r.output

    r = _cli("poc", "show", pid)
    assert r.exit_code == 0 and "account screen opened" in r.output and "emulator-5554" in r.output
    assert "poc.sh" in r.output
    r = _cli("poc", "list", fid, "--json", "--session", sid)
    data = json.loads(r.output)
    assert data[0]["outcome"] == "succeeded" and len(data[0]["results"]) == 1
    r = _cli("findings", sid)
    assert "succeeded" in r.output
    r = _cli("show", sid)
    assert r.exit_code == 0 and "PoC records" in r.output and pid in r.output

    r = _cli("report", sid)
    assert r.exit_code == 0 and "demonstrated by the tester" in r.output


@pytest.mark.parametrize("args, code, fragment", [
    (["poc", "add", UNKNOWN_FINDING, "--title", "t", "--purpose", "p", "--expected", "e", "--steps", "s"],
     1, "No finding"),
    (["poc", "result", UNKNOWN_POC, "--outcome", "failed", "--observed", "x"], 1, "No PoC"),
    (["poc", "show", UNKNOWN_POC], 1, "No PoC"),
    (["poc", "result", UNKNOWN_POC, "--outcome", "great", "--observed", "x"], 2, "great"),
    (["attach"], 2, "Missing argument"),
])
def test_cli_poc_errors(cli_env, sid, args, code, fragment) -> None:
    r = _cli(*args)
    assert r.exit_code == code and fragment in r.output, r.output


def test_cli_poc_add_validates_before_attaching(cli_env, sid, shot) -> None:
    with cli_env.open(sid) as st:
        fid = _finding(st)
    r = _cli("poc", "add", UNKNOWN_FINDING, "--title", "t", "--purpose", "p", "--expected", "e",
             "--attach", str(shot))
    assert r.exit_code == 1
    r = _cli("poc", "add", fid, "--title", "t", "--purpose", "p", "--expected", "e")
    assert r.exit_code == 1 and "give the steps" in r.output
    with cli_env.open(sid) as st:
        assert st.attachments() == [] and st.pocs() == []
    r = _cli("poc", "list")
    assert "No PoC records" in r.output
