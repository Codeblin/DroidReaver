"""M7 slice 3: client-grade report (blueprint 10) in HTML and DOCX, audiences, impact and remediation."""

from __future__ import annotations

import io
import json
import re
import zipfile
from pathlib import Path
from typing import Any
from xml.etree import ElementTree

import pytest
from click.testing import CliRunner

from droidreaver.assessment.budget import Ledger
from droidreaver.assessment.client_report import (
    ReportGateError,
    build_document,
    for_audience,
    render_docx,
    render_html,
)
from droidreaver.assessment.gateway import ToolGateway
from droidreaver.assessment.models import OPERATOR_ACTOR, Depth, Scope, SessionStatus
from droidreaver.assessment.report import build_report, render_markdown
from droidreaver.assessment.store import MAX_WRITEUP_TEXT, SessionStore, StoreError, sha256_file
from tests.axml_builder import fixture_apk

PKG = "com.example.app"
GEN = "2026-12-16T00:00:00+00:00"
# Built at runtime so secret scanning does not flag the test source.
FAKE_KEY = "AKIA" + "Q" * 16
W = "{http://schemas.openxmlformats.org/wordprocessingml/2006/main}"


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
    result = ToolGateway(state).invoke("apk.manifest", {"apk": state.artifacts(kind="apk")[0].id})
    assert result.ok
    return result.invocation_id


def _finding(state, inv: str, title: str, *, claim: str = "The app can be debugged.", to: str | None = "confirmed"):
    o = state.add_observation(session_id=state.session().id, actor="root", title=f"obs {title}",
                              detail=f"detail with key {FAKE_KEY}", component="manifest", evidence=[inv])
    fid = state.propose_finding(session_id=state.session().id, actor="root", title=title, claim=claim,
                                observations=[o], confidence="high")
    if to:
        key = "refuting" if to == "rejected" else "supporting"
        state.update_finding(fid, actor="root", state=to, reason="evidence", **{key: [inv]})
    return fid


def _session(state, *, review_all: bool = True) -> dict[str, str]:
    inv = _manifest(state)
    ids = {
        "high": _finding(state, inv, "Debuggable release build", claim=f"Found key {FAKE_KEY} in config."),
        "hyp": _finding(state, inv, "Possible backup exposure", to=None),
        "rej": _finding(state, inv, "Not an issue", to="rejected"),
    }
    state.review_finding(ids["high"], actor=OPERATOR_ACTOR, reason="agree", verdict="accepted", severity="high",
                         severity_rationale="attach a debugger", impact="An attacker with USB access can debug.",
                         remediation="Set android:debuggable to false in release builds.")
    if review_all:
        state.review_finding(ids["hyp"], actor=OPERATOR_ACTOR, reason="plausible", verdict="accepted",
                             severity="low", severity_rationale="needs backup access")
        state.review_finding(ids["rej"], actor=OPERATOR_ACTOR, reason="agree", verdict="accepted")
    state.set_status(SessionStatus.PAUSED, actor="operator")
    return {**ids, "inv": inv}


def _docx_xml(data: bytes) -> str:
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        return z.read("word/document.xml").decode("utf-8")


def _walk(value: Any):
    if isinstance(value, dict):
        yield value
        for v in value.values():
            yield from _walk(v)
    elif isinstance(value, list):
        for v in value:
            yield from _walk(v)


# -- impact and remediation (schema v11) ------------------------------------------------------


def test_impact_and_remediation_are_tester_text_kept_across_agent_revisions(state) -> None:
    inv = _manifest(state)
    fid = _finding(state, inv, "x")
    state.review_finding(fid, actor=OPERATOR_ACTOR, reason="write-up", impact=" Data loss. ", remediation="Fix it.")
    f = state.finding(fid)
    assert (f["impact"], f["remediation"], f["review"]) == ("Data loss.", "Fix it.", "unreviewed")
    state.update_finding(fid, actor="root", reason="less sure", confidence="medium")
    f = state.finding(fid)
    assert (f["impact"], f["remediation"]) == ("Data loss.", "Fix it.")
    state.review_finding(fid, actor=OPERATOR_ACTOR, reason="clear", impact="")
    assert state.finding(fid)["impact"] == ""
    with pytest.raises(StoreError, match="changes nothing"):
        state.review_finding(fid, actor=OPERATOR_ACTOR, reason="again", remediation="Fix it.")
    with pytest.raises(StoreError, match="limited"):
        state.review_finding(fid, actor=OPERATOR_ACTOR, reason="long", impact="x" * (MAX_WRITEUP_TEXT + 1))
    with pytest.raises(StoreError, match="only the operator"):
        state.review_finding(fid, actor="root", reason="r", impact="mine")
    assert any(e.data.get("writeup_changed") == ["impact", "remediation"] for e in state.events(action="finding.reviewed"))


def test_agent_never_sees_impact_or_remediation(state) -> None:
    from droidreaver.assessment.agent import _findings_lines

    inv = _manifest(state)
    fid = _finding(state, inv, "x")
    state.review_finding(fid, actor=OPERATOR_ACTOR, reason="w", impact="SECRET-IMPACT", remediation="SECRET-FIX")
    text = "\n".join(_findings_lines(state))
    assert fid in text and "SECRET-IMPACT" not in text and "SECRET-FIX" not in text


# -- audiences -------------------------------------------------------------------------------


def test_client_report_is_refused_while_findings_are_unreviewed(state) -> None:
    ids = _session(state, review_all=False)
    with pytest.raises(ReportGateError) as e:
        for_audience(build_report(state), "client")
    assert ids["hyp"] in str(e.value) and ids["rej"] in str(e.value) and ids["high"] not in str(e.value)
    # Internal rendering still works and is labelled a draft.
    assert "DRAFT" in render_html(for_audience(build_report(state)))


def test_client_report_is_refused_while_running(state) -> None:
    _session(state)
    state.set_status(SessionStatus.RUNNING, actor="system")
    with pytest.raises(ReportGateError, match="running"):
        for_audience(build_report(state), "client")


def test_unknown_audience(state) -> None:
    with pytest.raises(ValueError):
        for_audience(build_report(state), "public")


def test_client_report_redacts_restricts_and_leaves_out_working_notes(state) -> None:
    _session(state)
    internal = for_audience(build_report(state, generated_at=GEN))
    client = for_audience(build_report(state, generated_at=GEN), "client")
    assert FAKE_KEY in json.dumps(internal) and FAKE_KEY not in json.dumps(client)
    assert client["redactions"]["aws-access-key"] >= 1 and internal["redactions"] == {}
    assert client["observations"] == [] and client["observations_included"] is False
    assert client["usage"] is None and all(f["history"] == [] for f in client["findings"])
    assert client["counts"] == internal["counts"]  # counts are never edited
    evidence = [d for d in _walk(client) if d.get("type") in ("invocation", "artifact", "attachment")]
    assert evidence and all(d["restricted"] for d in evidence)
    assert not any("path" in d for d in _walk(client))
    for text in (render_html(client), _docx_xml(render_docx(client)), render_markdown(client)):
        assert FAKE_KEY not in text and "[REDACTED:aws-access-key]" in text
    html_text = render_html(client)
    assert "restricted: held in the assessment record" in html_text
    assert "Left out" not in html_text and "Observations (unverified)" not in html_text
    assert "Left out of this client report" in render_markdown(client)


def test_internal_report_is_unredacted_by_default_but_can_opt_into_redaction(state) -> None:
    _session(state)
    # Default internal report shows exactly what was found (no redaction).
    plain = for_audience(build_report(state, generated_at=GEN))
    assert FAKE_KEY in json.dumps(plain) and plain["redactions"] == {}
    # Opt-in: secrets masked, but everything the internal report shows is kept (working
    # notes, observations, usage) - unlike the client audience.
    redacted = for_audience(build_report(state, generated_at=GEN), "internal", redact_secrets=True)
    assert FAKE_KEY not in json.dumps(redacted)
    assert redacted["redactions"]["aws-access-key"] >= 1
    assert redacted["audience"] == "internal"
    assert redacted["observations_included"] is True and redacted["observations"] != []
    assert redacted["usage"] is not None
    for text in (render_html(redacted), render_markdown(redacted)):
        assert FAKE_KEY not in text and "[REDACTED:aws-access-key]" in text


def test_client_report_can_include_observations(state) -> None:
    _session(state)
    client = for_audience(build_report(state), "client", include_observations=True)
    assert len(client["observations"]) == 3
    assert "Observations (unverified)" in render_html(client)
    assert FAKE_KEY not in render_html(client)


def test_client_report_details_only_open_or_confirmed_findings(state) -> None:
    ids = _session(state)
    client = for_audience(build_report(state), "client")
    html_text = render_html(client)
    assert "Debuggable release build" in html_text and "Possible backup exposure" in html_text
    assert "F3." not in html_text and "1 finding closed as rejected" in html_text
    internal = render_html(for_audience(build_report(state)))
    assert "F3. Not an issue" in internal and ids["rej"] in internal


# -- document structure and content ------------------------------------------------------------


def test_document_follows_blueprint_10_order(state) -> None:
    _session(state)
    blocks = build_document(for_audience(build_report(state), "client"))
    assert blocks[0][0] == "cover"
    h1 = [b[1] for b in blocks if b[0] == "h1"]
    assert h1 == ["1. Executive summary", "2. Scope, assumptions and limitations", "3. Methodology",
                  "4. Application context", "5. Finding summary", "6. Detailed findings",
                  "7. Proof-of-concept evidence", "8. Coverage and outstanding work",
                  "Appendix A. Evidence references", "Appendix B. Assessment metadata"]


def test_summary_matrix_matches_records(state) -> None:
    _session(state)
    report = build_report(state)
    matrix = report["counts"]["findings_by_severity_and_status"]
    assert matrix == {"high": {"confirmed_accepted": 1}, "low": {"hypothesis": 1}, "unrated": {"rejected": 1}}
    assert sum(sum(r.values()) for r in matrix.values()) == len(state.findings())
    table = next(b for b in build_document(for_audience(report)) if b[0] == "table" and b[1][0] == "Severity")
    assert table[1] == ["Severity", "Confirmed", "Unverified", "Rejected", "Total"]
    assert table[2][-1] == ["Total", "1", "1", "1", "3"]


def test_finding_detail_has_impact_remediation_and_rationale(state) -> None:
    _session(state)
    html_text = render_html(for_audience(build_report(state), "client"))
    for text in ("An attacker with USB access can debug.", "Set android:debuggable to false in release builds.",
                 "attach a debugger", "How to reproduce", "general guidance"):
        assert text in html_text
    summary = html_text[html_text.rindex("1. Executive summary"):html_text.rindex("2. Scope")]
    assert "1 finding confirmed and accepted by the reviewer: 1 High." in summary
    assert "not written by a model" in summary


def test_cover_shows_identity_and_classification(state) -> None:
    _session(state)
    client = for_audience(build_report(state, generated_at=GEN), "client", classification="Client X: Restricted")
    html_text = render_html(client)
    assert state.session().scope.apk_sha256 in html_text
    assert "Client X: Restricted" in html_text and "16 Dec 2026, 00:00 UTC" in html_text
    footer = zipfile.ZipFile(io.BytesIO(render_docx(client))).read("word/footer1.xml").decode()
    assert "CLIENT X: RESTRICTED" in footer and "PAGE" in footer


# -- HTML and DOCX format properties -----------------------------------------------------------


def test_html_is_self_contained_and_escaped(state) -> None:
    inv = _manifest(state)
    _finding(state, inv, '<script>alert("x")</script>', claim='<img src=x onerror=alert(1)> & "quoted"')
    html_text = render_html(for_audience(build_report(state)))
    assert html_text.startswith("<!DOCTYPE html>")
    assert "<script" not in html_text.lower() and "<img" not in html_text.lower()
    assert "&lt;script&gt;" in html_text and "&amp;" in html_text
    assert not re.search(r"(?i)<[^>]*\bsrc=", html_text)
    assert not re.search(r'(?i)<[^>]*\bhref="(?!#)', html_text)  # links only inside the document
    assert not re.search(r"(?i)(@import|url\(|https?://)", html_text)
    assert "@media print" in html_text and "break-before:page" in html_text


def test_docx_is_a_valid_package_and_deterministic(state) -> None:
    _session(state)
    client = for_audience(build_report(state, generated_at=GEN), "client")
    data = render_docx(client)
    assert data == render_docx(client)
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        assert z.testzip() is None
        names = set(z.namelist())
        assert {"[Content_Types].xml", "_rels/.rels", "word/document.xml", "word/styles.xml",
                "word/numbering.xml", "word/footer1.xml", "word/_rels/document.xml.rels",
                "docProps/core.xml"} <= names
        for name in names:
            if name.endswith(".xml") or name.endswith(".rels"):
                ElementTree.fromstring(z.read(name))  # every part is well-formed XML
        root = ElementTree.fromstring(z.read("word/document.xml"))
    text = "".join(t.text or "" for t in root.iter(f"{W}t"))
    assert "Debuggable release build" in text and "Executive summary" in text
    styles = [p.get(f"{W}val") for p in root.iter(f"{W}pStyle")]
    assert styles.count("Heading1") == 10 and "Title" in styles and "ListBullet" in styles
    assert len(list(root.iter(f"{W}pageBreakBefore"))) == 4


def test_docx_drops_characters_xml_cannot_carry(state) -> None:
    inv = _manifest(state)
    _finding(state, inv, "Odd \x00\x07 title")
    ElementTree.fromstring(_docx_xml(render_docx(for_audience(build_report(state)))))


def test_empty_session_renders_every_format(state) -> None:
    report = for_audience(build_report(state))
    assert "No findings were recorded." in render_html(report)
    ElementTree.fromstring(_docx_xml(render_docx(report)))


# -- CLI -------------------------------------------------------------------------------------


@pytest.fixture
def cli_env(monkeypatch, store, sid):
    from droidreaver import session_cli

    monkeypatch.setattr(session_cli, "_store", lambda: (store, {"settings": {}, "agent": {}}))
    return store


def _cli(*args: str):
    from droidreaver.cli import main

    return CliRunner().invoke(main, ["--no-banner", "session", *args], env={"COLUMNS": "250"})


def test_cli_review_sets_impact_and_remediation(cli_env, sid) -> None:
    with cli_env.open(sid) as st:
        fid = _finding(st, _manifest(st), "x")
    r = _cli("review", fid, "--impact", "Bad.", "--remediation", "Fix.", "-r", "write-up", "--session", sid)
    assert r.exit_code == 0, r.output
    with cli_env.open(sid) as st:
        assert (st.finding(fid)["impact"], st.finding(fid)["remediation"]) == ("Bad.", "Fix.")


def test_cli_report_docx_html_and_client_gate(cli_env, sid, tmp_path) -> None:
    with cli_env.open(sid) as st:
        _session(st, review_all=False)
    r = _cli("report", sid, "--format", "docx")
    assert r.exit_code == 2 and "--output" in r.output
    r = _cli("report", sid, "--include-observations")
    assert r.exit_code == 2
    out = tmp_path / "client.docx"
    r = _cli("report", sid, "--format", "docx", "--audience", "client", "-o", str(out))
    assert r.exit_code == 1 and "not reviewed" in r.output and not out.exists()
    r = _cli("report", sid, "--format", "html", "-o", str(tmp_path / "internal.html"))
    assert r.exit_code == 0, r.output
    assert "DRAFT" in (tmp_path / "internal.html").read_text(encoding="utf-8")
    with cli_env.open(sid) as st:
        for f in st.findings():
            if f["review"] == "unreviewed":
                st.review_finding(f["id"], actor=OPERATOR_ACTOR, reason="ok", verdict="accepted")
    r = _cli("report", sid, "--format", "docx", "--audience", "client", "--classification", "Restricted",
             "-o", str(out))
    assert r.exit_code == 0, r.output
    assert FAKE_KEY not in _docx_xml(out.read_bytes()) and "RESTRICTED" in _docx_xml(out.read_bytes())
    with cli_env.open(sid) as st:
        ev = st.events(action="report.rendered")
        assert [e.data["format"] for e in ev] == ["html", "docx"]
        assert ev[-1].data["audience"] == "client" and ev[-1].data["redactions"]["aws-access-key"] >= 1
        art = st.artifact(ev[-1].correlation_id)
        assert art.kind == "report" and art.path.endswith("report-client.docx")
