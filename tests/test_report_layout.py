"""The redesigned report: write-ups, code excerpts, commands, figures and pictures."""

from __future__ import annotations

import io
import json
import re
import zipfile
from xml.etree import ElementTree

import pytest

from droidreaver.assessment.agent import _findings_lines
from droidreaver.assessment.client_report import _prose, build_document, for_audience, render_docx, render_html
from droidreaver.assessment.guidance import guidance_for
from droidreaver.assessment.models import OPERATOR_ACTOR, SessionStatus, ToolResult, ToolStatus, new_id, utc_now
from droidreaver.assessment.report import build_report, render_markdown
from droidreaver.assessment.report_evidence import command_line
from droidreaver.assessment.store import StoreError
from droidreaver.providers.mock import Reply
from tests.test_exploits import PKG, sid, state, store  # noqa: F401 - fixtures
from tests.test_findings import _agent, _call

PNG = b"\x89PNG\r\n\x1a\n" + b"\x00" * 20
SOURCE = ["package com.example.app;", "", "class Login {", "  void save(String accessToken) {",
          "    prefs.edit().putString(\"t\", accessToken).apply();", "  }", "}"]


def _run(state, tool: str, params: dict, data: dict, summary: str = "done") -> str:
    iid = new_id("i")
    state.record_invocation(session_id=state.session().id, params=params, actor="root", result=ToolResult(
        iid, tool, "1", ToolStatus.OK, utc_now(), utc_now(), summary, data))
    return iid


def _read(state, path: str = "com/example/app/Login.java", lines: list[str] = SOURCE) -> str:
    text = "\n".join(f"{n:5d}  {x}" for n, x in enumerate(lines, 1))
    return _run(state, "code.read", {"path": path}, {"path": path, "start": 1, "end": len(lines), "text": text})


def _propose(state, inv: str, *, detail: str = "seen", title: str = "Odd login", claim: str = "It is odd.",
             component: str = "Login", **kw) -> str:
    o = state.add_observation(session_id=state.session().id, actor="root", title="o", detail=detail,
                              component=component, evidence=[inv])
    return state.propose_finding(session_id=state.session().id, actor="root", title=title, claim=claim,
                                 observations=[o], confidence="high", **kw)


def _report(state, **kw):
    return for_audience(build_report(state), **kw)


# -- the agent's write-up ---------------------------------------------------------------------


def test_write_up_is_stored_apart_from_the_testers_text(state) -> None:  # noqa: F811
    inv = _read(state)
    fid = _propose(state, inv, impact="agent impact", remediation="agent fix", reproduction=["one", " ", "two"],
                   code_refs=[{"evidence": inv, "start": 4, "end": 6, "note": "n"}])
    state.review_finding(fid, actor=OPERATOR_ACTOR, reason="w", remediation="tester fix")
    state.update_finding(fid, actor="root", reason="more", impact="better impact")
    f = state.finding(fid)
    assert (f["impact"], f["remediation"]) == ("", "tester fix")
    assert (f["agent_impact"], f["agent_remediation"], f["reproduction"]) == ("better impact", "agent fix", ["one", "two"])
    assert f["code_refs"][0]["start"] == 4
    text = render_html(_report(state))
    assert "tester fix" in text and "written by the tester" in text and "agent fix" not in text
    assert "better impact" in text and "drafted by the agent" in text


@pytest.mark.parametrize("ref", [
    {"evidence": "i-20260101T000000-abcdef", "start": 1, "end": 2},
    {"evidence": "INV", "start": 5, "end": 99},
    {"evidence": "INV", "start": 5, "end": 4},
    {"evidence": "INV", "start": "1", "end": 2},
    "lines 1-2",
])
def test_code_references_must_point_into_a_recorded_read(state, ref) -> None:  # noqa: F811
    inv = _read(state)
    if isinstance(ref, dict) and ref["evidence"] == "INV":
        ref = {**ref, "evidence": inv}
    with pytest.raises(StoreError, match="code reference"):
        _propose(state, inv, code_refs=[ref])


def test_agent_records_the_write_up_and_hears_what_is_missing(state) -> None:  # noqa: F811
    inv = _read(state)
    o = state.add_observation(session_id=state.session().id, actor="root", title="o", detail="d", component="c",
                              evidence=[inv])
    state.set_status(SessionStatus.PAUSED, actor="system")
    agent, provider = _agent(state, [
        Reply(tool_calls=(_call("propose_finding", 1, title="t", claim="c", observations=[o], confidence="high",
                                remediation="fix", code_refs=[{"evidence": inv, "start": 3, "end": 5},
                                                              {"evidence": inv, "start": 1, "end": 500}]),)),
        Reply(tool_calls=(_call("finish", 2, summary="done"),)),
    ])
    agent.run()
    [f] = state.findings()
    assert f["agent_remediation"] == "fix" and [r["start"] for r in f["code_refs"]] == [3]
    seen = str(provider.requests[1].messages[-1].content)
    assert "impact, reproduction" in seen and "code_refs_ignored" in seen
    assert "report still needs impact, reproduction" in "\n".join(_findings_lines(state))


# -- code excerpts and commands ---------------------------------------------------------------


def test_referenced_lines_come_from_the_record(state) -> None:  # noqa: F811
    inv = _read(state)
    _propose(state, inv, code_refs=[{"evidence": inv, "start": 4, "end": 6, "note": "saved as is"}])
    [x] = build_report(state)["findings"][0]["excerpts"]
    assert x["code"].splitlines()[0] == "void save(String accessToken) {" and x["auto"] is False
    text = render_html(_report(state))
    assert "com/example/app/Login.java, lines 4-6" in text and "saved as is" in text


def test_older_findings_get_the_lines_their_text_names(state) -> None:  # noqa: F811
    _propose(state, _read(state), detail="Login (line 5) stores it.")
    [x] = build_report(state)["findings"][0]["excerpts"]
    assert x["marked"] == [5, 5] and x["auto"] is True


def test_no_excerpt_is_guessed_when_nothing_points_at_a_line(state) -> None:  # noqa: F811
    _propose(state, _read(state), detail="Something at line 5.", component="?")  # no file named
    assert build_report(state)["findings"][0]["excerpts"] == []


@pytest.mark.parametrize("tool,params,expected", [
    ("device.start_activity", {"device": "emulator-5554", "component": ".Main"},
     f"adb -s emulator-5554 shell \"am start -W -n '{PKG}/.Main'\""),
    ("device.query_provider", {"device": "d", "uri": "content://x/y"},
     "adb -s d shell \"content query --uri 'content://x/y'\""),
    ("net.http", {"host": "api.example.com", "path": "/v1", "method": "get"},
     'curl -i -X GET "https://api.example.com/v1"'),
    ("net.http", {"host": "api.example.com", "path": "/v1", "method": "POST", "body": "a=1", "headers": "X-Key: k\n"},
     'curl -i -X POST "https://api.example.com/v1" -H @headers.txt --data @body.txt'
     "\n\n# headers.txt\nX-Key: k\n\n# body.txt\na=1"),
    ("arsenal.run_dynamic", {"tool": "frida", "device": "d", "args": "-U -f {package} -l {script}"},
     f"frida -U -f {PKG} -l script.js"),
    ("device.start_activity", {"device": "d", "component": "not a class"}, None),
    ("apk.manifest", {}, None),
])
def test_command_lines(tool, params, expected) -> None:
    assert command_line(tool, params, PKG) == expected


def test_live_output_is_internal_only(state) -> None:  # noqa: F811
    inv = _run(state, "device.start_activity", {"device": "d", "component": ".Main"}, {"excerpt": "Status: ok-777"})
    fid = _propose(state, inv)
    text = render_html(_report(state))
    assert "am start -W" in text and "ok-777" in text
    state.review_finding(fid, actor=OPERATOR_ACTOR, reason="r", verdict="accepted")
    state.set_status(SessionStatus.PAUSED, actor=OPERATOR_ACTOR)
    text = render_html(_report(state, audience="client"))
    assert "am start -W" in text and "ok-777" not in text


# -- remediation and layout -------------------------------------------------------------------


def test_general_guidance_fills_in_only_when_nobody_wrote_a_fix(state) -> None:  # noqa: F811
    _propose(state, _read(state), title="Debuggable release build")
    text = render_html(_report(state))
    assert "general guidance" in text and "Nobody has checked it against this app" in text
    assert guidance_for("Odd login") is None and guidance_for("") is None


def test_suggested_severity_is_labelled_and_never_reaches_a_client(state) -> None:  # noqa: F811
    fid = _propose(state, _read(state), suggested_severity="high", suggested_severity_rationale="because")
    text = render_html(_report(state))
    assert "High · suggested" in text and "the tester has not set any yet" in text
    state.review_finding(fid, actor=OPERATOR_ACTOR, reason="r", verdict="accepted")
    state.set_status(SessionStatus.PAUSED, actor=OPERATOR_ACTOR)
    text = render_html(_report(state, audience="client"))
    assert "suggested</span>" not in text and "(suggested)" not in text and "Not rated" in text


def test_figure_numbers_match_the_records(state) -> None:  # noqa: F811
    inv = _read(state)
    _propose(state, inv, suggested_severity="high", suggested_severity_rationale="r")
    fid = _propose(state, inv, title="Other")
    state.review_finding(fid, actor=OPERATOR_ACTOR, reason="r", severity="low", severity_rationale="r")
    bars = next(b[1] for b in build_document(_report(state)) if b[0] == "bars")
    assert {r["key"]: (r["value"], r["suggested"]) for r in bars["rows"]} == {
        "critical": (0, 0), "high": (0, 1), "medium": (0, 0), "low": (1, 0), "info": (0, 0)}


def test_a_repeated_finding_points_at_the_first(state) -> None:  # noqa: F811
    inv = _read(state)
    _propose(state, inv, claim="first words")
    _propose(state, inv, claim="second words")
    text = render_html(_report(state))
    assert "(same as F1)" in text and "first words" in text and "second words" in text


def test_markdown_in_written_text_becomes_layout() -> None:
    blocks = _prose("Intro\n\n- a\n- b\n\n1. x\n2. y\n```\ncode\n```")
    assert [b[0] for b in blocks] == ["p", "bullets", "steps", "code"]


def test_text_stays_escaped_everywhere(state) -> None:  # noqa: F811
    bad = "`<img src=x>` **<b>** </style><script>"
    lines = ["class A {", "  // <script>alert(1)</script>", "}"]
    inv = _read(state, "a/A.java", lines)
    _propose(state, inv, title=bad, claim=bad, impact=bad, remediation=bad, reproduction=[bad],
             code_refs=[{"evidence": inv, "start": 1, "end": 3, "note": bad}])
    text = render_html(_report(state, classification='x"}</style><script>'))
    assert "<script" not in text and "<img" not in text and text.count("</style>") == 1


# -- pictures (filled in by the screenshot feature) --------------------------------------------


def _with_picture(state, **kw):  # noqa: F811
    _propose(state, _read(state))
    report = build_report(state)
    report["findings"][0]["pictures"] = [{"id": "a-1", "caption": "Main <screen>", "captured_at": utc_now(),
                                          "device": "d", "width": 540, "height": 1170, "intact": True, **kw}]
    return report


def test_pictures_are_embedded_with_their_caption(state) -> None:  # noqa: F811
    report = for_audience(_with_picture(state))
    text = render_html(report, {"a-1": PNG})
    assert "data:image/png;base64," in text and "img-src data:" in text and "Main &lt;screen&gt;" in text
    assert "cannot see the picture" in text
    with zipfile.ZipFile(io.BytesIO(render_docx(report, {"a-1": PNG}))) as z:
        assert z.read("word/media/picture1.png") == PNG
        assert "media/picture1.png" in z.read("word/_rels/document.xml.rels").decode()
        ElementTree.fromstring(z.read("word/document.xml"))


def test_a_picture_without_bytes_or_of_another_type_is_one_line(state) -> None:  # noqa: F811
    report = for_audience(_with_picture(state))
    for pictures in (None, {"a-1": b"<svg onload=x>"}):
        text = render_html(report, pictures)
        assert "<img" not in text and "Picture not included here" in text


@pytest.mark.parametrize("ok,shown", [(True, True), (False, False), (None, False)])
def test_redacted_reports_show_only_cleared_pictures(state, ok, shown) -> None:  # noqa: F811
    report = for_audience(_with_picture(state, client_ok=ok), redact_secrets=True)
    text = render_html(report, {"a-1": PNG})
    assert ("<img" in text) is shown and ("1 screenshot left out" in text) is not shown


def test_markdown_and_json_carry_the_new_parts(state) -> None:  # noqa: F811
    inv = _read(state)
    _propose(state, inv, impact="imp", remediation="rem", reproduction=["step one"],
             code_refs=[{"evidence": inv, "start": 4, "end": 5}])
    report = build_report(state)
    md = render_markdown(report)
    assert "imp" in md and "rem" in md and "1. step one" in md and "    void save(" in md
    json.dumps(report)
    assert not re.search(r">None<|>None,", render_html(for_audience(report)).split("<body>")[1])
