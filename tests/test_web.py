"""M9.7: the localhost web dashboard shows what the terminal shows, acts through the same
records, and answers nobody but the operator's own browser."""

from __future__ import annotations

import http.client
import json
import re
import socket
import threading
from pathlib import Path
from urllib.parse import urlsplit

import pytest

from droidreaver.assessment import web
from droidreaver.assessment.budget import Ledger
from droidreaver.assessment.demo import DemoWorld, _Agent, _Approval
from droidreaver.assessment.live import snapshot
from droidreaver.assessment.models import Event, SessionStatus
from droidreaver.assessment.web import Dashboard, DemoFeed, SessionFeed, build_view
from droidreaver.providers import ToolCall
from droidreaver.providers.mock import Reply
from tests.test_agent import _agent, _apk, _happy_script, sid, state, store  # noqa: F401 (fixtures)
from tests.test_assess_cli import _cli, _finish_script, cfg_path, env  # noqa: F401 (fixtures)

UI = Path(web.__file__).parent / "webui"


class Client:
    """A browser that has (or has not) opened the printed link."""

    def __init__(self, dash: Dashboard, *, sign_in: bool = True) -> None:
        self.dash, self.cookie = dash, ""
        if sign_in:
            r, _ = self.get(f"/?token={dash.token}")
            assert r.status == 303 and r.getheader("Location") == "/"
            self.cookie = r.getheader("Set-Cookie").split(";")[0]

    def request(self, method: str, path: str, body: bytes | None = None, headers: dict | None = None):
        c = http.client.HTTPConnection("127.0.0.1", self.dash.port, timeout=10)
        try:
            c.request(method, path, body, {**({"Cookie": self.cookie} if self.cookie else {}), **(headers or {})})
            r = c.getresponse()
            return r, r.read()
        finally:
            c.close()

    def get(self, path: str, **headers: str):
        return self.request("GET", path, headers=headers)

    def post(self, name: str, body: dict | None = None, **headers: str):
        r, data = self.request("POST", f"/api/{name}", json.dumps(body or {}).encode(),
                               {"X-DroidReaver": "1", **headers})
        return r.status, json.loads(data) if data.startswith(b"{") else data

    def stream(self):
        """Yield the messages of the live stream."""
        c = http.client.HTTPConnection("127.0.0.1", self.dash.port, timeout=10)
        c.request("GET", "/api/stream", headers={"Cookie": self.cookie})
        r = c.getresponse()
        assert r.status == 200 and r.getheader("Content-Type") == "text/event-stream"
        try:
            while line := r.readline():
                if line.startswith(b"data: "):
                    yield json.loads(line[6:])
        finally:
            c.close()


@pytest.fixture
def world() -> DemoWorld:
    w = DemoWorld()
    w.add_worker(_Agent(id="w1", label="Storage", role="Local storage", status="running"))
    w.root.say("think", "Planning.")
    return w


@pytest.fixture
def dash(world):
    with Dashboard(DemoFeed(world), port=0, poll_s=0.05) as d:
        yield d


@pytest.fixture
def live(state):
    """A dashboard on a real session store after a mock run."""
    _agent(state, _happy_script(_apk(state)))[0].run()
    with Dashboard(SessionFeed(state.dir), port=0, poll_s=0.05) as d:
        yield d


# -- who may use it ----------------------------------------------------------------


def test_it_listens_on_this_machine_only(dash) -> None:
    assert dash.httpd.socket.getsockname()[0] == "127.0.0.1"
    assert urlsplit(dash.url).hostname == "127.0.0.1"


@pytest.mark.parametrize("path", ["/", "/app.js", "/api/stream", "/api/details", "/download/x", "/?token=wrong"])
def test_nothing_is_served_without_the_link(dash, path) -> None:
    r, body = Client(dash, sign_in=False).get(path)
    assert r.status == 403 and r.getheader("Set-Cookie") is None
    assert dash.token.encode() not in body


def test_the_link_signs_the_browser_in(dash) -> None:
    r, _ = Client(dash, sign_in=False).get(f"/?token={dash.token}")
    cookie = r.getheader("Set-Cookie")
    assert "HttpOnly" in cookie and "SameSite=Strict" in cookie and dash.token not in cookie
    r, body = Client(dash).get("/")
    assert r.status == 200 and b"DroidReaver" in body
    csp = r.getheader("Content-Security-Policy")
    assert "default-src 'none'" in csp and "script-src 'self'" in csp and "unsafe" not in csp


def test_another_host_name_is_refused(dash) -> None:
    c = Client(dash)  # DNS rebinding: the attacker's name resolves to 127.0.0.1
    assert c.get("/", Host=f"evil.example:{dash.port}")[0].status == 403
    assert c.post("stop", Host=f"evil.example:{dash.port}")[0] == 403
    assert c.get("/", Host=f"localhost:{dash.port}")[0].status == 200


def test_actions_need_the_page_itself(dash, world) -> None:
    c = Client(dash)
    assert c.post("stop", Origin="http://evil.example")[0] == 403
    assert c.request("POST", "/api/stop", b"{}")[0].status == 403  # no custom header, as from a form
    assert Client(dash, sign_in=False).post("stop")[0] == 403
    assert c.get("/api/stop")[0].status == 404
    assert world.status is SessionStatus.RUNNING
    assert c.post("stop", Origin=dash.address)[0] == 200
    assert world.status is SessionStatus.STOPPING


def test_bad_requests_are_refused(dash) -> None:
    c = Client(dash)
    assert c.request("POST", "/api/message", b"[1]", {"X-DroidReaver": "1"})[0].status == 400
    assert c.request("POST", "/api/message", b"", {"X-DroidReaver": "1",
                                                   "Content-Length": str(web.MAX_BODY + 1)})[0].status == 413
    assert c.post("nothing")[0] == 404 and c.get("/../web.py")[0].status == 404


def test_the_page_uses_no_outside_files_and_never_parses_html() -> None:
    js, html, css = ((UI / n).read_text(encoding="utf-8") for n in ("app.js", "index.html", "style.css"))
    for sink in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "DOMParser"):
        assert sink not in js
    links = set(re.findall(r"https?://[^\s\"')]+", js + html + css))
    assert links <= {"http://www.w3.org/2000/svg", "http://www.w3.org/2000/svg'"}, links
    assert "<script>" not in html and "style=" not in html  # the CSP would block them


# -- what it shows -------------------------------------------------------------------


def test_the_stream_sends_everything_once_then_only_what_is_new(dash, world) -> None:
    stream = Client(dash).stream()
    first = next(stream)
    assert first["reset"] is True and first["view"]["session"]["package"] == world.PACKAGE
    assert [e["text"] for e in first["entries"]["root"]] == ["Planning."]
    world._find("w1").say("tool", "apk.manifest -> ok")
    second = next(stream)
    assert second["reset"] is False
    assert list(second["entries"]) == ["w1"] and len(second["entries"]["w1"]) == 1


def test_the_stream_says_when_the_dashboard_closes(world) -> None:
    with Dashboard(DemoFeed(world), port=0, poll_s=0.05) as d:
        stream = Client(d).stream()
        next(stream)
    assert list(stream)[-1] == {}


def test_the_view_covers_what_the_terminal_shows(live, state) -> None:
    snap = snapshot(state, recent=web.FEED_LINES)
    _, view, streams, elapsed, _ = live.current()
    # Everything in the terminal's snapshot is passed on, or listed here with where it went.
    moved = {"elapsed_s": "sent next to the view", "workers": "agents", "approved_not_run": "approved_text",
             "pending_approvals": "approvals", "recent": "streams"}
    assert set(snap) - set(view) == set(moved)
    assert view["run"]["reason"] == "finished" and view["observations"] == 2 and elapsed is not None
    said = [e["text"] for e in streams["root"]]
    assert any("Application is debuggable" in t for t in said)
    assert any(t.startswith("agent run stopped: finished") for t in (e["text"] for e in streams["system"]))
    assert view["series"]["usage"][-1][2] == view["budget"]["spent_tokens"]


def test_untrusted_text_stays_text(state) -> None:
    text = "<img src=x onerror=alert(1)>"
    _agent(state, _happy_script(_apk(state)))[0].run()
    state.add_event(Event(session_id=state.session().id, actor="root", action="agent.reasoning", result="ok",
                          data={"narration": text}))
    with Dashboard(SessionFeed(state.dir), port=0) as d:
        first = next(Client(d).stream())
    assert text in [e["text"] for e in first["entries"]["root"]]  # as data in JSON; the page uses textContent


def test_a_run_without_a_step_limit_is_shown(world) -> None:
    world.root.max_steps = None
    view, _ = build_view(world.snapshot(), DemoFeed(world))
    assert view["agents"][0]["max_steps"] is None and view["run"]["max_steps"] is None


def test_details_come_from_the_records(live, state) -> None:
    r, body = Client(live).get("/api/details")
    d = json.loads(body)
    assert r.status == 200 and [o["title"] for o in d["observations"]] == [o["title"] for o in state.observations()]
    assert d["scope"]["package_name"] == state.session().scope.package_name
    assert {"md", "html", "docx", "json"} <= set(d["formats"])


def test_ledger_history_matches_the_summary(live, state) -> None:
    ledger = Ledger(state)
    assert sum(t for _, _, t in ledger.history()) == ledger.summary()["settled_tokens"] > 0


def test_long_series_are_thinned_but_keep_both_ends() -> None:
    points = web._thin(list(range(5000)))
    assert len(points) == web.SERIES_POINTS and points[0] == 0 and points[-1] == 4999


# -- what it does --------------------------------------------------------------------


def test_a_message_reaches_the_agent_as_an_operator_instruction(live, state) -> None:
    status, out = Client(live).post("message", {"target": "root", "text": " look at storage "})
    [e] = state.events(action="operator.instruction")
    assert status == 200 and (e.actor, e.result, e.data["text"]) == ("operator", "root", "look at storage")
    assert "not running" in out["warning"]  # the run is over; the terminal says the same


@pytest.mark.parametrize("extra, warned", [({}, True), ({"idle": False}, False), ({"idle": True}, False),
                                           ({"idle": False, "active": False}, True)])
def test_the_warning_is_given_only_when_nobody_will_read_the_message(world, monkeypatch, extra, warned) -> None:
    world._find("w1").status = "completed"
    real = world.snapshot
    monkeypatch.setattr(world, "snapshot", lambda: {**real(), **extra})
    with Dashboard(DemoFeed(world), port=0) as d:
        assert ("warning" in Client(d).post("message", {"target": "w1", "text": "go on"})[1]) is warned


@pytest.mark.parametrize("body", [{"target": "root", "text": "  "}, {"target": "nobody", "text": "x"},
                                  {"target": "root", "text": "x" * 20_001}, {"target": "root", "text": 5}])
def test_a_message_that_cannot_be_delivered_is_refused(live, state, body) -> None:
    status, out = Client(live).post("message", body)
    assert status == 409 and out["error"] and not state.events(action="operator.instruction")


def test_pause_and_stop_change_the_session(state) -> None:
    state.set_status(SessionStatus.RUNNING)
    with Dashboard(SessionFeed(state.dir), port=0) as d:
        c = Client(d)
        assert c.post("pause")[0] == 200 and state.session().status is SessionStatus.PAUSED
        assert c.post("stop")[0] == 200 and state.session().status is SessionStatus.PARTIAL
        assert "already partial" in c.post("stop")[1]["message"]


def test_approvals_are_decided_by_id(dash, world) -> None:
    world.approvals += [_Approval("ap-1", "tool.a", "d", "first", "w1"), _Approval("ap-2", "tool.b", "d", "second", "w1")]
    c = Client(dash)
    assert c.post("approve", {"id": "ap-2"})[0] == 200
    assert c.post("deny", {"id": "ap-1"})[0] == 200
    assert [a.status for a in world.approvals] == ["denied", "approved"]
    status, out = c.post("approve", {"id": "ap-1"})
    assert status == 409 and "no longer waiting" in out["error"]
    assert c.post("approve")[0] == 409


# -- reports --------------------------------------------------------------------------


def test_a_report_is_made_downloaded_and_recorded(live, state) -> None:
    c = Client(live)
    status, out = c.post("report", {"format": "md", "redact": True})
    assert status == 200 and out["password"] is None
    r, body = c.get(out["download"])
    assert r.status == 200 and "attachment" in r.getheader("Content-Disposition")
    assert b"Application is debuggable" in body
    e = state.last_event("report.rendered")
    assert e.data["format"] == "md" and e.data["redacted"] is True and e.data["via"] == "web dashboard"
    assert Client(live, sign_in=False).get(out["download"])[0].status == 403
    assert c.post("report", {"format": "exe"})[0] == 409


def test_a_locked_pdf_opens_with_the_password_shown(live, state, monkeypatch) -> None:
    import io

    pypdf = pytest.importorskip("pypdf")
    from droidreaver.assessment import pdf

    blank = io.BytesIO()
    writer = pypdf.PdfWriter()
    writer.add_blank_page(100, 100)
    writer.write(blank)
    monkeypatch.setattr(pdf, "find_browser", lambda explicit=None: Path("browser"))
    monkeypatch.setattr(pdf, "html_to_pdf", lambda html, browser: pdf.PdfResult(blank.getvalue(), sandboxed=True))
    c = Client(live)
    _, out = c.post("report", {"format": "pdf-locked"})
    reader = pypdf.PdfReader(io.BytesIO(c.get(out["download"])[1]))
    assert reader.is_encrypted and reader.decrypt(out["password"])
    assert state.last_event("report.locked").data["password"] == out["password"]


def test_a_report_made_earlier_can_be_downloaded_again(live, state) -> None:
    c = Client(live)
    c.post("report", {"format": "md"})
    state.add_event(Event(session_id=state.session().id, actor="operator", action="report.locked", result="ok",
                          data={"path": "/somewhere/app-report.pdf", "password": "made-by-engage"}))
    engage, mine = json.loads(c.get("/api/details")[1])["reports"]
    assert engage["password"] == "made-by-engage" and engage["name"] == "app-report.pdf" and engage["id"] is None
    assert b"Application is debuggable" in c.get(f"/download/{mine['id']}")[1]
    # Only reports: no other artifact of the session is served.
    assert c.get(f"/download/{_apk(state)}")[0].status == 404


def test_an_email_draft_carries_the_report_but_never_the_password(live) -> None:
    from email import message_from_bytes, policy

    c = Client(live)
    _, made = c.post("report", {"format": "md"})
    ref = made["download"].rsplit("/", 1)[1]
    status, out = c.post("email", {"ref": ref, "to": "a@example.com; b@example.com", "subject": "Report\r\nBcc: x@example.com",
                                   "locked": True})
    assert status == 200 and out["name"].endswith(".eml")
    r, raw = c.get(out["download"])
    msg = message_from_bytes(raw, policy=policy.default)
    assert r.getheader("Content-Type") == "message/rfc822" and msg["X-Unsent"] == "1" and msg["Bcc"] is None
    assert msg["To"] == "a@example.com, b@example.com" and msg["Subject"] == "Report Bcc: x@example.com"
    [file] = msg.iter_attachments()
    assert file.get_filename() == made["name"]
    assert file.get_payload(decode=True).replace(b"\r\n", b"\n") == c.get(made["download"])[1]
    assert "separately" in msg.get_body().get_content()
    assert c.post("email", {"ref": ref, "to": "not an address"})[0] == 409
    assert c.post("email", {"ref": "gone"})[0] == 409


def test_finding_details_are_the_reports_own(live, state) -> None:
    from droidreaver.assessment.report import build_report

    [o, *_] = state.observations()
    state.propose_finding(session_id=state.session().id, actor="root", title="Debuggable build", claim="The app is "
                          "debuggable.", observations=[o["id"]], confidence="high", validation="Check the manifest.")
    [f] = json.loads(Client(live).get("/api/details")[1])["findings"]
    assert f == json.loads(json.dumps(build_report(state)["findings"][0]))
    assert f["claim"] and f["validation"] and f["observations"] == [o["id"]]


def test_pdf_is_not_offered_without_a_browser(monkeypatch) -> None:
    from droidreaver.assessment import pdf

    monkeypatch.setattr(pdf, "find_browser", lambda explicit=None: None)
    assert web.report_formats() == ["docx", "html", "md", "json"]


# -- starting it -----------------------------------------------------------------------


def test_a_taken_default_port_falls_back_but_a_named_one_does_not(world, monkeypatch) -> None:
    with socket.socket() as busy:
        busy.bind(("127.0.0.1", 0))
        busy.listen()
        port = busy.getsockname()[1]
        monkeypatch.setattr(web, "DEFAULT_PORT", port)
        with Dashboard(DemoFeed(world)) as d:
            assert d.port != port
        with pytest.raises(OSError):
            Dashboard(DemoFeed(world), port=port)


def test_no_browser_is_opened_over_ssh_or_without_a_display(monkeypatch) -> None:
    opened: list[str] = []
    monkeypatch.setattr(web.sys, "platform", "linux")
    for name in ("SSH_CONNECTION", "SSH_TTY", "DISPLAY", "WAYLAND_DISPLAY"):
        monkeypatch.delenv(name, raising=False)
    assert web.open_browser("u", opened.append) is False
    monkeypatch.setenv("DISPLAY", ":0")
    web.open_browser("u", lambda u: opened.append(u) or True)
    monkeypatch.setenv("SSH_CONNECTION", "x")
    assert web.open_browser("u", opened.append) is False
    assert opened == ["u"]


def _engage(apk: Path, out: Path, *extra: str):
    return _cli("engage", "-t", str(apk), "--basic", "--max-tokens", "500000", "--authorized-by", "lab", "-y",
                "--plain", "-o", str(out), "--no-redact-report", *extra)


def _operator(*steps):
    """A dashboard whose operator takes the next step each time the run waits for a message."""
    class Operated(Dashboard):
        def __init__(self, *args, **kw) -> None:
            super().__init__(*args, **kw)
            threading.Thread(target=self._operate, daemon=True).start()

        def _operate(self) -> None:
            client, todo, calls = Client(self), list(steps), 0
            for m in client.stream():
                view = m.get("view") or {}
                # A restart can be over between two reads, so go by the model calls made since.
                if view.get("idle") and view["run"]["root_calls"] > calls and todo:
                    calls = view["run"]["root_calls"]
                    todo.pop(0)(client)

    return Operated


def test_a_message_on_the_page_restarts_a_plain_run(env, tmp_path, monkeypatch) -> None:
    """The real run and the real page: idle, no budget and no step limit reach the browser."""
    store, apk, script = env
    seen: list = []

    def write(client: Client) -> None:
        first = next(client.stream())["view"]
        seen.append((first["idle"], first["run"]["max_steps"], first["budget"]))
        script.append(Reply(tool_calls=(ToolCall("again", "finish", {"summary": "Checked storage too."}),)))
        seen.append(client.post("message", {"target": "root", "text": "look at storage"}))

    _finish_script(script)
    monkeypatch.setattr(web, "Dashboard", _operator(write, lambda c: c.post("stop")))
    out = tmp_path / "r.md"
    r = _cli("engage", "-t", str(apk), "--basic", "-b", "none", "--authorized-by", "lab", "-y", "--plain", "--web",
             "-o", str(out), "--no-redact-report")
    assert r.exit_code == 0 and out.exists(), r.output
    assert "Press Ctrl+C here to end it" in r.output
    (idle, max_steps, budget), (status, answer) = seen
    assert idle and max_steps is None and budget["limit_usd"] is None
    assert status == 200 and "warning" not in answer
    [sid_] = store.list_ids()
    with store.open(sid_) as st:
        actions = [e.action for e in st.events()]
    assert actions.count("agent.idle") == 2 and actions.count("agent.resumed") == 1


def test_an_unattended_run_serves_nothing_unless_asked(env, tmp_path, monkeypatch) -> None:
    store, apk, script = env
    opened: list[str] = []
    monkeypatch.setattr(web, "open_browser", opened.append)
    _finish_script(script)
    r = _engage(apk, tmp_path / "a.md")
    assert r.exit_code == 0 and "Web dashboard" not in r.output and not opened
    _finish_script(script)
    monkeypatch.setattr(web, "Dashboard", _operator(lambda c: c.post("stop")))
    r = _engage(apk, tmp_path / "b.md", "--web")
    assert r.exit_code == 0, r.output
    # The link is printed; the browser stays closed until the operator opens it.
    assert "Web dashboard: http://127.0.0.1:" in r.output and not opened


def test_a_named_port_that_is_taken_is_reported(env, tmp_path) -> None:
    store, apk, script = env
    _finish_script(script)
    with socket.socket() as busy:
        busy.bind(("127.0.0.1", 0))
        busy.listen()
        r = _engage(apk, tmp_path / "a.md", "--web", "--web-port", str(busy.getsockname()[1]))
    assert r.exit_code == 2 and "cannot serve the web dashboard" in r.output


def test_session_dashboard_serves_a_finished_session(env, tmp_path, monkeypatch) -> None:
    from droidreaver import session_cli

    store, apk, script = env
    _finish_script(script)
    assert _engage(apk, tmp_path / "a.md").exit_code == 0
    seen: list[str] = []
    monkeypatch.setattr(web, "open_browser", seen.append)

    def interrupt(_s: float) -> None:
        raise KeyboardInterrupt

    monkeypatch.setattr(session_cli.time, "sleep", interrupt)
    r = _cli("session", "dashboard")
    assert r.exit_code == 0 and "Dashboard closed" in r.output and len(seen) == 1
    r = _cli("session", "dashboard", "--no-open")
    assert r.exit_code == 0 and len(seen) == 1
