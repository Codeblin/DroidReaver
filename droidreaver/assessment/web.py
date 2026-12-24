"""The localhost web dashboard (M9.7, blueprint 16 section 3.11).

A small standard-library HTTP server that shows a session in the browser. It is a
second front end over the same records as the terminal view: it reads
``live.snapshot`` and acts through the same store calls, so neither view can show
or do something the other cannot see.

What it exposes is live engagement data plus controls (approve, stop), so:

* it binds to 127.0.0.1 only and answers only requests whose ``Host`` names this
  machine (a page on another site cannot reach it by DNS rebinding);
* every request needs a cookie that only the link with the per-run token sets, so
  other local users and other pages in the same browser are refused;
* actions are POST requests with a custom header and a same-origin check;
* a strict Content-Security-Policy allows only the bundled files. Everything the
  model or the APK wrote is sent as JSON and put on the page as text, never HTML.
"""

from __future__ import annotations

import hmac
import json
import os
import re
import secrets
import socket
import sys
import threading
import time
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable
from urllib.parse import parse_qs, urlsplit

from droidreaver.assessment.instructions import MAX_INSTRUCTION_CHARS
from droidreaver.assessment.live import _TIMELINE_ACTIONS, STOP_TEXT, approved_text, snapshot, stop_text
from droidreaver.assessment.live_controls import LiveController
from droidreaver.assessment.models import utc_now
from droidreaver.assessment.tui import (
    _ENDED_STATUSES,
    GREEN,
    RED,
    YELLOW,
    RealSource,
    _classify,
    _last_task,
    _status_pill,
)

HOST = "127.0.0.1"
DEFAULT_PORT = 8765  # not 8080: Burp and mitmproxy listen there by default
POLL_S = 0.7
HEARTBEAT_S = 10.0
MAX_BODY = 4 * MAX_INSTRUCTION_CHARS + 4096
FEED_LINES = 200
SERIES_POINTS = 200
KEPT_DOWNLOADS = 6
KEPT_REPORTS = 20
_EMAIL_RE = re.compile(r"[^\s@,;<>\"]+@[^\s@,;<>\"]+\.[^\s@,;<>\"]+")
REPORT_FORMATS = {
    "pdf": "application/pdf",
    "pdf-locked": "application/pdf",
    "docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    "html": "text/html; charset=utf-8",
    "md": "text/markdown; charset=utf-8",
    "json": "application/json",
}

_ASSETS = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/app.js": ("app.js", "text/javascript; charset=utf-8"),
    "/style.css": ("style.css", "text/css; charset=utf-8"),
}
_CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; "
        "base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
_TONES = {GREEN: "good", YELLOW: "warn", RED: "bad"}


class WebError(Exception):
    """A request that cannot be carried out; the text is shown to the operator."""


# -- sources -------------------------------------------------------------------------


class SessionFeed:
    """A session store as the dashboard sees it. Callers hold the server's lock."""

    def __init__(self, session_dir: Any) -> None:
        self.dir = Path(session_dir)
        self.source = RealSource(self.dir)

    def snapshot(self) -> dict[str, Any]:
        return snapshot(self.source.state, recent=FEED_LINES)

    def series(self) -> dict[str, Any]:
        """Running totals over time, from the ledger and the findings' own timestamps."""
        from droidreaver.assessment.budget import Ledger

        state = self.source.state
        cost = tokens = 0
        usage = []
        for ts, c, t in Ledger(state).history():
            cost, tokens = cost + c, tokens + t
            usage.append([ts, round(cost / 1_000_000, 6), tokens])
        found = [[f["proposed_at"], i] for i, f in enumerate(
            sorted(state.findings(), key=lambda f: f["proposed_at"]), start=1)]
        return {"usage": _thin(usage), "findings": _thin(found)}

    def approval_preview(self, approval_id: str) -> str:
        a = self.source.state.approval(approval_id)
        return str((a or {}).get("preview") or "")

    def details(self) -> dict[str, Any]:
        """The slower reads behind the Findings, Reports, Device and Settings pages.

        Findings are the report's own records, so the page and the report cannot differ.
        On its own connection: evidence files are hashed, which must not hold up the live view.
        """
        from droidreaver.assessment.budget import Ledger
        from droidreaver.assessment.report import _devices, _Evidence, _findings
        from droidreaver.assessment.store import SessionState

        with SessionState(self.dir) as state:
            s = state.session()
            return {
                "findings": _findings(_Evidence(state)),
                "observations": [{k: o[k] for k in ("id", "title", "detail", "component", "actor", "created_at")}
                                 for o in state.observations()],
                "devices": [{"serial": d["serial"], "summary": (d["probe"] or {}).get("summary", ""),
                             "warnings": (d["probe"] or {}).get("warnings", []),
                             "probed_at": (d["probe"] or {}).get("finished_at"),
                             "data": (d["probe"] or {}).get("data", {})}
                            for d in _devices(state, s.scope.permitted_devices)],
                "scope": s.scope.to_dict(),
                "limits": Ledger(state).limits().to_dict(),
                "created_at": s.created_at,
                "reports": [_made_report(state, e) for e in sorted(
                    state.events(action="report.rendered") + state.events(action="report.locked"),
                    key=lambda e: -(e.seq or 0))][:KEPT_REPORTS],
            }

    def stored_report(self, ref: str) -> tuple[bytes, str, str] | None:
        """(bytes, file name, type) of a report made earlier in this session."""
        from droidreaver.assessment.store import SessionState

        with SessionState(self.dir) as state:
            made = next((r for r in map(lambda e: _made_report(state, e), state.events(action="report.rendered")
                                        + state.events(action="report.locked")) if r["id"] and r["id"] == ref), None)
            art = state.artifact(ref) if made else None
            if art is None or art.kind != "report" or not state.verify_artifact(art):
                return None
            return state.artifact_path(art).read_bytes(), made["name"], REPORT_FORMATS[made["format"]]

    def send(self, target: str, text: str) -> str:
        return self.source.send_instruction(target, text)

    def approve(self, approval_id: str) -> str:
        return self.source.approve(approval_id)

    def deny(self, approval_id: str) -> str:
        return self.source.deny(approval_id)

    def pause(self) -> str:
        return LiveController._pause(self.source.state)

    def stop(self) -> str:
        return LiveController._stop(self.source.state)

    def report(self, fmt: str, redact: bool) -> tuple[bytes, str, str | None]:
        return build_report_file(self.dir, fmt, redact)

    def close(self) -> None:
        self.source.close()


class DemoFeed:
    """The scripted demo world: no store, so no details and no report."""

    def __init__(self, world: Any) -> None:
        self.world = world
        self._usage: list[list[Any]] = []
        self.approve, self.deny = world.approve, world.deny
        self.pause, self.stop, self.send = world.pause, world.stop, world.send_instruction

    def snapshot(self) -> dict[str, Any]:
        snap = self.world.snapshot()
        spent, tokens = float(snap["budget"]["spent_usd"]), snap["budget"]["spent_tokens"]
        if tokens and (not self._usage or self._usage[-1][2] != tokens):
            self._usage.append([utc_now(), spent, tokens])
        return snap

    def series(self) -> dict[str, Any]:
        return {"usage": list(self._usage), "findings": []}

    def approval_preview(self, _approval_id: str) -> str:
        return ""

    def details(self) -> dict[str, Any]:
        return {"findings": [], "observations": [], "devices": [], "scope": {}, "limits": {}, "reports": []}

    def stored_report(self, _ref: str) -> None:
        return None

    def report(self, _fmt: str, _redact: bool) -> tuple[bytes, str, str | None]:
        raise WebError("The demo has no records to report on.")

    def close(self) -> None:
        pass


def _thin(points: list) -> list:
    """At most SERIES_POINTS points; the first and the last are always kept."""
    if len(points) <= SERIES_POINTS:
        return points
    step = (len(points) - 1) / (SERIES_POINTS - 1)
    return [points[round(i * step)] for i in range(SERIES_POINTS)]


def _made_report(state: Any, event: Any) -> dict[str, Any]:
    """A report made earlier, by any command. ``id`` is None when no copy was stored in the session."""
    from droidreaver.assessment.models import OPERATOR_ACTOR

    d = event.data or {}
    fmt = d.get("format") or "pdf-locked"
    art = state.artifact(event.correlation_id) if event.correlation_id and event.actor == OPERATOR_ACTOR else None
    name = Path(str(d.get("path") or "").split(" (")[0]).name or f"{event.session_id}-report.{fmt.split('-')[0]}"
    return {"id": art.id if art is not None and fmt in REPORT_FORMATS else None, "format": fmt, "name": name,
            "ts": event.ts, "password": d.get("password"), "redacted": bool(d.get("redacted")),
            "audience": d.get("audience") or "internal", "path": d.get("path") if art is None else None}


def email_draft(data: bytes, name: str, ctype: str, *, to: str, subject: str, locked: bool) -> bytes:
    """An unsent message with the report attached, for the operator's own mail program.

    DroidReaver sends no mail itself. The password never goes into the draft: anyone who gets
    the message would then have both the file and its key.
    """
    from email.message import EmailMessage
    from email.policy import SMTP

    msg = EmailMessage(policy=SMTP)
    msg["X-Unsent"] = "1"  # opens as a draft to finish and send
    if to:
        msg["To"] = to
    msg["Subject"] = subject
    msg.set_content("Hello,\n\nThe security assessment report is attached.\n"
                    + ("It is protected with a password, which I will send you separately.\n" if locked else ""))
    kind, sub = ctype.split(";")[0].split("/")
    msg.add_attachment(data, maintype=kind, subtype=sub, filename=name)
    return msg.as_bytes()


def report_formats() -> list[str]:
    """The formats that can be produced here: PDF needs an installed browser, locking needs pypdf."""
    from importlib.util import find_spec

    from droidreaver.assessment.pdf import PdfError, find_browser

    try:
        pdf = find_browser() is not None
    except PdfError:
        pdf = False
    return [f for f in REPORT_FORMATS
            if not f.startswith("pdf") or (pdf and (f == "pdf" or find_spec("pypdf") is not None))]


def build_report_file(session_dir: Path, fmt: str, redact: bool) -> tuple[bytes, str, str | None]:
    """(bytes, file name, password or None) of the internal report, on its own connection.

    Recorded in the session like ``session report`` does; a locked PDF also records its
    password, so ``session report-key`` can show it again.
    """
    from droidreaver.assessment.client_report import for_audience, render_docx, render_html
    from droidreaver.assessment.models import Event
    from droidreaver.assessment.pdf import PdfError, encrypt_pdf, find_browser, generate_password, html_to_pdf
    from droidreaver.assessment.report import build_report, choose_pictures, load_pictures, render_markdown
    from droidreaver.assessment.store import SessionState

    password = None
    with SessionState(session_dir) as state:
        report = build_report(state)
        choose_pictures(report, redacted=redact)
        report = for_audience(report, "internal", redact_secrets=redact)
        pictures = load_pictures(state, report) if fmt not in ("md", "json") else {}
        sid = report["session"]["id"]
        ext = fmt.split("-")[0]
        name = f"{sid}-report.{ext}"
        if fmt == "md":
            data = render_markdown(report).encode("utf-8")
        elif fmt == "json":
            data = (json.dumps(report, indent=2, sort_keys=True) + "\n").encode("utf-8")
        elif fmt == "html":
            data = render_html(report, pictures=pictures).encode("utf-8")
        elif fmt == "docx":
            data = render_docx(report, pictures=pictures)
        else:
            try:
                browser = find_browser()
                if browser is None:
                    raise WebError("No Edge, Chrome or Chromium was found to print the PDF. Use Word or HTML instead.")
                data = html_to_pdf(render_html(report, pictures=pictures), browser).data
                if fmt == "pdf-locked":
                    password = generate_password()
                    data = encrypt_pdf(data, password)
            except PdfError as e:
                raise WebError(f"PDF not written: {e}") from None
        ref = state.store_bytes(data, filename=name, kind="report", origin="operator", session_id=sid)
        info = {"format": fmt, "audience": "internal", "via": "web dashboard", "redacted": redact,
                "redactions": report["redactions"]}
        if password:
            state.add_event(Event(session_id=sid, actor="operator", action="report.locked", result="ok",
                                  correlation_id=ref.id, data={**info, "path": f"{name} (web dashboard download)",
                                                               "encrypted": True, "password": password}))
        else:
            state.add_event(Event(session_id=sid, actor="operator", action="report.rendered", result="ok",
                                  correlation_id=ref.id, data={**info, "counts": report["counts"]}))
    return data, name, password


# -- what the page gets --------------------------------------------------------------


def build_view(snap: dict[str, Any], feed: Any) -> tuple[dict[str, Any], dict[str, list[dict[str, Any]]]]:
    """(state without conversation text, entries per stream) for one snapshot.

    Streams are the agent ids plus ``system`` for what the runtime itself did. Entries
    are classified by the terminal view's own code, so both views tell the same story.
    """
    streams: dict[str, list[dict[str, Any]]] = {}
    agents = []
    for ag in snap.get("agents") or []:
        word, colour = _status_pill(ag)
        agents.append({**{k: ag.get(k) for k in ("id", "label", "role", "status", "steps", "max_steps")},
                       "awaiting": bool(ag.get("awaiting")), "stop_reason": ag.get("stop_reason") or "",
                       "stop_text": stop_text(ag.get("stop_reason")),
                       "pill": word, "tone": _TONES.get(colour, "idle"), "task": _last_task(ag)})
        out = streams.setdefault(ag["id"], [])
        for e in ag.get("timeline") or []:
            kind, _source, body = _classify({
                "actor": ag["id"], "label": ag.get("label", "agent"), "kind": e.get("kind"),
                "text": e.get("text") or "", "status": e.get("status") or ""})
            out.append({"seq": e.get("seq", 0), "ts": e.get("ts"), "kind": kind, "text": body,
                        "detail": e.get("detail") or "", "status": e.get("status") or ""})
    names = {a["id"]: a["label"] for a in agents}
    streams["system"] = [
        {"seq": r.get("seq") or 0, "ts": r["ts"], "kind": "system", "text": r["text"], "detail": "",
         "status": "", "actor": names.get(r["actor"], str(r["actor"]).capitalize())}
        for r in snap.get("recent") or [] if r.get("action") not in _TIMELINE_ACTIONS]

    workers = {w["id"]: w for w in snap.get("workers") or []}
    for a in agents:
        w = workers.get(a["id"]) or {}
        a.update({k: w.get(k) or ([] if k in ("areas", "recent_tools") else "")
                  for k in ("areas", "recent_tools", "summary")})
        a["assignment"] = w.get("task") or ""
    view = {k: snap.get(k) for k in ("session", "run", "active", "budget", "findings", "finding_list", "observations",
                                     "coverage", "waiting", "in_flight", "idle")}
    run = snap.get("run") or {}
    view["stop_text"] = stop_text(run.get("reason")) if run.get("reason") in STOP_TEXT else (run.get("reason") or "")
    view["approved_text"] = approved_text(snap)
    # The full request, not the shortened one: this is what the operator approves.
    view["approvals"] = [{**a, "preview": feed.approval_preview(a["id"]) or a.get("preview") or ""}
                         for a in snap.get("pending_approvals") or []]
    view["agents"] = agents
    view["series"] = feed.series()
    return view, streams


# -- server --------------------------------------------------------------------------


class _HTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    # On Windows SO_REUSEADDR would let another process take over the port.
    allow_reuse_address = sys.platform != "win32"

    def server_bind(self) -> None:
        if sys.platform == "win32":
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        # HTTPServer.server_bind also looks up the host name, which can block for seconds.
        self.socket.bind(self.server_address)
        self.server_address = self.socket.getsockname()
        self.server_name, self.server_port = self.server_address[:2]

    def handle_error(self, _request: Any, _client_address: Any) -> None:
        """A closed tab is not an error, and a traceback would garble the terminal view."""


class Dashboard:
    """Serve one feed until closed. Use as a context manager."""

    def __init__(self, feed: Any, *, port: int | None = None, poll_s: float = POLL_S) -> None:
        self.feed = feed
        self.poll_s = poll_s
        self.token = secrets.token_urlsafe(24)
        self._cookie = secrets.token_urlsafe(24)
        self.lock = threading.RLock()  # guards the feed's single database connection
        self.stopping = threading.Event()
        self._wake = threading.Condition()  # an action was carried out: show it now, not at the next poll
        self._view: tuple[dict[str, Any], dict[str, list], int | None, float] | None = None
        self._key = ""
        self._version = 0
        self._read_at = 0.0
        self._downloads: dict[str, tuple[bytes, str, str]] = {}
        self._report_lock = threading.Lock()
        self._offer_lock = threading.Lock()
        self._formats: list[str] | None = None
        handler = type("Handler", (_Handler,), {"dash": self})
        try:
            self.httpd = _HTTPServer((HOST, DEFAULT_PORT if port is None else port), handler)
        except OSError:
            if port is not None:
                raise
            self.httpd = _HTTPServer((HOST, 0), handler)  # default port taken: any free one
        self.port = self.httpd.server_port
        self._thread = threading.Thread(target=self.httpd.serve_forever, kwargs={"poll_interval": 0.2},
                                        name="droidreaver-web", daemon=True)

    @property
    def address(self) -> str:
        return f"http://{HOST}:{self.port}"

    @property
    def url(self) -> str:
        """The link that signs the browser in; anyone with it on this machine has the controls."""
        return f"{self.address}/?token={self.token}"

    def __enter__(self) -> Dashboard:
        self._thread.start()
        return self

    def __exit__(self, *_exc: object) -> None:
        self.stopping.set()
        self._notify()
        if self._thread.is_alive():
            self.httpd.shutdown()
        self.httpd.server_close()
        with self.lock:
            self.feed.close()

    def _notify(self) -> None:
        with self._wake:
            self._wake.notify_all()

    def wait(self) -> None:
        """Until the next poll is due, an action happened or the server stops."""
        with self._wake:
            if not self.stopping.is_set():
                self._wake.wait(self.poll_s)

    def current(self, *, fresh: bool = False) -> tuple[int, dict[str, Any], dict[str, list], int | None, float]:
        """(version, view, streams, elapsed, read time); shared by all tabs, read at most once per poll."""
        with self.lock:
            if self.stopping.is_set():
                raise WebError("the dashboard has closed")
            if self._view is None or fresh or time.monotonic() - self._read_at >= self.poll_s:
                try:
                    snap = self.feed.snapshot()
                    view, streams = build_view(snap, self.feed)
                except Exception:  # noqa: BLE001 - a busy mid-write read; keep the last good one
                    if self._view is None:
                        raise
                else:
                    last = {k: v[-1]["seq"] if v else -1 for k, v in streams.items()}
                    key = json.dumps([view, last], default=str, sort_keys=True)
                    if key != self._key:
                        self._key = key
                        self._version += 1
                    self._view = (view, streams, snap.get("elapsed_s"), time.monotonic())
                self._read_at = time.monotonic()
            return (self._version, *self._view)

    def formats(self) -> list[str]:
        if self._formats is None:
            self._formats = [] if isinstance(self.feed, DemoFeed) else report_formats()
        return self._formats

    def act(self, name: str, body: dict[str, Any]) -> dict[str, Any]:
        if name == "report":
            return self._report(body)
        if name == "email":
            return self._email(body)
        with self.lock:
            if self.stopping.is_set():
                raise WebError("the dashboard has closed")
            try:
                return self._control(name, body)
            finally:
                self._read_at = 0.0
                self._notify()

    def _control(self, name: str, body: dict[str, Any]) -> dict[str, Any]:
        if name == "message":
            return self._message(body)
        if name in ("approve", "deny"):
            aid = body.get("id")
            _, view, *_ = self.current(fresh=True)
            if aid not in [a["id"] for a in view["approvals"]]:
                raise WebError("That request is no longer waiting for a decision.")
            return {"message": getattr(self.feed, name)(aid)}
        return {"message": {"pause": self.feed.pause, "stop": self.feed.stop}[name]()}

    def _message(self, body: dict[str, Any]) -> dict[str, Any]:
        text, target = body.get("text"), body.get("target")
        if not isinstance(text, str) or not text.strip():
            raise WebError("Write a message first.")
        if len(text) > MAX_INSTRUCTION_CHARS:
            raise WebError(f"The message is too long (at most {MAX_INSTRUCTION_CHARS:,} characters).")
        _, view, *_ = self.current(fresh=True)
        agent = next((a for a in view["agents"] if a["id"] == target), None)
        if agent is None:
            raise WebError("There is no such agent.")
        out = {"message": self.feed.send(agent["id"], text.strip())}
        # "idle" is None when the runtime cannot take up a message to an agent that has ended.
        alive = view["active"] or view["idle"]
        if not alive or (view["idle"] is None and agent["status"] in _ENDED_STATUSES):
            out["warning"] = f"{agent['label']} is not running, so it will not read this message."
        return out

    def _report(self, body: dict[str, Any]) -> dict[str, Any]:
        fmt = body.get("format")
        if fmt not in REPORT_FORMATS:
            raise WebError("Unknown report format.")
        # Not under the feed lock: printing a PDF takes seconds and has its own connection.
        with self._report_lock:
            data, name, password = self.feed.report(fmt, body.get("redact") is True)
        return {**self._offer(data, name, REPORT_FORMATS[fmt]), "password": password}

    def _offer(self, data: bytes, name: str, ctype: str) -> dict[str, Any]:
        """Keep a file ready for download; only the last few are kept."""
        ref = secrets.token_urlsafe(12)
        with self._offer_lock:
            self._downloads[ref] = (data, name, ctype)
            for old in list(self._downloads)[:-KEPT_DOWNLOADS]:
                del self._downloads[old]
        return {"download": f"/download/{ref}", "name": name}

    def file(self, ref: Any) -> tuple[bytes, str, str] | None:
        """A file made for this page, or a report stored in the session."""
        ref = str(ref or "")
        return self._downloads.get(ref) or self.feed.stored_report(ref)

    def _email(self, body: dict[str, Any]) -> dict[str, Any]:
        """An email draft with one report attached. Nothing is sent."""
        got = self.file(body.get("ref"))
        if got is None:
            raise WebError("That report is no longer available. Make it again.")
        to = [a.strip() for a in re.split("[,;]", str(body.get("to") or "")) if a.strip()]
        if any(not _EMAIL_RE.fullmatch(a) for a in to):
            raise WebError("Check the email address.")
        subject = " ".join(str(body.get("subject") or "").split())[:200] or "Security assessment report"
        data, name, ctype = got
        draft = email_draft(data, name, ctype, to=", ".join(to), subject=subject, locked=body.get("locked") is True)
        return self._offer(draft, f"{Path(name).stem}-email.eml", "message/rfc822")


class _Handler(BaseHTTPRequestHandler):
    dash: Dashboard
    protocol_version = "HTTP/1.1"
    server_version = "DroidReaver"
    sys_version = ""
    timeout = 30

    def log_message(self, *_args: Any) -> None:
        """Quiet: the terminal belongs to the live view, and the first URL holds the token."""

    # -- checks ---------------------------------------------------------------

    @property
    def _cookie_name(self) -> str:
        return f"droidreaver_{self.dash.port}"  # cookies are shared by all ports of a host

    def _host_ok(self) -> bool:
        return self.headers.get("Host", "") in (f"{HOST}:{self.dash.port}", f"localhost:{self.dash.port}")

    def _signed_in(self) -> bool:
        try:
            morsel = SimpleCookie(self.headers.get("Cookie", "")).get(self._cookie_name)
        except Exception:  # noqa: BLE001 - a malformed cookie header is not a sign-in
            return False
        return morsel is not None and hmac.compare_digest(morsel.value.encode(), self.dash._cookie.encode())

    # -- replies --------------------------------------------------------------

    def _send(self, status: int, body: bytes, ctype: str, extra: dict[str, str] | None = None) -> None:
        self.send_response(status)
        headers = {"Content-Type": ctype, "Content-Length": str(len(body)), "Cache-Control": "no-store",
                   "Content-Security-Policy": _CSP, "X-Content-Type-Options": "nosniff",
                   "Referrer-Policy": "no-referrer", "X-Frame-Options": "DENY",
                   "Cross-Origin-Resource-Policy": "same-origin", **(extra or {})}
        for k, v in headers.items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _json(self, status: int, value: Any) -> None:
        self._send(status, json.dumps(value, default=str).encode("utf-8"), "application/json")

    def _refuse(self, status: int, text: str) -> None:
        self.close_connection = True  # the body, if any, was not read
        self._send(status, (text + "\n").encode("utf-8"), "text/plain; charset=utf-8", {"Connection": "close"})

    # -- requests -------------------------------------------------------------

    def do_GET(self) -> None:  # noqa: N802
        if not self._host_ok():
            return self._refuse(403, "Wrong host.")
        url = urlsplit(self.path)
        if url.path == "/" and "token=" in url.query:
            given = (parse_qs(url.query).get("token") or [""])[0]
            if hmac.compare_digest(given.encode(), self.dash.token.encode()):
                return self._send(303, b"", "text/plain", {
                    "Location": "/",
                    "Set-Cookie": f"{self._cookie_name}={self.dash._cookie}; HttpOnly; SameSite=Strict; Path=/"})
        if not self._signed_in():
            return self._refuse(403, "Open the dashboard with the full link that DroidReaver printed "
                                     "(it ends in ?token=...), or press Ctrl+O in the terminal view.")
        if url.path in _ASSETS:
            name, ctype = _ASSETS[url.path]
            return self._send(200, (Path(__file__).parent / "webui" / name).read_bytes(), ctype)
        if url.path == "/api/stream":
            return self._stream()
        if url.path == "/api/details":
            try:
                details = self.dash.feed.details()
                return self._json(200, {**details, "formats": self.dash.formats()})
            except Exception as e:  # noqa: BLE001 - e.g. the database is busy; the page says so
                return self._json(503, {"error": f"Could not read the session: {e}"})
        if url.path.startswith("/download/"):
            got = self.dash.file(url.path.removeprefix("/download/"))
            if got:
                data, name, ctype = got
                return self._send(200, data, ctype, {"Content-Disposition": f'attachment; filename="{name}"'})
        self._refuse(404, "Not found.")

    def do_POST(self) -> None:  # noqa: N802
        origin = self.headers.get("Origin")
        if not self._host_ok() or not self._signed_in() or self.headers.get("X-DroidReaver") != "1" \
                or (origin is not None and origin != f"http://{self.headers.get('Host')}"):
            return self._refuse(403, "Refused.")
        name = urlsplit(self.path).path.removeprefix("/api/")
        if name not in ("message", "approve", "deny", "pause", "stop", "report", "email"):
            return self._refuse(404, "Not found.")
        try:
            length = int(self.headers.get("Content-Length", ""))
        except ValueError:
            length = -1
        if not 0 <= length <= MAX_BODY:
            return self._refuse(413, "The request is too large.")
        try:
            body = json.loads(self.rfile.read(length) or b"{}")
        except ValueError:
            body = None
        if not isinstance(body, dict):
            return self._json(400, {"error": "Not a JSON object."})
        try:
            self._json(200, self.dash.act(name, body))
        except OSError:
            raise
        except Exception as e:  # noqa: BLE001 - e.g. an approval that just expired
            self._json(409, {"error": str(e) or type(e).__name__})

    def _stream(self) -> None:
        """Server-sent events: the whole state when it changes, and only the new entries."""
        self.close_connection = True
        self.send_response(200)
        for k, v in (("Content-Type", "text/event-stream"), ("Cache-Control", "no-store"),
                     ("X-Content-Type-Options", "nosniff"), ("Connection", "close")):
            self.send_header(k, v)
        self.end_headers()
        sent: dict[str, int] = {}  # stream -> highest sequence number this tab has
        version, beat = None, time.monotonic()
        while not self.dash.stopping.is_set():
            try:
                now, view, streams, elapsed, read_at = self.dash.current()
            except Exception:  # noqa: BLE001 - nothing readable yet; try again
                now = version
            if now != version:
                new = {}
                for sid, entries in streams.items():
                    fresh = [e for e in entries if e["seq"] > sent.get(sid, -1)]
                    if fresh:
                        new[sid] = fresh
                        sent[sid] = max(e["seq"] for e in fresh)
                if elapsed is not None and view["active"]:
                    elapsed += int(time.monotonic() - read_at)
                payload = json.dumps({"reset": version is None, "view": view, "elapsed_s": elapsed, "entries": new},
                                     default=str)
                self.wfile.write(f"data: {payload}\n\n".encode("utf-8"))
                version, beat = now, time.monotonic()
            elif time.monotonic() - beat >= HEARTBEAT_S:
                self.wfile.write(b": still here\n\n")
                beat = time.monotonic()
            self.dash.wait()
        self.wfile.write(b"event: closed\ndata: {}\n\n")


# -- opening it ----------------------------------------------------------------------


def can_open_browser() -> bool:
    """Whether opening a browser makes sense: not over SSH, and not without a display, where
    ``webbrowser`` may start a text browser inside the terminal the live view is using."""
    if os.environ.get("SSH_CONNECTION") or os.environ.get("SSH_TTY"):
        return False
    return sys.platform in ("win32", "darwin") or bool(
        os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY"))


def open_browser(url: str, opener: Callable[[str], Any] | None = None) -> bool:
    import webbrowser

    if not can_open_browser():
        return False
    try:
        return bool((opener or webbrowser.open)(url))
    except Exception:  # noqa: BLE001 - no usable browser; the link is printed anyway
        return False
