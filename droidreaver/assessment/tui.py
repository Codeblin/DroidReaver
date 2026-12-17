"""The engage live view, built on Textual (M7, 2026-12-17).

A full-screen Textual app replaces the earlier `rich.Live` dashboard. Textual's
compositor does partial, double-buffered updates, so the view does not flicker;
it gives a real, always-visible input box (type to the selected agent at any
time, no modal key), and real mouse support (click an agent to select it).

Layout: a status header, a left sidebar of named agents (ROOT then A-01, A-02,
click or Up/Down to select, coloured by status), a main pane with the selected
agent's live conversation, a findings/approvals panel, a pinned input box, and a
footer of keybindings.

The view is a pure consumer of a *source* (``RealSource`` over a session store,
or the demo ``DemoWorld``); the assessment runtime is untouched. ``textual`` is
an optional dependency (``pip install droidreaver[ui]``); ``available()`` says
whether it is importable so callers can fall back or error cleanly.
"""

from __future__ import annotations

import threading
from typing import Any, Callable, Optional

try:  # textual is an optional extra (droidreaver[ui])
    from textual.app import App, ComposeResult
    from textual.binding import Binding
    from textual.containers import Horizontal, Vertical, VerticalScroll
    from textual.message import Message
    from textual.widgets import Footer, Input, Static

    HAVE_TEXTUAL = True
except Exception:  # noqa: BLE001 - any import problem means the extra is not usable
    HAVE_TEXTUAL = False


INSTALL_HINT = "The engage view needs Textual. Install it with:  pip install droidreaver[ui]"


def available() -> bool:
    """True when the ``ui`` extra (textual) is importable."""
    return HAVE_TEXTUAL


# -- sources ---------------------------------------------------------------------------


class RealSource:
    """Source backed by a session store: reads snapshots, writes operator actions.

    Uses its own ``SessionState`` connection (as the old live observer did), so it
    reads and writes safely while the agent runs on another thread with its own
    handle.
    """

    def __init__(self, session_dir: Any) -> None:
        from droidreaver.assessment.store import SessionState

        self.state = SessionState(session_dir)

    def snapshot(self) -> dict[str, Any]:
        from droidreaver.assessment.live import snapshot

        return snapshot(self.state)

    def active(self) -> bool:
        try:
            return bool(self.snapshot()["active"])
        except Exception:  # noqa: BLE001
            return False

    def send_instruction(self, target_id: str, text: str) -> str:
        from droidreaver.assessment.agent import OPERATOR_INSTRUCTION
        from droidreaver.assessment.models import OPERATOR_ACTOR, Event

        self.state.add_event(Event(session_id=self.state.session().id, actor=OPERATOR_ACTOR,
                                   action=OPERATOR_INSTRUCTION, result=target_id, data={"text": text}))
        return f"sent to {target_id}: it arrives at its next step"

    def approve(self, approval_id: str) -> str:
        from droidreaver.assessment.models import OPERATOR_ACTOR

        a = self.state.decide_approval(approval_id, actor=OPERATOR_ACTOR, approve=True, reason="")
        return f"approved {approval_id} until {a['expires_at']}"

    def deny(self, approval_id: str) -> str:
        from droidreaver.assessment.models import OPERATOR_ACTOR

        self.state.decide_approval(approval_id, actor=OPERATOR_ACTOR, approve=False,
                                   reason="denied by the operator in the live view")
        return f"denied {approval_id}"

    def pause(self) -> str:
        from droidreaver.assessment.models import SessionStatus

        self.state.set_status(SessionStatus.PAUSED, reason="paused by operator (live view)")
        return "paused: the agent stops at its next step"

    def stop(self) -> str:
        from droidreaver.assessment.models import SessionStatus

        self.state.set_status(SessionStatus.STOPPING, reason="stopped by operator (live view)")
        return "stopping: the run ends after the current step"

    def close(self) -> None:
        try:
            self.state.close()
        except Exception:  # noqa: BLE001
            pass


# -- rich renderables for each widget --------------------------------------------------


def _conversation_renderable(agent: dict[str, Any]):
    from rich.table import Table
    from rich.text import Text

    body = Table(show_header=False, show_edge=False, box=None, pad_edge=False, expand=True)
    body.add_column("tag", no_wrap=True, width=6)
    body.add_column("text", overflow="fold", ratio=1)
    # ASCII tags only: terminal fonts vary and glyphs render as boxes on some.
    tags = {"tool": ("run", "cyan"), "tell": ("say", "white"), "mark": ("note", "green"),
            "ask": ("ask", "magenta"), "think": ("...", "yellow")}
    timeline = agent.get("timeline", []) if agent else []
    for entry in timeline:
        tag, colour = tags.get(entry["kind"], ("", ""))
        body.add_row(Text(tag, style=colour), Text(entry["text"]))
    if not timeline:
        body.add_row("", Text("no activity yet - the agent's messages, tools, findings and asks appear here",
                              style="dim"))
    return body


def _header_renderable(snap: dict[str, Any]):
    """ASCII-only status header (no emoji/box glyphs that some terminal fonts cannot draw)."""
    from rich.console import Group
    from rich.text import Text

    from droidreaver.assessment.live import _budget_text, _clock

    s, run = snap["session"], (snap.get("run") or {})
    line1 = Text()
    line1.append(" DroidReaver ", style="bold white on dark_cyan")
    line1.append("  " + s["package"], style="bold")
    line1.append(f"   {s['depth'].capitalize()}")
    if run.get("model"):
        line1.append(f"   {run.get('provider')}/{run['model']}", style="dim")
    line1.append(f"   time {_clock(snap['elapsed_s'])}")
    line1.append(f"   {_budget_text(snap['budget'])}")
    line1.append(f"   status: {s['status']}", style="green" if snap["active"] else "yellow")
    f, c = snap["findings"], snap["coverage"]
    line2 = Text(style="dim")
    line2.append(f" findings {f['total']}   observations {snap['observations']}"
                 f"   coverage {c['recorded']}/{c['expected']}")
    if run.get("max_steps"):
        line2.append(f"   steps {run.get('root_calls', 0)}/{run['max_steps']}")
    return Group(line1, line2)


def _findings_renderable(snap: dict[str, Any]):
    from rich.console import Group
    from rich.text import Text

    f = snap["findings"]
    parts: list[Any] = []
    if f["total"]:
        for state, n in (f.get("by_state") or {}).items():
            parts.append(Text(f"{n}  {state}"))
        if f.get("unreviewed"):
            parts.append(Text(f"{f['unreviewed']} unreviewed", style="yellow"))
    else:
        parts.append(Text("no findings yet", style="dim"))
    pend = snap.get("pending_approvals") or []
    if pend:
        parts.append(Text(""))
        parts.append(Text(f"{len(pend)} approval(s) waiting - [ctrl+a] approve  [ctrl+d] deny", style="bold yellow"))
        for a in pend[:4]:
            parts.append(Text(f"  {a['id']}  {a['tool']}  {a.get('device') or '-'}", style="yellow"))
    return Group(*parts)


# ASCII status marker + colour for an agent (no glyphs; works in every terminal font).
_TUI_STATUS = {
    "running": ("*", "green"), "queued": (".", "dim"),
    "completed": ("+", "green"), "done": ("+", "green"),
    "failed": ("x", "red"), "cancelled": ("x", "red"),
    "budget-exhausted": ("x", "red"), "incomplete": ("x", "red"),
}


def _tui_status(ag: dict[str, Any]) -> tuple[str, str, str]:
    """(marker, colour, word) for an agent; 'awaiting approval' wins over the raw status."""
    if ag.get("awaiting"):
        return "!", "yellow", "waiting"
    st = ag.get("status", "") or ""
    marker, colour = _TUI_STATUS.get(st, ("-", ""))
    return marker, colour, st


def _agent_line(ag: dict[str, Any]):
    from rich.text import Text

    marker, colour, word = _tui_status(ag)
    t = Text()
    t.append(f"{marker} ", style=colour or "white")
    t.append(ag.get("label", "?"), style="bold")
    role = ag.get("role") or ""
    if role:
        t.append(f"  {role}", style="dim")
    steps = f"{ag.get('steps', 0)}" + (f"/{ag['max_steps']}" if ag.get("max_steps") else "")
    t.append(f"   {steps}", style="dim")
    if word:
        t.append(f"  [{word}]", style=colour or "dim")
    return t


# -- widgets ---------------------------------------------------------------------------

if HAVE_TEXTUAL:

    class AgentRow(Static):
        """One clickable agent in the sidebar."""

        class Clicked(Message):
            def __init__(self, index: int) -> None:
                self.index = index
                super().__init__()

        def __init__(self, index: int, renderable: Any = "", *, selected: bool = False) -> None:
            super().__init__(renderable, id=f"agent-{index}", classes="selected" if selected else "")
            self._index = index

        def on_click(self) -> None:
            self.post_message(self.Clicked(self._index))

    class EngageApp(App):
        """The full-screen engage view."""

        CSS = """
        Screen { layout: vertical; }
        #header { height: 4; background: $panel; border: round $primary; padding: 0 1; }
        #body { height: 1fr; }
        #sidebar { width: 36; border: round $primary; }
        #sidebar-title { height: 1; background: $primary; color: $text; text-style: bold; padding: 0 1; }
        #roster { height: 1fr; }
        AgentRow { height: 1; padding: 0 1; }
        AgentRow.selected { background: $accent; color: $text; text-style: bold; }
        #right { width: 1fr; }
        #conv-title { height: 1; background: $primary-darken-1; color: $text; text-style: bold; padding: 0 1; }
        #conversation { height: 1fr; border: round $primary; padding: 0 1; }
        #findings { height: auto; max-height: 9; border: round $secondary; padding: 0 1; }
        #findings-title { height: 1; color: $secondary; text-style: bold; }
        #prompt { dock: bottom; }
        #prompt-label { height: 1; color: $accent; text-style: bold; padding: 0 1; }
        Input { border: round $accent; }
        """

        BINDINGS = [
            # up/down are hidden from the footer (their keys render as arrow glyphs some
            # fonts can't draw); the sidebar title says "click or Up/Down" instead.
            Binding("up", "select_prev", "Prev agent", priority=True, show=False),
            Binding("down", "select_next", "Next agent", priority=True, show=False),
            Binding("ctrl+p", "pause", "Pause", priority=True),
            Binding("ctrl+s", "stop", "Stop", priority=True),
            Binding("ctrl+a", "approve", "Approve", priority=True),
            Binding("ctrl+d", "deny", "Deny", priority=True),
            Binding("ctrl+q", "quit_view", "Quit", priority=True),
        ]

        def __init__(self, source: Any, *, worker: Optional[Callable[[], Any]] = None,
                     cancel: Any = None, close_when_worker_done: bool = True,
                     stop_event: Any = None, poll_interval: float = 0.4) -> None:
            super().__init__()
            self.source = source
            self._worker = worker
            self._cancel = cancel
            self._close_when_done = close_when_worker_done
            self._stop_event = stop_event
            self._poll = poll_interval
            self.selected = 0
            self.result: Any = None
            self._worker_exc: Optional[BaseException] = None
            self._agents: list[dict[str, Any]] = []
            self._worker_running = False
            self._thread: Optional[threading.Thread] = None

        def compose(self) -> ComposeResult:
            yield Static(id="header")
            with Horizontal(id="body"):
                with Vertical(id="sidebar"):
                    yield Static("Agents  (click or Up/Down)", id="sidebar-title")
                    yield VerticalScroll(id="roster")
                with Vertical(id="right"):
                    yield Static("Conversation", id="conv-title")
                    yield VerticalScroll(Static(id="conv-body"), id="conversation")
                    yield Static("Findings", id="findings-title")
                    yield Static(id="findings")
            with Vertical(id="prompt"):
                yield Static("Message the selected agent (type and press Enter):", id="prompt-label")
                yield Input(placeholder="Type a message to the selected agent, then press Enter", id="message")
            yield Footer()

        def on_mount(self) -> None:
            self.title = "DroidReaver - engage"
            if self._worker is not None:
                self._worker_running = True
                self._thread = threading.Thread(target=self._run_worker, name="engage-run", daemon=True)
                self._thread.start()
            self.set_interval(self._poll, self._tick)
            self._tick()
            try:
                self.query_one("#message", Input).focus()
            except Exception:  # noqa: BLE001
                pass

        def on_unmount(self) -> None:
            # Tell a cooperative background job (the demo script) to stop.
            if self._stop_event is not None:
                try:
                    self._stop_event.set()
                except Exception:  # noqa: BLE001
                    pass

        # -- the background run (real agent, or demo script) ----------------------

        def _run_worker(self) -> None:
            try:
                self.result = self._worker()  # type: ignore[misc]
            except BaseException as e:  # noqa: BLE001 - surface it after the app exits
                self._worker_exc = e
            finally:
                self._worker_running = False
                if self._close_when_done:
                    try:
                        self.call_from_thread(self._finish)
                    except Exception:  # noqa: BLE001 - app already shutting down
                        pass

        def _finish(self) -> None:
            self.exit(self.result)

        # -- periodic refresh -----------------------------------------------------

        def _tick(self) -> None:
            try:
                snap = self.source.snapshot()
            except Exception:  # noqa: BLE001 - a busy mid-write read; try next tick
                return
            self._agents = snap.get("agents") or []
            if self.selected >= len(self._agents):
                self.selected = max(len(self._agents) - 1, 0)
            self._render_header(snap)
            self._render_roster()
            self._render_conversation()
            self._render_findings(snap)
            self._render_prompt_label()

        def _render_header(self, snap: dict[str, Any]) -> None:
            self.query_one("#header", Static).update(_header_renderable(snap))

        def _render_roster(self) -> None:
            # Reconcile rows in place. Never remove-then-remount the same ids in one
            # pass: Textual's removal is deferred, so a remount would collide with the
            # not-yet-removed row (DuplicateIds). The roster only grows in practice
            # (ROOT, then workers), so mount the new rows and update the rest.
            roster = self.query_one("#roster", VerticalScroll)
            existing = list(roster.query(AgentRow))
            for i in range(len(existing), len(self._agents)):
                ag = self._agents[i]
                roster.mount(AgentRow(i, _agent_line(ag), selected=i == self.selected))
            for row in existing[len(self._agents):]:  # agents shrank (rare): drop extras
                row.remove()
            for i, ag in enumerate(self._agents):
                try:
                    row = self.query_one(f"#agent-{i}", AgentRow)
                except Exception:  # noqa: BLE001 - a row mounted this tick isn't queryable yet
                    continue
                row.update(_agent_line(ag))
                row.set_class(i == self.selected, "selected")

        def _render_conversation(self) -> None:
            agent = self._agents[self.selected] if self._agents else {}
            label = agent.get("label", "")
            role = agent.get("role", "")
            status = agent.get("status", "")
            title = f"Conversation - {label}" + (f"  ({role})" if role else "") + (f"   [{status}]" if status else "")
            self.query_one("#conv-title", Static).update(title)
            self.query_one("#conv-body", Static).update(_conversation_renderable(agent))
            try:
                self.query_one("#conversation", VerticalScroll).scroll_end(animate=False)
            except Exception:  # noqa: BLE001
                pass

        def _render_findings(self, snap: dict[str, Any]) -> None:
            self.query_one("#findings", Static).update(_findings_renderable(snap))

        def _render_prompt_label(self) -> None:
            label = self._agents[self.selected]["label"] if self._agents else "the selected agent"
            self.query_one("#prompt-label", Static).update(f"> Message to {label} (type and press Enter):")

        # -- interactions ---------------------------------------------------------

        def on_agent_row_clicked(self, message: "AgentRow.Clicked") -> None:
            if 0 <= message.index < len(self._agents):
                self.selected = message.index
                self._render_roster()
                self._render_conversation()
                self._render_prompt_label()

        def action_select_prev(self) -> None:
            if self._agents:
                self.selected = max(self.selected - 1, 0)
                self._render_roster()
                self._render_conversation()
                self._render_prompt_label()

        def action_select_next(self) -> None:
            if self._agents:
                self.selected = min(self.selected + 1, len(self._agents) - 1)
                self._render_roster()
                self._render_conversation()
                self._render_prompt_label()

        def on_input_submitted(self, event: "Input.Submitted") -> None:
            if event.input.id != "message":
                return
            text = event.value.strip()
            event.input.value = ""
            if not text or not self._agents:
                return
            target = self._agents[self.selected]["id"]
            try:
                msg = self.source.send_instruction(target, text)
            except Exception as e:  # noqa: BLE001
                msg = f"could not send: {e}"
            self.notify(msg, timeout=4)

        def _top_approval(self) -> Optional[str]:
            try:
                pend = self.source.snapshot().get("pending_approvals") or []
            except Exception:  # noqa: BLE001
                return None
            return pend[0]["id"] if pend else None

        def action_approve(self) -> None:
            aid = self._top_approval()
            if aid is None:
                self.notify("no approval waiting", timeout=3)
                return
            try:
                self.notify(self.source.approve(aid), timeout=4)
            except Exception as e:  # noqa: BLE001
                self.notify(f"could not approve: {e}", severity="error", timeout=4)

        def action_deny(self) -> None:
            aid = self._top_approval()
            if aid is None:
                self.notify("no approval waiting", timeout=3)
                return
            try:
                self.notify(self.source.deny(aid), timeout=4)
            except Exception as e:  # noqa: BLE001
                self.notify(f"could not deny: {e}", severity="error", timeout=4)

        def action_pause(self) -> None:
            try:
                self.notify(self.source.pause(), timeout=4)
            except Exception as e:  # noqa: BLE001
                self.notify(f"could not pause: {e}", severity="error", timeout=4)

        def action_stop(self) -> None:
            try:
                self.notify(self.source.stop(), timeout=4)
            except Exception as e:  # noqa: BLE001
                self.notify(f"could not stop: {e}", severity="error", timeout=4)

        def action_quit_view(self) -> None:
            # A live run: ask the agent to stop and let the worker finish, then exit.
            if self._worker_running and self._cancel is not None:
                try:
                    self._cancel.cancel("operator quit (live view)")
                except Exception:  # noqa: BLE001
                    pass
                self.notify("stopping the run...", timeout=4)
            else:
                self.exit(self.result)


# -- entry points ----------------------------------------------------------------------


def run_session(session_dir: Any, *, worker: Callable[[], Any], cancel: Any = None) -> Any:
    """Run the engage view for a live session; ``worker`` runs the agent on a thread.

    Returns whatever ``worker`` returned (the run result); re-raises a worker error.
    """
    source = RealSource(session_dir)
    try:
        app = EngageApp(source, worker=worker, cancel=cancel, close_when_worker_done=True)
        app.run()
        if app._worker_exc is not None:
            raise app._worker_exc
        return app.result
    finally:
        source.close()


def run_demo(world: Any, *, script: Callable[[], Any], stop_event: Any = None) -> None:
    """Run the engage view over the scripted demo world; ``script`` advances it on a thread."""
    app = EngageApp(world, worker=script, cancel=None, close_when_worker_done=False, stop_event=stop_event)
    app.run()
