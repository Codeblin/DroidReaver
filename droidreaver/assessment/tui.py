"""The engage live view, built on Textual (M7, 2026-12-17).

A full-screen Textual app replaces the earlier `rich.Live` dashboard. Textual's
compositor does partial, double-buffered updates, so the view does not flicker;
it gives a real, always-visible input box with a Send button (type to the
selected agent at any time) and real mouse support (click an agent to select it).

Layout (modelled on the dashboard sst asked for): a header bar (product, status,
model), a left column of panels — Agents (selectable list with status pills),
Metrics (budget / steps / coverage bars) and Target — and a right column with
the selected agent's conversation (as chat bubbles) and the input bar. A footer
lists the keybindings. Every panel has an explicit height and background, so
nothing collapses or shows through a transparent terminal.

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
    from textual.widgets import Button, Input, Static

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


# -- rich renderables for each panel ---------------------------------------------------
# Glyphs are limited to a tiny, widely-supported set (the status dot and block bars)
# so they render on the terminal fonts the earlier version showed as boxes.

_DOT = "\u25cf"  # ●  (U+25CF, present in almost every monospace font)
_BAR_FULL = "\u2588"  # █
_BAR_EMPTY = "\u2591"  # ░

# status -> (pill word, colour)
_PILL = {
    "running": ("Running", "green"),
    "queued": ("Idle", "grey58"),
    "completed": ("Done", "green"),
    "done": ("Done", "green"),
    "failed": ("Failed", "red"),
    "cancelled": ("Stopped", "red"),
    "budget-exhausted": ("Budget", "red"),
    "incomplete": ("Stopped", "yellow"),
}


def _status_pill(ag: dict[str, Any]) -> tuple[str, str]:
    if ag.get("awaiting"):
        return "Waiting", "yellow"
    return _PILL.get(ag.get("status", "") or "", ("Idle", "grey58"))


def _header_renderable(snap: dict[str, Any]):
    from rich.table import Table
    from rich.text import Text

    s, run = snap["session"], (snap.get("run") or {})
    left = Text()
    left.append("  Android Pentest Agent ", style="bold green")
    left.append(f" v0.1.0   {s['package']} ", style="grey58")
    right = Text()
    active = snap["active"]
    right.append(f"{_DOT} ", style="green" if active else "yellow")
    right.append(s["status"].capitalize(), style="green" if active else "yellow")
    model = run.get("model")
    if model:
        right.append(f"    Model: {model} ", style="grey70")
    grid = Table.grid(expand=True)
    grid.add_column(ratio=1)
    grid.add_column(justify="right")
    grid.add_row(left, right)
    return grid


def _agent_row_renderable(ag: dict[str, Any], *, selected: bool = False):
    from rich.console import Group
    from rich.table import Table
    from rich.text import Text

    word, colour = _status_pill(ag)
    top = Table.grid(expand=True)
    top.add_column(ratio=1)
    top.add_column(justify="right")
    name = Text(ag.get("label", "?"), style="bold")
    pill = Text()
    pill.append(f"{_DOT} ", style=colour)
    pill.append(word, style=colour)
    top.add_row(name, pill)
    role = Text(ag.get("role") or "", style="grey74" if selected else "grey54", overflow="ellipsis")
    steps = ag.get("steps", 0)
    mx = ag.get("max_steps")
    if mx:
        role.append(f"   {steps}/{mx}", style="grey42")
    return Group(top, role)


def _bar(frac: float, *, width: int = 18, colour: str = "green"):
    from rich.text import Text

    frac = max(0.0, min(1.0, frac))
    filled = int(round(frac * width))
    t = Text()
    t.append(_BAR_FULL * filled, style=colour)
    t.append(_BAR_EMPTY * (width - filled), style="grey35")
    return t


def _num(x: Any) -> Optional[float]:
    try:
        return None if x is None else float(x)
    except (TypeError, ValueError):
        return None


def _metrics_renderable(snap: dict[str, Any]):
    from rich.table import Table
    from rich.text import Text

    b, c, run = snap["budget"], snap["coverage"], (snap.get("run") or {})
    t = Table.grid(expand=True)
    t.add_column(width=9, no_wrap=True)
    t.add_column(ratio=1)
    t.add_column(justify="right", width=9, no_wrap=True)

    spent, limit = _num(b.get("spent_usd")) or 0.0, _num(b.get("limit_usd"))
    if limit:
        t.add_row(Text("Budget", style="grey74"), _bar(spent / limit if limit else 0, colour="cyan"),
                  Text(f"${spent:.2f}", style="grey74"))
    steps, mx = run.get("root_calls", 0), run.get("max_steps") or 0
    if mx:
        t.add_row(Text("Steps", style="grey74"), _bar(steps / mx if mx else 0, colour="magenta"),
                  Text(f"{steps}/{mx}", style="grey74"))
    rec, exp = c.get("recorded", 0), c.get("expected") or 0
    if exp:
        t.add_row(Text("Coverage", style="grey74"), _bar(rec / exp if exp else 0, colour="green"),
                  Text(f"{rec}/{exp}", style="grey74"))
    f = snap["findings"]
    t.add_row(Text("Findings", style="grey74"), Text(f"{f['total']} total", style="grey74"),
              Text(f"{f.get('unreviewed', 0)} new", style="yellow" if f.get("unreviewed") else "grey42"))
    return t


def _target_renderable(snap: dict[str, Any]):
    from rich.console import Group
    from rich.text import Text

    s = snap["session"]
    active = snap["active"]
    name = Text(s["package"], style="bold")
    sub = Text(f"{s['depth'].capitalize()} assessment", style="grey58")
    status = Text()
    status.append(f"{_DOT} ", style="green" if active else "yellow")
    status.append("Running" if active else s["status"].capitalize(), style="green" if active else "yellow")
    pend = snap.get("pending_approvals") or []
    if pend:
        status.append(f"    {len(pend)} approval(s) waiting", style="bold yellow")
    return Group(name, sub, status)


def _conversation_renderable(agent: dict[str, Any]):
    from rich.console import Group
    from rich.panel import Panel
    from rich.text import Text

    timeline = agent.get("timeline", []) if agent else []
    if not timeline:
        return Text("No activity yet - the agent's messages, tools, findings and asks appear here.",
                    style="grey50")
    label = agent.get("label", "agent")
    tagmap = {"tool": ("run", "cyan"), "tell": ("say", "white"), "mark": ("found", "green"),
              "ask": ("asks", "magenta"), "think": ("thinks", "yellow")}
    bubbles: list[Any] = []
    for e in timeline:
        text, kind = e["text"], e["kind"]
        if kind == "tell" and text.startswith("operator:"):
            body = Text(text[len("operator:"):].strip())
            bubbles.append(Panel(body, title="You", title_align="left", border_style="blue",
                                 padding=(0, 1)))
            continue
        tag, colour = tagmap.get(kind, ("", "grey70"))
        body = Text()
        if tag:
            body.append(f"[{tag}] ", style=colour)
        body.append(text)
        bubbles.append(Panel(body, title=f"{label}", title_align="left", border_style="grey37",
                             padding=(0, 1)))
    return Group(*bubbles)


def _footer_renderable():
    from rich.text import Text

    t = Text()
    for key, label in (("ctrl+a", "Approve"), ("ctrl+d", "Deny"), ("ctrl+p", "Pause"),
                       ("ctrl+s", "Stop"), ("ctrl+q", "Quit")):
        t.append(f" {key} ", style="black on grey70")
        t.append(f" {label}   ", style="grey74")
    t.append("  click an agent or Up/Down to select", style="grey42")
    return t


# -- widgets ---------------------------------------------------------------------------

if HAVE_TEXTUAL:

    class AgentRow(Static):
        """One clickable agent in the sidebar (name + role + status pill, two lines)."""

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
        """The full-screen engage view (modelled on the requested dashboard)."""

        CSS = """
        Screen { background: $background; }

        #appheader { height: 3; background: $boost; color: $text; padding: 1 1; }

        #body { height: 1fr; }
        #left { width: 42; height: 100%; }
        #right { width: 1fr; height: 100%; }

        .panel { border: round $primary 50%; background: $panel; }

        #roster { height: 1fr; padding: 0 1; }
        AgentRow { height: 3; padding: 0 1; color: $text; }
        AgentRow.selected { background: $accent; color: $text; text-style: bold; }

        #metrics { height: 8; padding: 1 1; }
        #target { height: 7; padding: 1 1; }

        #conversation { height: 1fr; padding: 0 1; }

        #inputbar { height: 5; padding: 1 1; }
        #message { width: 1fr; height: 3; }
        #send { width: 12; height: 3; margin-left: 1; }

        #footer { height: 1; background: $boost; color: $text; padding: 0 1; }
        """

        BINDINGS = [
            # up/down have arrow-key glyphs some fonts can't draw, so they are hidden
            # from the footer; the panels say "click or Up/Down" instead.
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
            yield Static(id="appheader")
            with Horizontal(id="body"):
                with Vertical(id="left"):
                    yield VerticalScroll(id="roster", classes="panel")
                    yield Static(id="metrics", classes="panel")
                    yield Static(id="target", classes="panel")
                with Vertical(id="right"):
                    yield VerticalScroll(Static(id="conv-body"), id="conversation", classes="panel")
                    with Horizontal(id="inputbar", classes="panel"):
                        yield Input(placeholder="Ask the agent to continue...", id="message")
                        yield Button("Send", id="send", variant="primary")
            yield Static(id="footer")

        def on_mount(self) -> None:
            self.title = "DroidReaver - engage"
            self.query_one("#roster").border_title = "Agents"
            self.query_one("#metrics").border_title = "Metrics"
            self.query_one("#target").border_title = "Target"
            self.query_one("#conversation").border_title = "Conversation"
            self.query_one("#inputbar").border_title = "Message the selected agent"
            self.query_one("#footer", Static).update(_footer_renderable())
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
            if self._stop_event is not None:
                try:
                    self._stop_event.set()
                except Exception:  # noqa: BLE001
                    pass

        # -- background run (real agent, or demo script) --------------------------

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
            try:
                self.query_one("#appheader", Static).update(_header_renderable(snap))
                self._render_roster()
                self.query_one("#metrics", Static).update(_metrics_renderable(snap))
                self.query_one("#target", Static).update(_target_renderable(snap))
                self._render_conversation()
                self._update_input_title()
            except Exception:  # noqa: BLE001 - mid-mount; the next tick fills it
                pass

        def _render_roster(self) -> None:
            # Reconcile rows in place (never remove-then-remount the same ids: Textual's
            # removal is deferred, which would collide -> DuplicateIds). The roster only
            # grows in practice (ROOT, then workers).
            roster = self.query_one("#roster", VerticalScroll)
            existing = list(roster.query(AgentRow))
            for i in range(len(existing), len(self._agents)):
                ag = self._agents[i]
                roster.mount(AgentRow(i, _agent_row_renderable(ag, selected=i == self.selected),
                                      selected=i == self.selected))
            for row in existing[len(self._agents):]:  # agents shrank (rare)
                row.remove()
            for i, ag in enumerate(self._agents):
                try:
                    row = self.query_one(f"#agent-{i}", AgentRow)
                except Exception:  # noqa: BLE001 - mounted this tick, not queryable yet
                    continue
                row.update(_agent_row_renderable(ag, selected=i == self.selected))
                row.set_class(i == self.selected, "selected")

        def _render_conversation(self) -> None:
            agent = self._agents[self.selected] if self._agents else {}
            self.query_one("#conv-body", Static).update(_conversation_renderable(agent))
            try:
                self.query_one("#conversation", VerticalScroll).scroll_end(animate=False)
            except Exception:  # noqa: BLE001
                pass

        def _update_input_title(self) -> None:
            label = self._agents[self.selected]["label"] if self._agents else "the selected agent"
            try:
                self.query_one("#inputbar").border_title = f"Message to {label}  (type and press Enter)"
            except Exception:  # noqa: BLE001
                pass

        # -- interactions ---------------------------------------------------------

        def on_agent_row_clicked(self, message: "AgentRow.Clicked") -> None:
            if 0 <= message.index < len(self._agents):
                self.selected = message.index
                self._render_roster()
                self._render_conversation()
                self._update_input_title()

        def action_select_prev(self) -> None:
            if self._agents:
                self.selected = max(self.selected - 1, 0)
                self._render_roster()
                self._render_conversation()
                self._update_input_title()

        def action_select_next(self) -> None:
            if self._agents:
                self.selected = min(self.selected + 1, len(self._agents) - 1)
                self._render_roster()
                self._render_conversation()
                self._update_input_title()

        def _send(self) -> None:
            inp = self.query_one("#message", Input)
            text = inp.value.strip()
            inp.value = ""
            if not text or not self._agents:
                return
            target = self._agents[self.selected]["id"]
            try:
                msg = self.source.send_instruction(target, text)
            except Exception as e:  # noqa: BLE001
                msg = f"could not send: {e}"
            self.notify(msg, timeout=4)

        def on_input_submitted(self, event: "Input.Submitted") -> None:
            if event.input.id == "message":
                self._send()

        def on_button_pressed(self, event: "Button.Pressed") -> None:
            if event.button.id == "send":
                self._send()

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
