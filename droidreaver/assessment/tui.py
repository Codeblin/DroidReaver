"""The engage live view - a native Textual application (M7, 2026-12-17).

A full-screen Textual app (not a printed terminal script) presents the running
assessment as a modern, dark cybersecurity tool. It is built entirely from
Textual's widget system, containers and Textual CSS (``engage.tcss``): no
box-drawing characters are printed by hand and no positions are computed.

Layout (three parts):

* **Header** (``AppHeader``): product + version, target package, connected
  device, active model and overall orchestration status.
* **Left sidebar**: a focusable list of ``AgentRow`` cards (id, responsibility,
  status, progress and current task; the root orchestrator is set apart), then
  engagement metrics (budget / tokens / progress / findings) and the target
  device.
* **Workspace**: a single unified conversation timeline (``#conversation``) of
  custom message widgets - user instructions, root reasoning, delegation events,
  agent messages, collapsible tool executions, findings, approvals and errors -
  with auto scroll-to-bottom, above a multiline command composer (``ChatInput``:
  Enter sends, Shift+Enter inserts a newline, Up/Down recall history).

Presentation is kept separate from execution: the app is a pure consumer of a
*source* (``RealSource`` over a session store, or the scripted ``DemoWorld``)
that it polls for snapshots and sends operator actions to. ``textual`` is an
optional extra (``pip install droidreaver[ui]``); ``available()`` reports it.
"""

from __future__ import annotations

import threading
import time
from typing import Any, Callable, Optional

try:  # textual is an optional extra (droidreaver[ui])
    from textual import events
    from textual.app import App, ComposeResult
    from textual.binding import Binding
    from textual.containers import Horizontal, Vertical, VerticalScroll
    from textual.message import Message
    from textual.reactive import reactive
    from textual.widgets import Button, Footer, ProgressBar, Rule, Static, TextArea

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
        worker = self.state.worker(target_id)
        if worker is not None and worker["ended_at"]:
            return f"sent to {target_id}: it has ended, so a new worker takes over and answers here"
        return f"sent to {target_id}: it reads this now, or answers now and acts when its running tool ends"

    def approve(self, approval_id: str) -> str:
        from droidreaver.assessment.models import OPERATOR_ACTOR

        a = self.state.decide_approval(approval_id, actor=OPERATOR_ACTOR, approve=True, reason="")
        return f"approved {approval_id}: it runs at the agent's next step, or on resume"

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


# Agent statuses after which an agent takes no more steps (it will not read a new message).
_ENDED_STATUSES = frozenset({"completed", "done", "failed", "cancelled", "budget-exhausted", "incomplete"})

# The conversation pane keeps at most this many mounted line widgets. Textual lays out and
# redraws every mounted widget, so an unbounded pane makes each refresh slower until input
# handling starves on a long run. Older lines are dropped (scrolled off); the full history
# stays in the session store and in the saved report.
CONV_MAX_LINES = 200


# -- palette ---------------------------------------------------------------------------
# These hex values mirror engage.tcss. The .tcss styles the widgets; these are only for
# the Rich renderables that fill a widget's content (status words, meters, headings).
# No non-ASCII glyphs: status "dots" and meter bars are spaces with a background colour.

BG = "#0b0e14"
PANEL = "#0e131b"
BORDER = "#273040"
TEXT = "#c9d1d9"
MUTED = "#8b949e"
DIM = "#6e7681"
GREEN = "#3fb950"
TEAL = "#2dd4bf"
PURPLE = "#8b7cff"
YELLOW = "#d29922"
RED = "#f85149"
BLUE = "#58a6ff"
TRACK = "#273040"

# status -> (word, colour)
_PILL = {
    "running": ("Running", GREEN),
    "queued": ("Idle", MUTED),
    "completed": ("Done", GREEN),
    "done": ("Done", GREEN),
    "failed": ("Failed", RED),
    "cancelled": ("Stopped", RED),
    "budget-exhausted": ("Budget", RED),
    "incomplete": ("Stopped", YELLOW),
}


_STOP_PILL = {
    "max-steps": "Step limit",
    "no-progress": "No progress",
    "budget": "Budget",
    "cancelled": "Stopped",
    "session-inactive": "Stopped",
    "provider-error": "Model error",
    "awaiting-approval": "Waiting",
}


def _status_pill(ag: dict[str, Any]) -> tuple[str, str]:
    if ag.get("awaiting"):
        return "Waiting", YELLOW
    # An agent that ended is only "Done" when it finished by itself; otherwise say what stopped it.
    if ag.get("status") in ("done", "incomplete") and ag.get("stop_reason") in _STOP_PILL:
        return _STOP_PILL[ag["stop_reason"]], YELLOW
    return _PILL.get(ag.get("status", "") or "", ("Idle", MUTED))


def _chip(colour: str):
    """A small solid colour block (a space on a coloured background) - a font-free 'dot'."""
    from rich.text import Text

    return Text("  ", style=f"on {colour}")


def _num(x: Any) -> Optional[float]:
    try:
        return None if x is None else float(x)
    except (TypeError, ValueError):
        return None


class _bar:
    """A meter drawn as coloured blocks (spaces), font-independent (no glyphs).

    It scales to the room it gets: a fixed width was cut off in the narrow sidebar, so
    a meter at 75 % looked full.
    """

    def __init__(self, frac: float, *, width: int = 16, colour: str = GREEN) -> None:
        self.frac, self.width, self.colour = max(0.0, min(1.0, frac)), width, colour

    def __rich_console__(self, _console: Any, options: Any):
        from rich.text import Text

        width = min(self.width, options.max_width)
        filled = int(round(self.frac * width))
        if self.frac < 1:
            filled = min(filled, width - 1)  # only a complete meter looks full
        t = Text(no_wrap=True)
        t.append(" " * filled, style=f"on {self.colour}")
        t.append(" " * (width - filled), style=f"on {TRACK}")
        yield t

    def __rich_measure__(self, _console: Any, options: Any):
        from rich.measure import Measurement

        return Measurement(min(4, options.max_width), min(self.width, options.max_width))


# -- header / metrics / target renderables (fill their Static widgets) -----------------


def _header_renderable(snap: dict[str, Any]):
    from rich.console import Group
    from rich.table import Table
    from rich.text import Text

    s, run = snap["session"], (snap.get("run") or {})
    active = snap["active"]

    logo = Text(" DR ", style=f"bold white on {PURPLE}")  # ASCII-safe badge (no tofu)
    title = Text()
    title.append(logo)
    title.append("  DroidReaver", style="bold white")
    title.append("  v0.1", style=DIM)
    title.append("   Android Pentest Agent", style=MUTED)

    colour = GREEN if active else YELLOW
    status = Text.assemble(_chip(colour), ("  " + s["status"].capitalize(), f"bold {colour}"))

    row1 = Table.grid(expand=True)
    row1.add_column(ratio=1)
    row1.add_column(justify="right")
    row1.add_row(title, status)

    devices = s.get("devices") or []
    device = devices[0] if devices else "no device"
    info = Text()
    info.append("Target: ", style=DIM)
    info.append(s["package"], style=TEXT)
    info.append("     Device: ", style=DIM)
    info.append(device, style=TEAL if devices else MUTED)
    provider, model = run.get("provider"), run.get("model")
    if model:
        info.append("     Model: ", style=DIM)
        info.append(f"{provider}/{model}" if provider else model, style=PURPLE)
    return Group(row1, info)


def _web_link_renderable(address: str):
    from rich.text import Text

    return Text.assemble(("Web dashboard: ", MUTED), (address, f"underline {BLUE}"), ("   click here or press Ctrl+O", MUTED))


def _agent_card_renderable(ag: dict[str, Any], *, selected: bool = False):
    """The content of one sidebar card: id, responsibility, status, progress, task."""
    from rich.console import Group
    from rich.table import Table
    from rich.text import Text

    word, colour = _status_pill(ag)
    is_root = ag.get("id") in ("root", "ROOT")

    top = Table.grid(expand=True)
    top.add_column(ratio=1)
    top.add_column(justify="right")
    name = Text()
    name.append(ag.get("label", "?"), style="bold white" if selected else "bold")
    if is_root:
        name.append("  orchestrator", style=TEAL)
    pill = Text.assemble(_chip(colour), (" " + word, colour))
    top.add_row(name, pill)

    role = Text(_crop(ag.get("role") or "", 34), style=TEXT if selected else MUTED,
                overflow="crop", no_wrap=True)

    steps, mx = ag.get("steps", 0), ag.get("max_steps")
    rows = [top, role]
    if mx:
        prog = Table.grid(expand=True)
        prog.add_column(ratio=1)
        prog.add_column(justify="right", width=13, no_wrap=True)
        prog.add_row(_bar(steps / mx if mx else 0, width=14,
                          colour=colour if word in ("Running", "Done") else TRACK),
                     Text(f"{steps}/{mx} steps", style=DIM))
        rows.append(prog)

    task = _last_task(ag)
    if task:
        line = Text("> ", style=DIM, no_wrap=True, overflow="crop")
        line.append(_crop(task, 32), style=MUTED)
        rows.append(line)
    return Group(*rows)


def _crop(s: str, n: int) -> str:
    """Truncate with an ASCII ellipsis (the unicode '...' char tofus on some fonts)."""
    s = s or ""
    return s if len(s) <= n else s[: max(0, n - 3)].rstrip() + "..."


def _last_task(ag: dict[str, Any]) -> str:
    timeline = ag.get("timeline") or []
    for e in reversed(timeline):
        if e.get("kind") in ("tool", "tell", "think", "mark"):
            txt = (e.get("text") or "").strip()
            if txt.startswith("operator:"):
                continue
            return " ".join(txt.split())[:60]
    return ""


def _metrics_renderable(snap: dict[str, Any]):
    from rich.table import Table
    from rich.text import Text

    b, c, run = snap["budget"], snap["coverage"], (snap.get("run") or {})
    t = Table.grid(expand=True)
    t.add_column(width=9, no_wrap=True)
    t.add_column(ratio=1)
    t.add_column(justify="right", width=13, no_wrap=True)

    spent, limit = _num(b.get("spent_usd")) or 0.0, _num(b.get("limit_usd"))
    if limit:
        t.add_row(Text("Budget", style=MUTED), _bar(spent / limit if limit else 0, colour=TEAL),
                  Text(f"${spent:.2f}/${limit:.2f}", style=TEXT))
    tok = b.get("spent_tokens")
    if tok:
        t.add_row(Text("Tokens", style=MUTED), Text(""), Text(f"{int(tok):,}", style=MUTED))
    steps, mx = run.get("root_calls", 0), run.get("max_steps") or 0
    if mx:
        t.add_row(Text("Steps", style=MUTED), _bar(steps / mx if mx else 0, colour=PURPLE),
                  Text(f"{steps}/{mx}", style=TEXT))
    rec, exp = c.get("recorded", 0), c.get("expected") or 0
    if exp:
        t.add_row(Text("Coverage", style=MUTED), _bar(rec / exp if exp else 0, colour=GREEN),
                  Text(f"{rec}/{exp}", style=TEXT))
    f = snap["findings"]
    t.add_row(Text("Findings", style=MUTED), Text(f"{f['total']} total", style=TEXT),
              Text(f"{f.get('unreviewed', 0)} new", style=YELLOW if f.get("unreviewed") else DIM))
    return t


def _target_renderable(snap: dict[str, Any]):
    from rich.console import Group
    from rich.text import Text

    s = snap["session"]
    active = snap["active"]
    name = Text(s["package"], style="bold")
    sub = Text(f"{s['depth'].capitalize()} assessment", style=MUTED)
    devices = s.get("devices") or []
    dev = Text.assemble((_chip(TEAL if devices else DIM)),
                        ("  " + (devices[0] if devices else "no device connected"),
                         TEAL if devices else MUTED))
    colour = GREEN if active else YELLOW
    status = Text.assemble(_chip(colour),
                           ("  " + ("Running" if active else s["status"].capitalize()), colour))
    pend = snap.get("pending_approvals") or []
    if pend:
        status.append(f"      {len(pend)} approval(s) waiting", style=f"bold {YELLOW}")
    from droidreaver.assessment.live import approved_text

    ready = approved_text(snap)
    if ready:
        status.append(f"      {ready}", style=YELLOW)
    return Group(name, sub, dev, status)


def _approval_banner_renderable(snap: dict[str, Any]):
    """A loud, full-width banner shown only while actions wait for the operator's decision.

    The old small 'N approval(s) waiting' line was easy to miss, which stalled runs. This states
    plainly whether the agent is paused on the operator, names the action, and gives the exact keys.
    """
    from rich.text import Text

    pend = snap.get("pending_approvals") or []
    top = pend[0]
    line = Text()
    line.append(" ⏸ ACTION NEEDS YOUR APPROVAL ", style="bold #06120f on #f5a623")
    if snap.get("active") is False:
        note = "the run has ended; approved actions run when you resume it"
    elif snap.get("waiting"):
        note = "the agent is paused until you decide"
    else:
        note = "the agent keeps working meanwhile"
    line.append(f"  {len(pend)} waiting — {note}.", style=f"bold {YELLOW}")
    line.append("\n")
    detail = top.get("preview") or top.get("tool") or "?"
    line.append(f"   Next: {detail}", style=TEXT)
    if len(pend) > 1:
        line.append(f"   (+{len(pend) - 1} more)", style=DIM)
    line.append("\n")
    line.append("   Press ", style=MUTED)
    line.append("Ctrl+A", style=f"bold {GREEN}")
    line.append(" to approve and continue, or ", style=MUTED)
    line.append("Ctrl+D", style=f"bold {YELLOW}")
    line.append(" to deny.", style=MUTED)
    return line


def _conv_header_renderable(ag: dict[str, Any]):
    """The bar above the conversation naming the agent whose stream is shown."""
    from rich.table import Table
    from rich.text import Text

    if not ag:
        return Text("")
    word, colour = _status_pill(ag)
    is_root = ag.get("id") in ("root", "ROOT")
    badge = Text(f" {ag.get('label', '?')} ", style=f"bold #06120f on {TEAL if is_root else PURPLE}")

    left = Text()
    left.append(badge)
    left.append("  ")
    left.append(_crop(ag.get("role") or "Agent", 48), style=TEXT)
    if is_root:
        left.append("   orchestrator", style=TEAL)

    right = Text.assemble(_chip(colour), (" " + word, f"bold {colour}"))
    steps, mx = ag.get("steps", 0), ag.get("max_steps")
    if mx:
        right.append(f"    {steps}/{mx} steps", style=DIM)

    grid = Table.grid(expand=True)
    grid.add_column(ratio=1)
    grid.add_column(justify="right")
    grid.add_row(left, right)
    return grid


_SEVERITY_COLOUR = {"critical": RED, "high": RED, "medium": YELLOW, "low": BLUE, "info": MUTED}


# How far the agents got in exploiting a finding -> (words, colour)
_EXPLOIT_WORDS = {
    "proven": ("proven live", GREEN), "attempted": ("tried, not proven", YELLOW),
    "inconclusive": ("tried, inconclusive", YELLOW), "blocked": ("blocked", RED), "none": ("not tried", MUTED),
}


def _finding_renderable(f: dict[str, Any]):
    """One finding row: a severity chip, the state, and the title."""
    from rich.console import Group
    from rich.table import Table
    from rich.text import Text

    sev = f.get("severity") or f.get("suggested_severity") or "info"
    suggested = not f.get("severity") and bool(f.get("suggested_severity"))
    colour = _SEVERITY_COLOUR.get(sev, MUTED)
    head = Table.grid()
    head.add_column()
    head.add_column()
    label = (sev.upper() + (" (suggested)" if suggested else ""))
    head.add_row(Text(f" {label} ", style=f"bold #06120f on {colour}"),
                 Text(f"  {f.get('state', '')}   {f.get('id', '')}", style=MUTED))
    word, tone = _EXPLOIT_WORDS.get(f.get("exploit") or "none", _EXPLOIT_WORDS["none"])
    live = Text(f"exploit: {word}", style=tone)
    if f.get("exploit_reason"):
        live.append(f" - {f['exploit_reason']}", style=MUTED)
    return Group(head, Text(f.get("title") or "(no title)", style=TEXT), live)


# -- unified conversation: merge every agent's timeline into one ordered stream ---------

# kind -> (css class, source-label style accent)
_MSG_ACCENT = {
    "user": BLUE, "root": TEAL, "thinks": TEAL, "delegation": PURPLE, "agent": MUTED,
    "finding": YELLOW, "approval": YELLOW, "error": RED, "tool": TEAL,
    "observation": BLUE, "coverage": GREEN,
}


# css kind -> short human tag shown in a message's header
_KIND_TAG = {
    "user": "instruction", "root": "reasoning", "thinks": "thinking", "delegation": "delegation",
    "agent": "message", "finding": "finding", "approval": "approval request",
    "error": "error", "tool": "tool call", "observation": "observation", "coverage": "coverage",
}

# The css kinds rendered as nested sub-steps (an icon line under the narration heading,
# with a vertical connector), vs. the heading kinds rendered as full-width cards.
_SUBSTEP_KINDS = frozenset({"tool", "error", "finding", "observation", "coverage", "approval"})

# sub-step css kind -> (icon, colour). ASCII-free but widely supported in modern terminals
# (the Claude Code app renders these); a status word always follows, so meaning survives
# even where a glyph does not.
_STEP_ICON = {
    "tool": ("\u2713", GREEN),         # check
    "error": ("\u2717", RED),          # ballot x
    "finding": ("\u26a0", YELLOW),     # warning
    "observation": ("\u2139", BLUE),   # info
    "coverage": ("\u2713", MUTED),     # check (muted)
    "approval": ("\u26a0", YELLOW),    # warning
}


def _conversation_entries(snap: dict[str, Any]) -> list[dict[str, Any]]:
    """Merge all agents' timelines into one list ordered by the global sequence."""
    entries: list[dict[str, Any]] = []
    for ag in snap.get("agents", []):
        label = ag.get("label", "agent")
        aid = ag.get("id")
        for e in ag.get("timeline", []):
            entries.append({"seq": e.get("seq", 0), "actor": aid, "label": label,
                            "kind": e.get("kind"), "text": e.get("text") or "",
                            "detail": e.get("detail") or "", "status": e.get("status") or ""})
    entries.sort(key=lambda x: (x["seq"], str(x["actor"])))
    return entries


def _agent_conversation_entries(snap: dict[str, Any], agent_id: Any) -> list[dict[str, Any]]:
    """Just the selected agent's own timeline, ordered by the global sequence."""
    return [e for e in _conversation_entries(snap) if e["actor"] == agent_id]


def _badge_text(css_kind: str, label: str) -> str:
    if css_kind == "user":
        return "YOU"
    if css_kind in ("root", "delegation"):
        return "Orchestrator"
    return label


def _strip_prefix(text: str, *prefixes: str) -> str:
    for p in prefixes:
        if text.startswith(p):
            return text[len(p):].strip()
    return text


def _classify(entry: dict[str, Any]) -> tuple[str, str, str]:
    """Return (css_kind, source_label, body) for a conversation entry.

    Heading kinds (user, thinks/root, delegation, agent) render as full-width cards;
    the sub-step kinds (tool, observation, finding, coverage, approval, error) render as
    nested icon lines under the preceding heading."""
    actor, label = entry["actor"], entry["label"]
    kind, text = entry.get("kind"), entry["text"]
    low = text.lower()
    is_root = actor in ("root", "ROOT")

    if kind == "tell" and text.startswith("operator:"):
        return "user", "You", _strip_prefix(text, "operator:")
    # the agent's plain-language narration for the turn: the heading of the group
    if kind == "thinks" or text.startswith("thinks:"):
        return "thinks", label, _strip_prefix(text, "thinks:")
    if kind == "tool":
        status = (entry.get("status") or "").lower()
        if (status and status != "ok") or "denied" in low or "error" in low:
            return "error", label, text
        return "tool", label, text
    if ("finding" in low) and kind in ("mark", "tell"):
        return "finding", label, text
    if kind == "ask":
        return "approval", label, text
    if kind == "tell":
        if text.startswith(("notes:", "observation:", "asks:")):
            return "observation", label, text
        if text.startswith("replies:"):
            return "agent", label, _strip_prefix(text, "replies:")
    if kind == "mark":
        return "coverage", label, text
    if is_root:
        if text.startswith("Delegated"):
            return "delegation", "Orchestrator - delegation", text
        return "root", "Orchestrator", text
    return "agent", label, text


# -- widgets ---------------------------------------------------------------------------

if HAVE_TEXTUAL:

    class AppHeader(Static):
        """Top bar: product/version, target, device, model and orchestration status."""

    class WebLink(Static):
        """The web dashboard's address; a click anywhere on the line opens it."""

        def on_click(self) -> None:
            self.app.action_open_web()

    class AgentRow(Static):
        """One selectable agent card in the sidebar."""

        class Clicked(Message):
            def __init__(self, index: int) -> None:
                self.index = index
                super().__init__()

        def __init__(self, index: int, renderable: Any = "", *, selected: bool = False,
                     root: bool = False) -> None:
            classes = []
            if selected:
                classes.append("selected")
            if root:
                classes.append("root")
            super().__init__(renderable, id=f"agent-{index}", classes=" ".join(classes))
            self._index = index

        def on_click(self) -> None:
            self.post_message(self.Clicked(self._index))

    class FindingRow(Static):
        """One finding in the findings panel."""

        class Clicked(Message):
            def __init__(self, index: int) -> None:
                self.index = index
                super().__init__()

        def __init__(self, index: int, renderable: Any = "") -> None:
            super().__init__(renderable, id=f"finding-{index}", classes="finding-row")
            self._index = index

        def on_click(self) -> None:
            self.post_message(self.Clicked(self._index))

    def _message_renderable(css_kind: str, badge: str, body: str, accent: str):
        from rich.console import Group
        from rich.table import Table
        from rich.text import Text

        # Header line: a filled avatar chip + a muted kind tag, like a chat app.
        chip = Text(f" {badge} ", style=f"bold #06120f on {accent}")
        tag = Text(f"  {_KIND_TAG.get(css_kind, css_kind)}", style=accent)
        head = Table.grid()
        head.add_column()
        head.add_column()
        head.add_row(chip, tag)
        return Group(head, Text(body, style=TEXT))

    class ChatMessage(Static):
        """A single timeline message rendered as a card (avatar chip + tag + body)."""

        def __init__(self, key: str, css_kind: str, source: str, body: str) -> None:
            accent = _MSG_ACCENT.get(css_kind, MUTED)
            badge = _badge_text(css_kind, source)
            self.body = body  # plain text, for tests and copy
            super().__init__(_message_renderable(css_kind, badge, body, accent),
                             id=f"msg-{key}", classes=css_kind)

    def _step_renderable(css_kind: str, body: str, detail: str):
        """One nested sub-step: an icon, the concrete action, and (for a tool) a dim line
        with what it returned - so the operator sees what actually happened, inline."""
        from rich.console import Group
        from rich.text import Text

        icon, colour = _STEP_ICON.get(css_kind, ("\u2022", MUTED))
        head = Text()
        head.append(f"{icon} ", style=f"bold {colour}")
        head.append(body, style=TEXT)
        if detail:
            return Group(head, Text(detail, style=DIM))
        return head

    class StepLine(Static):
        """A nested sub-step under a narration heading: a tool run, observation, finding,
        coverage mark or approval - shown as an icon line with a left connector."""

        def __init__(self, key: str, css_kind: str, body: str, detail: str = "") -> None:
            self.body = body  # plain text, for tests and copy
            super().__init__(_step_renderable(css_kind, body, detail),
                             id=f"msg-{key}", classes=f"substep {css_kind}")

    class ChatInput(TextArea):
        """Multiline composer: Enter sends, Shift+Enter (or Ctrl+J) adds a newline,
        Up/Down at the edges recall command history."""

        class Submitted(Message):
            def __init__(self, value: str) -> None:
                self.value = value
                super().__init__()

        def __init__(self, **kwargs: Any) -> None:
            super().__init__(**kwargs)
            self._history: list[str] = []
            self._hist_idx: Optional[int] = None

        async def _on_key(self, event: "events.Key") -> None:
            key = event.key
            if key == "enter":
                event.prevent_default()
                event.stop()
                self.post_message(self.Submitted(self.text))
                return
            if key in ("shift+enter", "ctrl+j"):
                event.prevent_default()
                event.stop()
                self.insert("\n")
                return
            if key == "up" and self._history and self.cursor_location[0] == 0:
                event.prevent_default()
                event.stop()
                self._recall(-1)
                return
            if (key == "down" and self._history
                    and self.cursor_location[0] == self.document.line_count - 1):
                event.prevent_default()
                event.stop()
                self._recall(1)
                return
            await super()._on_key(event)

        def push_history(self, command: str) -> None:
            if command and (not self._history or self._history[-1] != command):
                self._history.append(command)
            self._hist_idx = None

        def _recall(self, delta: int) -> None:
            if not self._history:
                return
            if self._hist_idx is None:
                self._hist_idx = len(self._history)
            self._hist_idx = max(0, min(len(self._history), self._hist_idx + delta))
            if self._hist_idx >= len(self._history):
                self.text = ""
                self._hist_idx = None
            else:
                self.text = self._history[self._hist_idx]
            self.move_cursor(self.document.end)

    _NO_MOTION_DRIVERS: "dict[type, type]" = {}

    def _no_motion_driver(base: type) -> type:
        """Return a driver subclass of ``base`` that enables the mouse without motion tracking.

        Textual normally requests SET_ANY_EVENT_MOUSE (``\\x1b[?1003h``), which reports every
        pointer *movement*. Some terminals - notably the legacy Windows console - echo those
        motion reports back as text instead of consuming them, so over a long run they flood the
        view with escape sequences and break input. We keep clicks and wheel scrolling (1000h)
        and the SGR coordinate extensions (1015h/1006h) but drop 1003h, which only drives hover
        highlighting. The subclass is cached per base class so repeated runs reuse it.
        """
        cached = _NO_MOTION_DRIVERS.get(base)
        if cached is not None:
            return cached

        class NoMotionDriver(base):  # type: ignore[valid-type, misc]
            def _enable_mouse_support(self) -> None:
                if not getattr(self, "_mouse", True):
                    return
                write = self.write
                write("\x1b[?1000h")  # SET_VT200_MOUSE - clicks and wheel
                write("\x1b[?1015h")  # urxvt extended coordinates
                write("\x1b[?1006h")  # SGR extended coordinates
                # Intentionally NOT 1003h (SET_ANY_EVENT_MOUSE): motion reports are the flood.
                self.flush()

        NoMotionDriver.__name__ = f"NoMotion{base.__name__}"
        NoMotionDriver.__qualname__ = NoMotionDriver.__name__
        _NO_MOTION_DRIVERS[base] = NoMotionDriver
        return NoMotionDriver

    class EngageApp(App):
        """The engage view: a native Textual application over an assessment source."""

        CSS_PATH = "engage.tcss"
        TITLE = "DroidReaver - engage"

        BINDINGS = [
            Binding("ctrl+up", "select_prev", "Prev agent", priority=True),
            Binding("ctrl+down", "select_next", "Next agent", priority=True),
            Binding("pageup", "scroll_conv_up", "Scroll up", priority=True),
            Binding("pagedown", "scroll_conv_down", "Scroll down", priority=True),
            Binding("ctrl+a", "approve", "Approve", priority=True),
            Binding("ctrl+d", "deny", "Deny", priority=True),
            Binding("ctrl+p", "pause", "Pause", priority=True),
            Binding("ctrl+s", "stop", "Stop", priority=True),
            Binding("ctrl+f", "toggle_findings", "Findings", priority=True),
            Binding("ctrl+o", "open_web", "Open in browser", priority=True),
            Binding("ctrl+q", "quit_view", "Quit", priority=True),
        ]

        def get_driver_class(self) -> type:
            # Keep mouse clicks and wheel scrolling, but suppress motion reports so terminals
            # that echo them back can't flood the view (see _no_motion_driver).
            return _no_motion_driver(super().get_driver_class())

        selected: "reactive[int]" = reactive(0)
        show_findings: "reactive[bool]" = reactive(False)

        def __init__(self, source: Any, *, worker: Optional[Callable[[], Any]] = None,
                     cancel: Any = None, close_when_worker_done: bool = True,
                     stop_event: Any = None, poll_interval: float = 0.4, web: Any = None) -> None:
            super().__init__()
            self._web = web  # the web.Dashboard serving this run, or None
            self.source = source
            self._worker = worker
            self._cancel = cancel
            self._close_when_done = close_when_worker_done
            self._stop_event = stop_event
            self._poll = poll_interval
            self.result: Any = None
            self._worker_exc: Optional[BaseException] = None
            self._agents: list[dict[str, Any]] = []
            self._worker_running = False
            self._thread: Optional[threading.Thread] = None
            self._conv_seen_seq: int = -1  # highest timeline seq mounted for the shown agent
            self._conv_agent: Any = None  # whose stream the conversation currently shows
            self._last_snap: dict[str, Any] = {}
            self._worker_done = False
            self._quit_requested = False  # operator pressed quit while the run was live
            self._last_activity_mono = time.monotonic()  # wall clock of the last new timeline entry
            self._tick_count = 0

        # -- composition ----------------------------------------------------------

        def compose(self) -> ComposeResult:
            yield AppHeader(id="appheader")
            if self._web is not None:
                yield WebLink(_web_link_renderable(self._web.address), id="weblink")
            yield Static(id="approval-banner")
            with Horizontal(id="body"):
                with Vertical(id="sidebar"):
                    yield Static("AGENTS", classes="section-label")
                    yield VerticalScroll(id="roster")
                    yield Rule(line_style="heavy")
                    yield Static("ENGAGEMENT", classes="section-label")
                    yield Static(id="metrics")
                    yield Static(id="target")
                with Vertical(id="workspace"):
                    with Horizontal(id="conv-header"):
                        yield Static(id="conv-agent")
                        yield ProgressBar(id="conv-progress", total=100, show_eta=False,
                                          show_percentage=False)
                        yield Button("Findings", id="findings-toggle")
                    yield VerticalScroll(id="conversation")
                    yield VerticalScroll(id="findings")
                    yield Static(id="activity")
                    with Vertical(id="composer"):
                        yield Static(id="composer-label")
                        with Horizontal(id="composer-row"):
                            yield ChatInput(id="message", soft_wrap=True, show_line_numbers=False)
                            yield Button("Send", id="send", variant="primary")
            yield Footer()

        def on_mount(self) -> None:
            try:
                self.query_one("#findings", VerticalScroll).display = False
            except Exception:  # noqa: BLE001
                pass
            try:
                self.query_one("#approval-banner", Static).display = False
            except Exception:  # noqa: BLE001
                pass
            if self._worker is not None:
                self._worker_running = True
                self._thread = threading.Thread(target=self._run_worker, name="engage-run", daemon=True)
                self._thread.start()
            self.set_interval(self._poll, self._tick)
            self._tick()
            try:
                self.query_one("#message", ChatInput).focus()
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
            except BaseException as e:  # noqa: BLE001 - surface after the app exits
                self._worker_exc = e
            finally:
                self._worker_running = False
                self._worker_done = True
                if self._close_when_done:
                    try:
                        self.call_from_thread(self._finish)
                    except Exception:  # noqa: BLE001 - app already shutting down
                        pass
                elif self._quit_requested:
                    # The operator asked to quit while the run was still going: honour it
                    # now that the run has actually stopped.
                    try:
                        self.call_from_thread(self._finish)
                    except Exception:  # noqa: BLE001 - app already shutting down
                        pass
                else:
                    # Keep the view open so the operator can inspect the whole run and the
                    # findings; refresh once so the completion banner shows immediately.
                    try:
                        self.call_from_thread(self._tick)
                    except Exception:  # noqa: BLE001 - app already shutting down
                        pass

        def _finish(self) -> None:
            self.exit(self.result)

        # -- periodic refresh -----------------------------------------------------

        def _render_approval_banner(self, snap: dict[str, Any]) -> None:
            banner = self.query_one("#approval-banner", Static)
            pend = snap.get("pending_approvals") or []
            if pend:
                banner.update(_approval_banner_renderable(snap))
                banner.display = True
            else:
                banner.display = False

        def _tick(self) -> None:
            self._tick_count += 1
            try:
                snap = self.source.snapshot()
            except Exception:  # noqa: BLE001 - a busy mid-write read; try next tick
                return
            self._last_snap = snap
            self._agents = snap.get("agents") or []
            if self.selected >= len(self._agents):
                self.selected = max(len(self._agents) - 1, 0)
            try:
                self.query_one("#appheader", AppHeader).update(_header_renderable(snap))
                self._render_approval_banner(snap)
                self.query_one("#metrics", Static).update(_metrics_renderable(snap))
                self.query_one("#target", Static).update(_target_renderable(snap))
                self._render_roster()
                self._render_conversation(snap)
                self._render_findings(snap)
                self._render_activity(snap)
                self._update_composer_label()
            except Exception:  # noqa: BLE001 - mid-mount; the next tick fills it
                pass

        def _render_activity(self, snap: dict[str, Any]) -> None:
            """A persistent status line under the conversation: an animated 'working...'
            while the run is live (so the long model pauses read as activity, not a
            frozen screen), or a 'run complete' banner once it ends so the view stays
            open for review instead of closing itself."""
            try:
                line = self.query_one("#activity", Static)
            except Exception:  # noqa: BLE001 - before first mount
                return
            from rich.text import Text

            active = bool(snap.get("active"))
            if snap.get("idle") and not self._worker_done:
                from droidreaver.assessment.live import stop_text

                reason = (snap.get("run") or {}).get("idle")
                extra = (" - raise it from another terminal with `droidreaver session budget --usd N`"
                         if reason == "budget" else "")
                line.update(Text(f"  {stop_text(reason)}{extra}. Write to any agent to start again, or press "
                                 "Ctrl+Q to close and write the report", style=f"bold {YELLOW}"))
                line.display = True
                return
            if active and not self._worker_done:
                dots = "." * (1 + self._tick_count % 3)
                idle = int(time.monotonic() - self._last_activity_mono)
                in_flight = snap.get("in_flight")
                t = Text()
                if in_flight and idle >= 1:
                    # A concrete tool is running right now; show the action and a timer so a long
                    # call (e.g. a Frida hook) reads as work, not a freeze.
                    tool = in_flight.get("tool") or "tool"
                    args = (in_flight.get("args") or "").strip()
                    t.append("  running ", style=f"bold {GREEN}")
                    t.append(tool, style=f"bold {GREEN}")
                    if args:
                        t.append(f": {args}", style=GREEN)
                    t.append(f"   {idle}s", style=YELLOW)
                elif snap.get("waiting"):
                    t.append("  waiting for your approval", style=f"bold {YELLOW}")
                else:
                    t.append("  working", style=f"bold {GREEN}")
                    t.append(dots, style=GREEN)
                    if idle >= 2:
                        # The model is almost certainly mid-call; name the wait so a long
                        # pause is legible rather than looking like nothing is happening.
                        t.append(f"   thinking for {idle}s", style=YELLOW)
                line.update(t)
                line.display = True
                return
            # Ended: show how it finished and that the operator closes the view.
            if self._worker_exc is not None:
                msg, colour = f"  run ended with an error: {type(self._worker_exc).__name__}", RED
            else:
                status = (snap.get("session") or {}).get("status", "") or "ended"
                from droidreaver.assessment.live import stop_text

                reason = (snap.get("run") or {}).get("reason")
                why = f": {stop_text(reason)}" if reason and reason != "finished" else ""
                msg = f"  run {status}{why} - review below, then press Ctrl+Q to close"
                colour = YELLOW if why else GREEN
            line.update(Text(msg, style=f"bold {colour}"))
            line.display = True

        def _render_roster(self) -> None:
            # Reconcile in place: only mount newly-appeared agents (Textual removal is
            # deferred, so remove-then-remount would collide on ids -> DuplicateIds).
            roster = self.query_one("#roster", VerticalScroll)
            existing = list(roster.query(AgentRow))
            for i in range(len(existing), len(self._agents)):
                ag = self._agents[i]
                roster.mount(AgentRow(i, _agent_card_renderable(ag, selected=i == self.selected),
                                      selected=i == self.selected,
                                      root=ag.get("id") in ("root", "ROOT")))
            for row in existing[len(self._agents):]:  # agents shrank (rare)
                row.remove()
            for i, ag in enumerate(self._agents):
                try:
                    row = self.query_one(f"#agent-{i}", AgentRow)
                except Exception:  # noqa: BLE001 - mounted this tick, not queryable yet
                    continue
                row.update(_agent_card_renderable(ag, selected=i == self.selected))
                row.set_class(i == self.selected, "selected")

        def _render_conversation(self, snap: dict[str, Any]) -> None:
            if not self._agents:
                return
            agent = self._agents[self.selected]
            aid = agent.get("id")
            conv = self.query_one("#conversation", VerticalScroll)

            # Showing a different agent: wipe the pane and start its stream fresh.
            if aid != self._conv_agent:
                self._conv_agent = aid
                self._conv_seen_seq = -1
                conv.remove_children()

            # Conversation header: which agent's stream this is.
            self.query_one("#conv-agent", Static).update(_conv_header_renderable(agent))
            try:
                bar = self.query_one("#conv-progress", ProgressBar)
                mx = agent.get("max_steps")
                if mx:
                    bar.display = True
                    bar.update(total=mx, progress=min(agent.get("steps", 0), mx))
                else:
                    bar.display = False
            except Exception:  # noqa: BLE001
                pass

            entries = _agent_conversation_entries(snap, aid)
            if not entries:
                if not conv.query("#conv-empty"):
                    conv.mount(Static("No activity from this agent yet.", id="conv-empty"))
                return
            # Dedup by a monotonic high-water sequence, not a growing set of seen keys:
            # the snapshot keeps re-presenting an agent's recent window every tick, so an
            # already-mounted (or already-pruned) older entry must never count as new again.
            new = [e for e in entries if e.get("seq", 0) > self._conv_seen_seq]
            if not new:
                return
            empty = conv.query("#conv-empty")
            if empty:
                empty.remove()
            for e in new:
                key = f"{e['actor']}-{e['seq']}"
                self._conv_seen_seq = max(self._conv_seen_seq, e.get("seq", 0))
                css_kind, source, body = _classify(e)
                if css_kind in _SUBSTEP_KINDS:
                    # A nested icon line (tool run, observation, finding, ...) under the
                    # preceding narration; a tool also shows what it returned, inline.
                    conv.mount(StepLine(key, css_kind, body, e.get("detail") or ""))
                else:
                    conv.mount(ChatMessage(key, css_kind, source, body))
            self._prune_conversation(conv)
            self._last_activity_mono = time.monotonic()
            conv.scroll_end(animate=False)

        def _prune_conversation(self, conv: VerticalScroll) -> None:
            """Keep the conversation pane bounded: drop the oldest line widgets beyond
            CONV_MAX_LINES so a long run can't grow the mounted widget count without end
            (which would slow every Textual layout/redraw and starve input). The dropped
            lines remain in the session store and the saved report."""
            lines = [w for w in conv.children if isinstance(w, (StepLine, ChatMessage))]
            overflow = len(lines) - CONV_MAX_LINES
            if overflow <= 0:
                return
            for w in lines[:overflow]:
                try:
                    w.remove()
                except Exception:  # noqa: BLE001 - already detaching; next tick settles it
                    pass

        def _render_findings(self, snap: dict[str, Any]) -> None:
            """Fill the findings panel with every finding recorded so far. Rebuilt each
            tick (the list is short and bounded) so counts and new findings stay fresh."""
            try:
                panel = self.query_one("#findings", VerticalScroll)
            except Exception:  # noqa: BLE001 - before first mount
                return
            if not panel.display:  # hidden: don't spend work building it
                return
            items = snap.get("finding_list") or []
            # Reconcile in place (like the roster): Textual defers removal, so a
            # remove-then-remount would collide on ids. Mount only new rows, drop any
            # extras, and update the rest - so counts and states stay fresh.
            empty = panel.query("#findings-empty")
            if not items:
                if not empty:
                    panel.mount(Static("No findings recorded yet.", id="findings-empty"))
                return
            if empty:
                empty.remove()
            existing = list(panel.query(FindingRow))
            for i in range(len(existing), len(items)):
                panel.mount(FindingRow(i, _finding_renderable(items[i])))
            for row in existing[len(items):]:  # findings never shrink in practice
                row.remove()
            for i, f in enumerate(items):
                try:
                    panel.query_one(f"#finding-{i}", FindingRow).update(_finding_renderable(f))
                except Exception:  # noqa: BLE001 - mounted this tick, not queryable yet
                    continue

        def _update_composer_label(self) -> None:
            label = self._agents[self.selected]["label"] if self._agents else "the selected agent"
            try:
                self.query_one("#composer-label", Static).update(
                    _composer_label(label))
            except Exception:  # noqa: BLE001
                pass

        # -- reactive selection ---------------------------------------------------

        def watch_selected(self, _old: int, _new: int) -> None:
            try:
                self._render_roster()
                self._update_composer_label()
                if self._last_snap:
                    self._render_conversation(self._last_snap)
                row = self.query_one(f"#agent-{self.selected}", AgentRow)
                row.scroll_visible(animate=False)
            except Exception:  # noqa: BLE001 - before first mount
                pass

        # -- interactions ---------------------------------------------------------

        def action_toggle_findings(self) -> None:
            self.show_findings = not self.show_findings

        def watch_show_findings(self, _old: bool, show: bool) -> None:
            try:
                self.query_one("#findings", VerticalScroll).display = show
                self.query_one("#conversation", VerticalScroll).display = not show
            except Exception:  # noqa: BLE001 - before first mount
                return
            if show and self._last_snap:
                self._render_findings(self._last_snap)

        def on_agent_row_clicked(self, message: "AgentRow.Clicked") -> None:
            if 0 <= message.index < len(self._agents):
                self.selected = message.index

        def on_finding_row_clicked(self, message: "FindingRow.Clicked") -> None:
            # A finding is self-contained in the panel; a click just confirms selection.
            items = (self._last_snap.get("finding_list") or [])
            if 0 <= message.index < len(items):
                self.notify(f"finding {items[message.index].get('id', '')}", timeout=3)

        def action_select_prev(self) -> None:
            if self._agents:
                self.selected = max(self.selected - 1, 0)

        def action_select_next(self) -> None:
            if self._agents:
                self.selected = min(self.selected + 1, len(self._agents) - 1)

        def _active_scroll(self) -> Any:
            # Scroll whichever transcript panel is currently on screen.
            panel = "#findings" if self.show_findings else "#conversation"
            try:
                return self.query_one(panel, VerticalScroll)
            except Exception:  # noqa: BLE001
                return None

        def action_scroll_conv_up(self) -> None:
            panel = self._active_scroll()
            if panel is not None:
                panel.scroll_page_up()

        def action_scroll_conv_down(self) -> None:
            panel = self._active_scroll()
            if panel is not None:
                panel.scroll_page_down()

        def _send(self) -> None:
            inp = self.query_one("#message", ChatInput)
            text = inp.text.strip()
            if not text or not self._agents:
                return
            inp.push_history(text)
            inp.text = ""
            agent = self._agents[self.selected]
            target = agent["id"]
            try:
                self.source.send_instruction(target, text)
            except Exception as e:  # noqa: BLE001 - a successful send shows in the timeline
                self.notify(f"could not send: {e}", severity="error", timeout=4)
                return
            # The note is read by the agent before its next model call; say so when that
            # call will not come (agent done, or the run is over), instead of a silent wait.
            status = agent.get("status") or ""
            alive = self._worker_running and self._worker is not None
            if alive and target not in ("root", "ROOT") and status in _ENDED_STATUSES:
                self.notify(f"{agent.get('label', target)} had ended: a new worker takes over its task with your "
                            "message", timeout=6)
            elif not alive and (not self._last_snap.get("active", True) or status in _ENDED_STATUSES):
                self.notify(f"{agent.get('label', target)} is not running, so it will not read this message",
                            severity="warning", timeout=6)
            # Show it at once rather than on the next poll.
            self._tick()

        def on_chat_input_submitted(self, event: "ChatInput.Submitted") -> None:
            self._send()

        def on_button_pressed(self, event: "Button.Pressed") -> None:
            if event.button.id == "send":
                self._send()
            elif event.button.id == "findings-toggle":
                self.action_toggle_findings()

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

        def check_action(self, action: str, parameters: tuple[object, ...]) -> Optional[bool]:
            return False if action == "open_web" and self._web is None else True  # hides the key

        def action_open_web(self) -> None:
            from droidreaver.assessment.web import open_browser

            if self._web is not None and not open_browser(self._web.url):
                # Over SSH or without a display: show the link, which signs a browser in.
                self.notify(f"Open this link in a browser on this machine: {self._web.url}", timeout=30)

        def action_quit_view(self) -> None:
            if self._worker_running and self._cancel is not None:
                self._quit_requested = True
                try:
                    self._cancel.cancel("operator quit (live view)")
                except Exception:  # noqa: BLE001
                    pass
                self.notify("stopping the run, then closing...", timeout=4)
            else:
                self.exit(self.result)

    def _composer_label(agent_label: str):
        from rich.text import Text

        t = Text()
        t.append("Message to ", style=DIM)
        t.append(agent_label, style=f"bold {PURPLE}")
        t.append("    Enter", style=MUTED)
        t.append(" send", style=DIM)
        t.append("    Shift+Enter", style=MUTED)
        t.append(" newline", style=DIM)
        t.append("    Up/Down", style=MUTED)
        t.append(" history", style=DIM)
        return t


# -- entry points ----------------------------------------------------------------------


def run_session(session_dir: Any, *, worker: Callable[[], Any], cancel: Any = None, web: Any = None) -> Any:
    """Run the engage view for a live session; ``worker`` runs the agent on a thread.

    Returns whatever ``worker`` returned (the run result); re-raises a worker error.
    """
    source = RealSource(session_dir)
    try:
        # The view stays open after the run finishes so the operator has time to inspect
        # the whole process and the findings; they close it themselves with Ctrl+Q.
        app = EngageApp(source, worker=worker, cancel=cancel, close_when_worker_done=False, web=web)
        # Mouse clicks and wheel scrolling stay on; the custom driver (see EngageApp.get_driver_class)
        # drops only motion tracking so terminals that echo it back can't flood the view. PgUp/PgDn
        # scroll from the keyboard as well.
        app.run()
        if app._thread is not None and app._thread.is_alive():
            # The view ended before the run did (e.g. it crashed): stop the run and wait,
            # so the caller never closes the session while the agent still uses it.
            if cancel is not None:
                cancel.cancel("live view closed")
            app._thread.join()
        if app._worker_exc is not None:
            raise app._worker_exc
        return app.result
    finally:
        source.close()


def run_demo(world: Any, *, script: Callable[[], Any], stop_event: Any = None, web: Any = None) -> None:
    """Run the engage view over the scripted demo world; ``script`` advances it on a thread."""
    app = EngageApp(world, worker=script, cancel=None, close_when_worker_done=False, stop_event=stop_event,
                    web=web)
    app.run()
