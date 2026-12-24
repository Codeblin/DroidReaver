"""Keyboard controls for the live view (M7 slice 2, blueprint 09).

The controller turns keys into the same store operations the CLI commands use
(`session pause`, `session stop`, `session approve`, `session deny`), so the
runtime still owns execution: the agent sees a pause or stop before its next
step, and an approved action runs once at that point too (or on resume). Every
action is recorded as an operator event by the store, exactly as from the CLI.
Anything that changes the session asks for a second key (y) first, except pause,
which is undone by resuming.
"""

from __future__ import annotations

from typing import Any

from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from droidreaver.assessment.live import steps_text
from droidreaver.assessment.models import APPROVAL_TTL_MINUTES, Event, OPERATOR_ACTOR, SessionStatus

OPERATOR_INSTRUCTION = "operator.instruction"
from droidreaver.assessment.store import SessionState, StoreError, TransitionError

DENY_REASON = "denied by the operator in the live view"
PANES = ("agents", "approvals", "workers", "findings")


class LiveController:
    def __init__(self, *, allow_quit: bool = False) -> None:
        self.allow_quit = allow_quit  # `session watch` can quit; `session run` stops with s or Ctrl+C
        self.mode = "agents"  # the agent view is the default; esc returns to it
        self.selected = 0
        self.confirm: tuple[str, str] | None = None  # (action, target id)
        self.message = ""
        self.input_target: str | None = None  # actor id being directed, while typing
        self.input_buffer = ""

    # -- keys --------------------------------------------------------------------

    def handle(self, key: str, state: SessionState, snap: dict[str, Any]) -> bool:
        """Act on one key. Returns True when the operator asked to quit the view."""
        if self.input_target is not None:
            self._handle_input(key, state)
            return False
        if self.confirm is not None:
            action, target = self.confirm
            self.confirm = None
            if key == "y":
                self.message = self._do(action, target, state)
            else:
                self.message = "cancelled"
            return False
        if key == "q" and self.allow_quit:
            return True
        if key in ("esc", "backspace") or (key == "b" and self.mode != "agents"):
            self.mode, self.selected = "agents", 0
            return False
        if key == "i" and self.mode == "agents":
            items = self._items(snap)
            if items:
                self.selected = min(self.selected, len(items) - 1)
                self.input_target = items[self.selected]["id"]
                self.input_buffer = ""
            return False
        if key == "p":
            self.message = self._pause(state)
            return False
        if key == "s":
            self.confirm = ("stop", snap.get("session", {}).get("id", ""))
            return False
        if key in ("g", "a", "w", "f"):
            mode = {"g": "agents", "a": "approvals", "w": "workers", "f": "findings"}[key]
            self.mode, self.selected = ("agents", 0) if self.mode == mode else (mode, 0)
            return False
        items = self._items(snap)
        if key in ("down", "j") and items:
            self.selected = min(self.selected + 1, len(items) - 1)
        elif key in ("up", "k") and items:
            self.selected = max(self.selected - 1, 0)
        elif key.isdigit() and key != "0" and int(key) <= len(items):
            self.selected = int(key) - 1
        elif self.mode == "approvals" and items and key in ("y", "n"):
            self.selected = min(self.selected, len(items) - 1)
            self.confirm = ("approve" if key == "y" else "deny", items[self.selected]["id"])
        return False

    def _items(self, snap: dict[str, Any]) -> list[dict[str, Any]]:
        return {"agents": snap.get("agents") or [], "approvals": snap.get("pending_approvals") or [],
                "workers": snap.get("workers") or [],
                "findings": snap.get("finding_list") or []}.get(self.mode, [])

    def _handle_input(self, key: str, state: SessionState) -> None:
        """Collect a line of operator instruction for the selected agent, then store it."""
        target = self.input_target
        if key == "enter":
            text = self.input_buffer.strip()
            self.input_target, self.input_buffer = None, ""
            if not text:
                self.message = "cancelled (empty)"
                return
            try:
                state.add_event(Event(session_id=state.session().id, actor=OPERATOR_ACTOR,
                                      action=OPERATOR_INSTRUCTION, result=target, data={"text": text}))
                self.message = f"sent to {target}: it reaches {target} at its next step"
            except StoreError as e:
                self.message = f"could not send: {e}"
        elif key == "esc":
            self.input_target, self.input_buffer = None, ""
            self.message = "cancelled"
        elif key == "backspace":
            self.input_buffer = self.input_buffer[:-1]
        elif key and len(key) == 1 and key.isprintable():
            self.input_buffer += key

    # -- actions (the same store calls as the CLI commands) ------------------------

    def _do(self, action: str, target: str, state: SessionState) -> str:
        if action == "stop":
            return self._stop(state)
        try:
            a = state.decide_approval(target, actor=OPERATOR_ACTOR, approve=action == "approve",
                                      reason="" if action == "approve" else DENY_REASON)
        except StoreError as e:
            return f"{target}: {e}"
        if action == "approve":
            return f"approved {target} until {a['expires_at']}; it runs once at the agent's next step, or when the session is resumed"
        return f"{'revoked' if a.get('revoked') else 'denied'} {target}"

    @staticmethod
    def _pause(state: SessionState) -> str:
        status = state.session().status
        if status is not SessionStatus.RUNNING:
            return f"only a running session can be paused (it is {status.value})"
        try:
            state.set_status(SessionStatus.PAUSED, reason="paused by operator (live view)")
        except TransitionError as e:
            return str(e)
        return "paused: the agent stops at its next step; resume with session run"

    @staticmethod
    def _stop(state: SessionState) -> str:
        status = state.session().status
        reason = "stopped by operator (live view)"
        try:
            if status is SessionStatus.RUNNING:
                state.set_status(SessionStatus.STOPPING, reason=reason)
            elif status is SessionStatus.PAUSED:
                state.set_status(SessionStatus.STOPPING, reason=reason)
                state.set_status(SessionStatus.PARTIAL, reason=reason)
            else:
                return f"session is already {status.value}"
        except TransitionError as e:
            return str(e)
        return "stopping: the run ends after the current step; recorded work is kept"

    # -- drawing -------------------------------------------------------------------

    def footer(self, selected_label: str | None = None) -> Text:
        """Two lines: a persistent chat-style input bar, then the key legend.

        The input bar is always visible so it is clear you can type to the
        selected agent at any time (press [i] to focus it). ``selected_label``
        is the agent the input is addressed to (the dashboard passes it in).
        """
        t = Text()
        if self.input_target is not None:
            t.append("▶ Direct ", style="bold cyan")
            t.append(self.input_target, style="bold cyan")
            t.append(": ", style="bold cyan")
            t.append(self.input_buffer, style="white")
            t.append("▎", style="bold cyan")
            t.append("   [enter] send   [esc] cancel", style="dim")
            return t
        if self.confirm is not None:
            action, target = self.confirm
            prompt = {
                "stop": f"End session {target}? No further runs; recorded work is kept.",
                "approve": f"Approve {target} to run once within {APPROVAL_TTL_MINUTES} minutes?",
                "deny": f"Deny {target}? The agent sees the denial and cannot ask for the same call again.",
            }[action]
            t.append(prompt + "  [y] yes  any other key: no", style="bold yellow")
            return t
        # Line 1: the always-visible input bar addressed to the selected agent.
        t.append("▶ ", style="bold cyan")
        t.append(f"Message {selected_label or 'the selected agent'}", style="cyan")
        t.append("  —  press [i] to type, then Enter to send", style="dim")
        # Line 2: the key legend.
        keys = "[↑/↓] select  [i] direct agent  [g] agents  [a] approvals  [w] workers  [f] findings  [p] pause  [s] stop"
        if self.mode == "approvals":
            keys += "  [y] approve  [n] deny"
        if self.allow_quit:
            keys += "  [q] quit watching"
        t.append("\n")
        t.append(keys, style="dim")
        if self.message:
            t.append("\n" + self.message, style="cyan")
        return t

    def pane(self, snap: dict[str, Any]) -> Any:
        if self.mode == "main":
            return None
        items = self._items(snap)
        if self.mode == "agents":
            return _agents_pane(self, items)
        self.selected = min(self.selected, max(len(items) - 1, 0))
        if not items:
            return Panel(Text(f"No {self.mode}{' pending' if self.mode == 'approvals' else ''}.", style="dim"),
                         title=self.mode.capitalize(), border_style="magenta")
        if self.mode == "approvals":
            return self._approvals(items)
        if self.mode == "workers":
            return self._workers(items)
        return self._findings(items)

    def _marker(self, i: int) -> Text:
        return Text("›" if i == self.selected else " ", style="bold magenta")

    def _approvals(self, items: list[dict[str, Any]]) -> Panel:
        t = Table(show_edge=False, header_style="bold magenta", expand=True, box=None)
        for col in ("", "#", "Request", "Tool", "Device"):
            t.add_column(col, no_wrap=True)
        for i, a in enumerate(items[:9]):
            t.add_row(self._marker(i), str(i + 1), Text(a["id"]), Text(a["tool"]), Text(a["device"] or "-"))
        sel = items[self.selected]
        detail = Text("\nAction: ", style="bold")
        detail.append(sel.get("preview") or "")
        return Panel(_group(t, detail), title=f"Pending approvals ({len(items)})", border_style="magenta")

    def _workers(self, items: list[dict[str, Any]]) -> Panel:
        t = Table(show_edge=False, header_style="bold magenta", expand=True, box=None)
        for col in ("", "#", "Worker", "Status", "Steps"):
            t.add_column(col, no_wrap=True)
        for i, w in enumerate(items[:9]):
            t.add_row(self._marker(i), str(i + 1), Text(w["id"]), Text(w["status"]),
                      Text(steps_text(w["steps"], w["max_steps"])))
        w = items[self.selected]
        detail = Text()
        detail.append("\nTask: ", style="bold")
        detail.append(w.get("task") or "")
        if w.get("areas"):
            detail.append("\nAreas: ", style="bold")
            detail.append(", ".join(w["areas"]))
        if w.get("recent_tools"):
            detail.append("\nRecent tools: ", style="bold")
            detail.append(", ".join(w["recent_tools"]))
        if w.get("stop_reason"):
            detail.append("\nStopped: ", style="bold")
            detail.append(w["stop_reason"])
        if w.get("summary"):
            detail.append("\nSummary (model-written, unverified): ", style="bold")
            detail.append(w["summary"])
        return Panel(_group(t, detail), title=f"Workers ({len(items)})", border_style="magenta")

    def _findings(self, items: list[dict[str, Any]]) -> Panel:
        t = Table(show_edge=False, header_style="bold magenta", expand=True, box=None)
        for col, kw in (("", {}), ("#", {}), ("Finding", {}), ("State", {}), ("Severity", {}), ("Exploit", {}),
                        ("Review", {}), ("Title", {"ratio": 1})):
            t.add_column(col, no_wrap=True, overflow="ellipsis", **kw)
        start = max(0, min(self.selected - 4, len(items) - 9))
        for i, f in enumerate(items[start:start + 9], start):
            sev = f["severity"] or (f"{f['suggested_severity']}?" if f["suggested_severity"] else "-")
            t.add_row(self._marker(i), str(i + 1), Text(f["id"]), Text(f["state"]), Text(sev),
                      Text(f.get("exploit") or "none"), Text(f["review"] or "-"), Text(f["title"]))
        note = Text("\nSeverity with ? is the agent's suggestion. Review with: droidreaver session review f-...",
                    style="dim")
        return Panel(_group(t, note), title=f"Findings ({len(items)})", border_style="magenta")


def _kind_style(kind: str) -> str:
    return {"thinks": "yellow", "tool": "cyan", "tell": "white", "mark": "green",
            "ask": "magenta", "think": "yellow"}.get(kind, "")


# How each agent state colours in the tree. "awaiting" (a pending approval) wins over the raw status.
_DONE_STATES = ("completed", "done")
_FAIL_STATES = ("failed", "cancelled", "budget-exhausted", "incomplete")


def _agent_style(ag: dict[str, Any]) -> tuple[str, str]:
    """(dot, colour) for an agent: green running, yellow awaiting approval, red failed, dim queued, done neutral."""
    if ag.get("awaiting"):
        return "◆", "yellow"
    st = ag.get("status", "")
    if st == "running":
        return "●", "green"
    if st == "queued":
        return "○", "dim"
    if st in _FAIL_STATES:
        return "✗", "red"
    if st in _DONE_STATES:
        return "✓", "white"
    return "•", ""


def _agent_tree(controller, items: list[dict[str, Any]]):
    """A tree of agents: ROOT at the top, workers beneath it, coloured by state."""
    from rich.tree import Tree

    def label(i: int, ag: dict[str, Any]) -> Text:
        dot, colour = _agent_style(ag)
        t = controller._marker(i)
        t.append(dot + " ", style=colour)
        t.append(ag.get("label", "?"), style="bold" if i == controller.selected else colour)
        steps = f" {ag.get('steps', 0)}" + (f"/{ag['max_steps']}" if ag.get("max_steps") else "")
        t.append(steps, style="dim")
        if ag.get("awaiting"):
            t.append(" ⏸ approve", style="yellow")
        return t

    root = items[0] if items else {"label": "ROOT"}
    tree = Tree(label(0, root), guide_style="dim")
    for i, ag in enumerate(items[1:13], start=1):
        tree.add(label(i, ag))
    return tree


def _agents_pane(controller, items: list[dict[str, Any]]) -> Panel:
    controller.selected = min(controller.selected, max(len(items) - 1, 0))
    roster = _agent_tree(controller, items)

    sel = items[controller.selected] if items else {"label": "ROOT", "timeline": []}
    tl = Table(show_header=False, show_edge=False, box=None, pad_edge=False, expand=True)
    tl.add_column("k", no_wrap=True, style="dim")
    tl.add_column("line", overflow="fold", ratio=1)
    for entry in sel.get("timeline", []):
        tag = {"tool": "run", "tell": "say", "mark": "•", "ask": "ask", "think": "···"}.get(entry["kind"], "")
        tl.add_row(Text(tag, style=_kind_style(entry["kind"])), Text(entry["text"]))
    if not sel.get("timeline"):
        tl.add_row("", Text("no steps recorded yet", style="dim"))
    header = Text()
    header.append(f"{sel.get('label', '')}  ", style="bold cyan")
    header.append(sel.get("role", ""), style="dim")
    status = sel.get("status", "")
    header.append(f"   {status}", style="green" if status == "running" else "yellow")
    note = header
    from rich.table import Table as _T
    layout = _T(show_header=False, show_edge=False, box=None, pad_edge=False, expand=True)
    layout.add_column("roster", width=30)
    layout.add_column("timeline", ratio=1)
    layout.add_row(Panel(roster, title="Agents", border_style="magenta"),
                   Panel(_group(note, tl), title="What it says, does and asks", border_style="cyan"))
    return Panel(layout, border_style="dim", padding=0)


def _group(*parts):
    from rich.console import Group

    return Group(*parts)


# -- full-screen dashboard (lazydocker-style: agent sidebar + big conversation) ----------

def _status_colour(active: bool, status: str) -> str:
    if active:
        return "green"
    if status in ("completed", "finished"):
        return "white"
    return "yellow"


def _header(snap: dict[str, Any]):
    from droidreaver.assessment.live import _budget_text, _clock

    s, run = snap["session"], snap["run"]
    line1 = Text()
    line1.append(" DROIDREAVER ", style="bold white on dark_cyan")
    line1.append("  ")
    line1.append(s["package"], style="bold")
    line1.append(f"   {s['depth'].capitalize()}")
    if run and run.get("model"):
        line1.append(f" · {run['provider']}/{run['model']}", style="dim")
    line1.append(f"   ⏱ {_clock(snap['elapsed_s'])}")
    line1.append(f"   {_budget_text(snap['budget'])}")
    dot = "●" if snap["active"] else "■"
    line1.append(f"   {dot} {s['status']}", style=_status_colour(snap["active"], s["status"]))
    f, c = snap["findings"], snap["coverage"]
    line2 = Text(style="dim")
    line2.append(f" Findings {f['total']}")
    if f["by_state"]:
        line2.append(" (" + ", ".join(f"{v} {k}" for k, v in f["by_state"].items()) + ")")
    line2.append(f"   Observations {snap['observations']}")
    line2.append(f"   Coverage {c['recorded']}/{c['expected']}")
    if run and run.get("max_steps"):
        line2.append(f"   Steps {run.get('root_calls', 0)}/{run['max_steps']}")
    return Panel(_group(line1, line2), border_style="dark_cyan", padding=(0, 1))


def _sidebar(controller, snap: dict[str, Any]):
    agents = snap.get("agents") or []
    if controller.mode == "agents":
        controller.selected = min(controller.selected, max(len(agents) - 1, 0))
    sel = controller.selected if controller.mode == "agents" else -1
    table = Table(show_edge=False, show_header=False, box=None, pad_edge=False, expand=True)
    table.add_column("m", no_wrap=True)
    table.add_column("s", no_wrap=True)
    table.add_column("name", no_wrap=True, overflow="ellipsis", ratio=1)
    for i, ag in enumerate(agents[:16]):
        from droidreaver.assessment.live_controls import _agent_style
        dot, colour = _agent_style(ag)
        chosen = i == sel
        marker = Text("▸ " if chosen else "  ", style="bold cyan")
        name = Text()
        name.append(ag.get("label", "?"), style="bold" if chosen else colour or "white")
        role = ag.get("role") or ""
        if role:
            name.append(f"  {role}", style="dim")
        steps = f"{ag.get('steps', 0)}" + (f"/{ag['max_steps']}" if ag.get("max_steps") else "")
        tail = Text(f" {steps}", style="dim")
        if ag.get("awaiting"):
            tail = Text(" ⏸", style="yellow")
        row = Text.assemble(name, tail)
        # The selected row gets a solid highlight so the selection is unmistakable.
        table.add_row(marker, Text(dot, style=colour), row,
                      style="bold white on grey30" if chosen else None)
    if not agents:
        table.add_row("", "", Text("no agents yet", style="dim"))
    title = "Agents  ([↑/↓] select)" if controller.mode == "agents" else "Agents"
    agents_panel = Panel(table, title=title, border_style="cyan" if controller.mode == "agents" else "dim",
                         padding=(0, 1))

    f = snap["findings"]
    fb = Text()
    if f["total"]:
        fb.append("\n".join(f"{v}  {k}" for k, v in f["by_state"].items()) or "—")
        if f["unreviewed"]:
            fb.append(f"\n{f['unreviewed']} unreviewed", style="yellow")
    else:
        fb.append("none yet", style="dim")
    pend = snap.get("pending_approvals") or []
    if pend:
        fb.append(f"\n\n{len(pend)} approval(s) waiting", style="bold yellow")
    ready = snap.get("approved_not_run") or []
    if ready:
        fb.append(f"\n\n{len(ready)} approved, not run yet", style="yellow")
    findings_panel = Panel(fb, title="Findings", border_style="dim", padding=(0, 1))

    from rich.table import Table as _T
    col = _T.grid(expand=True)
    col.add_column()
    col.add_row(agents_panel)
    col.add_row(findings_panel)
    return col, agents_panel


def _conversation(controller, snap: dict[str, Any], height: int | None):
    agents = snap.get("agents") or []
    sel = agents[min(controller.selected, len(agents) - 1)] if agents else {"label": "ROOT", "role": "",
                                                                             "timeline": [], "status": ""}
    title = Text()
    title.append(f"{sel.get('label', '')}", style="bold cyan")
    if sel.get("role"):
        title.append(f"  ·  {sel['role']}", style="dim")
    st = sel.get("status", "")
    if st:
        title.append(f"   {st}", style="green" if st == "running" else "dim")

    timeline = list(sel.get("timeline", []))
    if height:
        timeline = timeline[-(max(height - 4, 3)):]  # keep the most recent that fit the pane
    body = Table(show_header=False, show_edge=False, box=None, pad_edge=False, expand=True)
    body.add_column("tag", no_wrap=True, width=4)
    body.add_column("text", overflow="fold", ratio=1)
    tags = {"tool": ("run", "cyan"), "tell": ("say", "white"), "mark": ("•", "green"),
            "ask": ("ask", "magenta"), "think": ("···", "yellow")}
    for entry in timeline:
        tag, colour = tags.get(entry["kind"], ("", ""))
        # This basic view cannot scroll, so a long message would push the newest ones off the pane.
        # The Textual view shows every message in full.
        text = entry["text"]
        body.add_row(Text(tag, style=colour), Text(text if len(text) <= 600 else text[:599] + "…"))
    if not timeline:
        body.add_row("", Text("no activity yet — the agent's messages, tools, findings and asks appear here",
                              style="dim"))
    return Panel(_group(title, Text(""), body), border_style="cyan", padding=(0, 1),
                 title="Conversation")


def _main_pane(controller, snap: dict[str, Any], height: int | None):
    if controller.mode == "agents":
        return _conversation(controller, snap, height)
    # approvals / workers / findings reuse the detail renderers, filling the main pane.
    items = controller._items(snap)
    controller.selected = min(controller.selected, max(len(items) - 1, 0))
    if not items:
        return Panel(Text(f"No {controller.mode}{' pending' if controller.mode == 'approvals' else ''}.",
                          style="dim"), title=controller.mode.capitalize(), border_style="magenta")
    if controller.mode == "approvals":
        return controller._approvals(items)
    if controller.mode == "workers":
        return controller._workers(items)
    return controller._findings(items)


def render_dashboard(snap: dict[str, Any], controller, *, height: int | None = None, width: int | None = None):
    """Full-screen dashboard: status header, agent sidebar, big conversation pane, key legend.

    A lazydocker-style layout (left list of named agents, large readable main pane for the
    selected one). Returns a rich Layout; drive it with a Live(screen=True) for the
    alternate-screen takeover.
    """
    from rich.layout import Layout

    body_h = (height - 7) if height else None  # minus header (4) and footer (3)
    sidebar, _ = _sidebar(controller, snap)
    main = _main_pane(controller, snap, body_h)

    agents = snap.get("agents") or []
    sel_label = agents[min(controller.selected, len(agents) - 1)]["label"] if agents else "ROOT"

    layout = Layout()
    layout.split_column(
        Layout(_header(snap), name="header", size=4),
        Layout(name="body"),
        Layout(controller.footer(sel_label), name="footer", size=3),
    )
    sidebar_w = 34
    if width and width < 90:
        sidebar_w = max(24, width // 3)
    layout["body"].split_row(
        Layout(sidebar, name="sidebar", size=sidebar_w),
        Layout(main, name="main"),
    )
    return layout
