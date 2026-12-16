"""Keyboard controls for the live view (M7 slice 2, blueprint 09).

The controller turns keys into the same store operations the CLI commands use
(`session pause`, `session stop`, `session approve`, `session deny`), so the
runtime still owns execution: the agent sees a pause or stop before its next
step, and an approved action runs once when the session is resumed. Every
action is recorded as an operator event by the store, exactly as from the CLI.
Anything that changes the session asks for a second key (y) first, except pause,
which is undone by resuming.
"""

from __future__ import annotations

from typing import Any

from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from droidreaver.assessment.models import APPROVAL_TTL_MINUTES, OPERATOR_ACTOR, SessionStatus
from droidreaver.assessment.store import SessionState, StoreError, TransitionError

DENY_REASON = "denied by the operator in the live view"
PANES = ("approvals", "workers", "findings")


class LiveController:
    def __init__(self, *, allow_quit: bool = False) -> None:
        self.allow_quit = allow_quit  # `session watch` can quit; `session run` stops with s or Ctrl+C
        self.mode = "main"
        self.selected = 0
        self.confirm: tuple[str, str] | None = None  # (action, target id)
        self.message = ""

    # -- keys --------------------------------------------------------------------

    def handle(self, key: str, state: SessionState, snap: dict[str, Any]) -> bool:
        """Act on one key. Returns True when the operator asked to quit the view."""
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
        if key == "esc" or (key == "b" and self.mode != "main"):
            self.mode, self.selected = "main", 0
            return False
        if key == "p":
            self.message = self._pause(state)
            return False
        if key == "s":
            self.confirm = ("stop", snap.get("session", {}).get("id", ""))
            return False
        if key in ("a", "w", "f"):
            mode = {"a": "approvals", "w": "workers", "f": "findings"}[key]
            self.mode, self.selected = ("main", 0) if self.mode == mode else (mode, 0)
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
        return {"approvals": snap.get("pending_approvals") or [], "workers": snap.get("workers") or [],
                "findings": snap.get("finding_list") or []}.get(self.mode, [])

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
            return f"approved {target} until {a['expires_at']}; it runs once when the session is resumed"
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

    def footer(self) -> Text:
        t = Text()
        if self.confirm is not None:
            action, target = self.confirm
            prompt = {
                "stop": f"End session {target}? No further runs; recorded work is kept.",
                "approve": f"Approve {target} to run once within {APPROVAL_TTL_MINUTES} minutes?",
                "deny": f"Deny {target}? The agent sees the denial and cannot ask for the same call again.",
            }[action]
            t.append(prompt + "  [y] yes  any other key: no", style="bold yellow")
            return t
        keys = "[p] pause  [s] stop  [a] approvals  [w] workers  [f] findings"
        if self.mode != "main":
            keys += "  [j/k or 1-9] select  [esc] back"
        if self.mode == "approvals":
            keys += "  [y] approve  [n] deny"
        if self.allow_quit:
            keys += "  [q] quit watching"
        t.append(keys, style="dim")
        if self.message:
            t.append("\n" + self.message, style="cyan")
        return t

    def pane(self, snap: dict[str, Any]) -> Any:
        if self.mode == "main":
            return None
        items = self._items(snap)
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
                      Text(f"{w['steps']}/{w['max_steps']}"))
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
        for col, kw in (("", {}), ("#", {}), ("Finding", {}), ("State", {}), ("Severity", {}), ("Review", {}),
                        ("Title", {"ratio": 1})):
            t.add_column(col, no_wrap=True, overflow="ellipsis", **kw)
        start = max(0, min(self.selected - 4, len(items) - 9))
        for i, f in enumerate(items[start:start + 9], start):
            sev = f["severity"] or (f"{f['suggested_severity']}?" if f["suggested_severity"] else "-")
            t.add_row(self._marker(i), str(i + 1), Text(f["id"]), Text(f["state"]), Text(sev),
                      Text(f["review"] or "-"), Text(f["title"]))
        note = Text("\nSeverity with ? is the agent's suggestion. Review with: droidreaver session review f-...",
                    style="dim")
        return Panel(_group(t, note), title=f"Findings ({len(items)})", border_style="magenta")


def _group(*parts):
    from rich.console import Group

    return Group(*parts)
