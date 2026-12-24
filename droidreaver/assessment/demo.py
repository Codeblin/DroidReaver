"""A no-cost, no-device demo of the engage dashboard (M7).

``droidreaver engage --demo`` drives the real full-screen dashboard
(``render_dashboard``) and the real key controls (``LiveController``) against a
scripted, in-memory world. No model is called, no device is touched and nothing
is written to a session store. It exists so the live UI can be seen and driven
for free: navigate agents, read a conversation, direct an agent, approve a
pending action, pause/stop, and quit.

The world evolves on a background thread the way a real run does: ROOT plans,
workers spawn and start, tools run, observations and findings land, an approval
appears, and the run winds down. Every snapshot this produces has the exact
shape ``live.snapshot`` returns, so the same renderer and controller are used.
"""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field
from typing import Any

from droidreaver.assessment.models import SessionStatus, utc_now


@dataclass
class _Agent:
    id: str
    label: str
    role: str
    status: str = "queued"
    steps: int = 0
    max_steps: int = 12
    awaiting: bool = False
    timeline: list[dict[str, Any]] = field(default_factory=list)
    world: Any = None  # back-reference, set by the world so say() can order entries

    def say(self, kind: str, text: str) -> None:
        # A global, monotonically increasing seq lets the view merge every agent's
        # timeline into one ordered conversation (same contract as live.snapshot).
        seq = self.world._next_seq() if self.world is not None else len(self.timeline)
        self.timeline.append({"kind": kind, "text": text, "seq": seq, "ts": utc_now()})


@dataclass
class _Approval:
    id: str
    tool: str
    device: str
    preview: str
    requested_by: str
    status: str = "pending"


class DemoWorld:
    """Mutable demo state that renders to a live snapshot on demand."""

    PACKAGE = "com.dev.ai"
    DEVICE = "emulator-5554"

    def __init__(self) -> None:
        self.lock = threading.RLock()
        self.status = SessionStatus.RUNNING
        self.stop_reason: str | None = None
        self.started = time.monotonic()
        self.spent_usd = 0.0
        self.spent_tokens = 0
        self.observations = 0
        self.coverage_recorded = 0
        self.findings: list[dict[str, Any]] = []
        self.approvals: list[_Approval] = []
        self._seq = 0
        self.root = _Agent(id="root", label="Orchestrator", role="Coordinator", status="running",
                           max_steps=40, world=self)
        self.workers: list[_Agent] = []
        self.finished = False

    def _next_seq(self) -> int:
        with self.lock:
            self._seq += 1
            return self._seq

    def add_worker(self, agent: _Agent) -> None:
        """Register a worker so its timeline entries join the ordered conversation."""
        agent.world = self
        with self.lock:
            self.workers.append(agent)

    # -- live snapshot (same shape as live.snapshot) -----------------------------

    def snapshot(self) -> dict[str, Any]:
        with self.lock:
            agents = [self._agent_dict(self.root)] + [self._agent_dict(w) for w in self.workers]
            by_state: dict[str, int] = {}
            for f in self.findings:
                by_state[f["state"]] = by_state.get(f["state"], 0) + 1
            unreviewed = sum(1 for f in self.findings if not f["review"])
            pending = [self._approval_dict(a) for a in self.approvals if a.status == "pending"]
            active = self.status is SessionStatus.RUNNING and not self.finished
            elapsed = int(time.monotonic() - self.started)
            return {
                "session": {"id": "demo", "package": self.PACKAGE, "depth": "extended",
                            "status": self.status.value, "devices": ["emulator-5554"]},
                "run": {"provider": "demo", "model": "scripted-1", "max_steps": self.root.max_steps,
                        "root_calls": self.root.steps, "model_calls": self.root.steps},
                "elapsed_s": elapsed,
                "active": active,
                "budget": {"spent_usd": f"{self.spent_usd:.4f}", "limit_usd": "5.0000",
                           "reserved_usd": None, "spent_tokens": self.spent_tokens, "limit_tokens": None},
                "observations": self.observations,
                "coverage": {"recorded": self.coverage_recorded, "expected": 9},
                "findings": {"total": len(self.findings), "by_state": by_state, "unreviewed": unreviewed},
                "finding_list": [dict(f) for f in self.findings],
                "pending_approvals": pending,
                "workers": [self._worker_dict(w) for w in self.workers],
                "agents": agents,
            }

    def signature(self) -> Any:
        """A cheap value that changes only on a real change (not the ticking clock),
        so the view is redrawn only when content changes — an idle screen never repaints."""
        with self.lock:
            return (self.status.value, self.finished, len(self.workers), len(self.findings),
                    len([a for a in self.approvals if a.status == "pending"]), self.observations,
                    self.coverage_recorded,
                    tuple((a.steps, len(a.timeline), a.status, a.awaiting)
                          for a in [self.root, *self.workers]))

    def _agent_dict(self, a: _Agent) -> dict[str, Any]:
        return {"id": a.id, "label": a.label, "role": a.role, "status": a.status, "steps": a.steps,
                "max_steps": a.max_steps, "awaiting": a.awaiting, "timeline": list(a.timeline)}

    def _worker_dict(self, a: _Agent) -> dict[str, Any]:
        return {"id": a.id, "label": a.label, "status": a.status, "steps": a.steps, "max_steps": a.max_steps,
                "task": a.role, "areas": [], "recent_tools": [], "stop_reason": "", "summary": ""}

    def _approval_dict(self, a: _Approval) -> dict[str, Any]:
        return {"id": a.id, "tool": a.tool, "device": a.device, "preview": a.preview,
                "requested_by": a.requested_by}

    # -- operations the controller drives (fake SessionState surface) -------------

    def session(self) -> Any:
        return _SessionView(self)

    # -- source interface the Textual app drives (mirrors RealSource) --------------

    def active(self) -> bool:
        with self.lock:
            return self.status is SessionStatus.RUNNING and not self.finished

    def send_instruction(self, target_id: str, text: str) -> str:
        with self.lock:
            agent = self._find(target_id)
            if agent is None:
                return f"no agent {target_id}"
            agent.say("tell", f"operator: {text}")
            agent.say("think", "noted — adjusting the plan")
            return f"sent to {agent.label}"

    def approve(self, approval_id: str) -> str:
        self.decide_approval(approval_id, actor="operator", approve=True)
        return f"approved {approval_id}"

    def deny(self, approval_id: str) -> str:
        self.decide_approval(approval_id, actor="operator", approve=False)
        return f"denied {approval_id}"

    def pause(self) -> str:
        self.set_status(SessionStatus.PAUSED, reason="paused by operator (demo)")
        return "paused (demo)"

    def stop(self) -> str:
        self.set_status(SessionStatus.STOPPING, reason="stopped by operator (demo)")
        return "stopped (demo)"

    def close(self) -> None:
        pass

    def add_event(self, event: Any) -> int:
        # Only operator.instruction matters in the demo: show it land on the agent.
        with self.lock:
            target = getattr(event, "result", None) or "root"
            text = (getattr(event, "data", {}) or {}).get("text", "")
            agent = self._find(target)
            if agent is not None and text:
                agent.say("tell", f"operator: {text}")
                agent.say("think", "noted — adjusting the plan")
        return 0

    def set_status(self, status: SessionStatus, *, reason: str = "") -> None:
        with self.lock:
            self.status = status
            if status in (SessionStatus.STOPPING, SessionStatus.PARTIAL):
                self.stop_reason = reason
                self.finished = True

    def decide_approval(self, approval_id: str, *, actor: str, approve: bool, reason: str = "") -> dict[str, Any]:
        with self.lock:
            for a in self.approvals:
                if a.id == approval_id:
                    a.status = "approved" if approve else "denied"
                    agent = self._find(a.requested_by)
                    if agent is not None:
                        agent.awaiting = False
                        agent.say("mark", f"{a.tool} {'approved' if approve else 'denied'} by operator")
                    return {"id": approval_id, "expires_at": "in 15 min", "revoked": False}
            raise _DemoError(f"no pending approval {approval_id}")

    def _find(self, actor: str) -> _Agent | None:
        if actor in ("root", "ROOT"):
            return self.root
        for w in self.workers:
            if w.id == actor or w.label == actor:
                return w
        return None


class _DemoError(Exception):
    pass


@dataclass
class _SessionView:
    world: DemoWorld

    @property
    def id(self) -> str:
        return "demo"

    @property
    def status(self) -> SessionStatus:
        return self.world.status


def _script(world: DemoWorld, stop: threading.Event) -> None:
    """Advance the world like a real run would, until it finishes or is stopped."""

    def wait(seconds: float) -> bool:
        return stop.wait(seconds) or world.finished

    def step(agent: _Agent, usd: float = 0.004, tokens: int = 1800) -> None:
        with world.lock:
            agent.steps += 1
            world.spent_usd += usd
            world.spent_tokens += tokens

    r = world.root
    r.say("think", "Planning the engagement for com.dev.ai on emulator-5554.")
    r.say("tell", "Scope: the installed app and its exported components. Lab auto mode is on.")
    step(r)
    if wait(1.6):
        return

    plan = [
        ("Components", "Manifest & exported components"),
        ("Storage", "Local storage & logs"),
        ("Network", "Network & TLS configuration"),
    ]
    for i, (label, role) in enumerate(plan, start=1):
        if wait(1.4):
            return
        w = _Agent(id=f"w{i}", label=label, role=role, status="running", max_steps=12)
        world.add_worker(w)
        r.say("tell", f"Delegated {label}: {role}.")
        w.say("think", f"Starting: {role.lower()}.")
        step(r)

    tool_runs = [
        ("w1", "apk.manifest", "read AndroidManifest.xml", "3 exported activities, 1 exported content provider"),
        ("w2", "code.search", "grep for getSharedPreferences / MODE_WORLD_READABLE",
         "world-readable prefs file written at first launch"),
        ("w3", "apk.network_config", "parse network_security_config.xml", "cleartext traffic permitted to api.dev.ai"),
        ("w1", "code.read", "decompile ExportedReceiver", "no permission guard on the exported receiver"),
    ]
    for wid, tool, action, obs in tool_runs:
        if wait(1.8):
            return
        w = world._find(wid)
        if w is None:
            continue
        w.say("tool", f"{tool} — {action}")
        step(w)
        if wait(1.0):
            return
        w.say("tell", f"observation: {obs}")
        with world.lock:
            world.observations += 1
            world.coverage_recorded = min(world.coverage_recorded + 1, 9)

    # A finding, and an approval that needs the operator.
    if wait(1.5):
        return
    w2 = world._find("w2")
    if w2 is not None:
        with world.lock:
            world.findings.append({"id": "f-0001", "state": "proposed", "severity": None,
                                   "suggested_severity": "high", "review": "", "exploit": "attempted",
                                   "title": "World-readable SharedPreferences exposes session token"})
        w2.say("mark", "finding (proposed, suggests high): world-readable prefs leak the session token")

    if wait(1.6):
        return
    w3 = world._find("w3")
    if w3 is not None:
        with world.lock:
            world.approvals.append(_Approval(
                id="ap-0001", tool="device.broadcast", device=world.DEVICE,
                preview="am broadcast -a com.dev.ai.SYNC --es cmd pull (out-of-lab target)",
                requested_by="w3"))
            w3.awaiting = True
        w3.say("ask", "requesting approval: broadcast to a component outside the lab scope")

    # Idle while the operator looks around / acts. End after a while if still running.
    for _ in range(40):
        if wait(1.5):
            return
    with world.lock:
        if not world.finished:
            for w in world.workers:
                if w.status == "running" and not w.awaiting:
                    w.status = "completed"
            r.say("tell", "Workers done. Drafting the summary and the password-locked report.")
            world.finished = True


def run_demo(console: Any, *, plain: bool = False) -> None:
    """Run the scripted dashboard demo. Blocks until the user quits (q) or it ends."""
    from rich.live import Live

    from droidreaver.assessment.live_controls import LiveController, render_dashboard
    from droidreaver.keys import KeyReader

    world = DemoWorld()
    stop = threading.Event()
    thread = threading.Thread(target=_script, args=(world, stop), name="droidreaver-demo", daemon=True)

    if plain:
        console.print("Running the engage demo (no model, no device)…")
        thread.start()
        try:
            while thread.is_alive() and not world.finished:
                time.sleep(0.5)
        finally:
            stop.set()
            thread.join(timeout=2)
        console.print("Demo finished.")
        return

    controller = LiveController(allow_quit=True)
    controller.message = "Demo: no model, no device. Use the keys below; [q] quits."
    thread.start()

    def ctl_sig() -> Any:
        return (controller.mode, controller.selected, controller.input_target, controller.input_buffer,
                controller.message, controller.confirm)

    def draw() -> None:
        size = live.console.size
        live.update(render_dashboard(world.snapshot(), controller, height=size.height, width=size.width),
                    refresh=True)

    try:
        # auto_refresh off + redraw only on change: no timer-driven flicker.
        with KeyReader() as keys, Live(console=console, auto_refresh=False, screen=True) as live:
            draw()
            last_sig = (world.signature(), ctl_sig())
            while True:
                key = keys.read(0.1) if getattr(keys, "enabled", False) else None
                if key is not None:
                    try:
                        if controller.handle(key, world, world.snapshot()):
                            break
                    except _DemoError as e:
                        controller.message = f"error: {e}"
                sig = (world.signature(), ctl_sig())
                if sig != last_sig:
                    last_sig = sig
                    draw()
                if not getattr(keys, "enabled", False) and world.finished:
                    break
    finally:
        stop.set()
        thread.join(timeout=2)
    console.print("[dim]Demo ended.[/]")
