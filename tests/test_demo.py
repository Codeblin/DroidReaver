"""The no-cost engage demo (M7): the real dashboard and key controls over a scripted, in-memory world."""

from __future__ import annotations

import io

from rich.console import Console

from droidreaver.assessment.demo import DemoWorld, _Agent, _Approval, _DemoError
from droidreaver.assessment.live_controls import LiveController, render_dashboard
from droidreaver.assessment.models import SessionStatus


def _text(renderable, width: int = 120, height: int = 40) -> str:
    console = Console(file=io.StringIO(), width=width, height=height, record=True, color_system=None)
    console.print(renderable)
    return console.export_text()


def _world_midrun() -> DemoWorld:
    w = DemoWorld()
    w.root.say("think", "Planning the engagement.")
    w.workers.append(_Agent(id="w1", label="A-01", role="Manifest & exported components", status="running"))
    w.workers.append(_Agent(id="w2", label="A-02", role="Local storage & logs", status="running"))
    w.workers[0].say("tool", "apk.manifest — read AndroidManifest.xml")
    w.workers[1].say("tell", "observation: world-readable prefs")
    w.findings.append({"id": "f-0001", "state": "proposed", "severity": None, "suggested_severity": "high",
                       "review": "", "title": "World-readable SharedPreferences exposes session token"})
    return w


def test_demo_snapshot_has_the_live_shape() -> None:
    snap = _world_midrun().snapshot()
    for key in ("session", "run", "elapsed_s", "active", "budget", "observations", "coverage", "findings",
                "finding_list", "pending_approvals", "workers", "agents"):
        assert key in snap, key
    assert snap["agents"][0]["label"] == "Orchestrator"
    assert [a["label"] for a in snap["agents"][1:]] == ["A-01", "A-02"]
    assert snap["findings"]["total"] == 1


def test_demo_dashboard_renders_named_agents_and_conversation() -> None:
    out = _text(render_dashboard(_world_midrun().snapshot(), LiveController(allow_quit=True), height=40, width=120))
    assert "DROIDREAVER" in out
    assert "Orchestrator" in out and "A-01" in out and "A-02" in out
    assert "Conversation" in out
    assert "[q] quit" in out  # the key legend


def test_demo_navigation_selects_a_worker_conversation() -> None:
    w = _world_midrun()
    ctl = LiveController(allow_quit=True)
    ctl.handle("down", w, w.snapshot())  # ROOT -> A-01
    assert ctl.selected == 1
    out = _text(render_dashboard(w.snapshot(), ctl, height=40, width=120))
    assert "apk.manifest" in out  # A-01's timeline shows in the main pane


def test_demo_input_bar_is_always_visible_and_names_the_selected_agent() -> None:
    w = _world_midrun()
    ctl = LiveController(allow_quit=True)
    ctl.handle("down", w, w.snapshot())  # select A-01
    out = _text(render_dashboard(w.snapshot(), ctl, height=40, width=140))
    # The input bar is visible without pressing anything, and names the selected agent.
    assert "Message A-01" in out and "press [i] to type" in out
    # The sidebar makes selection obvious.
    assert "[↑/↓] select" in out


def test_demo_direct_agent_lands_on_the_selected_agent() -> None:
    w = _world_midrun()
    ctl = LiveController(allow_quit=True)
    ctl.handle("down", w, w.snapshot())  # select A-01
    ctl.handle("i", w, w.snapshot())
    for ch in "ignore intents":
        ctl.handle(ch, w, w.snapshot())
    ctl.handle("enter", w, w.snapshot())
    timeline = w.snapshot()["agents"][1]["timeline"]
    assert any("operator: ignore intents" in e["text"] for e in timeline)


def test_demo_approve_resolves_the_pending_action() -> None:
    w = _world_midrun()
    w.approvals.append(_Approval(id="ap-0001", tool="device.broadcast", device=w.DEVICE,
                                 preview="am broadcast …", requested_by="w1"))
    ctl = LiveController(allow_quit=True)
    ctl.handle("a", w, w.snapshot())              # approvals mode
    ctl.handle("y", w, w.snapshot())              # arm the confirm
    ctl.handle("y", w, w.snapshot())              # confirm
    assert w.approvals[0].status == "approved"
    assert w.snapshot()["pending_approvals"] == []


def test_demo_quit_and_stop() -> None:
    w = _world_midrun()
    ctl = LiveController(allow_quit=True)
    assert ctl.handle("q", w, w.snapshot()) is True
    # stop asks first, then y stops and marks the demo finished
    ctl.handle("s", w, w.snapshot())
    ctl.handle("y", w, w.snapshot())
    assert w.status is SessionStatus.STOPPING and w.finished


def test_demo_decide_unknown_approval_raises() -> None:
    w = DemoWorld()
    try:
        w.decide_approval("ap-nope", actor="operator", approve=True)
    except _DemoError:
        return
    raise AssertionError("expected a _DemoError for an unknown approval")
