"""M7 slice 2: live-view keys act through the same records as the CLI commands and ask before changing things."""

from __future__ import annotations

import io

from rich.console import Console

from droidreaver.assessment.live import LiveObserver, render, snapshot
from droidreaver.assessment.live_controls import DENY_REASON, LiveController
from droidreaver.assessment.models import ApprovalStatus, SessionStatus
from droidreaver.keys import KeyReader, _name
from tests.test_approvals import _request, _running, device, sid, state, store  # noqa: F401 (fixtures)


def _text(renderable, width: int = 160) -> str:
    console = Console(file=io.StringIO(), width=width, record=True, color_system=None)
    console.print(renderable)
    return console.export_text()


def _press(ctl: LiveController, state, *keys: str) -> bool:
    quit_ = False
    for k in keys:
        quit_ = ctl.handle(k, state, snapshot(state)) or quit_
    return quit_


def _frame(ctl: LiveController, state) -> str:
    snap = snapshot(state)
    return _text(render(snap, pane=ctl.pane(snap), footer=ctl.footer()))


def test_pause_acts_at_once_on_a_running_session_and_is_logged(state) -> None:
    _running(state)
    ctl = LiveController()
    _press(ctl, state, "p")
    assert state.session().status is SessionStatus.PAUSED
    [ev] = [e for e in state.events(action="session.status") if e.result == "paused"]
    assert ev.actor == "operator" and "live view" in ev.data["reason"]
    _press(ctl, state, "p")
    assert "only a running session" in ctl.message


def test_stop_asks_first_and_any_other_key_cancels(state) -> None:
    _running(state)
    ctl = LiveController()
    _press(ctl, state, "s")
    assert "End session" in _frame(ctl, state)
    _press(ctl, state, "x")
    assert ctl.message == "cancelled" and state.session().status is SessionStatus.RUNNING
    _press(ctl, state, "s", "y")
    assert state.session().status is SessionStatus.STOPPING


def test_stop_on_a_paused_session_ends_it_as_partial(state) -> None:
    _running(state)
    state.set_status(SessionStatus.PAUSED)
    _press(LiveController(), state, "s", "y")
    assert state.session().status is SessionStatus.PARTIAL


def test_approvals_pane_shows_the_exact_action_and_approves_after_confirmation(state, device) -> None:
    first = _request(state, ".MainActivity").data["approval_id"]
    second = _request(state, ".OtherActivity").data["approval_id"]
    ctl = LiveController()
    _press(ctl, state, "a")
    out = _frame(ctl, state)
    assert "Pending approvals (2)" in out and first in out and second in out
    assert "am start -n com.example.app/.MainActivity" in out  # the preview of the selected request

    _press(ctl, state, "j", "y")
    assert state.approval(second)["status"] == ApprovalStatus.PENDING.value  # not before confirmation
    assert "Approve " + second in _frame(ctl, state)
    _press(ctl, state, "y")
    assert state.approval(second)["status"] == ApprovalStatus.APPROVED.value
    assert state.approval(first)["status"] == ApprovalStatus.PENDING.value
    assert device.runs == []  # approving never runs the action; the agent's next step or a resume does
    assert "runs once at the agent's next step, or when the session is resumed" in ctl.message


def test_deny_from_the_pane_records_the_reason_and_cancel_leaves_it_pending(state, device) -> None:
    aid = _request(state).data["approval_id"]
    ctl = LiveController()
    _press(ctl, state, "a", "n", "esc")
    assert ctl.message == "cancelled" and state.approval(aid)["status"] == "pending"
    _press(ctl, state, "n", "y")
    a = state.approval(aid)
    assert a["status"] == ApprovalStatus.DENIED.value
    assert a["decisions"][-1]["actor"] == "operator" and a["decisions"][-1]["reason"] == DENY_REASON


def test_panes_toggle_and_empty_panes_say_so(state) -> None:
    ctl = LiveController()
    _press(ctl, state, "w")
    assert ctl.mode == "workers" and "No workers" in _frame(ctl, state)
    _press(ctl, state, "f")
    assert ctl.mode == "findings" and "No findings" in _frame(ctl, state)
    _press(ctl, state, "f")
    assert ctl.mode == "agents"  # toggling a pane off returns to the agent view (the home view)
    _press(ctl, state, "a")
    assert "No approvals pending" in _frame(ctl, state)
    _press(ctl, state, "esc")
    assert ctl.mode == "agents"


def test_quit_only_when_watching(state) -> None:
    assert _press(LiveController(), state, "q") is False
    assert _press(LiveController(allow_quit=True), state, "q") is True
    assert "[q] quit watching" in _text(LiveController(allow_quit=True).footer())


def test_observer_hands_keys_to_the_controller(state) -> None:
    _running(state)

    class Keys:
        enabled = True

        def __init__(self) -> None:
            self.queue = ["p"]

        def read(self, _timeout):
            return self.queue.pop(0) if self.queue else None

    class FakeLive:
        def update(self, _r) -> None:
            pass

    import time

    with LiveObserver(state.dir, FakeLive(), interval=0.05, controller=LiveController(), keys=Keys()):
        deadline = time.monotonic() + 3
        while state.session().status is not SessionStatus.PAUSED and time.monotonic() < deadline:
            time.sleep(0.02)
    assert state.session().status is SessionStatus.PAUSED


def test_key_reader_is_inert_without_a_terminal() -> None:
    with KeyReader(io.StringIO()) as keys:
        assert keys.enabled is False and keys.read(0.01) is None
    assert _name("\r") == "enter" and _name("\x1b") == "esc" and _name("P") == "p" and _name("\x01") is None


def test_key_reader_reads_single_keys_from_a_terminal() -> None:
    import os
    import sys

    import pytest

    if sys.platform == "win32":
        pytest.skip("POSIX pty")
    import pty

    master, slave = pty.openpty()
    try:
        with os.fdopen(slave, "r", closefd=False) as stream, KeyReader(stream) as keys:
            assert keys.enabled
            os.write(master, b"P")
            assert keys.read(1.0) == "p"
            os.write(master, b"\x1b[B")
            assert keys.read(1.0) == "down"
            assert keys.read(0.05) is None
    finally:
        os.close(master)
        os.close(slave)


def test_direct_an_agent_stores_an_instruction_for_that_actor(state) -> None:
    from droidreaver.assessment.agent import _operator_instructions

    _running(state)
    ctl = LiveController()
    assert ctl.mode == "agents"
    _press(ctl, state, "i")  # open input on ROOT (the only agent)
    assert ctl.input_target == "root"
    for ch in "look at exported providers":
        _press(ctl, state, ch)
    assert "[i] direct agent" not in _frame(ctl, state)  # footer is in input mode
    assert "Direct root" in _frame(ctl, state)
    _press(ctl, state, "enter")
    assert ctl.input_target is None
    assert _operator_instructions(state, "root") == ["look at exported providers"]


def test_direct_an_agent_can_be_cancelled_with_esc(state) -> None:
    from droidreaver.assessment.agent import _operator_instructions

    _running(state)
    ctl = LiveController()
    _press(ctl, state, "i")
    for ch in "oops":
        _press(ctl, state, ch)
    _press(ctl, state, "esc")
    assert ctl.input_target is None and _operator_instructions(state, "root") == []


def test_agents_footer_lists_the_direct_key(state) -> None:
    _running(state)
    ctl = LiveController()
    assert "[i] direct agent" in _text(ctl.footer())
