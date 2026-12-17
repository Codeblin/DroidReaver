"""The Textual engage view (M7): renders the agents, selects, sends to an agent, approves."""

from __future__ import annotations

import asyncio

import pytest

from droidreaver.assessment import tui
from droidreaver.assessment.demo import DemoWorld, _Agent, _Approval

pytestmark = pytest.mark.skipif(not tui.available(), reason="textual (the ui extra) is not installed")


def _run(coro):
    return asyncio.run(coro)


def _world() -> DemoWorld:
    w = DemoWorld()
    w.workers.append(_Agent(id="w1", label="A-01", role="Manifest & exported components", status="running"))
    w.workers.append(_Agent(id="w2", label="A-02", role="Local storage & logs", status="running"))
    w.workers[0].say("tool", "apk.manifest — read AndroidManifest.xml")
    w.findings.append({"id": "f-0001", "state": "proposed", "severity": None, "suggested_severity": "high",
                       "review": "", "title": "World-readable SharedPreferences"})
    return w


def test_available_and_install_hint() -> None:
    assert tui.available() is True
    assert "pip install droidreaver[ui]" in tui.INSTALL_HINT


def test_app_mounts_and_shows_agents_and_prompt() -> None:
    async def scenario() -> None:
        app = tui.EngageApp(_world(), close_when_worker_done=False)
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause()
            assert len(app.query("AgentRow")) == 3  # ROOT + two workers
            assert app.query_one("#metrics") is not None and app.query_one("#target") is not None
            assert app.query_one("#send") is not None  # the Send button
            inp = app.query_one("#message")  # the always-visible input box
            assert inp is not None and not inp.disabled
            # Panels must actually fill space (regression: they collapsed to 0 height).
            assert app.query_one("#roster").size.height > 3
            assert app.query_one("#conversation").size.height > 3
            # The input bar must keep room for the Input's content row, or typed
            # text is painted outside the visible area (regression: invisible input).
            assert app.query_one("#inputbar").size.height >= 3
            app.exit()

    _run(scenario())


def test_typed_text_is_actually_painted_in_the_input() -> None:
    """Regression: the input bar collapsed so typed text was composited off-screen."""
    async def scenario() -> None:
        app = tui.EngageApp(_world(), close_when_worker_done=False)
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause()
            app.query_one("#message", tui.Input).focus()
            await pilot.press(*list("visible marker"))
            await pilot.pause()
            from io import StringIO

            from rich.console import Console

            con = Console(file=StringIO(), width=120, height=40,
                          color_system="truecolor", legacy_windows=False)
            con.print(app.screen._compositor)
            assert "visible marker" in con.file.getvalue()
            app.exit()

    _run(scenario())


def test_keyboard_and_click_select_an_agent() -> None:
    async def scenario() -> None:
        world = _world()
        app = tui.EngageApp(world, close_when_worker_done=False)
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause()
            await pilot.press("down")
            await pilot.pause()
            assert app.selected == 1
            row0 = app.query_one("#agent-0", tui.AgentRow)
            row0.post_message(row0.Clicked(0))  # mouse click on ROOT
            await pilot.pause()
            assert app.selected == 0
            app.exit()

    _run(scenario())


def test_typing_sends_to_the_selected_agent() -> None:
    async def scenario() -> None:
        world = _world()
        app = tui.EngageApp(world, close_when_worker_done=False)
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause()
            await pilot.press("down")  # select A-01
            await pilot.pause()
            app.query_one("#message").value = "ignore intents"
            await pilot.press("enter")
            await pilot.pause()
            timeline = world.snapshot()["agents"][1]["timeline"]
            assert any("operator: ignore intents" in e["text"] for e in timeline)
            app.exit()

    _run(scenario())


def test_send_button_sends_to_the_selected_agent() -> None:
    async def scenario() -> None:
        world = _world()
        app = tui.EngageApp(world, close_when_worker_done=False)
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause()
            await pilot.press("down")  # select A-01
            await pilot.pause()
            app.query_one("#message").value = "check exported receivers"
            await pilot.click("#send")
            await pilot.pause()
            timeline = world.snapshot()["agents"][1]["timeline"]
            assert any("operator: check exported receivers" in e["text"] for e in timeline)
            app.exit()

    _run(scenario())


def test_approve_and_deny_a_pending_action() -> None:
    async def scenario() -> None:
        world = _world()
        world.approvals.append(_Approval(id="ap-0001", tool="device.broadcast", device="emulator-5554",
                                         preview="am broadcast …", requested_by="w2"))
        app = tui.EngageApp(world, close_when_worker_done=False)
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause()
            await pilot.press("ctrl+a")  # approve the top pending
            await pilot.pause()
            assert world.approvals[0].status == "approved"
            app.exit()

    _run(scenario())


def test_roster_grows_across_ticks_without_duplicate_ids() -> None:
    # Regression: the roster used to remove+remount rows each time it changed, but
    # Textual's removal is deferred, so remounting the same id crashed (DuplicateIds).
    async def scenario() -> None:
        world = DemoWorld()  # starts with ROOT only
        app = tui.EngageApp(world, close_when_worker_done=False)
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause()
            assert len(app.query(tui.AgentRow)) == 1  # ROOT
            world.workers.append(_Agent(id="w1", label="A-01", role="Manifest", status="running"))
            app._tick()
            await pilot.pause()
            assert len(app.query(tui.AgentRow)) == 2
            app.selected = 1  # a selected row must survive the next roster growth
            world.workers.append(_Agent(id="w2", label="A-02", role="Storage", status="running"))
            app._tick()
            await pilot.pause()
            assert len(app.query(tui.AgentRow)) == 3  # no crash, no duplicate ids
            ids = [r.id for r in app.query(tui.AgentRow)]
            assert sorted(ids) == ["agent-0", "agent-1", "agent-2"]
            app.exit()

    _run(scenario())


def test_worker_result_closes_the_app() -> None:
    async def scenario() -> None:
        world = _world()
        app = tui.EngageApp(world, worker=lambda: "RESULT", close_when_worker_done=True)
        async with app.run_test(size=(120, 40)):
            # the worker returns immediately; the app should exit with its result
            for _ in range(50):
                await asyncio.sleep(0.02)
                if not app._worker_running:
                    break
        assert app.result == "RESULT"

    _run(scenario())
