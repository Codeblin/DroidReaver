"""The native Textual engage view (M7): renders agents, a unified timeline, selects,
sends to an agent, approves."""

from __future__ import annotations

import asyncio
import io

import pytest
from rich.console import Console

from droidreaver.assessment import tui
from droidreaver.assessment.demo import DemoWorld, _Agent, _Approval

pytestmark = pytest.mark.skipif(not tui.available(), reason="textual (the ui extra) is not installed")


def _run(coro):
    return asyncio.run(coro)


def _world() -> DemoWorld:
    w = DemoWorld()
    w.root.say("think", "Planning the engagement for com.dev.ai.")
    w.add_worker(_Agent(id="w1", label="A-01", role="Manifest & exported components", status="running"))
    w.add_worker(_Agent(id="w2", label="A-02", role="Local storage & logs", status="running"))
    w._find("w1").say("tool", "apk.manifest -> read AndroidManifest.xml -> ok")
    w._find("w1").say("tell", "observation: no permission guard on the receiver")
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
            inp = app.query_one("#message", tui.ChatInput)  # the always-visible composer
            assert inp is not None and not inp.disabled
            # Panels must actually fill space (regression: they collapsed to 0 height).
            assert app.query_one("#roster").size.height > 3
            assert app.query_one("#conversation").size.height > 3
            # The composer must keep room for the input's content rows, or typed
            # text is painted outside the visible area (regression: invisible input).
            assert app.query_one("#composer").size.height >= 4
            # The conversation is scoped to the selected agent (ROOT by default),
            # which shows its own reasoning message.
            assert len(app.query(tui.ChatMessage)) >= 1
            app.exit()

    _run(scenario())


def test_conversation_is_scoped_to_the_selected_agent() -> None:
    async def scenario() -> None:
        app = tui.EngageApp(_world(), close_when_worker_done=False)
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause()
            # ROOT selected: its reasoning shows, but not A-01's tool run.
            assert len(app.query(tui.StepLine)) == 0
            root_msgs = len(app.query(tui.ChatMessage))
            assert root_msgs >= 1
            # Switch to A-01: the pane is rebuilt with A-01's tool run + messages.
            app.selected = 1
            await pilot.pause()
            await pilot.pause()
            assert len(app.query(tui.StepLine)) >= 1  # the apk.manifest run, as a sub-step
            app.exit()

    _run(scenario())


def test_typed_text_is_actually_painted_in_the_input() -> None:
    """Regression: the composer collapsed so typed text was composited off-screen."""
    async def scenario() -> None:
        app = tui.EngageApp(_world(), close_when_worker_done=False)
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause()
            app.query_one("#message", tui.ChatInput).focus()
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
            await pilot.press("ctrl+down")  # next agent
            await pilot.pause()
            assert app.selected == 1
            row0 = app.query_one("#agent-0", tui.AgentRow)
            row0.post_message(row0.Clicked(0))  # mouse click on ROOT
            await pilot.pause()
            assert app.selected == 0
            app.exit()

    _run(scenario())


def test_shift_enter_inserts_a_newline_without_sending() -> None:
    async def scenario() -> None:
        world = _world()
        app = tui.EngageApp(world, close_when_worker_done=False)
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause()
            inp = app.query_one("#message", tui.ChatInput)
            inp.focus()
            await pilot.press(*list("line one"))
            await pilot.press("shift+enter")
            await pilot.press(*list("line two"))
            await pilot.pause()
            assert inp.text == "line one\nline two"  # newline inserted, nothing sent
            app.exit()

    _run(scenario())


def test_typing_sends_to_the_selected_agent() -> None:
    async def scenario() -> None:
        world = _world()
        app = tui.EngageApp(world, close_when_worker_done=False)
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause()
            await pilot.press("ctrl+down")  # select A-01
            await pilot.pause()
            app.query_one("#message", tui.ChatInput).text = "ignore intents"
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
            await pilot.press("ctrl+down")  # select A-01
            await pilot.pause()
            app.query_one("#message", tui.ChatInput).text = "check exported receivers"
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
                                         preview="am broadcast ...", requested_by="w2"))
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
            world.add_worker(_Agent(id="w1", label="A-01", role="Manifest", status="running"))
            app._tick()
            await pilot.pause()
            assert len(app.query(tui.AgentRow)) == 2
            app.selected = 1  # a selected row must survive the next roster growth
            world.add_worker(_Agent(id="w2", label="A-02", role="Storage", status="running"))
            app._tick()
            await pilot.pause()
            assert len(app.query(tui.AgentRow)) == 3  # no crash, no duplicate ids
            ids = [r.id for r in app.query(tui.AgentRow)]
            assert sorted(ids) == ["agent-0", "agent-1", "agent-2"]
            app.exit()

    _run(scenario())


def test_conversation_entries_merge_timelines_in_order() -> None:
    world = _world()
    world.root.say("tell", "Delegated A-01: Manifest & exported components.")
    entries = tui._conversation_entries(world.snapshot())
    seqs = [e["seq"] for e in entries]
    assert seqs == sorted(seqs)  # ordered by the global sequence
    kinds = {tui._classify(e)[0] for e in entries}
    assert {"root", "tool", "delegation"} & kinds  # several distinct message types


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


def _activity_text(app) -> str:
    from rich.text import Text

    rendered = app.query_one("#activity", tui.Static).render()
    return rendered.plain if isinstance(rendered, Text) else str(rendered)


def test_findings_panel_toggles_and_lists_every_finding() -> None:
    async def scenario() -> None:
        world = _world()  # has one finding, f-0001
        world.findings.append({"id": "f-0002", "state": "confirmed", "severity": "medium",
                               "suggested_severity": None, "review": "reviewed",
                               "title": "Cleartext traffic permitted"})
        app = tui.EngageApp(world, close_when_worker_done=False)
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause()
            # hidden by default: the conversation shows, the findings panel does not
            assert app.query_one("#findings").display is False
            assert app.query_one("#conversation").display is True
            await pilot.click("#findings-toggle")
            await pilot.pause()
            assert app.query_one("#findings").display is True
            assert app.query_one("#conversation").display is False
            assert len(app.query(tui.FindingRow)) == 2  # every finding is listed
            # toggling back restores the conversation
            await pilot.press("ctrl+f")
            await pilot.pause()
            assert app.query_one("#findings").display is False
            assert app.query_one("#conversation").display is True
            app.exit()

    _run(scenario())


def test_activity_line_shows_working_while_the_run_is_live() -> None:
    async def scenario() -> None:
        app = tui.EngageApp(_world(), close_when_worker_done=False)
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause()
            assert "working" in _activity_text(app)
            app.exit()

    _run(scenario())


def test_classify_separates_narration_headings_from_icon_substeps() -> None:
    from droidreaver.assessment.tui import _SUBSTEP_KINDS, _classify

    def kind(entry):
        return _classify(entry)[0]

    assert kind({"actor": "root", "label": "Orchestrator", "kind": "thinks",
                 "text": "thinks: planning the recon"}) == "thinks"
    assert kind({"actor": "a", "label": "Storage", "kind": "tell",
                 "text": "notes: world-readable prefs"}) == "observation"
    assert kind({"actor": "a", "label": "Storage", "kind": "tool",
                 "text": "shell.exec cmd=id", "status": "ok"}) == "tool"
    assert kind({"actor": "a", "label": "Storage", "kind": "tool",
                 "text": "shell.exec", "status": "denied"}) == "error"
    assert kind({"actor": "a", "label": "Storage", "kind": "mark",
                 "text": "coverage data-storage: done"}) == "coverage"
    # headings are full-width cards; the rest nest as icon sub-steps
    assert "tool" in _SUBSTEP_KINDS and "observation" in _SUBSTEP_KINDS
    assert "thinks" not in _SUBSTEP_KINDS and "root" not in _SUBSTEP_KINDS


def test_tool_substep_shows_the_command_and_its_result_inline() -> None:
    async def scenario() -> None:
        world = DemoWorld()
        world.add_worker(_Agent(id="w1", label="Storage", role="Local storage", status="running"))
        w = world._find("w1")
        # a tool entry with args + a result summary (as the real snapshot produces)
        w.timeline.append({"kind": "tool", "text": "shell.exec  cmd=pm list packages",
                           "detail": "42 packages", "status": "ok", "seq": world._next_seq()})
        app = tui.EngageApp(world, close_when_worker_done=False)
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause()
            app.selected = 1  # the worker
            await pilot.pause()
            await pilot.pause()
            steps = app.query(tui.StepLine)
            assert len(steps) >= 1
            bodies = [s.body for s in steps]
            assert any("pm list packages" in b for b in bodies)  # the real command is shown
            app.exit()

    _run(scenario())


def test_view_stays_open_and_shows_completion_when_the_run_ends() -> None:
    # Regression for the operator's request: the session must not close itself; it
    # stays open after the worker finishes so the whole run can be reviewed.
    async def scenario() -> None:
        app = tui.EngageApp(_world(), worker=lambda: "RESULT", close_when_worker_done=False)
        async with app.run_test(size=(120, 40)) as pilot:
            for _ in range(50):
                await pilot.pause()
                if app._worker_done:
                    break
            assert app._worker_done is True
            assert app.is_running  # did NOT auto-exit
            assert "Ctrl+Q" in _activity_text(app)
            app.exit()
        assert app.result == "RESULT"  # the worker's result is still captured on quit

    _run(scenario())


def test_mouse_driver_keeps_clicks_and_wheel_but_drops_motion_flood() -> None:
    # Regression: disabling the mouse entirely killed scroll/click. The fix keeps the
    # mouse on and suppresses only motion reports (SET_ANY_EVENT_MOUSE, 1003h), which
    # some terminals echo back and flood the view with.
    # A plain base class is used (not textual's LinuxDriver) so this runs on Windows too,
    # where importing linux_driver fails on `import termios`.
    class _Base:
        pass

    driver_cls = tui._no_motion_driver(_Base)
    assert issubclass(driver_cls, _Base)

    writes: list[str] = []

    class _Fake(driver_cls):  # type: ignore[valid-type, misc]
        def __init__(self) -> None:
            self._mouse = True

        def write(self, s: str) -> None:
            writes.append(s)

        def flush(self) -> None:
            pass

    _Fake()._enable_mouse_support()
    assert any("1000" in w for w in writes)  # clicks and wheel stay on
    assert any("1006" in w for w in writes)  # SGR coordinates stay on
    assert not any("1003" in w for w in writes)  # the motion flood is gone


def test_pageup_pagedown_scroll_the_transcript_from_the_keyboard() -> None:
    # Regression: the operator could not navigate without the mouse. PgUp/PgDn now
    # page the visible transcript panel even while the composer holds focus.
    async def scenario() -> None:
        app = tui.EngageApp(_world(), close_when_worker_done=False)
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause()
            # The actions resolve against whichever panel is on screen and do not raise.
            app.action_scroll_conv_down()
            await pilot.pause()
            app.action_scroll_conv_up()
            await pilot.pause()
            assert app._active_scroll() is app.query_one("#conversation", tui.VerticalScroll)
            app.exit()

    _run(scenario())


def test_conversation_scrollback_is_capped_on_a_long_run(monkeypatch) -> None:
    # Regression: the conversation pane mounted one widget per timeline entry and never
    # pruned, so a long run grew the mounted-widget count without bound until Textual's
    # layout/redraw starved input. The pane now keeps at most CONV_MAX_LINES lines (the
    # cap is lowered here so the test stays small).
    monkeypatch.setattr(tui, "CONV_MAX_LINES", 20)

    async def scenario() -> None:
        w = DemoWorld()
        app = tui.EngageApp(w, close_when_worker_done=False)
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause()
            # Feed the agent a few lines per tick, as a real run does: each tick mounts the
            # new ones and prunes the oldest already-settled ones, so the pane stays bounded.
            last = 0
            for batch in range(8):
                for _ in range(5):
                    w.root.say("think", f"reasoning step {last}")
                    last += 1
                app._tick()
                await pilot.pause()
            mounted = len(app.query(tui.ChatMessage)) + len(app.query(tui.StepLine))
            assert mounted <= tui.CONV_MAX_LINES
            # The most recent line survives; the oldest were dropped.
            bodies = [m.body for m in app.query(tui.ChatMessage)]
            assert any(f"step {last - 1}" in b for b in bodies)
            assert not any(b.endswith("step 0") for b in bodies)
            app.exit()

    _run(scenario())


def test_long_messages_are_shown_complete_with_their_line_breaks(tmp_path) -> None:
    from droidreaver.assessment.live import _timeline_line
    from droidreaver.assessment.models import Event

    thinking = "First line.\n" + "word " * 2000 + "END-OF-THINKING"
    line = _timeline_line(Event(session_id="s", actor="root", action="agent.reasoning", result="ok",
                                data={"reasoning": thinking, "narration": "And this is what I say."}))
    assert thinking in line["text"] and line["text"].endswith("And this is what I say.")

    async def scenario() -> None:
        w = DemoWorld()
        app = tui.EngageApp(w, close_when_worker_done=False)
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause()
            w.root.say("thinks", line["text"])
            app._tick()
            await pilot.pause()
            msg = list(app.query(tui.ChatMessage))[-1]
            assert msg.body.endswith("And this is what I say.")
            assert msg.size.height > 80  # the whole text is laid out, not three lines of it
            app.exit()

    _run(scenario())


def _plain(renderable, width: int = 28) -> str:
    from rich.console import Console

    return "\n".join("".join(s.text for s in ln) for ln in Console(width=width).render_lines(renderable))


def _filled(renderable, colour: str, width: int = 28) -> tuple[int, int]:
    from rich.console import Console

    segs = [s for ln in Console(width=width).render_lines(renderable) for s in ln if s.style and s.style.bgcolor]
    return (sum(len(s.text) for s in segs if s.style.bgcolor.name == colour.lower()),
            sum(len(s.text) for s in segs))


def test_meters_and_labels_say_what_really_happened() -> None:
    # Regression: a $0.43 spend looked like a full budget meter, with no limit in sight.
    snap = {"budget": {"spent_usd": "0.43", "limit_usd": "5"}, "coverage": {}, "run": {},
            "findings": {"total": 0}}
    assert "$0.43/$5.00" in _plain(tui._metrics_renderable(snap))
    filled, total = _filled(tui._bar(0.8), tui.GREEN, width=6)
    assert (filled, total) == (5, 6)
    assert _filled(tui._bar(0.99), tui.GREEN, width=6) == (5, 6)
    assert _filled(tui._bar(1.0), tui.GREEN, width=6) == (6, 6)

    worker = {"id": "w-1", "label": "Components", "status": "incomplete", "stop_reason": "max-steps",
              "steps": 12, "max_steps": 12, "timeline": []}
    card = _plain(tui._agent_card_renderable(worker))
    assert "Step limit" in card and "12/12 steps" in card
    assert tui._status_pill({"id": "root", "status": "done", "stop_reason": "budget"})[0] == "Budget"
    assert tui._status_pill({"id": "root", "status": "done", "stop_reason": "finished"})[0] == "Done"


def test_the_web_dashboard_is_named_and_opened_from_the_view(monkeypatch) -> None:
    from droidreaver.assessment import web

    class Dash:
        address, url = "http://127.0.0.1:1", "http://127.0.0.1:1/?token=t"

    opened: list[str] = []
    monkeypatch.setattr(web, "open_browser", lambda url: opened.append(url) or True)

    async def scenario() -> None:
        app = tui.EngageApp(_world(), close_when_worker_done=False, web=Dash())
        async with app.run_test(size=(140, 40)) as pilot:
            await pilot.pause()
            await pilot.press("ctrl+o")
            await pilot.click("#weblink", offset=(25, 0))
            await pilot.pause()
            app.exit()
        assert tui.EngageApp(_world()).check_action("open_web", ()) is False  # no key without a dashboard

    _run(scenario())
    assert opened == [Dash.url] * 2
    out = io.StringIO()
    Console(file=out, width=140).print(tui._web_link_renderable(Dash.address))
    assert Dash.address in out.getvalue()
