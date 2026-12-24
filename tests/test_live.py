"""M7 slice 1: the live view is read-only, counts from records and shows a run as it happens."""

from __future__ import annotations

import io
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest
from rich.console import Console

from droidreaver.assessment.live import LiveObserver, render, snapshot
from droidreaver.assessment.store import SessionState
from droidreaver.providers.mock import Reply
from tests.test_agent import _agent, _apk, _call, _happy_script, sid, state, store  # noqa: F401 (fixtures)
from tests.test_assess_cli import PKG, _cli, _finish_script, cfg_path, env  # noqa: F401 (fixtures)


def _text(renderable, width: int = 140) -> str:
    console = Console(file=io.StringIO(), width=width, record=True, color_system=None)
    console.print(renderable)
    return console.export_text()


def _events(state) -> list[tuple]:
    return [(e.seq, e.action) for e in state.events()]


def test_snapshot_of_a_new_session_has_no_run(state) -> None:
    before = _events(state)
    snap = snapshot(state)
    assert snap["run"] is None and snap["active"] is False and snap["elapsed_s"] is None
    assert snap["coverage"]["recorded"] == 0 and snap["coverage"]["expected"] == len(snap["coverage"]["unrecorded"])
    assert snap["findings"]["total"] == 0 and snap["pending_approvals"] == []
    assert snap["budget"]["limit_tokens"] == 2_000_000
    out = _text(render(snap))
    assert "DROIDREAVER" in out and PKG in out and "no activity yet" in out
    assert _events(state) == before  # reading writes nothing


def test_snapshot_mid_run_shows_an_active_run(store, sid, state) -> None:
    seen: list[dict] = []

    def look(_req):
        with store.open(sid) as other:  # a second connection, as `session watch` would use
            seen.append(snapshot(other))
        return Reply(tool_calls=(_call("finish", 9, summary="done"),))

    script = _happy_script(_apk(state))
    script.insert(3, look)
    agent, _ = _agent(state, script)
    agent.run()

    [mid] = seen
    assert mid["active"] is True and mid["session"]["status"] == "running"
    assert mid["run"]["root_calls"] == 3 and mid["run"]["reason"] is None
    assert mid["observations"] == 2
    texts = [r["text"] for r in mid["recent"]]
    assert "agent run started" in texts and any(t.startswith("apk.manifest -> ok") for t in texts)
    assert "(running)" in _text(render(mid))

    after = snapshot(state)
    assert after["active"] is False and after["run"]["reason"] == "finished"
    assert after["run"]["root_calls"] == 4 and after["run"]["model_calls"] == 4
    assert "Stopped: finished" in _text(render(after))


def test_untrusted_text_is_not_rendered_as_markup(state) -> None:
    apk = _apk(state)
    title = "[bold red]Injected[/] [link=http://x]click[/link]"
    script = [
        Reply(tool_calls=(_call("apk_manifest", 1, apk=apk),)),
        lambda req: Reply(tool_calls=(_call(
            "record_observation", 2, title=title, detail="d", component="manifest",
            evidence=[next(e.correlation_id for e in state.events(action="tool.invoked"))]),)),
        Reply(tool_calls=(_call("finish", 3, summary="s"),)),
    ]
    agent, _ = _agent(state, script)
    agent.run()
    out = _text(render(snapshot(state)), width=220)
    assert "[bold red]Injected[/]" in out


def test_observer_refreshes_on_its_own_thread_and_ends_with_a_final_frame(state) -> None:
    class FakeLive:
        def __init__(self) -> None:
            self.frames: list = []

        def update(self, renderable) -> None:
            self.frames.append(renderable)

    live = FakeLive()
    agent, _ = _agent(state, _happy_script(_apk(state)))
    with LiveObserver(state.dir, live, interval=0.05) as observer:
        agent.run()
    assert live.frames, "the observer never rendered"
    assert observer.last["active"] is False and observer.last["run"]["reason"] == "finished"


# -- CLI -------------------------------------------------------------------------


def test_watch_once_prints_the_view(env, tmp_path: Path, monkeypatch) -> None:
    store, apk, script = env
    _finish_script(script)
    monkeypatch.chdir(tmp_path)
    r = _cli("engage", "-t", str(apk), "--authorized-by", "lab", "--max-tokens", "500000", "-w", "0", "--yes")
    assert r.exit_code == 0, r.output
    [sid_] = store.list_ids()
    with store.open(sid_) as st:
        before = len(st.events())

    r = _cli("session", "watch", "--once")
    assert r.exit_code == 0, r.output
    assert "DROIDREAVER" in r.output and PKG in r.output and "Coverage: 9/9" in r.output
    assert "Stopped: finished" in r.output

    r = _cli("session", "watch", sid_)
    assert r.exit_code == 0 and "No agent run is in progress" in r.output
    with store.open(sid_) as st:
        assert len(st.events()) == before  # watching never writes


def test_run_in_a_terminal_uses_the_live_view(env, monkeypatch) -> None:
    from droidreaver import session_cli
    from droidreaver.assessment import tui

    # Without the ui extra, the terminal path falls back to the rich live view,
    # which takes over an alternate screen; the plain path never does.
    monkeypatch.setattr(tui, "available", lambda: False)
    store, apk, script = env
    r = _cli("session", "init", str(apk), "--package", PKG, "--authorized-by", "lab", "--max-tokens", "500000",
             "--yes")
    assert r.exit_code == 0, r.output
    [sid_] = store.list_ids()
    _finish_script(script)
    buf = io.StringIO()
    # legacy_windows=False so rich uses the ANSI alt-screen sequence on every
    # platform; a legacy Windows console would switch buffers via the Win32 API
    # and never emit \x1b[?1049h, which is what we assert on here.
    monkeypatch.setattr(session_cli, "console", Console(file=buf, force_terminal=True, width=140,
                                                        color_system=None, legacy_windows=False))
    # Without a page to write in, this view ends with the work.
    r = _cli("session", "run", sid_, "--yes", "--no-web")
    assert r.exit_code == 0, r.output
    out = buf.getvalue()
    assert "\x1b[?1049h" in out and "Run ended: finished" in out


def test_run_uses_the_textual_view_when_the_ui_extra_is_available(env, monkeypatch) -> None:
    # When textual is installed, the terminal path drives the Textual engage view;
    # we stub it so the test does not launch a real app, and check the wiring.
    from droidreaver import session_cli
    from droidreaver.assessment import tui

    store, apk, script = env
    r = _cli("session", "init", str(apk), "--package", PKG, "--authorized-by", "lab", "--max-tokens", "500000",
             "--yes")
    assert r.exit_code == 0, r.output
    [sid_] = store.list_ids()
    _finish_script(script)

    calls = {"n": 0}

    def fake_run_session(session_dir, *, worker, cancel=None, web=None):
        calls["n"] += 1
        assert web is not None and web.address.startswith("http://127.0.0.1:")  # served next to the view
        with ThreadPoolExecutor(1) as pool, SessionState(session_dir) as view:
            run = pool.submit(worker)
            # The run waits for the operator after the work ended; close the dashboard then.
            deadline = time.monotonic() + 20
            while not run.done() and not snapshot(view)["idle"] and time.monotonic() < deadline:
                time.sleep(0.02)
            cancel.cancel("operator quit (live view)")
            return run.result()

    monkeypatch.setattr(tui, "available", lambda: True)
    monkeypatch.setattr(tui, "run_session", fake_run_session)
    buf = io.StringIO()
    monkeypatch.setattr(session_cli, "console", Console(file=buf, force_terminal=True, width=140,
                                                        color_system=None))
    r = _cli("session", "run", sid_, "--yes")
    assert r.exit_code == 0, r.output
    assert calls["n"] == 1 and "Run ended: finished" in buf.getvalue()


@pytest.mark.parametrize("flag", ["--plain"])
def test_run_plain_keeps_the_spinner_output(env, monkeypatch, flag) -> None:
    from droidreaver import session_cli

    store, apk, script = env
    r = _cli("session", "init", str(apk), "--package", PKG, "--authorized-by", "lab", "--max-tokens", "500000",
             "--yes")
    assert r.exit_code == 0, r.output
    [sid_] = store.list_ids()
    _finish_script(script)
    buf = io.StringIO()
    # legacy_windows=False so "no alt-screen" is a real check (ANSI available) and
    # not trivially true because a legacy Windows console never emits the sequence.
    monkeypatch.setattr(session_cli, "console", Console(file=buf, force_terminal=True, width=140,
                                                        color_system=None, legacy_windows=False))
    r = _cli("session", "run", sid_, "--yes", flag)
    assert r.exit_code == 0, r.output
    out = buf.getvalue()
    assert "\x1b[?1049h" not in out and "Run ended: finished" in out  # no full-screen takeover in plain mode


# -- agent view (agent-centric timeline, 2026-12-16) --------------------------------


def test_agents_snapshot_always_has_root_with_its_timeline(state) -> None:
    from droidreaver.assessment.models import Event, SessionStatus

    state.set_status(SessionStatus.RUNNING, actor="system")
    state.add_event(Event(session_id=state.session().id, actor="root", action="agent.started", result="ok",
                          data={"provider": "zai", "model": "glm-4.6", "limits": {"max_steps": 40}}))
    state.add_event(Event(session_id=state.session().id, actor="root", action="tool.invoked", result="ok",
                          data={"tool": "apk.manifest"}))
    state.add_event(Event(session_id=state.session().id, actor="root", action="observation.recorded", result="ok",
                          data={"title": "Cleartext traffic allowed"}))
    snap = snapshot(state)
    agents = snap["agents"]
    assert agents and agents[0]["id"] == "root" and agents[0]["label"] == "Orchestrator"
    kinds = [(t["kind"], t["text"]) for t in agents[0]["timeline"]]
    assert ("tool", "apk.manifest -> ok") in kinds
    assert any(k == "tell" and "Cleartext" in txt for k, txt in kinds)


def test_snapshot_reports_a_tool_in_flight_until_it_completes(state) -> None:
    from droidreaver.assessment.models import Event, SessionStatus

    state.set_status(SessionStatus.RUNNING, actor="system")
    state.add_event(Event(session_id=state.session().id, actor="root", action="agent.started", result="ok",
                          data={"provider": "zai", "model": "glm-4.6", "limits": {"max_steps": 40}}))
    # A tool has started but not yet produced any further event: it is running now.
    state.add_event(Event(session_id=state.session().id, actor="root", action="agent.tool_start", result="ok",
                          data={"tool": "arsenal.run_dynamic", "args": "tool=frida  args=-U -f com.example.app"}))
    snap = snapshot(state)
    assert snap["in_flight"] is not None
    assert snap["in_flight"]["tool"] == "arsenal.run_dynamic"
    assert "frida" in snap["in_flight"]["args"]

    # Once the call completes (a newer event for that actor), nothing is in flight.
    state.add_event(Event(session_id=state.session().id, actor="root", action="tool.invoked", result="ok",
                          data={"tool": "arsenal.run_dynamic"}))
    assert snapshot(state)["in_flight"] is None


def test_agent_view_renders_a_selectable_roster_and_the_selected_timeline(state) -> None:
    from droidreaver.assessment.live_controls import LiveController
    from droidreaver.assessment.models import Event, SessionStatus

    state.set_status(SessionStatus.RUNNING, actor="system")
    state.add_event(Event(session_id=state.session().id, actor="root", action="agent.started", result="ok",
                          data={"limits": {"max_steps": 40}}))
    state.add_event(Event(session_id=state.session().id, actor="root", action="observation.recorded", result="ok",
                          data={"title": "A noteworthy thing"}))
    snap = snapshot(state)
    c = LiveController()
    assert c.mode == "agents"  # the agent view is the default
    out = _text(render(snap, pane=c.pane(snap), footer=c.footer()), width=110)
    assert "Agents" in out and "Orchestrator" in out
    assert "say" in out and "A noteworthy thing" in out
    assert "[g] agents" in out


def test_observer_skips_redundant_redraws_to_avoid_flicker(state) -> None:
    from droidreaver.assessment.live import LiveObserver
    from droidreaver.assessment.live_controls import LiveController
    from droidreaver.assessment.models import Event, SessionStatus

    state.set_status(SessionStatus.RUNNING, actor="system")
    state.add_event(Event(session_id=state.session().id, actor="root", action="agent.started", result="ok",
                          data={"limits": {"max_steps": 40}}))

    class _FakeLive:
        def __init__(self) -> None:
            self.console = Console(file=io.StringIO(), width=120, height=40, force_terminal=True)
            self.updates = 0

        def update(self, *_a, **_k) -> None:
            self.updates += 1

    live = _FakeLive()
    obs = LiveObserver(state.dir, live, controller=LiveController(), dashboard=True)
    obs._frame(state)
    obs._frame(state)  # nothing changed: must not redraw again
    assert live.updates == 1
    obs.controller.selected = 1  # a control changed: redraw once
    obs._frame(state)
    assert live.updates == 2


def test_full_screen_dashboard_shows_header_sidebar_and_conversation(state) -> None:
    from droidreaver.assessment.live_controls import LiveController, render_dashboard
    from droidreaver.assessment.models import Event, SessionStatus

    state.set_status(SessionStatus.RUNNING, actor="system")
    state.add_event(Event(session_id=state.session().id, actor="root", action="agent.started", result="ok",
                          data={"provider": "zai", "model": "glm-4.6", "limits": {"max_steps": 40}}))
    state.add_event(Event(session_id=state.session().id, actor="root", action="observation.recorded", result="ok",
                          data={"title": "A noteworthy thing"}))
    snap = snapshot(state)
    out = _text(render_dashboard(snap, LiveController(allow_quit=True), height=40, width=120))
    assert "DROIDREAVER" in out        # status header
    assert "Agents" in out and "Orchestrator" in out   # named-agent sidebar
    assert "Conversation" in out       # big main pane
    assert "A noteworthy thing" in out
    assert "[q] quit" in out           # key legend


def test_agent_tree_colours_root_workers_and_awaiting(state) -> None:
    from droidreaver.assessment.live import _agents_and_timelines
    from droidreaver.assessment.live_controls import LiveController, _agent_style, _agents_pane

    run = {"stopped_at": None, "root_calls": 5, "max_steps": 40}
    workers = [
        {"id": "a-1", "status": "completed", "objective": "Manifest", "steps": 8, "max_steps": 12},
        {"id": "a-2", "status": "running", "objective": "Storage", "steps": 4, "max_steps": 12},
        {"id": "a-3", "status": "failed", "objective": "Native", "steps": 2, "max_steps": 12},
    ]
    agents = _agents_and_timelines([], workers, run, awaiting={"a-2"})
    assert agents[0]["id"] == "root" and agents[0]["status"] == "running"
    assert _agent_style(agents[0])[1] == "green"
    a2 = next(a for a in agents if a["id"] == "a-2")
    assert a2["awaiting"] is True and _agent_style(a2)[1] == "yellow"  # awaiting wins over running
    a3 = next(a for a in agents if a["id"] == "a-3")
    assert _agent_style(a3)[1] == "red"
    out = _text(_agents_pane(LiveController(), agents), width=110)
    # agents get short role names (Orchestrator + area/objective-derived), not A-01
    assert agents[0]["label"] == "Orchestrator" and a2["label"] == "Storage"
    assert "Orchestrator" in out and "Storage" in out and "approve" in out


def test_results_summary_is_counts_only(state) -> None:
    from droidreaver.assessment.live import results_summary, render_summary

    snap = snapshot(state)
    lines = results_summary(snap)
    assert any(l.startswith("Status:") for l in lines)
    assert any("Findings:" in l for l in lines)
    assert any("Coverage:" in l for l in lines)
    out = _text(render_summary(snap))
    assert "Results" in out


# -- operator messages in the live view (engage regression, 2026-12-18) --------------


def test_operator_message_and_agent_reply_show_in_the_addressed_agents_timeline(state) -> None:
    """Regression: a message typed in the engage view was stored but never shown, and the
    agent's answer was not recorded, so the operator saw neither."""
    from droidreaver.assessment.agent import OPERATOR_INSTRUCTION
    from droidreaver.assessment.models import Event

    apk = _apk(state)
    sent: list[dict] = []

    def send_note(_req):
        state.add_event(Event(session_id=state.session().id, actor="operator",
                              action=OPERATOR_INSTRUCTION, result="root", data={"text": "check the webviews"}))
        sent.append(snapshot(state))
        return Reply(tool_calls=(_call("apk_inventory", 1, apk=apk),))

    script = [
        send_note,
        Reply(content="Understood: I will look at the WebView settings next.",
              tool_calls=(_call("apk_inventory", 2, apk=apk),)),
        Reply(content="unrelated narration", tool_calls=(_call("finish", 3, summary="done"),)),
    ]
    agent, _ = _agent(state, script)
    agent.run()

    # Shown right after sending, before the agent has read it.
    [mid] = sent
    root_mid = [e["text"] for e in mid["agents"][0]["timeline"]]
    assert "operator: check the webviews" in root_mid

    texts = [e["text"] for e in snapshot(state)["agents"][0]["timeline"]]
    assert "received your message" in texts
    assert "replies: Understood: I will look at the WebView settings next." in texts
    # M9.4: every turn's narration is now surfaced as a "thinks" line (reasoning visibility),
    # in addition to the dedicated "replies:" line for the answer to an operator instruction.
    assert any(t == "thinks: unrelated narration" for t in texts)


def test_a_message_to_all_agents_shows_in_every_agents_timeline(state) -> None:
    from droidreaver.assessment.live import _agents_and_timelines
    from droidreaver.assessment.models import Event

    state.add_event(Event(session_id=state.session().id, actor="operator", action="operator.instruction",
                          result="all", data={"text": "stay on static analysis"}))
    workers = [{"id": "w-1", "objective": "manifest", "status": "running", "steps": 0, "max_steps": 5}]
    agents = _agents_and_timelines(state.events(), workers, None)
    for ag in agents:
        assert [e["text"] for e in ag["timeline"]] == ["operator: stay on static analysis"]


def test_reasoning_event_shows_as_a_thinks_line_in_timeline_and_feed() -> None:
    from droidreaver.assessment.live import _feed_line, _timeline_line
    from droidreaver.assessment.models import Event

    e = Event(session_id="s", actor="root", action="agent.reasoning", result="ok",
              data={"reasoning": "The manifest marks the app debuggable, so I will confirm it.",
                    "narration": "Checking the manifest."})
    line = _timeline_line(e)
    assert line["kind"] == "thinks" and line["text"].startswith("thinks:")
    assert "debuggable" in line["text"]
    assert _feed_line(e).startswith("thinks:")


def test_reasoning_falls_back_to_narration_when_no_thinking_channel() -> None:
    from droidreaver.assessment.live import _timeline_line
    from droidreaver.assessment.models import Event

    e = Event(session_id="s", actor="root", action="agent.reasoning", result="ok",
              data={"narration": "Looking at exported components next."})
    line = _timeline_line(e)
    assert line["kind"] == "thinks" and "exported components" in line["text"]


def test_tool_timeline_carries_the_tool_summary_as_detail() -> None:
    """The live view shows what a tool actually did/returned, not only its status."""
    from droidreaver.assessment.live import _timeline_line
    from droidreaver.assessment.models import Event

    e = Event(session_id="s", actor="root", action="tool.invoked", result="ok",
              data={"tool": "apk.manifest", "summary": "read AndroidManifest.xml: 3 exported activities"})
    line = _timeline_line(e)
    assert line["kind"] == "tool"
    assert line["text"] == "apk.manifest -> ok"
    assert line["detail"] == "read AndroidManifest.xml: 3 exported activities"


def test_tool_timeline_has_no_detail_when_there_is_no_summary() -> None:
    from droidreaver.assessment.live import _timeline_line
    from droidreaver.assessment.models import Event

    e = Event(session_id="s", actor="root", action="tool.invoked", result="ok",
              data={"tool": "apk.manifest"})
    assert "detail" not in _timeline_line(e)


def test_tool_timeline_shows_the_concrete_action_from_args() -> None:
    """When the call has arguments, the timeline shows the real action (the command/file),
    plus its status and a detail line, so the operator sees what actually ran."""
    from droidreaver.assessment.live import _timeline_line
    from droidreaver.assessment.models import Event

    e = Event(session_id="s", actor="root", action="tool.invoked", result="ok",
              data={"tool": "shell.exec", "args": "cmd=pm list packages", "summary": "42 packages"})
    line = _timeline_line(e)
    assert line["kind"] == "tool"
    assert "shell.exec" in line["text"] and "pm list packages" in line["text"]
    assert line["status"] == "ok"
    assert line["detail"] == "42 packages"


def test_short_agent_names_are_role_based_and_unique() -> None:
    from droidreaver.assessment.live import _agents_and_timelines

    run = {"stopped_at": None, "root_calls": 0, "max_steps": 5}
    workers = [
        {"id": "a", "status": "running", "objective": "x", "areas": ["data-storage"], "steps": 0, "max_steps": 5},
        {"id": "b", "status": "running", "objective": "x", "areas": ["data-storage"], "steps": 0, "max_steps": 5},
        {"id": "c", "status": "running", "objective": "Inspect the Network TLS configuration", "areas": [],
         "steps": 0, "max_steps": 5},
    ]
    labels = [a["label"] for a in _agents_and_timelines([], workers, run)]
    assert labels[0] == "Orchestrator"            # root, not ROOT
    assert labels[1] == "Storage"                 # from the primary area
    assert labels[2] == "Storage-2"               # deduplicated
    assert labels[3] == "Network"                 # derived from the objective (skips the verb/article)


def test_snapshot_counts_model_calls_since_the_current_run_start(state) -> None:
    """The step/model-call counters come from the current run only, via COUNT queries -
    not from the whole (pre-run) event history."""
    from droidreaver.assessment.models import Event, SessionStatus

    sess = state.session().id
    # A previous, finished run leaves events behind. They must not count toward this run.
    state.add_event(Event(session_id=sess, actor="root", action="agent.started", result="ok",
                          data={"provider": "zai", "model": "old", "limits": {"max_steps": 9}}))
    state.add_event(Event(session_id=sess, actor="root", action="model.call", result="ok", data={}))
    state.add_event(Event(session_id=sess, actor="root", action="agent.stopped", result="completed", data={}))

    state.set_status(SessionStatus.RUNNING, actor="system")
    state.add_event(Event(session_id=sess, actor="root", action="agent.started", result="ok",
                          data={"provider": "zai", "model": "glm-4.6", "limits": {"max_steps": 40}}))
    for _ in range(3):
        state.add_event(Event(session_id=sess, actor="root", action="model.call", result="ok", data={}))
    state.add_event(Event(session_id=sess, actor="w1", action="model.call", result="ok", data={}))

    snap = snapshot(state)
    assert snap["run"]["model"] == "glm-4.6"           # the latest run, not the old one
    assert snap["run"]["model_calls"] == 4             # 3 root + 1 worker, only this run
    assert snap["run"]["root_calls"] == 3              # worker call excluded from root count
    assert snap["run"]["reason"] is None and snap["active"] is True


def test_snapshot_read_is_bounded_to_a_recent_tail(state, monkeypatch) -> None:
    """A long run must not re-read the whole event table each tick: snapshot asks the
    store for only the recent tail (plus COUNTs), never an unbounded load."""
    from droidreaver.assessment import live
    from droidreaver.assessment.models import Event, SessionStatus

    sess = state.session().id
    state.set_status(SessionStatus.RUNNING, actor="system")
    state.add_event(Event(session_id=sess, actor="root", action="agent.started", result="ok",
                          data={"limits": {"max_steps": 400}}))
    for i in range(50):
        state.add_event(Event(session_id=sess, actor="root", action="tool.invoked", result="ok",
                              data={"tool": f"t{i}"}))

    calls: list[dict] = []
    real_events = state.events

    def spy(**kwargs):
        calls.append(kwargs)
        return real_events(**kwargs)

    monkeypatch.setattr(state, "events", spy)
    monkeypatch.setattr(live, "SNAPSHOT_TAIL", 10)
    snap = snapshot(state, tail=10)

    # The one events() read was bounded (a limited tail, scoped to the current run) and
    # dropped the high-volume model.call rows.
    assert len(calls) == 1
    assert calls[0]["limit"] == 10
    assert calls[0]["since_seq"] is not None
    assert "model.call" in tuple(calls[0]["exclude_actions"])
    # Only the tail is kept, newest last.
    tools = [t["text"] for t in snap["agents"][0]["timeline"]]
    assert tools[-1] == "t49 -> ok" and len(tools) <= 10
