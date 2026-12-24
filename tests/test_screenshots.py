"""Pictures of the device screen as report evidence (device.screenshot, opt-in with --screenshots)."""

from __future__ import annotations

import struct
import zlib
from pathlib import Path
from types import SimpleNamespace

import pytest
from click.testing import CliRunner

from droidreaver import console_session as cs
from droidreaver.assessment.adapters import device_screenshot as ds
from droidreaver.assessment.agent import SupervisedAgent, default_tools
from droidreaver.assessment.budget import Ledger
from droidreaver.assessment.gateway import ToolGateway
from droidreaver.assessment.llm import AccountedModel
from droidreaver.assessment.models import Depth, ErrorCategory, Scope, ScopeError, SessionStatus, ToolStatus
from droidreaver.assessment.report import build_report, choose_pictures, load_pictures, render_markdown
from droidreaver.assessment.store import SessionStore, StoreError, sha256_file
from droidreaver.providers import Role, ToolCall
from droidreaver.providers.mock import MockProvider, Reply
from tests.axml_builder import fixture_apk
from tests.test_device_tools import OTHER, PKG, SERIAL, FakeAdb, _scenario

FOCUS = "raw:-s emulator-5554 shell dumpsys window displays"
RESUMED = "raw:-s emulator-5554 shell dumpsys activity activities"
CAPTION = "ExportedActivity started without login"


def make_png(width: int = 60, height: int = 120, seed: int = 7) -> bytes:
    """A small valid RGB picture that does not compress to almost nothing."""
    def chunk(kind: bytes, body: bytes) -> bytes:
        return struct.pack(">I", len(body)) + kind + body + struct.pack(">I", zlib.crc32(kind + body))

    rows = b"".join(b"\0" + bytes((x * y * seed + x) % 256 for x in range(width * 3)) for y in range(height))
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(rows)) + chunk(b"IEND", b""))


def focus(component: str) -> dict:
    return {"out": f"Display: mDisplayId=0\n  mCurrentFocus=Window{{7c1a2b9 u0 {component}}}\n"}


@pytest.fixture
def store(tmp_path: Path) -> SessionStore:
    return SessionStore(tmp_path / "sessions")


def _open(store, tmp_path, **scope):
    apk = tmp_path / "app.apk"
    apk.write_bytes(fixture_apk())
    kw = {"permitted_devices": (SERIAL,), "screenshots": True, **scope}
    s = store.create(apk, Scope(sha256_file(apk), PKG, "lab", confirmed_at="t", **kw),
                     depth=Depth.BASIC, droidreaver_version="t")
    st = store.open(s.id)
    st.set_status(SessionStatus.RUNNING, actor="system")
    return st


@pytest.fixture
def state(store, tmp_path):
    with _open(store, tmp_path) as st:
        yield st


@pytest.fixture
def device(tmp_path, monkeypatch, state):
    """A fake adb for the checks and a fake screencap; ``device.png`` is what the screen returns."""
    adb = FakeAdb(tmp_path, monkeypatch)

    def show(component: str = f"{PKG}/{PKG}.ExportedActivity", **extra) -> None:
        adb.set(_scenario("0" * 64, **{FOCUS: focus(component), **extra}))

    fake = SimpleNamespace(png=make_png(), show=show, adb=adb, captures=0, on_capture=lambda: None)

    def run(argv, **kw):
        assert argv[-3:] == ["exec-out", "screencap", "-p"]
        fake.captures += 1
        fake.on_capture()
        return SimpleNamespace(returncode=0, stdout=fake.png, stderr=b"")

    monkeypatch.setattr(ds, "_config", lambda: {})
    monkeypatch.setattr(cs, "adb_path", lambda cfg: "adb")
    monkeypatch.setattr(cs, "build_run_env", lambda cfg: {})
    monkeypatch.setattr(cs.subprocess, "run", run)
    show()
    return fake


def shoot(state, caption: str = CAPTION, device: str = SERIAL):
    return ToolGateway(state, prereq_check=lambda n: True).invoke(
        "device.screenshot", {"device": device, "caption": caption}, actor="root")


def _finding(state, evidence: list[str], supporting: list[str]) -> str:
    sid = state.session().id
    obs = state.add_observation(session_id=sid, actor="root", title="Exported", detail="d", component="c",
                                evidence=evidence)
    return state.propose_finding(session_id=sid, actor="root", title="Exported activity", claim="c", component="c",
                                 confidence="high", observations=[obs], supporting=supporting)


def _list(state) -> str:
    return ToolGateway(state, prereq_check=lambda n: True).invoke("device.list", {}).invocation_id


# -- opt-in ------------------------------------------------------------------------------


def test_the_tool_is_offered_only_when_the_session_opted_in(store, tmp_path) -> None:
    base = Scope("0" * 64, PKG, "lab", confirmed_at="t", permitted_devices=(SERIAL,))
    assert "device.screenshot" not in default_tools(base)
    assert Scope.from_dict(base.to_dict()).screenshots is False
    on = Scope("0" * 64, PKG, "lab", confirmed_at="t", permitted_devices=(SERIAL,), screenshots=True)
    assert "device.screenshot" in default_tools(on)
    assert Scope.from_dict(on.to_dict()).screenshots is True
    with pytest.raises(ScopeError, match="screenshots need"):
        Scope("0" * 64, PKG, "lab", confirmed_at="t", screenshots=True).validate()


def test_a_direct_call_without_the_flag_takes_no_picture(store, tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(cs.subprocess, "run", lambda *a, **k: pytest.fail("captured"))
    with _open(store, tmp_path, screenshots=False) as st:
        r = shoot(st)
    assert r.status is ToolStatus.ERROR and r.error_category is ErrorCategory.POLICY_DENIED


def test_the_console_no_longer_offers_screenshots(state) -> None:
    r = ToolGateway(state, prereq_check=lambda n: True).invoke("console.exec", {"verb": "screenshot"})
    assert r.status is ToolStatus.ERROR and r.error_category is ErrorCategory.INVALID_PARAMS


# -- capture -----------------------------------------------------------------------------


def test_a_picture_is_stored_with_what_was_measured(state, device) -> None:
    r = shoot(state, "  Exported\n screen ")
    assert r.status is ToolStatus.OK, r.summary
    [aid] = r.artifacts
    art = state.artifact(aid)
    assert art.kind == ds.SCREENSHOT_KIND and state.artifact_path(art).read_bytes() == device.png
    d = r.data
    assert (d["caption"], d["width"], d["height"], d["mime"]) == ("Exported screen", 60, 120, "image/png")
    assert d["activity"] == f"{PKG}/{PKG}.ExportedActivity" and d["device"] == SERIAL and r.warnings == []


def test_a_device_outside_the_scope_is_refused(state, device) -> None:
    r = shoot(state, device=OTHER)
    assert r.status is ToolStatus.DENIED and device.captures == 0


@pytest.mark.parametrize("front", ["com.other.chat/.Inbox", "NotificationShade"])
def test_nothing_is_captured_while_something_else_is_in_front(state, device, front) -> None:
    device.show(front)
    r = shoot(state)
    assert r.status is ToolStatus.ERROR and device.captures == 0 and r.artifacts == []
    assert "com.other.chat" not in r.summary


def test_the_picture_is_dropped_when_another_app_came_to_the_front_meanwhile(state, device) -> None:
    device.on_capture = lambda: device.show("com.other.chat/.Inbox")
    r = shoot(state)
    assert device.captures == 1 and r.status is ToolStatus.ERROR
    assert state.artifacts(kind=ds.SCREENSHOT_KIND) == []


def test_a_popup_is_judged_by_the_resumed_activity(state, device) -> None:
    device.show("PopupWindow:1a2b", **{RESUMED: {
        "out": f"  topResumedActivity=ActivityRecord{{5f u0 {PKG}/.Main t12}}\n"}})
    assert shoot(state).data["activity"] == f"{PKG}/.Main"
    device.show("PopupWindow:1a2b", **{RESUMED: {"out": "nothing useful"}})
    r = shoot(state)
    assert r.status is ToolStatus.OK and r.data["activity"] is None and "could not tell" in r.warnings[0]


def test_an_almost_blank_picture_carries_a_warning(state, device) -> None:
    row = b"\0" * (1 + 400 * 3)
    blank = make_png()[:8]
    for kind, body in ((b"IHDR", struct.pack(">IIBBBBB", 400, 800, 8, 2, 0, 0, 0)),
                       (b"IDAT", zlib.compress(row * 800)), (b"IEND", b"")):
        blank += struct.pack(">I", len(body)) + kind + body + struct.pack(">I", zlib.crc32(kind + body))
    device.png = blank
    r = shoot(state)
    assert r.status is ToolStatus.OK and "FLAG_SECURE" in r.warnings[0]


def test_text_before_the_image_is_removed_and_broken_images_are_refused(state, device) -> None:
    good = device.png
    device.png = b"[Warning] Multiple displays were found\n" + good
    [aid] = shoot(state).artifacts
    assert state.artifact_path(state.artifact(aid)).read_bytes() == good
    device.png = good[:-20]
    assert "incomplete" in shoot(state).summary
    device.png = b"error: no display"
    assert "did not return a PNG" in shoot(state).summary


def test_a_session_has_a_picture_limit(state, device, monkeypatch) -> None:
    monkeypatch.setattr(ds, "MAX_PER_SESSION", 1)
    assert shoot(state).status is ToolStatus.OK
    r = shoot(state)
    assert r.status is ToolStatus.ERROR and "limit" in r.summary and device.captures == 1


# -- the agent ---------------------------------------------------------------------------


def _agent(state, script):
    Ledger(state).set_limits(max_cost_micros=None, max_tokens=2_000_000)
    provider = MockProvider(script)
    model = AccountedModel(state, provider, pricing=None, max_retries=0)
    return SupervisedAgent(state, model, gateway=ToolGateway(state, prereq_check=lambda n: True)), provider


def test_the_agent_is_told_how_to_use_pictures_and_may_repeat_a_call(state, device) -> None:
    call = {"device": SERIAL, "caption": CAPTION}
    agent, provider = _agent(state, [
        Reply(tool_calls=(ToolCall("c1", "device_screenshot", call),)),
        Reply(tool_calls=(ToolCall("c2", "device_screenshot", call),)),
        Reply(tool_calls=(ToolCall("c3", "finish", {"summary": "done"}),)),
    ])
    agent.run()
    system = next(m.content for m in provider.requests[0].messages if m.role is Role.SYSTEM)
    assert "You cannot see the picture" in system
    assert device.captures == 2  # the screen changes, so the second call is not answered from the first


def test_without_the_flag_the_agent_hears_nothing_about_pictures(store, tmp_path) -> None:
    with _open(store, tmp_path, screenshots=False) as st:
        agent, _ = _agent(st, [])
        assert "device_screenshot" not in agent._gateway_tools
        assert "asked for pictures" not in agent._system_prompt()


def test_a_picture_alone_cannot_confirm_a_finding(state, device) -> None:
    shot = shoot(state).invocation_id
    fid = _finding(state, [shot], [shot])
    with pytest.raises(StoreError, match="cannot confirm a finding by itself"):
        state.update_finding(fid, actor="root", state="confirmed", reason="see picture")
    state.update_finding(fid, actor="root", state="confirmed", reason="tool run", supporting=[_list(state)])


# -- the report --------------------------------------------------------------------------


def test_a_finding_lists_the_pictures_it_cites(state, device) -> None:
    first, second, unused = shoot(state), shoot(state, "Second screen"), shoot(state, "Not used")
    # One cited by its run in the finding, one by its artifact in the observation.
    _finding(state, [_list(state), second.artifacts[0]], [first.invocation_id])
    report = build_report(state)
    pics = report["findings"][0]["pictures"]
    assert [p["id"] for p in pics] == [first.artifacts[0], second.artifacts[0]]
    assert pics[0]["caption"] == CAPTION and pics[0]["intact"] and pics[0]["client_ok"] is False
    assert load_pictures(state, report) == {p["id"]: device.png for p in pics}
    text = "\n".join(report["limitations"])
    assert unused.invocation_id in text and "cannot see the pictures" in text
    md = render_markdown(report)
    assert CAPTION in md and pics[0]["path"] in md


def test_a_changed_picture_file_is_not_shown(state, device) -> None:
    shot = shoot(state)
    _finding(state, [_list(state)], [shot.invocation_id])
    state.artifact_path(state.artifact(shot.artifacts[0])).write_bytes(make_png(seed=9))
    report = build_report(state)
    assert report["findings"][0]["pictures"][0]["intact"] is False and load_pictures(state, report) == {}


@pytest.mark.parametrize("redacted, wanted, shown, client_ok", [
    (False, None, True, False), (True, None, False, False), (True, True, True, True), (False, False, False, False)])
def test_redacted_reports_leave_pictures_out_unless_asked(state, device, redacted, wanted, shown, client_ok) -> None:
    _finding(state, [_list(state)], [shoot(state).invocation_id])
    report = build_report(state)
    left_out = choose_pictures(report, redacted=redacted, wanted=wanted)
    pics = report["findings"][0]["pictures"]
    assert bool(pics) is shown and left_out == (0 if shown else 1)
    assert all(p["client_ok"] is client_ok for p in pics)
    assert any("left out of this report" in x for x in report["limitations"]) is not shown


# -- the commands ------------------------------------------------------------------------


@pytest.mark.parametrize("command", ["init", "engage"])
def test_the_flag_needs_a_device(command, tmp_path, monkeypatch) -> None:
    from droidreaver.cli import main

    monkeypatch.chdir(tmp_path)
    cfg = tmp_path / "droidreaver.toml"
    cfg.write_text('[agent]\nprovider = "mock"\nmodel = "m"\n', encoding="utf-8")
    monkeypatch.setattr("droidreaver.config.default_config_path", lambda: cfg)
    apk = tmp_path / "app.apk"
    apk.write_bytes(fixture_apk())
    args = {"init": ["session", "init", str(apk), "--package", PKG],
            "engage": ["engage", "-t", str(apk), "--plain"]}[command]
    r = CliRunner().invoke(main, ["--no-banner", *args, "--authorized-by", "lab", "--screenshots", "-y"])
    assert r.exit_code == 2 and "--screenshots needs" in r.output


def test_pictures_reach_every_layout_and_stay_out_of_a_client_report(state, device, monkeypatch, tmp_path) -> None:
    import base64
    import io
    import zipfile

    from droidreaver import session_cli
    from droidreaver.cli import main

    fid = _finding(state, [_list(state)], [shoot(state).invocation_id])
    state.review_finding(fid, actor="operator", verdict="accepted", reason="ok")
    state.set_status(SessionStatus.PAUSED, actor="operator")
    store = SessionStore(tmp_path / "sessions")
    monkeypatch.setattr(session_cli, "_store", lambda: (store, {"settings": {}, "agent": {}}))
    image = base64.b64encode(device.png).decode()

    def render(fmt: str, *args: str) -> bytes:
        out = tmp_path / f"r.{fmt}"
        r = CliRunner().invoke(main, ["--no-banner", "session", "report", state.session().id, "--format", fmt,
                                      "-o", str(out), *args])
        assert r.exit_code == 0, r.output
        return out.read_bytes()

    def docx_has_it(data: bytes) -> bool:
        z = zipfile.ZipFile(io.BytesIO(data))
        return any(z.read(n) == device.png for n in z.namelist())

    client = ("--audience", "client")
    assert image in render("html").decode() and docx_has_it(render("docx"))
    assert image not in render("html", "--no-pictures").decode()
    assert image not in render("html", *client).decode() and not docx_has_it(render("docx", *client))
    assert image in render("html", *client, "--pictures").decode()
    assert docx_has_it(render("docx", *client, "--pictures"))


def test_reports_from_the_web_dashboard_have_the_pictures_unless_redacted(state, device) -> None:
    import base64

    from droidreaver.assessment.web import build_report_file

    _finding(state, [_list(state)], [shoot(state).invocation_id])
    image = base64.b64encode(device.png)
    assert image in build_report_file(state.dir, "html", False)[0]
    assert image not in build_report_file(state.dir, "html", True)[0]
