"""M1 gate: scope validation, session state, policy gateway and apk.inventory."""

from __future__ import annotations

import io
import json
import sqlite3
import struct
import zipfile
from dataclasses import replace
from datetime import datetime
from pathlib import Path

import pytest
from click.testing import CliRunner

from droidreaver.assessment import gateway as gw
from droidreaver.assessment.adapters.apk_inventory import has_v2plus_signing_block, inventory
from droidreaver.assessment.gateway import (
    ParamSpec,
    ToolFailure,
    ToolGateway,
    ToolOutcome,
    ToolSpec,
)
from droidreaver.assessment.models import (
    Depth,
    ErrorCategory,
    NetworkPolicy,
    Risk,
    Scope,
    ScopeError,
    SessionStatus,
    ToolResult,
    ToolStatus,
    SUMMARY_LIMIT,
)
from droidreaver.assessment.store import (
    SessionStore,
    StoreError,
    TransitionError,
    sessions_root,
    sha256_file,
)
from droidreaver.runtime import RESERVED_COMMANDS

PKG = "com.example.app"


# -- fixtures ----------------------------------------------------------------


def _apk_bytes(extra: dict[str, bytes] | None = None) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("AndroidManifest.xml", b"\x03\x00")
        z.writestr("resources.arsc", b"r")
        z.writestr("classes.dex", b"dex\n035")
        z.writestr("classes2.dex", b"dex\n035")
        z.writestr("lib/arm64-v8a/libflutter.so", b"so")
        z.writestr("lib/arm64-v8a/libapp.so", b"so")
        z.writestr("lib/x86_64/libapp.so", b"so")
        z.writestr("META-INF/CERT.RSA", b"cert")
        z.writestr("META-INF/CERT.SF", b"sf")
        z.writestr("assets/config.json", b"{}")
        z.writestr("assets/inner.jar", b"PK")
        for name, data in (extra or {}).items():
            z.writestr(name, data)
    return buf.getvalue()


def _with_signing_block(data: bytes) -> bytes:
    """Insert a fake APK Signing Block before the central directory."""
    eocd = data.rfind(b"PK\x05\x06")
    cd_offset = struct.unpack_from("<I", data, eocd + 16)[0]
    block = b"\x00" * 24 + b"APK Sig Block 42"
    out = bytearray(data[:cd_offset] + block + data[cd_offset:])
    new_eocd = eocd + len(block)
    struct.pack_into("<I", out, new_eocd + 16, cd_offset + len(block))
    return bytes(out)


@pytest.fixture
def apk(tmp_path: Path) -> Path:
    p = tmp_path / "app.apk"
    p.write_bytes(_apk_bytes())
    return p


def _scope(apk_path: Path, **kw) -> Scope:
    base = dict(
        apk_sha256=sha256_file(apk_path),
        package_name=PKG,
        authorized_by="lab",
        confirmed_at="2026-12-10T00:00:00+00:00",
    )
    base.update(kw)
    return Scope(**base)


@pytest.fixture
def store(tmp_path: Path) -> SessionStore:
    return SessionStore(tmp_path / "sessions")


@pytest.fixture
def session_id(store: SessionStore, apk: Path) -> str:
    return store.create(apk, _scope(apk, permitted_devices=("emulator-5554",)),
                        depth=Depth.EXTENDED, droidreaver_version="test").id


@pytest.fixture
def state(store: SessionStore, session_id: str):
    with store.open(session_id) as st:
        yield st


def _apk_id(state) -> str:
    return state.artifacts(kind="apk")[0].id


def _ok_prereqs(_name: str) -> bool:
    return True


# -- scope -------------------------------------------------------------------


@pytest.mark.parametrize(
    "changes, message",
    [
        ({"apk_sha256": "abc"}, "SHA-256"),
        ({"apk_sha256": "A" * 64}, "SHA-256"),
        ({"package_name": "app"}, "application ID"),
        ({"package_name": "com.example;rm -rf"}, "application ID"),
        ({"authorized_by": "  "}, "authorized_by"),
        ({"confirmed_at": ""}, "confirmed"),
        ({"lab_hosts": ("10.0.0.5",)}, "network policy is 'none'"),
        ({"network": NetworkPolicy.LAB_ONLY}, "requires at least one lab host"),
        ({"permitted_devices": (" ",)}, "device"),
        ({"permitted_packages": ("com.ok", "bad;id")}, "permitted package"),
    ],
)
def test_invalid_scope_is_rejected(apk: Path, changes: dict, message: str) -> None:
    with pytest.raises(ScopeError, match=message):
        replace(_scope(apk), **changes).validate()


def test_scope_v2_permits_primary_and_additional_packages(apk: Path) -> None:
    scope = _scope(apk, permitted_packages=("com.example.helper", "com.example.sdk"))
    scope.validate()
    assert scope.permits_package(PKG)  # the primary target
    assert scope.permits_package("com.example.helper")
    assert not scope.permits_package("com.other.app")
    # primary first, then the extras, de-duplicated
    assert scope.packages == (PKG, "com.example.helper", "com.example.sdk")
    assert Scope.from_dict(json.loads(json.dumps(scope.to_dict()))) == scope


def test_pre_v2_scope_migrates_to_single_package(apk: Path) -> None:
    """A session persisted before Scope v2 has no permitted_packages key."""
    legacy = _scope(apk).to_dict()
    legacy.pop("permitted_packages")
    migrated = Scope.from_dict(legacy)
    assert migrated.permitted_packages == ()
    assert migrated.permits_package(PKG)
    assert not migrated.permits_package("com.other.app")


def test_valid_scope_round_trips(apk: Path) -> None:
    scope = _scope(apk, network=NetworkPolicy.LAB_ONLY, lab_hosts=("10.0.0.5",),
                   permitted_devices=("emulator-5554",), exclusions=("prod api",))
    scope.validate()
    assert Scope.from_dict(json.loads(json.dumps(scope.to_dict()))) == scope
    assert scope.permits_device("emulator-5554")
    assert not scope.permits_device("other")


# -- store -------------------------------------------------------------------


def test_create_rejects_hash_mismatch(store: SessionStore, apk: Path) -> None:
    with pytest.raises(ScopeError, match="does not match"):
        store.create(apk, _scope(apk, apk_sha256="0" * 64), depth=Depth.BASIC,
                     droidreaver_version="t")
    assert store.list_ids() == []


def test_create_rejects_unconfirmed_scope(store: SessionStore, apk: Path) -> None:
    with pytest.raises(ScopeError, match="confirmed"):
        store.create(apk, _scope(apk, confirmed_at=""), depth=Depth.BASIC,
                     droidreaver_version="t")


def test_session_created_with_traceable_apk(store, session_id, apk) -> None:
    assert store.list_ids() == [session_id]
    with store.open(session_id) as st:
        s = st.session()
        assert s.status is SessionStatus.INITIALIZING
        assert s.depth is Depth.EXTENDED
        ref = st.artifacts(kind="apk")[0]
        assert ref.sha256 == s.scope.apk_sha256 == sha256_file(apk)
        assert ref.origin == "operator"
        assert st.verify_artifact(ref)
        actions = [e.action for e in st.events()]
        assert actions[:2] == ["session.created", "artifact.stored"]


@pytest.mark.parametrize("bad", ["../etc", "s-1", "", "s-20261210T000000-ZZZZZZ"])
def test_open_rejects_bad_session_ids(store: SessionStore, bad: str) -> None:
    with pytest.raises(StoreError):
        store.open(bad)


def test_events_are_append_only(state) -> None:
    with pytest.raises(sqlite3.DatabaseError, match="append-only"):
        state._conn.execute("UPDATE events SET result = 'forged'")
    with pytest.raises(sqlite3.DatabaseError, match="append-only"):
        state._conn.execute("DELETE FROM events")


def test_status_transitions(state) -> None:
    assert state.set_status(SessionStatus.RUNNING).status is SessionStatus.RUNNING
    assert state.set_status(SessionStatus.PAUSED, reason="lunch").status is SessionStatus.PAUSED
    with pytest.raises(TransitionError):
        state.set_status(SessionStatus.COMPLETED)
    state.set_status(SessionStatus.STOPPING)
    state.set_status(SessionStatus.PARTIAL)
    with pytest.raises(TransitionError):
        state.set_status(SessionStatus.RUNNING)
    ev = state.events(action="session.status")
    assert [e.result for e in ev] == ["running", "paused", "stopping", "partial"]
    assert ev[1].data == {"from": "running", "reason": "lunch"}


def test_events_limit_returns_most_recent_in_order(state) -> None:
    state.set_status(SessionStatus.RUNNING)
    state.set_status(SessionStatus.PAUSED)
    all_events = state.events()
    last_two = state.events(limit=2)
    assert [e.seq for e in last_two] == [e.seq for e in all_events[-2:]]


def test_events_bounded_read_since_seq_and_excluding_actions(state) -> None:
    from droidreaver.assessment.models import Event

    sess = state.session().id
    for action in ("agent.started", "model.call", "tool.invoked", "model.call", "tool.invoked"):
        state.add_event(Event(session_id=sess, actor="root", action=action, result="ok", data={}))

    started = state.last_event("agent.started")
    assert started is not None
    # Only events at/after the run start, with the noisy model.call rows dropped.
    scoped = state.events(since_seq=started.seq, exclude_actions=("model.call",))
    assert [e.action for e in scoped] == ["agent.started", "tool.invoked", "tool.invoked"]
    # A bounded tail still comes back in ascending seq order.
    tail = state.events(since_seq=started.seq, exclude_actions=("model.call",), limit=1)
    assert [e.action for e in tail] == ["tool.invoked"]


def test_count_events_and_last_event(state) -> None:
    from droidreaver.assessment.models import Event

    sess = state.session().id
    state.add_event(Event(session_id=sess, actor="root", action="agent.started", result="ok", data={}))
    start = state.last_event("agent.started").seq
    for actor in ("root", "root", "w1"):
        state.add_event(Event(session_id=sess, actor=actor, action="model.call", result="ok", data={}))

    assert state.count_events("model.call", since_seq=start) == 3
    assert state.count_events("model.call", since_seq=start, actor="root") == 2
    assert state.count_events("model.call", since_seq=start + 10_000) == 0
    assert state.last_event("nope") is None


def test_sessions_root_project_vs_home(tmp_path: Path) -> None:
    project = {"_meta": {"root": str(tmp_path)}}
    assert sessions_root(project) == tmp_path / ".droidreaver" / "sessions"
    home = {"_meta": {}}
    assert sessions_root(home) == Path.home() / ".droidreaver" / "sessions"


def test_tool_result_summary_is_bounded() -> None:
    r = ToolResult("i", "t", "1", ToolStatus.OK, "now", summary="x" * (SUMMARY_LIMIT * 2))
    assert len(r.summary) <= SUMMARY_LIMIT
    assert r.summary.endswith("[truncated]")


# -- gateway -----------------------------------------------------------------


@pytest.fixture
def fake_tools(monkeypatch):
    calls: list[dict] = []

    def echo(ctx, params):
        calls.append(params)
        return ToolOutcome(summary="echoed", data={"n": params.get("n")})

    def boom(ctx, params):
        raise RuntimeError("adapter bug")

    def fail(ctx, params):
        raise ToolFailure("took too long", ErrorCategory.TIMEOUT)

    specs = [
        ToolSpec("test.echo", "1", "echo", Risk.READ_ONLY, echo,
                 params={"n": ParamSpec("int", required=False),
                         "device": ParamSpec("device", required=False)}),
        ToolSpec("test.write", "1", "changes things", Risk.CONSEQUENTIAL, echo),
        ToolSpec("test.boom", "1", "crashes", Risk.READ_ONLY, boom),
        ToolSpec("test.slow", "1", "times out", Risk.READ_ONLY, fail),
        ToolSpec("test.needs", "1", "needs jadx", Risk.READ_ONLY, echo, requires=("jadx",)),
        ToolSpec("test.pkg", "1", "acts on a package", Risk.READ_ONLY, echo,
                 params={"package": ParamSpec("package", description="application ID")}),
    ]
    for s in specs:
        monkeypatch.setitem(gw._SPECS, s.name, s)
    return calls


def test_unknown_tool_is_denied_and_logged(state) -> None:
    r = ToolGateway(state, prereq_check=_ok_prereqs).invoke("shell.exec", {"cmd": "id"})
    assert r.status is ToolStatus.DENIED
    assert r.error_category is ErrorCategory.UNKNOWN_TOOL
    ev = state.events(action="tool.denied")[-1]
    assert ev.correlation_id == r.invocation_id
    assert state.invocations()[-1]["status"] == "denied"


@pytest.mark.parametrize(
    "params, fragment",
    [
        ({"bogus": 1}, "unknown parameter"),
        ({"n": "3"}, "expected int"),
        ({"n": True}, "expected int"),
        ({"device": ""}, "non-empty"),
    ],
)
def test_invalid_params_are_denied(state, fake_tools, params, fragment) -> None:
    r = ToolGateway(state, prereq_check=_ok_prereqs).invoke("test.echo", params)
    assert r.status is ToolStatus.DENIED
    assert r.error_category is ErrorCategory.INVALID_PARAMS
    assert fragment in r.summary
    assert fake_tools == []


def test_missing_required_param(state) -> None:
    r = ToolGateway(state, prereq_check=_ok_prereqs).invoke("apk.inventory", {})
    assert r.error_category is ErrorCategory.INVALID_PARAMS
    assert "missing required parameter: apk" in r.summary


def test_tool_invoked_event_carries_the_summary_and_args(state, fake_tools) -> None:
    """The live view reads the tool summary and args from the event to show what ran."""
    r = ToolGateway(state, prereq_check=_ok_prereqs).invoke("test.echo", {"n": 2})
    assert r.status is ToolStatus.OK
    ev = state.events(action="tool.invoked")[-1]
    assert ev.correlation_id == r.invocation_id
    assert ev.data.get("summary") == r.summary == "echoed"
    assert ev.data.get("args") == "n=2"


def test_arg_preview_is_a_compact_bounded_kv() -> None:
    from droidreaver.assessment.store import _arg_preview

    assert _arg_preview({"cmd": "pm list packages", "device": "emulator-5554"}) == (
        "cmd=pm list packages  device=emulator-5554")
    assert _arg_preview({}) == ""
    assert _arg_preview({"nested": {"a": 1}, "empty": "", "none": None}) == ""  # skips non-scalars/blanks
    assert len(_arg_preview({"path": "x" * 500})) <= 140  # bounded


def test_device_outside_scope_is_denied(state, fake_tools) -> None:
    g = ToolGateway(state, prereq_check=_ok_prereqs)
    denied = g.invoke("test.echo", {"device": "attacker-phone"})
    assert denied.error_category is ErrorCategory.OUT_OF_SCOPE
    assert fake_tools == []
    ok = g.invoke("test.echo", {"device": "emulator-5554", "n": 2})
    assert ok.ok and ok.data == {"n": 2}


def test_package_outside_scope_is_denied(state, fake_tools) -> None:
    g = ToolGateway(state, prereq_check=_ok_prereqs)
    denied = g.invoke("test.pkg", {"package": "com.attacker.app"})
    assert denied.status is ToolStatus.DENIED
    assert denied.error_category is ErrorCategory.OUT_OF_SCOPE
    assert fake_tools == []
    ok = g.invoke("test.pkg", {"package": PKG})  # the primary target is in scope
    assert ok.ok


def test_consequential_tool_does_not_run_without_approval(state, fake_tools) -> None:
    # M6 slice 3 (D12): the call is queued for the operator instead of refused outright.
    r = ToolGateway(state, prereq_check=_ok_prereqs).invoke("test.write")
    assert r.status is ToolStatus.PENDING
    assert r.data["approval_id"].startswith("ap-")
    assert fake_tools == []


@pytest.mark.parametrize("status_path", [
    [SessionStatus.RUNNING, SessionStatus.PAUSED],
    [SessionStatus.CANCELLED],
])
def test_inactive_session_accepts_no_tool_work(state, fake_tools, status_path) -> None:
    for s in status_path:
        state.set_status(s)
    r = ToolGateway(state, prereq_check=_ok_prereqs).invoke("test.echo")
    assert r.error_category is ErrorCategory.POLICY_DENIED
    assert fake_tools == []


def test_missing_prerequisite_is_unavailable_not_installed(state, fake_tools) -> None:
    r = ToolGateway(state, prereq_check=lambda name: False).invoke("test.needs")
    assert r.status is ToolStatus.ERROR
    assert r.error_category is ErrorCategory.UNAVAILABLE
    assert "jadx" in r.summary
    assert fake_tools == []


def test_adapter_crash_and_timeout_are_contained(state, fake_tools) -> None:
    g = ToolGateway(state, prereq_check=_ok_prereqs)
    crash = g.invoke("test.boom")
    assert crash.status is ToolStatus.ERROR and crash.error_category is ErrorCategory.INTERNAL
    slow = g.invoke("test.slow")
    assert slow.status is ToolStatus.TIMEOUT and slow.error_category is ErrorCategory.TIMEOUT


def test_foreign_artifact_is_out_of_scope(state, store, apk) -> None:
    other = store.create(apk, _scope(apk), depth=Depth.BASIC, droidreaver_version="t")
    with store.open(other.id) as other_state:
        foreign = _apk_id(other_state)
    r = ToolGateway(state, prereq_check=_ok_prereqs).invoke("apk.inventory", {"apk": foreign})
    assert r.error_category is ErrorCategory.OUT_OF_SCOPE


def test_tampered_artifact_is_refused(state) -> None:
    ref = state.artifacts(kind="apk")[0]
    state.artifact_path(ref).write_bytes(b"tampered")
    r = ToolGateway(state, prereq_check=_ok_prereqs).invoke("apk.inventory", {"apk": ref.id})
    assert r.error_category is ErrorCategory.INTEGRITY


def test_inventory_end_to_end_is_traceable(state) -> None:
    apk_id = _apk_id(state)
    r = ToolGateway(state).invoke("apk.inventory", {"apk": apk_id})
    assert r.ok, r.summary
    assert r.tool_version == "1"
    assert r.data["dex_count"] == 2
    assert r.data["abis"] == ["arm64-v8a", "x86_64"]
    assert r.data["signing"] == ["v1"]
    assert "flutter" in r.data["framework_hints"]

    [out_id] = r.artifacts
    out = state.artifact(out_id)
    assert out.origin == r.invocation_id
    assert out.kind == "apk-inventory"
    assert state.verify_artifact(out)
    record = json.loads(state.artifact_path(out).read_text(encoding="utf-8"))
    assert record["source"] == {"artifact": apk_id, "sha256": state.artifact(apk_id).sha256}
    assert record["nested_archives"] == ["assets/inner.jar"]

    stored = [e for e in state.events(action="artifact.stored") if e.correlation_id == r.invocation_id]
    assert stored and stored[0].data["artifact"] == out_id


def test_inventory_rejects_non_apk_artifact(state) -> None:
    g = ToolGateway(state)
    first = g.invoke("apk.inventory", {"apk": _apk_id(state)})
    r = g.invoke("apk.inventory", {"apk": first.artifacts[0]})
    assert r.status is ToolStatus.ERROR
    assert r.error_category is ErrorCategory.INVALID_PARAMS


def test_register_rejects_duplicates_and_bad_types(monkeypatch) -> None:
    monkeypatch.setattr(gw, "_SPECS", dict(gw._SPECS))
    gw.register(ToolSpec("test.once", "1", "d", Risk.READ_ONLY, lambda c, p: ToolOutcome("")))
    with pytest.raises(ValueError, match="already registered"):
        gw.register(ToolSpec("test.once", "1", "d", Risk.READ_ONLY, lambda c, p: ToolOutcome("")))
    with pytest.raises(ValueError, match="unknown param type"):
        gw.register(ToolSpec("test.badtype", "1", "d", Risk.READ_ONLY, lambda c, p: ToolOutcome(""),
                             params={"x": ParamSpec("path")}))


# -- apk.inventory internals -------------------------------------------------


def test_v2plus_signing_block_detection(tmp_path: Path) -> None:
    plain = tmp_path / "plain.apk"
    plain.write_bytes(_apk_bytes())
    signed = tmp_path / "signed.apk"
    signed.write_bytes(_with_signing_block(_apk_bytes()))
    assert not has_v2plus_signing_block(plain)
    assert has_v2plus_signing_block(signed)
    rec, _ = inventory(signed)
    assert rec["signing"]["v2plus_block"] is True
    assert rec["dex"][0]["name"] == "classes.dex"


def test_inventory_warnings(tmp_path: Path) -> None:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("classes.dex", b"d")
        z.writestr("../evil.txt", b"x")
    p = tmp_path / "odd.apk"
    p.write_bytes(buf.getvalue())
    rec, warnings = inventory(p)
    text = " ".join(warnings)
    assert "AndroidManifest.xml is missing" in text
    assert "'..' paths" in text
    assert "no APK signature" in text
    assert rec["suspicious_paths"] == ["../evil.txt"]


def test_inventory_bad_zip(tmp_path: Path) -> None:
    p = tmp_path / "bad.apk"
    p.write_bytes(b"not a zip")
    with pytest.raises(ToolFailure, match="not a valid"):
        inventory(p)


# -- CLI ---------------------------------------------------------------------


@pytest.fixture
def cli_env(monkeypatch, tmp_path: Path):
    from droidreaver import session_cli

    store = SessionStore(tmp_path / "sessions")
    cfg = {"settings": {"adb_path": "adb", "api_key": "sk-secret"}, "pins": {}, "active": {}}
    monkeypatch.setattr(session_cli, "_store", lambda: (store, cfg))
    return store


def _cli(*args: str):
    from droidreaver.cli import main

    return CliRunner().invoke(main, ["--no-banner", "session", *args])


def test_session_is_a_reserved_command() -> None:
    assert "session" in RESERVED_COMMANDS


def test_cli_init_requires_confirmation(cli_env, apk) -> None:
    r = _cli("init", str(apk), "--package", PKG, "--authorized-by", "lab")
    assert r.exit_code == 2
    assert "must be confirmed" in r.output
    assert cli_env.list_ids() == []


def test_cli_init_requires_authorization_fields(cli_env, apk) -> None:
    r = _cli("init", str(apk), "--package", PKG, "--yes")
    assert r.exit_code != 0
    assert cli_env.list_ids() == []


def test_cli_init_rejects_bad_package(cli_env, apk) -> None:
    r = _cli("init", str(apk), "--package", "nope", "--authorized-by", "lab", "--yes")
    assert r.exit_code == 2
    assert "Session not created" in r.output


def test_cli_full_flow(cli_env, apk) -> None:
    r = _cli("init", str(apk), "--package", PKG, "--authorized-by", "lab", "--depth", "deep",
             "--device", "emulator-5554", "--yes")
    assert r.exit_code == 0, r.output
    [sid] = cli_env.list_ids()
    with cli_env.open(sid) as st:
        s = st.session()
        apk_id = _apk_id(st)
    assert s.depth is Depth.DEEP
    assert s.scope.permitted_devices == ("emulator-5554",)
    assert "api_key" not in s.config_snapshot["settings"]
    assert apk_id in r.output

    r = _cli("tool", sid, "apk.inventory", "-p", f"apk={apk_id}", "--json")
    assert r.exit_code == 0, r.output
    assert json.loads(r.output)["status"] == "ok"

    r = _cli("tool", sid, "apk.inventory", "-p", "apk=../../etc/passwd")
    assert r.exit_code == 1
    assert "DENIED" in r.output

    r = _cli("tool", sid, "apk.inventory", "-p", "noequals")
    assert r.exit_code != 0

    for args in (("list",), ("show", sid), ("tools",), ()):
        r = _cli(*args)
        assert r.exit_code == 0, (args, r.output)
    assert "apk.inventory" in _cli("show", sid).output


def test_cli_unknown_session(cli_env) -> None:
    assert _cli("show", "s-20261210T000000-abcdef").exit_code == 1
    assert _cli("tool", "../x", "apk.inventory").exit_code == 1


def test_new_ids_do_not_repeat_when_the_random_part_does(monkeypatch) -> None:
    from types import SimpleNamespace

    from droidreaver.assessment import models

    draws = iter(["aaaaaa", "aaaaaa", "bbbbbb"])
    monkeypatch.setattr(models, "_ids_this_second", ("", set()))
    monkeypatch.setattr(models, "datetime", SimpleNamespace(now=lambda tz: datetime(2026, 1, 2, tzinfo=tz)))
    monkeypatch.setattr(models.uuid, "uuid4", lambda: SimpleNamespace(hex=next(draws)))
    assert [models.new_id("i"), models.new_id("l")] == ["i-20260102T000000-aaaaaa", "l-20260102T000000-bbbbbb"]
