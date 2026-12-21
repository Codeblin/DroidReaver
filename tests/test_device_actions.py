"""M6 slice 5: approval-gated non-root dynamic testing (decisions D11, D12).

Like the slice 4 tests, adb is a small Python script answering from a scenario
file, so ``proc.run_argv`` runs for real with no device. The consequential
device actions go through the full queue -> operator approval -> system run
path. Nothing here talks to a real device.
"""

from __future__ import annotations

import json
import sys
import textwrap
from pathlib import Path

import pytest

from droidreaver.assessment.adapters import device_actions as da
from droidreaver.assessment.adapters import device_tools as dt
from droidreaver.assessment.agent import (
    DEVICE_ACTION_TOOLS,
    DEVICE_TOOLS,
    SupervisedAgent,
    default_tools,
)
from droidreaver.assessment.budget import Ledger
from droidreaver.assessment.gateway import ToolGateway, get_spec
from droidreaver.assessment.llm import AccountedModel
from droidreaver.assessment.models import (
    OPERATOR_ACTOR,
    Depth,
    ErrorCategory,
    Risk,
    Scope,
    SessionStatus,
    ToolStatus,
)
from droidreaver.assessment.store import SessionStore, sha256_file
from droidreaver.providers import Role, ToolCall
from droidreaver.providers.mock import MockProvider, Reply
from tests.axml_builder import fixture_apk
from tests.test_device_tools import DUMPSYS, PKG, SERIAL, _scenario

OTHER = "R58M123ABC"
S = f"-s {SERIAL} "

# A fake adb that answers from a scenario by exact argument match, and also handles
# `adb backup` by writing a file of a configured size to the -f path.
FAKE_ADB = textwrap.dedent("""
    import json, os, sys, time
    args = sys.argv[1:]
    with open(os.environ["DR_FAKE_ADB_LOG"], "a", encoding="utf-8") as f:
        f.write(json.dumps(args) + "\\n")
    if "backup" in args:
        time.sleep(float(os.environ.get("DR_FAKE_BACKUP_SLEEP", "0")))
        path = args[args.index("-f") + 1]
        with open(path, "wb") as fh:
            fh.write(b"X" * int(os.environ.get("DR_FAKE_BACKUP_SIZE", "5000")))
        sys.exit(int(os.environ.get("DR_FAKE_BACKUP_RC", "0")))
    with open(os.environ["DR_FAKE_ADB"], encoding="utf-8") as f:
        scenario = json.load(f)
    r = scenario.get(" ".join(args), {"rc": 1, "err": "fake adb: no answer for " + " ".join(args)})
    sys.stdout.write(r.get("out", ""))
    sys.stderr.write(r.get("err", ""))
    sys.exit(r.get("rc", 0))
""")


class FakeAdb:
    def __init__(self, tmp_path: Path, monkeypatch) -> None:
        self.script = tmp_path / "fake_adb.py"
        self.script.write_text(FAKE_ADB, encoding="utf-8")
        self.file = tmp_path / "scenario.json"
        self.log = tmp_path / "adb-calls.jsonl"
        self.log.write_text("", encoding="utf-8")
        monkeypatch.setenv("DR_FAKE_ADB", str(self.file))
        monkeypatch.setenv("DR_FAKE_ADB_LOG", str(self.log))
        monkeypatch.setattr(dt, "_adb_base", lambda: [sys.executable, str(self.script)])

    def set(self, scenario: dict) -> None:
        self.file.write_text(json.dumps(scenario), encoding="utf-8")

    def calls(self) -> list[list[str]]:
        return [json.loads(l) for l in self.log.read_text(encoding="utf-8").splitlines() if l.strip()]


# Scenario answers for the action commands, keyed on the exact remote command line.
ACTIONS = {
    S + "shell am start -W -n 'com.example.app/.ExportedActivity'":
        {"out": "Starting: Intent { cmp=com.example.app/.ExportedActivity }\nStatus: ok\n"},
    # White-label app: the exported class lives under a different Java package than the app id.
    S + "shell am start -W -n 'com.example.app/com.vendor.ui.LoginActivity'":
        {"out": "Starting: Intent { cmp=com.example.app/com.vendor.ui.LoginActivity }\nStatus: ok\n"},
    S + "shell am start -W -a android.intent.action.VIEW -c android.intent.category.BROWSABLE "
        "-d 'myapp://pay?to=bob&amt=1'":
        {"out": "Starting: Intent { act=android.intent.action.VIEW dat=myapp://pay?to=bob }\nStatus: ok\n"},
    S + "shell am start -W -n 'com.example.app/.Missing'":
        {"out": "Starting: Intent { cmp=com.example.app/.Missing }\n"
                "Error: Activity class {com.example.app/.Missing} does not exist.\n"},
    # A foreign-package class name is still launched under the in-scope app id, so it cannot reach
    # another app; here the target app declares no such class, so the device reports it is missing.
    S + "shell am start -W -n 'com.example.app/com.other.app.Evil'":
        {"out": "Starting: Intent { cmp=com.example.app/com.other.app.Evil }\n"
                "Error: Activity class {com.example.app/com.other.app.Evil} does not exist.\n"},
    S + "shell am broadcast -a com.example.ACTION_SYNC":
        {"out": "Broadcasting: Intent { act=com.example.ACTION_SYNC }\nBroadcast completed: result=0\n"},
    S + "shell content query --uri 'content://com.example.app.provider/items'":
        {"out": "Row: 0 _id=1, name=alice\nRow: 1 _id=2, name=bob\n"},
    S + "shell content query --uri 'content://com.example.app.provider/empty'":
        {"out": "No result found.\n"},
    S + "shell run-as com.example.app ls -la -R '/data/data/com.example.app'":
        {"out": "/data/data/com.example.app:\ntotal 8\ndrwx------ shared_prefs\n"},
    S + "shell run-as com.example.app cat '/data/data/com.example.app/shared_prefs/secret.xml'":
        {"out": "<map><string name=\"token\">abc</string></map>\n"},
    S + "shell dumpsys package com.example.app": {"out": DUMPSYS},
    S + "shell getprop": _scenario("x")[S + "shell getprop"],
}


def _scn(**overrides) -> dict:
    sc = {S + "get-state": {"out": "device\n"}}
    sc.update(ACTIONS)
    sc.update(overrides)
    return sc


@pytest.fixture
def store(tmp_path: Path) -> SessionStore:
    return SessionStore(tmp_path / "sessions")


def _session(store: SessionStore, tmp_path: Path, devices=(SERIAL,)) -> str:
    apk = tmp_path / "app.apk"
    apk.write_bytes(fixture_apk())
    s = store.create(apk, Scope(sha256_file(apk), PKG, "lab", permitted_devices=tuple(devices), confirmed_at="t"),
                     depth=Depth.BASIC, droidreaver_version="t")
    with store.open(s.id) as st:
        Ledger(st).set_limits(max_cost_micros=None, max_tokens=2_000_000)
    return s.id


@pytest.fixture
def state(store, tmp_path):
    with store.open(_session(store, tmp_path)) as st:
        st.set_status(SessionStatus.RUNNING, actor="system")
        yield st


@pytest.fixture
def adb(tmp_path, monkeypatch, state) -> FakeAdb:
    fake = FakeAdb(tmp_path, monkeypatch)
    fake.set(_scn())
    return fake


def _gw(state) -> ToolGateway:
    return ToolGateway(state, prereq_check=lambda name: True)


def _run(state, tool: str, params: dict):
    """Queue a consequential call, approve it as the operator, and run it; return the executed result."""
    gw = _gw(state)
    pending = gw.invoke(tool, params, actor="root")
    assert pending.status is ToolStatus.PENDING, pending.summary
    state.decide_approval(pending.data["approval_id"], actor=OPERATOR_ACTOR, approve=True, reason="lab")
    ran = gw.run_approved(actor="system")
    assert len(ran) == 1
    return ran[0][1]


# -- registration and policy ---------------------------------------------------------


def test_action_tools_are_consequential_need_adb_and_target_a_scoped_device() -> None:
    for name in DEVICE_ACTION_TOOLS:
        spec = get_spec(name)
        assert spec is not None and spec.risk is Risk.CONSEQUENTIAL and spec.requires == ("adb",)
        assert spec.params["device"].type == "device"
        # No free-text parameter is typed so loosely it bypasses validation: all are str/device.
        assert all(p.type in ("device", "str") for p in spec.params.values())


def test_out_of_scope_device_is_refused_before_adb_and_before_any_approval(state, adb) -> None:
    for tool, extra in (("device.start_activity", {"component": ".A"}),
                        ("device.send_broadcast", {"action": "com.x.Y"}),
                        ("device.query_provider", {"uri": "content://x/y"}),
                        ("device.run_as", {}),
                        ("device.backup", {})):
        r = _gw(state).invoke(tool, {"device": OTHER, **extra})
        assert r.status is ToolStatus.DENIED and r.error_category is ErrorCategory.OUT_OF_SCOPE
    assert adb.calls() == [] and state.approvals() == []


def test_a_consequential_action_is_queued_not_run_then_runs_once_on_approval(state, adb) -> None:
    pending = _gw(state).invoke("device.start_activity", {"device": SERIAL, "component": ".ExportedActivity"},
                                actor="root")
    assert pending.status is ToolStatus.PENDING and "has not run" in pending.summary
    # Nothing reached the device while it waited for approval.
    assert not any("am start" in " ".join(c) for c in adb.calls())
    a = state.approval(pending.data["approval_id"])
    assert a["risk"] == "consequential" and a["device"] == SERIAL
    assert a["preview"] == f"adb -s {SERIAL} shell am start -W -n '<pkg>/.ExportedActivity'"
    state.decide_approval(a["id"], actor=OPERATOR_ACTOR, approve=True, reason="lab")
    ran = _gw(state).run_approved(actor="system")
    assert len(ran) == 1 and ran[0][1].status is ToolStatus.OK
    # Running the approved queue again does nothing: an approval is used once.
    assert _gw(state).run_approved(actor="system") == []


# -- start_activity -------------------------------------------------------------------


def test_start_activity_launches_an_exported_component(state, adb) -> None:
    r = _run(state, "device.start_activity", {"device": SERIAL, "component": ".ExportedActivity"})
    assert r.status is ToolStatus.OK and "Status: ok" in r.data["status_line"]
    assert r.data["component"] == ".ExportedActivity"
    # The invocation is now valid evidence for an observation or a PoC result.
    assert state.check_evidence([r.invocation_id]) is None


def test_start_activity_follows_a_deep_link_and_quotes_the_uri_safely(state, adb) -> None:
    r = _run(state, "device.start_activity", {"device": SERIAL, "data_uri": "myapp://pay?to=bob&amt=1"})
    assert r.status is ToolStatus.OK
    # The URI (with ? and &) reached the device single-quoted, never as shell syntax.
    sent = [" ".join(c) for c in adb.calls() if any("am start" in a for a in c)]
    assert sent and "-d 'myapp://pay?to=bob&amt=1'" in sent[-1]
    # The VIEW intent carries the BROWSABLE category so real deep-link filters resolve.
    assert "-c android.intent.category.BROWSABLE" in sent[-1]


def test_start_activity_launches_a_fully_qualified_white_label_component(state, adb) -> None:
    # A repackaged / white-label app ships its classes under a package other than the app id.
    # The manifest-exact fully qualified class must launch, scoped under the in-scope app id.
    r = _run(state, "device.start_activity",
             {"device": SERIAL, "component": "com.vendor.ui.LoginActivity"})
    assert r.status is ToolStatus.OK and "Status: ok" in r.data["status_line"]
    sent = [" ".join(c) for c in adb.calls() if any("am start" in a for a in c)]
    assert sent and "-n 'com.example.app/com.vendor.ui.LoginActivity'" in sent[-1]
    assert state.check_evidence([r.invocation_id]) is None


def test_start_activity_reports_a_launch_error(state, adb) -> None:
    r = _run(state, "device.start_activity", {"device": SERIAL, "component": ".Missing"})
    assert r.status is ToolStatus.ERROR and "did not launch" in r.summary


def test_start_activity_scopes_a_foreign_package_class_under_the_target_app(state, adb) -> None:
    # A class name is just the class half of `-n pkg/class`; the pkg half is always the in-scope
    # app id, so even a foreign-looking package name cannot redirect the launch to another app.
    r = _run(state, "device.start_activity", {"device": SERIAL, "component": "com.other.app.Evil"})
    sent = [" ".join(c) for c in adb.calls() if any("am start" in a for a in c)]
    assert sent and "-n 'com.example.app/com.other.app.Evil'" in sent[-1]
    # The target app declares no such class, so the device reports it is missing (not a scope bypass).
    assert r.status is ToolStatus.ERROR and "did not launch" in r.summary


def test_start_activity_refuses_a_component_with_a_slash(state, adb) -> None:
    # The class half can never carry its own `pkg/` and escape the in-scope app id.
    r = _run(state, "device.start_activity", {"device": SERIAL, "component": "com.other.app/Evil"})
    assert r.status is ToolStatus.ERROR and r.error_category is ErrorCategory.INVALID_PARAMS
    assert not any("am start" in " ".join(c) for c in adb.calls())


def test_start_activity_needs_a_component_or_uri(state, adb) -> None:
    r = _run(state, "device.start_activity", {"device": SERIAL})
    assert r.status is ToolStatus.ERROR and r.error_category is ErrorCategory.INVALID_PARAMS


def test_start_activity_refuses_a_uri_with_a_single_quote(state, adb) -> None:
    r = _run(state, "device.start_activity", {"device": SERIAL, "data_uri": "myapp://x'; reboot"})
    assert r.status is ToolStatus.ERROR and r.error_category is ErrorCategory.INVALID_PARAMS


# -- broadcast, provider, run-as ------------------------------------------------------


def test_send_broadcast_by_action(state, adb) -> None:
    r = _run(state, "device.send_broadcast", {"device": SERIAL, "action": "com.example.ACTION_SYNC"})
    assert r.status is ToolStatus.OK and "result=0" in (r.data["result_line"] or "")


def test_query_provider_returns_rows_and_stores_the_output(state, adb) -> None:
    r = _run(state, "device.query_provider",
             {"device": SERIAL, "uri": "content://com.example.app.provider/items"})
    assert r.status is ToolStatus.OK and r.data["rows"] == 2 and not r.data["no_result"]
    assert state.artifact(r.artifacts[0]).kind == "device-provider"
    # The rows artifact is readable with artifact.read (regression: the new kinds must be allowlisted).
    back = _gw(state).invoke("artifact.read", {"artifact": r.artifacts[0]})
    assert back.status is ToolStatus.OK and "alice" in back.data["text"]
    empty = _run(state, "device.query_provider",
                 {"device": SERIAL, "uri": "content://com.example.app.provider/empty"})
    assert empty.status is ToolStatus.OK and empty.data["no_result"]


def test_query_provider_refuses_a_non_content_uri(state, adb) -> None:
    r = _run(state, "device.query_provider", {"device": SERIAL, "uri": "https://example.com/items"})
    assert r.status is ToolStatus.ERROR and r.error_category is ErrorCategory.INVALID_PARAMS


def test_run_as_lists_and_reads_private_files(state, adb) -> None:
    listed = _run(state, "device.run_as", {"device": SERIAL, "op": "list"})
    assert listed.status is ToolStatus.OK and "shared_prefs" in listed.data["excerpt"]
    assert state.artifact(listed.artifacts[0]).kind == "device-run-as"
    back = _gw(state).invoke("artifact.read", {"artifact": listed.artifacts[0]})
    assert back.status is ToolStatus.OK and "shared_prefs" in back.data["text"]
    read = _run(state, "device.run_as",
                {"device": SERIAL, "op": "read", "path": "shared_prefs/secret.xml"})
    assert read.status is ToolStatus.OK and "token" in read.data["excerpt"]


def test_run_as_rejects_path_traversal(state, adb) -> None:
    r = _run(state, "device.run_as", {"device": SERIAL, "op": "read", "path": "../../system/etc/hosts"})
    assert r.status is ToolStatus.ERROR and r.error_category is ErrorCategory.INVALID_PARAMS
    assert not any("run-as" in " ".join(c) for c in adb.calls())


def test_run_as_is_refused_on_a_non_debuggable_app(state, adb) -> None:
    adb.set(_scn(**{S + "shell run-as com.example.app ls -la -R '/data/data/com.example.app'":
                    {"rc": 1, "err": "run-as: Package 'com.example.app' is not debuggable\n"}}))
    r = _run(state, "device.run_as", {"device": SERIAL, "op": "list"})
    assert r.status is ToolStatus.ERROR and r.error_category is ErrorCategory.POLICY_DENIED
    assert "not debuggable" in r.summary


# -- adb backup -----------------------------------------------------------------------


def test_backup_captures_an_archive_artifact(state, adb, monkeypatch) -> None:
    monkeypatch.setenv("DR_FAKE_BACKUP_SIZE", "5000")
    r = _run(state, "device.backup", {"device": SERIAL})
    assert r.status is ToolStatus.OK and r.data["captured_app_data"] and r.data["size_bytes"] == 5000
    assert state.artifact(r.artifacts[0]).kind == "device-backup"
    assert not r.warnings


def test_backup_warns_when_the_archive_is_empty(state, adb, monkeypatch) -> None:
    monkeypatch.setenv("DR_FAKE_BACKUP_SIZE", "10")  # header only: confirmation likely declined
    r = _run(state, "device.backup", {"device": SERIAL})
    assert r.status is ToolStatus.OK and not r.data["captured_app_data"]
    assert any("empty" in w for w in r.warnings)


def test_backup_is_refused_when_the_app_forbids_it(state, adb) -> None:
    adb.set(_scn(**{S + "shell dumpsys package com.example.app":
                    {"out": DUMPSYS.replace("ALLOW_BACKUP ", "")}}))
    r = _run(state, "device.backup", {"device": SERIAL})
    assert r.status is ToolStatus.ERROR and r.error_category is ErrorCategory.POLICY_DENIED
    assert "does not allow backup" in r.summary
    assert not any(c[2:3] == ["backup"] for c in adb.calls())


def test_backup_times_out_with_operator_guidance(state, adb, monkeypatch) -> None:
    monkeypatch.setattr(da, "BACKUP_TIMEOUT_S", 1.0)
    monkeypatch.setenv("DR_FAKE_BACKUP_SLEEP", "3")
    r = _run(state, "device.backup", {"device": SERIAL})
    assert r.status is ToolStatus.TIMEOUT and "Back up my data" in r.summary


# -- agent ----------------------------------------------------------------------------


def _agent(state, script):
    model = AccountedModel(state, MockProvider(script), pricing=None, max_retries=0)
    return SupervisedAgent(state, model, gateway=_gw(state)), MockProvider(script)


def test_action_tools_are_offered_with_a_device_and_the_prompt_is_approval_gated(store, tmp_path) -> None:
    with store.open(_session(store, tmp_path)) as st:
        assert set(DEVICE_ACTION_TOOLS) <= set(default_tools(st.session().scope))
        agent, _ = _agent(st, [])
        assert agent.consequential and agent.device_tools
        prompt = agent._system_prompt()
        assert "operator-approved device" in prompt and "Consequential tools" in prompt
        assert "start_activity" in prompt and "cannot install or uninstall" in prompt

    with store.open(_session(store, tmp_path, devices=())) as st:
        assert not set(DEVICE_ACTION_TOOLS) & set(default_tools(st.session().scope))


def test_agent_requesting_an_action_gets_a_pending_result_and_nothing_runs(state, adb) -> None:
    model = AccountedModel(state, MockProvider([
        Reply(tool_calls=(ToolCall("c1", "device_start_activity",
                                    {"device": SERIAL, "component": ".ExportedActivity"}),)),
        Reply(tool_calls=(ToolCall("c2", "finish", {"summary": "requested a launch"}),)),
    ]), pricing=None, max_retries=0)
    agent = SupervisedAgent(state, model, gateway=_gw(state))
    result = agent.run()
    assert result.reason.value == "awaiting-approval"
    pend = [i for i in state.invocations() if i["tool"] == "device.start_activity"]
    assert pend and pend[0]["status"] == "pending"
    assert not any("am start" in " ".join(c) for c in adb.calls())


# -- dynamic-evidence steering (M6 slice 6) ------------------------------------------


def test_coverage_gap_hints_at_an_available_device_method(state, monkeypatch) -> None:
    agent, _ = _agent(state, [])
    monkeypatch.setattr(agent, "_available_methods", lambda: {"app-actions"})
    payload, made = agent._dispatch(
        ToolCall("c1", "record_coverage",
                 {"area": "exported-components", "status": "gap", "note": "needs runtime"}),
        closing=False)
    assert made and payload["status"] == "recorded"
    assert "app-actions" in payload["hint"] and "exported-components" in payload["hint"]


def test_coverage_hint_only_for_an_area_a_method_can_validate(state, monkeypatch) -> None:
    agent, _ = _agent(state, [])
    monkeypatch.setattr(agent, "_available_methods", lambda: {"app-actions"})
    # app-actions does not validate 'permissions': no hint.
    payload, _ = agent._dispatch(
        ToolCall("c1", "record_coverage", {"area": "permissions", "status": "gap", "note": "n"}),
        closing=False)
    assert payload["status"] == "recorded" and "hint" not in payload


def test_no_device_method_means_no_hint(store, tmp_path) -> None:
    with store.open(_session(store, tmp_path, devices=())) as st:
        st.set_status(SessionStatus.RUNNING, actor="system")
        agent, _ = _agent(st, [])
        assert not agent.device_tools
        assert agent._methods_for_area("exported-components") == []
