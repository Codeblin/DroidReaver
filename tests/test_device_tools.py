"""M6 slice 4: capability probe and read-only device tools (decisions D11, D15).

adb is replaced by a small Python script that answers from a scenario file, so
the real subprocess path (``proc.run_argv``) runs, on every platform, without a
device. Nothing here talks to a real device.
"""

from __future__ import annotations

import json
import sys
import textwrap
from pathlib import Path

import pytest

from droidreaver.assessment.adapters import device_tools as dt
from droidreaver.assessment.agent import DEFAULT_TOOLS, DEVICE_TOOLS, SupervisedAgent, default_tools
from droidreaver.assessment.budget import Ledger
from droidreaver.assessment.gateway import ToolGateway, get_spec
from droidreaver.assessment.llm import AccountedModel
from droidreaver.assessment.models import Depth, ErrorCategory, Risk, Scope, ToolStatus
from droidreaver.assessment.report import build_report, render_markdown
from droidreaver.assessment.store import SessionStore, sha256_file
from droidreaver.providers import Role, ToolCall
from droidreaver.providers.mock import MockProvider, Reply
from tests.axml_builder import fixture_apk
from tests.test_assess_cli import _cli, cfg_path, env  # noqa: F401 - fixtures

PKG = "com.example.app"
SERIAL = "emulator-5554"
OTHER = "R58M123ABC"
BASE = "/data/app/~~Zx9==/com.example.app-Qw1==/base.apk"

FAKE_ADB = textwrap.dedent("""
    import json, os, sys
    args = sys.argv[1:]
    with open(os.environ["DR_FAKE_ADB_LOG"], "a", encoding="utf-8") as f:
        f.write(json.dumps(args) + "\\n")
    with open(os.environ["DR_FAKE_ADB"], encoding="utf-8") as f:
        scenario = json.load(f)
    r = scenario.get(" ".join(args), {"rc": 1, "err": "fake adb: no answer for " + " ".join(args)})
    sys.stdout.write(r.get("out", ""))
    sys.stderr.write(r.get("err", ""))
    sys.exit(r.get("rc", 0))
""")

GETPROP = "\n".join(f"[{k}]: [{v}]" for k, v in {
    "ro.product.manufacturer": "Google", "ro.product.model": "sdk_gphone64_x86_64",
    "ro.build.version.release": "13", "ro.build.version.sdk": "33", "ro.build.type": "userdebug",
    "ro.product.cpu.abi": "x86_64", "ro.debuggable": "1", "ro.kernel.qemu": "1",
    "ro.build.version.security_patch": "2023-02-05",
}.items())

DUMPSYS = textwrap.dedent(f"""
    Activity Resolver Table:
      Non-Data Actions:
          android.intent.action.MAIN:
            1a2b3c {PKG}/.MainActivity filter 4d5e
    Packages:
      Package [{PKG}] (9f8e7d):
        userId=10187
        pkg=Package{{1b2c {PKG}}}
        codePath=/data/app/~~Zx9==/com.example.app-Qw1==
        versionCode=7 minSdk=24 targetSdk=33
        versionName=1.4.2
        flags=[ DEBUGGABLE HAS_CODE ALLOW_CLEAR_USER_DATA ALLOW_BACKUP ]
        privateFlags=[ PRIVATE_FLAG_ACTIVITIES_RESIZE_MODE_RESIZEABLE ]
        timeStamp=2026-12-14 10:00:00
        firstInstallTime=2026-12-14 10:00:01
        lastUpdateTime=2026-12-14 10:00:01
        installerPackageName=null
        install permissions:
          android.permission.INTERNET: granted=true
        User 0: ceDataInode=1 installed=true
          runtime permissions:
            android.permission.CAMERA: granted=false
            android.permission.READ_CONTACTS: granted=true
    Queries:
      system apps queryable: false
""")


def _scenario(scope_sha: str, **overrides) -> dict:
    s = f"-s {SERIAL} "
    sc = {
        "devices": {"out": f"List of devices attached\n{SERIAL}\tdevice\n{OTHER}\tdevice\n"},
        s + "get-state": {"out": "device\n"},
        s + "shell getprop": {"out": GETPROP},
        s + "shell id": {"out": "uid=2000(shell) gid=2000(shell) groups=2000(shell) context=u:r:shell:s0\n"},
        s + "shell which su": {"rc": 1},
        s + f"shell pm path {PKG}": {"out": f"package:{BASE}\n"},
        s + f"shell dumpsys package {PKG}": {"out": DUMPSYS},
        s + f"shell sha256sum {BASE}": {"out": f"{scope_sha}  {BASE}\n"},
        s + "shell pidof frida-server": {"rc": 1},
        s + "shell settings get global airplane_mode_on": {"out": "0\n"},
        s + "shell settings get global http_proxy": {"out": "null\n"},
        s + "shell settings get global private_dns_mode": {"out": "off\n"},
        s + "shell ip route get 1.1.1.1": {"out": "1.1.1.1 via 10.0.2.2 dev wlan0 table 1003 src 10.0.2.16 uid 2000\n"},
        s + f"shell pidof {PKG}": {"out": "4321\n"},
        s + "logcat -d -v threadtime --pid=4321 -t 500": {"out": (
            "--------- beginning of main\n"
            f"12-14 10:00:02.000  4321  4321 I MainActivity: started\n"
            f"12-14 10:00:03.000  4321  4340 E Login: bad response\n"
            f"12-14 10:00:03.100  4321  4340 W Login: retrying\n")},
        s + f"shell dumpsys activity services {PKG}": {"out": "ACTIVITY MANAGER SERVICES (dumpsys activity services)\n"},
    }
    for k, v in overrides.items():
        sc[s + k.replace("_", " ") if not k.startswith("raw:") else k[4:]] = v
    return sc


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
        yield st


@pytest.fixture
def adb(tmp_path, monkeypatch, state) -> FakeAdb:
    fake = FakeAdb(tmp_path, monkeypatch)
    fake.set(_scenario(state.session().scope.apk_sha256))
    return fake


def _gw(state) -> ToolGateway:
    return ToolGateway(state, prereq_check=lambda name: True)


# -- registration and policy ---------------------------------------------------------


def test_device_tools_are_read_only_need_adb_and_take_a_scoped_device() -> None:
    for name in DEVICE_TOOLS:
        spec = get_spec(name)
        assert spec is not None and spec.risk is Risk.READ_ONLY and spec.requires == ("adb",)
        if name != "device.list":
            assert spec.params["device"].type == "device"
        # No parameter accepts free text that could reach the device shell.
        assert all(p.type in ("device", "int") or n == "section" for n, p in spec.params.items())


def test_out_of_scope_device_is_refused_before_adb_runs(state, adb) -> None:
    for tool in ("device.probe", "device.dumpsys", "device.logcat", "device.network"):
        r = _gw(state).invoke(tool, {"device": OTHER})
        assert r.status is ToolStatus.DENIED and r.error_category is ErrorCategory.OUT_OF_SCOPE
    assert adb.calls() == []


def test_missing_adb_makes_device_tools_unavailable(state, adb) -> None:
    r = ToolGateway(state, prereq_check=lambda name: name != "adb").invoke("device.probe", {"device": SERIAL})
    assert r.status is ToolStatus.ERROR and r.error_category is ErrorCategory.UNAVAILABLE
    assert adb.calls() == []


def test_unsafe_device_shell_arguments_are_refused() -> None:
    with pytest.raises(dt.ToolFailure):
        dt._shell(SERIAL, "pm", "path", "com.x;reboot")
    with pytest.raises(dt.ToolFailure):
        dt._shell(SERIAL, "ls", "$(id)")
    with pytest.raises(dt.ToolFailure):
        dt._check_serial("emulator-5554 shell reboot")


# -- probe ---------------------------------------------------------------------------


def test_probe_reports_device_app_and_methods(state, adb) -> None:
    r = _gw(state).invoke("device.probe", {"device": SERIAL})
    assert r.status is ToolStatus.OK, r.summary
    d = r.data
    assert d["identity"]["emulator"] and d["identity"]["sdk"] == 33 and d["identity"]["android"] == "13"
    assert d["root"]["available"] is False
    assert d["app"]["installed"] and d["app"]["matches_scope"] is True
    assert d["app"]["debuggable"] and d["app"]["allow_backup"] and d["app"]["version_name"] == "1.4.2"
    assert d["network"]["default_route"] and d["network"]["route_interface"] == "wlan0"
    methods = {m["id"]: m for m in d["methods"]}
    assert methods["device-read"]["status"] == "available"
    assert methods["app-actions"]["status"] == "available"  # slice 5 builds the approved actions
    assert methods["run-as"]["status"] == "available" and methods["run-as"]["possible_on_device"]
    assert methods["adb-backup"]["status"] == "available"  # debuggable, so API 31+ still backs up data
    assert methods["root-storage"]["status"] == "unavailable" and "no root" in methods["root-storage"]["reason"]
    assert methods["frida"]["status"] == "unavailable"
    assert "emulator" in r.summary and "matches the APK in scope" in r.summary
    assert any("network route" in w for w in r.warnings)  # scope network policy is none
    [art] = r.artifacts
    assert state.artifact(art).kind == "device-probe"
    # Nothing that changes state was sent to the device.
    sent = [" ".join(c) for c in adb.calls()]
    for word in ("install", "am start", "push", "root", "setenforce", "force-stop", "su -c", "put"):
        assert not any(word in c for c in sent), word


def test_probe_flags_a_different_build_and_a_rooted_device(state, adb) -> None:
    adb.set(_scenario("0" * 64, **{
        "shell_id": {"out": "uid=0(root) gid=0(root)\n"},
        "shell_pidof_frida-server": {"out": "777\n"},
    }))
    r = _gw(state).invoke("device.probe", {"device": SERIAL})
    assert r.status is ToolStatus.OK
    assert r.data["app"]["matches_scope"] is False
    assert any("NOT the APK in scope" in w for w in r.warnings)
    methods = {m["id"]: m for m in r.data["methods"]}
    assert r.data["root"]["adbd_root"] and methods["root-storage"]["possible_on_device"]
    assert methods["frida"]["status"] == "not-built"


def test_probe_without_the_app_and_on_a_locked_down_app(state, adb) -> None:
    adb.set(_scenario(state.session().scope.apk_sha256, **{f"shell_pm_path_{PKG}": {"rc": 1}}))
    r = _gw(state).invoke("device.probe", {"device": SERIAL})
    assert r.status is ToolStatus.OK and not r.data["app"]["installed"]
    assert all(m["status"] == "unavailable" for m in r.data["methods"] if m["id"] != "device-read")

    locked = DUMPSYS.replace("DEBUGGABLE ", "")
    adb.set(_scenario(state.session().scope.apk_sha256, **{f"shell_dumpsys_package_{PKG}": {"out": locked}}))
    methods = {m["id"]: m for m in _gw(state).invoke("device.probe", {"device": SERIAL}).data["methods"]}
    assert methods["run-as"]["status"] == "unavailable" and "not debuggable" in methods["run-as"]["reason"]
    assert methods["adb-backup"]["status"] == "unavailable" and "Android 12+" in methods["adb-backup"]["reason"]


def test_probe_of_a_disconnected_device_fails_cleanly(state, adb) -> None:
    adb.set(_scenario(state.session().scope.apk_sha256, **{"get-state": {"rc": 1, "err": "error: device not found"}}))
    r = _gw(state).invoke("device.probe", {"device": SERIAL})
    assert r.status is ToolStatus.ERROR and r.error_category is ErrorCategory.UNAVAILABLE
    assert "not available" in r.summary


def test_parse_helpers() -> None:
    assert dt.detect_emulator({"ro.hardware": "ranchu"})[0]
    assert not dt.detect_emulator({"ro.product.model": "Pixel 7"})[0]
    assert dt.parse_dumpsys_package("Packages:\n", PKG) is None
    facts = dt.parse_dumpsys_package(DUMPSYS, PKG)
    assert facts["version_code"] == 7 and facts["target_sdk"] == 33 and facts["uid"] == 10187
    assert facts["installer"] is None  # "installerPackageName=null" (adb install)
    newer = dt.parse_dumpsys_package(DUMPSYS.replace("userId=10187", "appId=10139"), PKG)
    assert newer["uid"] == 10139
    assert facts["granted_permissions"] == ["android.permission.INTERNET", "android.permission.READ_CONTACTS"]
    assert dt._apk_paths("package:/data/app/x/base.apk\npackage:/data/../etc/passwd.apk\npackage:/x/a b.apk\n") \
        == ["/data/app/x/base.apk"]


# -- other tools ---------------------------------------------------------------------


def test_list_shows_only_authorized_devices(state, adb) -> None:
    r = _gw(state).invoke("device.list", {})
    assert r.status is ToolStatus.OK
    assert r.data["devices"] == [{"serial": SERIAL, "state": "device"}]
    assert r.data["other_devices_not_in_scope"] == 1 and OTHER not in r.summary


def test_dumpsys_logcat_and_network(state, adb) -> None:
    gw = _gw(state)
    r = gw.invoke("device.dumpsys", {"device": SERIAL})
    assert r.status is ToolStatus.OK and r.data["package"]["debuggable"]
    assert state.artifact(r.artifacts[0]).kind == "device-dumpsys"
    read = gw.invoke("artifact.read", {"artifact": r.artifacts[0]})
    assert read.status is ToolStatus.OK and "Package [com.example.app]" in read.data["text"]
    assert gw.invoke("device.dumpsys", {"device": SERIAL, "section": "services"}).status is ToolStatus.OK
    bad = gw.invoke("device.dumpsys", {"device": SERIAL, "section": "activity"})
    assert bad.status is ToolStatus.ERROR and bad.error_category is ErrorCategory.INVALID_PARAMS

    log = gw.invoke("device.logcat", {"device": SERIAL})
    assert log.status is ToolStatus.OK and log.data["pid"] == 4321 and log.data["lines"] == 3
    assert log.data["by_level"] == {"E": 1, "I": 1, "W": 1}
    assert state.artifact(log.artifacts[0]).kind == "device-logcat"
    assert gw.invoke("device.logcat", {"device": SERIAL, "lines": 99999}).error_category is ErrorCategory.INVALID_PARAMS

    net = gw.invoke("device.network", {"device": SERIAL})
    assert net.status is ToolStatus.OK and net.data["airplane_mode"] is False and "wlan0" in net.summary


def test_logcat_refuses_when_the_app_is_not_running(state, adb) -> None:
    adb.set(_scenario(state.session().scope.apk_sha256, **{f"shell_pidof_{PKG}": {"rc": 1}}))
    r = _gw(state).invoke("device.logcat", {"device": SERIAL})
    assert r.status is ToolStatus.ERROR and r.error_category is ErrorCategory.UNAVAILABLE
    assert "not running" in r.summary
    assert not any(c[2:4] == ["logcat", "-d"] for c in adb.calls())


# -- agent -----------------------------------------------------------------------------


def _agent(state, script, **kw):
    provider = MockProvider(script)
    model = AccountedModel(state, provider, pricing=None, max_retries=0)
    return SupervisedAgent(state, model, gateway=_gw(state), **kw), provider


def test_device_tools_are_offered_only_with_a_device_in_scope(store, tmp_path) -> None:
    with store.open(_session(store, tmp_path, devices=())) as st:
        assert default_tools(st.session().scope) == DEFAULT_TOOLS
        agent, _ = _agent(st, [])
        assert not agent.device_tools and "needs an authorized device" in agent._system_prompt()


def test_run_probes_the_device_first_and_briefs_the_agent(state, adb) -> None:
    script = [
        lambda req: Reply(tool_calls=(ToolCall("c1", "device_logcat", {"device": SERIAL}),)),
        Reply(tool_calls=(ToolCall("c2", "device_logcat", {"device": OTHER}),)),
        Reply(tool_calls=(ToolCall("c3", "finish", {"summary": "probed"}),)),
    ]
    agent, provider = _agent(state, script)
    assert agent.device_tools and set(DEVICE_TOOLS) <= set(agent._tools)
    agent.run()
    first = provider.requests[0]
    system = next(m.content for m in first.messages if m.role is Role.SYSTEM)
    briefing = next(m.content for m in first.messages if m.role is Role.USER)
    assert "read-only device tools" in system and "Never assume root" in system
    assert "touch devices" not in system
    assert f"- {SERIAL}: probe i-" in briefing and "root-storage [unavailable]" in briefing
    assert {t.name for t in first.tools} >= {"device_probe", "device_logcat", "device_dumpsys"}
    invs = state.invocations()
    probe = next(r for r in invs if r["tool"] == "device.probe")
    assert probe["actor"] == "system" and probe["status"] == "ok"
    denied = [r for r in invs if r["tool"] == "device.logcat" and r["status"] == "denied"]
    assert denied and denied[0]["error_category"] == "out-of-scope"
    assert any(e.action == "devices.probed" for e in state.events())


def test_report_shows_devices_and_skipped_methods(state, adb) -> None:
    assert _gw(state).invoke("device.probe", {"device": SERIAL}).ok
    report = build_report(state)
    [dev] = report["devices"]
    assert dev["serial"] == SERIAL and dev["probe"]["data"]["identity"]["emulator"]
    assert any(lim.startswith("Static analysis of the APK plus read-only device checks (device.probe)")
               for lim in report["limitations"])
    assert any("Validation methods not used on emulator-5554" in lim and "root-storage" in lim
               for lim in report["limitations"])
    md = render_markdown(report)
    assert "## Devices" in md and "| Validation method | Status | Reason |" in md and "available" in md


def test_report_names_a_device_that_was_never_probed(state) -> None:
    report = build_report(state)
    assert any("never probed" in lim for lim in report["limitations"])
    assert "Not probed successfully." in render_markdown(report)


def test_report_without_devices_has_no_device_section(store, tmp_path) -> None:
    with store.open(_session(store, tmp_path, devices=())) as st:
        report = build_report(st)
        assert report["devices"] == [] and "## Devices" not in render_markdown(report)
        assert any(lim.startswith("Static analysis of the APK only") for lim in report["limitations"])


# -- CLI -------------------------------------------------------------------------------


def test_engage_with_a_device_probes_it_and_reports_it(env, tmp_path, monkeypatch) -> None:
    from droidreaver import utils

    store, apk, script = env
    monkeypatch.setattr(utils, "is_binary_available", lambda name: True)  # adb "installed"
    fake = FakeAdb(tmp_path, monkeypatch)
    fake.set(_scenario(sha256_file(apk)))
    script.extend([
        Reply(tool_calls=(ToolCall("c1", "device_dumpsys", {"device": SERIAL}),)),
        Reply(tool_calls=(ToolCall("c2", "finish", {"summary": "Checked the device."}),)),
    ])
    out = tmp_path / "report.md"
    r = _cli("engage", "-t", str(apk), "--authorized-by", "lab", "--device", SERIAL, "--no-lab", "-w", "0",
             "--max-tokens", "100000", "--yes", "-o", str(out))
    assert r.exit_code == 0, r.output
    # The engagement panel renders inside a Rich box, which soft-wraps long lines (what is sent) and puts
    # box-drawing borders between the wrapped pieces. Drop the non-ASCII box chars and collapse
    # whitespace before checking the content is present.
    flat = " ".join("".join(c if c.isascii() else " " for c in r.output).split())
    assert "capability probe" in flat and f"{SERIAL} (each device action waits for your approval)" in flat
    [sid] = store.list_ids()
    with store.open(sid) as st:
        s = st.session()
    assert s.scope.permitted_devices == (SERIAL,)
    md = out.read_text(encoding="utf-8")
    assert "## Devices" in md and "emulator" in md
    with store.open(s.id) as st:
        tools = [i["tool"] for i in st.invocations()]
    assert tools[:2] == ["device.probe", "device.dumpsys"]
