"""M4 slice 2: resources.arsc, network security config, bounded runner and JADX code tools."""

from __future__ import annotations

import io
import json
import struct
import sys
import textwrap
import zipfile
from pathlib import Path
from xml.etree import ElementTree

import pytest

from droidreaver.assessment import arsc
from droidreaver.assessment.adapters import code_tools
from droidreaver.assessment.agent import SupervisedAgent
from droidreaver.assessment.budget import Ledger
from droidreaver.assessment.gateway import ToolGateway
from droidreaver.assessment.llm import AccountedModel
from droidreaver.assessment.models import Depth, ErrorCategory, Scope, ToolStatus
from droidreaver.assessment.proc import run_argv
from droidreaver.assessment.store import SessionStore, sha256_file
from droidreaver.providers import ToolCall
from droidreaver.providers.mock import MockProvider, Reply
from tests.arsc_builder import build_arsc
from tests.axml_builder import CA_ID, NSC_ID, NSC_PATH, encode, fixture_apk, fixture_manifest

PKG = "com.example.app"


@pytest.fixture
def store(tmp_path: Path) -> SessionStore:
    return SessionStore(tmp_path / "sessions")


def _session(store: SessionStore, tmp_path: Path, apk_bytes: bytes | None = None) -> str:
    apk = tmp_path / "app.apk"
    apk.write_bytes(apk_bytes if apk_bytes is not None else fixture_apk())
    s = store.create(apk, Scope(sha256_file(apk), PKG, "lab", confirmed_at="t"),
                     depth=Depth.DEEP, droidreaver_version="t")
    with store.open(s.id) as st:
        Ledger(st).set_limits(max_cost_micros=None, max_tokens=2_000_000)
    return s.id


@pytest.fixture
def state(store, tmp_path):
    with store.open(_session(store, tmp_path)) as st:
        yield st


def _apk(state) -> str:
    return state.artifacts(kind="apk")[0].id


def _gw(state, installed: bool = True) -> ToolGateway:
    return ToolGateway(state, prereq_check=lambda _name: installed)


# -- resources.arsc -----------------------------------------------------------------


RES = {
    NSC_ID: ("network_security_config", NSC_PATH),
    CA_ID: ("my_ca", "res/raw/my_ca.pem"),
    0x7F050000: ("app_name", "Example"),
    0x7F060000: ("is_tablet", True),
    0x7F070000: ("retries", 3),
    0x7F120001: ("alias", ("ref", NSC_ID)),
}


@pytest.mark.parametrize("layout", ["dense", "offset16", "sparse"])
@pytest.mark.parametrize("compact", [False, True])
def test_arsc_resolves_ids_in_every_entry_layout(layout, compact) -> None:
    table = arsc.parse(build_arsc(RES, layout=layout, compact=compact))
    assert table.packages == {0x7F: PKG}
    assert table.lookup(f"@0x{NSC_ID:08x}").ref == "@xml/network_security_config"
    assert table.get(NSC_ID).value == NSC_PATH
    assert table.get(0x7F050000).value == "Example"
    assert table.get(0x7F060000).value is True
    assert table.get(0x7F070000).value == 3
    # Reference chains are followed to the final resource.
    assert table.resolve_chain(0x7F120001).id == NSC_ID
    assert table.lookup("@0x7f999999") is None and table.lookup("not a ref") is None


def test_arsc_prefers_the_default_configuration() -> None:
    table = arsc.parse(build_arsc(RES, extra_config={0x7F050000: "Night"}))
    res = table.get(0x7F050000)
    assert res.value == "Example" and res.default_config


@pytest.mark.parametrize(
    "data, message",
    [
        (b"", "too short"),
        (b"\x03\x00" + b"\x00" * 20, "not a resource table"),
        (struct.pack("<HHII", 2, 12, 12, 0), "no packages"),
    ],
)
def test_arsc_rejects_malformed_input(data, message) -> None:
    with pytest.raises(arsc.ArscError, match=message):
        arsc.parse(data)


def test_arsc_rejects_truncated_tables() -> None:
    good = build_arsc(RES)
    for cut in (40, len(good) // 2, len(good) - 3):
        # Keep the declared size honest so the parser walks into the cut-off package.
        data = struct.pack("<HHII", 2, 12, cut, 1) + good[12:cut]
        with pytest.raises(arsc.ArscError):
            arsc.parse(data)


# -- apk.manifest reference resolution -------------------------------------------------


def test_manifest_resolves_references_through_arsc(state) -> None:
    r = _gw(state).invoke("apk.manifest", {"apk": _apk(state)})
    assert r.ok
    assert r.data["network_security_config"] == f"@xml/network_security_config ({NSC_PATH})"
    assert "@xml/network_security_config" in r.summary
    rec = json.loads(state.artifact_path(state.artifact(r.artifacts[0])).read_text())
    assert rec["resources_decoded"] is True
    assert rec["resolved_references"][f"@0x{NSC_ID:08x}"]["ref"] == "@xml/network_security_config"


def test_manifest_still_works_with_a_broken_arsc(store, tmp_path) -> None:
    apk = io.BytesIO()
    with zipfile.ZipFile(apk, "w") as z:
        z.writestr("AndroidManifest.xml", encode(fixture_manifest()))
        z.writestr("resources.arsc", b"garbage")
    with store.open(_session(store, tmp_path, apk.getvalue())) as st:
        r = _gw(st).invoke("apk.manifest", {"apk": _apk(st)})
        assert r.ok and any("could not decode resources.arsc" in w for w in r.warnings)
        assert r.data["network_security_config"] == f"@0x{NSC_ID:08x}"


# -- apk.network_config -----------------------------------------------------------------


def test_network_config_is_decoded_with_sources(state) -> None:
    r = _gw(state).invoke("apk.network_config", {"apk": _apk(state)})
    assert r.ok, r.summary
    d = r.data
    assert d["configured"] and d["file"] == NSC_PATH and d["resource"] == "@xml/network_security_config"
    cfg = d["config"]
    assert cfg["base"]["cleartext"] == {"value": False, "source": "explicit"}
    legacy, pinned = cfg["domain_configs"]
    assert legacy["domains"] == ["legacy.example.com (+subdomains)", "10.0.2.2"]
    assert legacy["cleartext"] == {"value": True, "source": "explicit"}
    assert legacy["trust_anchors"]["source"] == "inherited"
    assert pinned["cleartext"] == {"value": False, "source": "inherited"}
    assert pinned["pin_set"] == {"count": 2, "digests": ["SHA-256"], "expiration": "2027-01-01"}
    assert pinned["trust_anchors"]["value"] == [{"src": "@raw/my_ca", "file": "res/raw/my_ca.pem"}]
    # debug-overrides trust user CAs, and the fixture app is debuggable, so they are active.
    assert cfg["debug_overrides"]["active"] is True
    h = cfg["highlights"]
    assert h["cleartext_domains"] == ["legacy.example.com (+subdomains)", "10.0.2.2"]
    assert h["user_cas_trusted"] is True and h["pinned_domains"] == ["api.example.com (+subdomains)"]
    kinds = {state.artifact(a).kind for a in r.artifacts}
    assert kinds == {"network-config", "network-config-xml"}
    read = _gw(state).invoke("artifact.read", {"artifact": next(
        a for a in r.artifacts if state.artifact(a).kind == "network-config-xml")})
    assert read.ok
    domains = [d.text for d in ElementTree.fromstring(read.data["text"]).iter("domain")]
    assert domains == ["legacy.example.com", "10.0.2.2", "api.example.com"]


def test_network_config_defaults_when_none_is_set(store, tmp_path) -> None:
    m = fixture_manifest()
    app = next(c for c in m[2] if c[0] == "application")
    del app[1]["android:networkSecurityConfig"]
    with store.open(_session(store, tmp_path, fixture_apk(encode(m)))) as st:
        r = _gw(st).invoke("apk.network_config", {"apk": _apk(st)})
        assert r.ok and r.data["configured"] is False
        anchors = r.data["config"]["base"]["trust_anchors"]
        assert anchors["value"] == [{"src": "system"}]  # targetSdk 33
        assert "No network security config" in r.summary


def test_network_config_reports_an_unresolvable_reference(store, tmp_path) -> None:
    apk = io.BytesIO()
    with zipfile.ZipFile(apk, "w") as z:
        z.writestr("AndroidManifest.xml", encode(fixture_manifest()))
        z.writestr("resources.arsc", build_arsc({0x7F050000: ("app_name", "x")}))
    with store.open(_session(store, tmp_path, apk.getvalue())) as st:
        r = _gw(st).invoke("apk.network_config", {"apk": _apk(st)})
        assert r.status is ToolStatus.ERROR and "could not be resolved" in r.summary


# -- bounded runner ----------------------------------------------------------------------


def test_run_argv_captures_and_caps_output() -> None:
    r = run_argv([sys.executable, "-c", "print('x' * 50000)"], timeout_s=60, max_output_chars=100)
    assert r.ok and len(r.stdout) < 200 and "truncated" in r.stdout


def test_run_argv_kills_on_timeout() -> None:
    r = run_argv([sys.executable, "-c", "import time; time.sleep(30)"], timeout_s=1)
    assert r.timed_out and not r.ok and r.duration_s < 20


def test_run_argv_refuses_shell_strings() -> None:
    with pytest.raises(TypeError):
        run_argv("echo hi", timeout_s=5)  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        run_argv([sys.executable, "-V"], timeout_s=0)


def test_run_argv_feeds_stdin_to_a_repl_like_tool() -> None:
    # A REPL that echoes each line it reads from stdin and exits at EOF, like an interactive
    # console driven by a bounded sequence of commands.
    repl = "import sys\nfor line in sys.stdin:\n    print('>>', line.rstrip())\n"
    r = run_argv([sys.executable, "-c", repl], timeout_s=30, stdin_data="a\nb\nc\n")
    assert r.ok
    assert r.stdout.splitlines() == [">> a", ">> b", ">> c"]


def test_run_argv_without_stdin_gets_no_input() -> None:
    # Default (one-shot) behaviour: the child's stdin is empty, so reading it yields nothing.
    r = run_argv([sys.executable, "-c", "import sys; print(len(sys.stdin.read()))"], timeout_s=30)
    assert r.ok and r.stdout.strip() == "0"


# -- JADX code tools ---------------------------------------------------------------------

FAKE_JADX = textwrap.dedent(
    """
    import sys, pathlib
    args = sys.argv[1:]
    out = pathlib.Path(args[args.index("-d") + 1])
    src = out / "sources"
    files = {
        "com/example/app/MainActivity.java": "package com.example.app;\\n\\npublic class MainActivity {\\n"
            "    void onCreate() {\\n        String t = getIntent().getStringExtra(\\"token\\");\\n"
            "        getSharedPreferences(\\"prefs\\", 0).edit().putString(\\"token\\", t);\\n    }\\n}\\n",
        "com/example/app/DataProvider.java": "package com.example.app;\\npublic class DataProvider {}\\n",
        "androidx/core/Util.java": "package androidx.core;\\nclass Util { void getSharedPreferences() {} }\\n",
    }
    for rel, text in files.items():
        p = src / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
    print("ERROR - finished with errors, count: 2")
    sys.exit(1)
    """
)


@pytest.fixture
def fake_jadx(tmp_path, monkeypatch):
    script = tmp_path / "fake_jadx.py"
    script.write_text(FAKE_JADX)
    monkeypatch.setattr(code_tools, "_jadx_argv", lambda: ([sys.executable, str(script)], None))
    return script


def _decompile(state) -> str:
    r = _gw(state).invoke("code.decompile", {"apk": _apk(state)})
    assert r.ok, r.summary
    return r.artifacts[0]


def test_decompile_stores_sources_and_cleans_up(state, fake_jadx) -> None:
    r = _gw(state).invoke("code.decompile", {"apk": _apk(state)})
    assert r.ok and r.data["files"] == 3 and r.data["app_package_files"] == 2
    assert r.data["jadx_errors"] == 2 and any("2 decompilation error" in w for w in r.warnings)
    ref = state.artifact(r.artifacts[0])
    assert ref.kind == "decompiled-sources" and state.verify_artifact(ref)
    with zipfile.ZipFile(state.artifact_path(ref)) as z:
        assert "com/example/app/MainActivity.java" in z.namelist()
    assert not any((state.dir / "work").glob("*"))  # scratch folder removed
    assert state.check_evidence([ref.id]) is None  # usable as evidence


def test_decompile_needs_jadx_installed(state) -> None:
    r = _gw(state, installed=False).invoke("code.decompile", {"apk": _apk(state)})
    assert r.status is ToolStatus.ERROR and r.error_category is ErrorCategory.UNAVAILABLE


def test_decompile_failure_without_sources(state, tmp_path, monkeypatch) -> None:
    script = tmp_path / "broken.py"
    script.write_text("import sys; print('boom', file=sys.stderr); sys.exit(3)")
    monkeypatch.setattr(code_tools, "_jadx_argv", lambda: ([sys.executable, str(script)], None))
    r = _gw(state).invoke("code.decompile", {"apk": _apk(state)})
    assert r.status is ToolStatus.ERROR and "no Java sources" in r.summary and "boom" in r.summary
    assert not any((state.dir / "work").glob("*"))


def test_list_search_and_read(state, fake_jadx) -> None:
    src = _decompile(state)
    gw = _gw(state)

    ls = gw.invoke("code.list", {"artifact": src, "prefix": PKG})
    assert ls.ok and ls.data["total"] == 2 and ls.data["prefix"] == "com/example/app"

    hit = gw.invoke("code.search", {"artifact": src, "pattern": "getsharedpreferences", "prefix": PKG})
    assert hit.ok and hit.data["matches"] == 1
    assert hit.data["results"][0].startswith("com/example/app/MainActivity.java:6:")
    everywhere = gw.invoke("code.search", {"artifact": src, "pattern": "getSharedPreferences", "ignore_case": False})
    assert everywhere.data["matches"] == 2
    rx = gw.invoke("code.search", {"artifact": src, "pattern": r"get\w+Extra", "regex": True})
    assert rx.ok and rx.data["matches"] == 1
    bad = gw.invoke("code.search", {"artifact": src, "pattern": "(", "regex": True})
    assert bad.status is ToolStatus.ERROR and bad.error_category is ErrorCategory.INVALID_PARAMS

    rd = gw.invoke("code.read", {"artifact": src, "path": f"{PKG}.MainActivity$Inner", "start": 4, "lines": 2})
    assert rd.ok and rd.data["start"] == 4 and rd.data["end"] == 5 and rd.data["next_start"] == 6
    assert "getStringExtra" in rd.data["text"]
    missing = gw.invoke("code.read", {"artifact": src, "path": "com/example/Nope.java"})
    assert missing.status is ToolStatus.ERROR and "not in" in missing.summary


def test_code_readers_refuse_other_artifacts(state, fake_jadx) -> None:
    r = _gw(state).invoke("code.list", {"artifact": _apk(state)})
    assert r.status is ToolStatus.ERROR and "run code_decompile first" in r.summary


# -- agent integration -------------------------------------------------------------------


def test_agent_hides_tools_whose_prerequisites_are_missing(state) -> None:
    provider = MockProvider([Reply(tool_calls=(ToolCall("c1", "code_decompile", {"apk": _apk(state)}),)),
                             Reply(tool_calls=(ToolCall("c2", "finish", {"summary": "done"}),))])
    model = AccountedModel(state, provider, pricing=None, max_retries=0)
    agent = SupervisedAgent(state, model, gateway=_gw(state, installed=False))
    agent.run()
    names = {t.name for t in provider.requests[0].tools}
    assert "apk_network_config" in names and "code_decompile" not in names
    assert "Not available in this environment" in provider.requests[0].messages[1].content
    started = state.events(action="agent.started")[-1].data
    assert "code.decompile" in started["unavailable_tools"]
    assert state.events(action="agent.tool_refused")  # the attempted call was refused, not run


def test_agent_offers_code_tools_when_installed(state, fake_jadx) -> None:
    provider = MockProvider([Reply(tool_calls=(ToolCall("c1", "code_decompile", {"apk": _apk(state)}),)),
                             Reply(tool_calls=(ToolCall("c2", "finish", {"summary": "done"}),))])
    model = AccountedModel(state, provider, pricing=None, max_retries=0)
    SupervisedAgent(state, model, gateway=_gw(state, installed=True)).run()
    assert {"code_decompile", "code_search", "code_read", "code_list"} <= {t.name for t in provider.requests[0].tools}
    assert any(r["tool"] == "code.decompile" and r["status"] == "ok" for r in state.invocations())


def test_builtin_skills_name_only_registered_tools() -> None:
    from droidreaver.assessment.gateway import get_spec
    from droidreaver.assessment.skills import builtin_library

    for sk in builtin_library().list():
        assert all(get_spec(t) is not None for t in sk.tools), (sk.id, sk.tools)
