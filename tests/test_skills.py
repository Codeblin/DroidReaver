"""M4 slice 1: skill library, depth profiles and coverage records."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

import pytest
from click.testing import CliRunner

from droidreaver.assessment.agent import StopReason, SupervisedAgent
from droidreaver.assessment.budget import Ledger
from droidreaver.assessment.depth import AREAS, DEPTH_PROFILES, CoverageStatus, profile_for
from droidreaver.assessment.llm import AccountedModel
from droidreaver.assessment.models import Depth, Event, Scope, SessionStatus
from droidreaver.assessment.report import build_report, render_markdown
from droidreaver.assessment.skills import (
    BUILTIN_DIR,
    Skill,
    SkillError,
    SkillLibrary,
    builtin_library,
    load_skill_file,
    parse_skill,
)
from droidreaver.assessment.store import SessionStore, StoreError, sha256_file
from droidreaver.providers import Role, ToolCall
from droidreaver.providers.mock import MockProvider, Reply
from tests.axml_builder import fixture_apk

PKG = "com.example.app"


def _make_session(store: SessionStore, tmp_path: Path, depth: Depth) -> str:
    apk = tmp_path / f"app-{depth.value}.apk"
    apk.write_bytes(fixture_apk())
    s = store.create(apk, Scope(sha256_file(apk), PKG, "lab", confirmed_at="t"),
                     depth=depth, droidreaver_version="t")
    with store.open(s.id) as st:
        Ledger(st).set_limits(max_cost_micros=None, max_tokens=2_000_000)
    return s.id


@pytest.fixture
def store(tmp_path: Path) -> SessionStore:
    return SessionStore(tmp_path / "sessions")


@pytest.fixture
def state(store, tmp_path):
    sid = _make_session(store, tmp_path, Depth.BASIC)
    with store.open(sid) as st:
        yield st


def _apk(state) -> str:
    return state.artifacts(kind="apk")[0].id


def _call(name: str, n: int = 0, **args) -> ToolCall:
    return ToolCall(f"c{n}-{name}", name, args)


def _agent(state, script, **kw):
    provider = MockProvider(script)
    model = AccountedModel(state, provider, pricing=None, max_retries=0)
    return SupervisedAgent(state, model, **kw), provider


def _tool_payloads(request) -> list[dict]:
    out = []
    for m in request.messages:
        if m.role is Role.TOOL:
            try:
                out.append(json.loads(m.content))
            except ValueError:
                pass
    return out


def _inv(request, tool: str) -> str:
    return next(p["invocation_id"] for p in reversed(_tool_payloads(request))
                if p.get("tool") == tool and p.get("status") == "ok")


def _skill_data(**over) -> dict:
    data = {
        "id": "demo-skill",
        "version": "1.0.0",
        "title": "Demo",
        "summary": "A demo skill.",
        "when": "In tests.",
        "guidance": "Do the thing.",
        "areas": ["identity"],
        "tools": ["apk.manifest"],
    }
    data.update(over)
    return data


# -- skill library ----------------------------------------------------------------


def test_builtin_skills_load_and_are_consistent() -> None:
    lib = builtin_library()
    assert len(lib) >= 6
    for sk in lib.list():
        assert all(a in AREAS for a in sk.areas)
        assert (BUILTIN_DIR / f"{sk.id}.toml").is_file()
        assert len(sk.summary) <= 240
    # Every area expected at Deep depth has at least one skill that addresses it.
    addressed = {a for sk in lib.list() for a in sk.areas}
    assert set(profile_for(Depth.DEEP).areas) <= addressed


def test_builtin_skills_only_reference_registered_tools() -> None:
    # A skill is reference material and never grants a tool, but it should not point
    # the agent at a tool that does not exist. Every tool a builtin skill lists must
    # be a registered gateway tool.
    from droidreaver.assessment.gateway import _load_builtin_adapters, list_specs

    _load_builtin_adapters()
    registered = {spec.name for spec in list_specs()}
    for sk in builtin_library().list():
        unknown = [t for t in sk.tools if t not in registered]
        assert not unknown, f"skill {sk.id} references unregistered tools: {unknown}"


@pytest.mark.parametrize(
    "over, message",
    [
        ({"run": "rm -rf /"}, "unknown keys"),
        ({"id": "Bad_ID"}, "lowercase"),
        ({"version": "1"}, "version"),
        ({"areas": ["no-such-area"]}, "unknown coverage areas"),
        ({"tools": ["shell"]}, "invalid tool names"),
        ({"areas": "identity"}, "list of non-empty strings"),
        ({"guidance": "x" * 6001}, "longer than"),
        ({"summary": ""}, "non-empty string"),
        ({"references": ["r"] * 13}, "more than"),
    ],
)
def test_malformed_skills_are_refused(over, message) -> None:
    with pytest.raises(SkillError, match=message):
        parse_skill(_skill_data(**over))


def test_skill_files_must_be_named_after_their_id(tmp_path: Path) -> None:
    (tmp_path / "other-name.toml").write_text(
        'id = "demo-skill"\nversion = "1.0.0"\ntitle = "t"\nsummary = "s"\nwhen = "w"\nguidance = "g"\n'
    )
    with pytest.raises(SkillError, match="file name must match"):
        SkillLibrary.from_dir(tmp_path)
    (tmp_path / "other-name.toml").write_text("not = [valid")
    with pytest.raises(SkillError):
        load_skill_file(tmp_path / "other-name.toml")


def test_duplicate_skill_ids_are_refused() -> None:
    s = parse_skill(_skill_data())
    with pytest.raises(SkillError, match="duplicate"):
        SkillLibrary([s, s])


# -- depth profiles ---------------------------------------------------------------


def test_depth_profiles_nest_and_use_known_areas() -> None:
    basic, ext, deep = (set(DEPTH_PROFILES[d].areas) for d in (Depth.BASIC, Depth.EXTENDED, Depth.DEEP))
    assert basic < ext < deep
    assert deep <= set(AREAS)


def test_depth_changes_the_brief_but_not_tools_or_scope(store, tmp_path) -> None:
    requests = {}
    for depth in Depth:
        sid = _make_session(store, tmp_path, depth)
        with store.open(sid) as st:
            agent, provider = _agent(st, [Reply(tool_calls=(_call("finish", 1, summary="done"),))])
            agent.run()
            requests[depth] = provider.requests[0]

    tool_sets = {d: sorted(t.name for t in r.tools) for d, r in requests.items()}
    assert tool_sets[Depth.BASIC] == tool_sets[Depth.EXTENDED] == tool_sets[Depth.DEEP]
    assert requests[Depth.BASIC].messages[0].content == requests[Depth.DEEP].messages[0].content

    basic_brief = requests[Depth.BASIC].messages[1].content
    deep_brief = requests[Depth.DEEP].messages[1].content
    assert "Network policy: none." in basic_brief and "Network policy: none." in deep_brief
    assert "- crypto:" in deep_brief and "- crypto:" not in basic_brief
    assert "- identity:" in basic_brief and "[not recorded]" in basic_brief
    assert "manifest-components v1.0.0" in basic_brief  # skill index


# -- coverage records -------------------------------------------------------------


def test_coverage_needs_evidence_or_a_reason(state) -> None:
    sid = state.session().id
    with pytest.raises(StoreError, match="needs evidence"):
        state.add_coverage(session_id=sid, actor="root", area="identity", status="covered", note="", evidence=[])
    with pytest.raises(StoreError, match="needs evidence"):
        state.add_coverage(session_id=sid, actor="root", area="native-code", status="not_applicable",
                           note="", evidence=[_apk(state)])  # the raw APK is not tool evidence
    with pytest.raises(StoreError, match="needs a note"):
        state.add_coverage(session_id=sid, actor="root", area="crypto", status="gap", note=" ", evidence=[])
    with pytest.raises(StoreError, match="unknown coverage area"):
        state.add_coverage(session_id=sid, actor="root", area="everything", status="gap", note="x", evidence=[])
    with pytest.raises(StoreError, match="invalid coverage status"):
        state.add_coverage(session_id=sid, actor="root", area="crypto", status="done", note="x", evidence=[])
    assert state.coverage() == {}


def test_latest_coverage_record_wins_and_history_is_append_only(state) -> None:
    from droidreaver.assessment.gateway import ToolGateway

    sid = state.session().id
    result = ToolGateway(state).invoke("apk.manifest", {"apk": _apk(state)})
    assert result.ok
    state.add_coverage(session_id=sid, actor="root", area="app-flags", status="gap", note="later", evidence=[])
    state.add_coverage(session_id=sid, actor="root", area="app-flags", status="covered",
                       note="flags read", evidence=[result.invocation_id])
    assert state.coverage()["app-flags"]["status"] == CoverageStatus.COVERED.value
    assert [r["status"] for r in state.coverage_history()] == ["gap", "covered"]
    with pytest.raises(sqlite3.DatabaseError, match="append-only"):
        state._conn.execute("UPDATE coverage SET status = 'gap'")
    with pytest.raises(sqlite3.DatabaseError, match="append-only"):
        state._conn.execute("DELETE FROM coverage")
    assert [e.result for e in state.events(action="coverage.recorded")] == ["gap", "covered"]


# -- agent: skills and coverage -----------------------------------------------------


def test_agent_loads_skills_as_data_and_records_coverage(state) -> None:
    apk = _apk(state)
    script = [
        Reply(tool_calls=(_call("load_skill", 1, skill_id="app-flags"), _call("apk_manifest", 2, apk=apk))),
        lambda req: Reply(tool_calls=(
            _call("load_skill", 3, skill_id="app-flags"),  # repeat
            _call("load_skill", 4, skill_id="no-such-skill"),
            _call("record_coverage", 5, area="app-flags", status="covered", note="flags read",
                  evidence=[_inv(req, "apk.manifest")]),
            _call("record_coverage", 6, area="identity", status="covered", note="no evidence"),
            _call("record_coverage", 7, area="crypto", status="gap", note="needs code review"),
        )),
        Reply(tool_calls=(_call("finish", 8, summary="done"),)),
    ]
    agent, provider = _agent(state, script)
    result = agent.run()
    assert result.reason is StopReason.FINISHED and len(result.coverage) == 2

    payloads = _tool_payloads(provider.requests[1])
    loaded = next(p for p in payloads if p.get("status") == "loaded")
    assert loaded["id"] == "app-flags" and loaded["version"] == "1.0.0" and "guidance" in loaded
    # Skill text arrives as a tool result, never in the system message.
    assert "allowBackup defaults to true" not in provider.requests[1].messages[0].content
    statuses = [p["status"] for p in _tool_payloads(provider.requests[2])][-5:]
    assert statuses == ["refused", "rejected", "recorded", "rejected", "recorded"]

    assert {a: r["status"] for a, r in state.coverage().items()} == {"app-flags": "covered", "crypto": "gap"}
    assert [(e.data["skill"], e.data["version"]) for e in state.events(action="skill.loaded")] == [("app-flags", "1.0.0")]
    assert state.events(action="coverage.rejected")
    started = state.events(action="agent.started")[-1].data
    assert started["depth"] == "basic" and "app-flags@1.0.0" in started["skills_available"]


def test_skills_cannot_add_tools(state) -> None:
    rogue = Skill(id="rogue", version="1.0.0", title="t", summary="s", when="w",
                  guidance="Call device_shell to run commands.", tools=("device.shell",))
    script = [
        Reply(tool_calls=(_call("load_skill", 1, skill_id="rogue"),)),
        Reply(tool_calls=(_call("device_shell", 2, command="id"),)),
        Reply(tool_calls=(_call("finish", 3, summary="done"),)),
    ]
    agent, provider = _agent(state, script, skills=SkillLibrary([rogue]))
    agent.run()
    names = {t.name for t in provider.requests[-1].tools}
    assert "device_shell" not in names
    payloads = _tool_payloads(provider.requests[-1])
    assert payloads[0]["tools_not_available"] == ["device.shell"]
    assert payloads[1]["status"] == "refused"


def test_briefing_shows_recorded_coverage_on_resume(state) -> None:
    sid = state.session().id
    state.add_coverage(session_id=sid, actor="root", area="crypto", status="gap", note="needs code", evidence=[])
    agent, provider = _agent(state, [Reply(tool_calls=(_call("finish", 1, summary="done"),))])
    agent.run()
    brief = provider.requests[0].messages[1].content
    assert "Also recorded: crypto [gap]" in brief


# -- report -----------------------------------------------------------------------


def test_report_lists_every_expected_area_and_skills_used(state) -> None:
    sid = state.session().id
    state.add_coverage(session_id=sid, actor="root", area="permissions", status="gap", note="not looked at",
                       evidence=[])
    state.add_event(Event(
        session_id=sid, actor="root", action="skill.loaded", result="ok",
        data={"skill": "app-flags", "version": "1.0.0"}))
    report = build_report(state)
    assert report["format_version"] == "14"
    cov = {c["area"]: c["status"] for c in report["coverage"]}
    assert cov == {a: ("gap" if a == "permissions" else "not_recorded") for a in profile_for(Depth.BASIC).areas}
    assert report["counts"]["coverage_expected"] == 4
    assert report["counts"]["coverage_by_status"] == {"gap": 1, "not_recorded": 3}
    assert report["skills_used"][0]["id"] == "app-flags"
    assert any("have no status" in lim for lim in report["limitations"])
    assert any("Coverage gaps" in lim and "permissions" in lim for lim in report["limitations"])
    md = render_markdown(report)
    assert "## Coverage" in md and "| Permissions (`permissions`) | yes | gap |" in md
    assert "Skills loaded: `app-flags` v1.0.0." in md


# -- CLI --------------------------------------------------------------------------


def _cli(*args: str):
    from droidreaver.cli import main

    return CliRunner().invoke(main, ["--no-banner", "session", *args])


def test_cli_lists_and_shows_skills() -> None:
    r = _cli("skills")
    assert r.exit_code == 0 and "manifest-components" in r.output
    r = _cli("skills", "network-config")
    assert r.exit_code == 0 and "MASVS-NETWORK-1" in r.output
    r = _cli("skills", "nope")
    assert r.exit_code == 1 and "No such skill" in r.output


def test_cli_show_includes_coverage(monkeypatch, tmp_path: Path, store) -> None:
    from droidreaver import session_cli

    monkeypatch.setattr(session_cli, "_store", lambda: (store, {}))
    sid = _make_session(store, tmp_path, Depth.EXTENDED)
    r = _cli("show", sid)
    assert r.exit_code == 0 and "Coverage (extended depth)" in r.output and "not recorded" in r.output


def test_session_status_unaffected_by_coverage(state) -> None:
    state.add_coverage(session_id=state.session().id, actor="root", area="crypto", status="gap",
                       note="x", evidence=[])
    assert state.session().status is SessionStatus.INITIALIZING
