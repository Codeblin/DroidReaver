"""M3 gate: bounded supervised agent, evidence-backed observations, report."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from click.testing import CliRunner

from droidreaver.assessment.agent import (
    AgentError,
    AgentLimits,
    StopReason,
    SupervisedAgent,
)
from droidreaver.assessment.budget import Ledger
from droidreaver.assessment.gateway import ParamSpec, ToolGateway, ToolOutcome, ToolSpec, register
from droidreaver.assessment.llm import AccountedModel
from droidreaver.assessment.models import Depth, Risk, Scope, SessionStatus
from droidreaver.assessment.report import build_report, render_markdown
from droidreaver.assessment.runlock import RunnerBusy, runner_lock
from droidreaver.assessment.store import SessionStore, sha256_file
from droidreaver.providers import CancelToken, ErrorKind, ProviderError, Role, ToolCall
from droidreaver.providers.mock import MockProvider, Reply
from tests.axml_builder import API_KEY, fixture_apk

PKG = "com.example.app"


@pytest.fixture
def store(tmp_path: Path) -> SessionStore:
    return SessionStore(tmp_path / "sessions")


@pytest.fixture
def sid(store: SessionStore, tmp_path: Path) -> str:
    apk = tmp_path / "app.apk"
    apk.write_bytes(fixture_apk())
    s = store.create(apk, Scope(sha256_file(apk), PKG, "lab", confirmed_at="t"),
                     depth=Depth.EXTENDED, droidreaver_version="t")
    with store.open(s.id) as st:
        Ledger(st).set_limits(max_cost_micros=None, max_tokens=2_000_000)
    return s.id


@pytest.fixture
def state(store, sid):
    with store.open(sid) as st:
        yield st


def _apk(state) -> str:
    return state.artifacts(kind="apk")[0].id


def _payloads(request) -> list[dict]:
    out = []
    for m in request.messages:
        if m.role is Role.TOOL:
            try:
                out.append(json.loads(m.content))
            except ValueError:
                pass
    return out


def _inv(request, tool: str) -> str:
    return next(p["invocation_id"] for p in reversed(_payloads(request)) if p.get("tool") == tool and p["status"] == "ok")


def _art(request, kind: str) -> str:
    for p in reversed(_payloads(request)):
        for a in p.get("artifacts", []):
            if a["kind"] == kind:
                return a["id"]
    raise AssertionError(kind)


def _call(name: str, n: int = 0, **args) -> ToolCall:
    return ToolCall(f"c{n}-{name}", name, args)


def _agent(state, script, **kw) -> tuple[SupervisedAgent, MockProvider]:
    provider = MockProvider(script)
    model = AccountedModel(state, provider, pricing=None, max_retries=kw.pop("max_retries", 0),
                           mask_provider=kw.pop("mask_provider", False))
    return SupervisedAgent(state, model, **kw), provider


def _happy_script(apk_id: str):
    return [
        Reply(tool_calls=(_call("apk_inventory", 1, apk=apk_id), _call("apk_manifest", 2, apk=apk_id))),
        lambda req: Reply(tool_calls=(_call("artifact_read", 3, artifact=_art(req, "manifest-xml")),)),
        lambda req: Reply(tool_calls=(
            _call("record_observation", 4, title="Application is debuggable",
                  detail="android:debuggable is explicitly true in the manifest.", component="manifest",
                  evidence=[_inv(req, "apk.manifest")]),
            _call("record_observation", 5, title="Content provider exported without permission",
                  detail="DataProvider is exported and declares no permission.",
                  component=f"{PKG}.DataProvider", evidence=[_art(req, "apk-manifest")]),
            _call("add_question", 6, question="Does DataProvider return sensitive data? Needs dynamic testing."),
        )),
        Reply(tool_calls=(_call("finish", 7, summary="Reviewed manifest and inventory."),)),
    ]


# -- happy path ------------------------------------------------------------------


def test_full_run_records_evidence_backed_observations(state) -> None:
    agent, provider = _agent(state, _happy_script(_apk(state)))
    result = agent.run()

    assert result.reason is StopReason.FINISHED and result.status is SessionStatus.COMPLETED
    assert result.steps == 4 and len(result.observations) == 2 and len(result.questions) == 1
    assert state.session().status is SessionStatus.COMPLETED
    obs = state.observations()
    assert [o["title"] for o in obs] == ["Application is debuggable", "Content provider exported without permission"]
    for o in obs:
        assert state.check_evidence(o["evidence"]) is None

    # The first request carries the rules and the scope; tools use wire-safe names.
    first = provider.requests[0]
    assert first.messages[0].role is Role.SYSTEM and "untrusted DATA" in first.messages[0].content
    assert PKG in first.messages[1].content and _apk(state) in first.messages[1].content
    names = {t.name for t in first.tools}
    base = {
        "apk_inventory", "apk_manifest", "apk_network_config", "apk_runtime", "artifact_read", "record_observation",
        "add_question", "finish", "load_skill", "record_coverage", "resolve_question", "propose_finding",
        "update_finding", "propose_exploit", "exploit_blocked",
        # the arsenal execution plane is always offered (M9.1/M9.2/M9.3)
        "arsenal_list", "arsenal_run", "console_exec", "script_write",
    }
    # Code tools appear only where JADX is installed.
    assert base <= names and names - base <= {"code_decompile", "code_list", "code_search", "code_read",
                                              "code_native"}

    actions = [e.action for e in state.events()]
    assert actions.count("model.call") == 4 and "agent.started" in actions and "agent.stopped" in actions


def test_reasoning_and_narration_are_recorded_raw_for_the_live_view(state) -> None:
    apk = _apk(state)
    script = [
        Reply(reasoning=f"Plan: inspect the manifest. I noticed the key {API_KEY} earlier.",
              content="First I'll look at the manifest.",
              tool_calls=(_call("apk_manifest", 1, apk=apk),)),
        Reply(tool_calls=(_call("finish", 2, summary="done"),)),
    ]
    agent, _ = _agent(state, script)
    agent.run()

    events = state.events(action="agent.reasoning")
    assert events, "each turn's reasoning should be recorded"
    data = events[0].data
    assert "manifest" in (data.get("reasoning", "") + data.get("narration", ""))
    assert data.get("narration") == "First I'll look at the manifest."
    # The live conversation is never redacted during the engagement: the operator sees
    # exactly what the agent thought, secrets and all (redaction is only for the report).
    blob = json.dumps([e.data for e in events])
    assert API_KEY in blob and "[REDACTED" not in blob
    # the empty finish turn (no text) records nothing
    assert all(e.data.get("reasoning") or e.data.get("narration") for e in events)


def test_default_tools_wire_in_the_arsenal_and_scripts() -> None:
    from droidreaver.assessment.agent import default_tools

    class _Scope:
        def __init__(self, device: bool) -> None:
            self.permitted_devices = ("emulator-5554",) if device else ()

    static = default_tools(_Scope(device=False))
    for t in ("arsenal.list", "arsenal.run", "console.exec", "script.write"):
        assert t in static, t
    assert "arsenal.run_dynamic" not in static  # dynamic execution needs a device
    assert "console.ready" not in static  # frida-prep needs a device too
    assert "console.setup_frida" not in static

    with_device = default_tools(_Scope(device=True))
    assert "arsenal.run_dynamic" in with_device
    assert "console.ready" in with_device  # the agent can get the device frida-ready itself
    assert "console.setup_frida" in with_device  # ...and install the host Frida runtime itself


def test_prompt_describes_the_arsenal_and_permits_scripts() -> None:
    from droidreaver.assessment.agent import DEVICE_RULES, SYSTEM_PROMPT, _with_device_rules

    low = " ".join(SYSTEM_PROMPT.lower().split())
    assert "arsenal.list" in low and "script.write" in low
    # the old absolute "you only have read-only static analysis tools" prohibition is gone
    assert "you only have read-only static analysis tools" not in low
    # the device variant teaches dynamic instrumentation
    device = " ".join(_with_device_rules(SYSTEM_PROMPT).lower().split())
    assert "arsenal.run_dynamic" in device and "frida" in device
    assert "arsenal.run_dynamic" in " ".join(DEVICE_RULES.lower().split())
    # the device variant teaches the self-prep step: get the device frida-ready first
    assert "console.ready" in device


def test_system_prompt_requires_per_turn_narration() -> None:
    """The operator watches live, so the agent must narrate every turn in plain
    language (not just emit tool calls)."""
    from droidreaver.assessment.agent import SYSTEM_PROMPT, WORKER_SYSTEM_PROMPT

    for prompt in (SYSTEM_PROMPT, WORKER_SYSTEM_PROMPT):
        # collapse whitespace so wrapped phrases still match
        low = " ".join(prompt.lower().split())
        assert "narrate every turn" in low
        assert "watches" in low or "watching" in low
        assert "never leave the content empty" in low


def test_provider_masking_is_off_by_default_so_the_agent_sees_raw(state) -> None:
    # Default: the agent reasons over the raw tool output, so secrets do reach the
    # provider as-is and nothing is counted as redacted.
    agent, provider = _agent(state, _happy_script(_apk(state)))
    agent.run()
    sent = json.dumps([[m.content for m in r.messages] for r in provider.requests])
    assert API_KEY in sent and "[REDACTED:google-api-key]" not in sent
    calls = state.events(action="model.call")
    assert all(not e.data.get("redactions") for e in calls)
    # The transcript records exactly what was sent (raw), and is still not evidence.
    transcripts = state.artifacts(kind="transcript")
    assert len(transcripts) == 4
    assert any(API_KEY in state.artifact_path(t).read_text() for t in transcripts)
    assert "not produced by a successful tool invocation" in state.check_evidence([transcripts[0].id])


def test_mask_provider_redacts_secrets_before_they_reach_the_provider(state) -> None:
    # Opt-in: with masking on, secrets are stripped from every outgoing message and the
    # stored transcript, and the redaction is counted on the model.call event.
    agent, provider = _agent(state, _happy_script(_apk(state)), mask_provider=True)
    agent.run()
    sent = json.dumps([[m.content for m in r.messages] for r in provider.requests])
    assert "[REDACTED:google-api-key]" in sent  # artifact.read returned the decoded manifest
    assert API_KEY not in sent
    calls = state.events(action="model.call")
    assert any(e.data["redactions"].get("google-api-key") for e in calls)
    transcripts = state.artifacts(kind="transcript")
    assert len(transcripts) == 4
    for t in transcripts:
        assert API_KEY not in state.artifact_path(t).read_text()


# -- evidence and policy ----------------------------------------------------------


def test_unsupported_observations_are_rejected(state) -> None:
    apk = _apk(state)
    script = [
        Reply(tool_calls=(_call("apk_inventory", 1, apk="a-20260101T000000-000000"),)),  # denied: foreign artifact
        lambda req: Reply(tool_calls=(
            _call("record_observation", 2, title="t", detail="d", evidence=[_payloads(req)[-1]["invocation_id"]]),
            _call("record_observation", 3, title="t", detail="d", evidence=["i-20260101T000000-abcdef"]),
            _call("record_observation", 4, title="t", detail="d", evidence=[apk]),
            _call("record_observation", 5, title="t", detail="d", evidence=[]),
            _call("record_observation", 6, title="t", detail="d", evidence="not-a-list"),
            _call("record_observation", 7, title="", detail="d", evidence=[apk]),
        )),
        Reply(tool_calls=(_call("finish", 8, summary="nothing supported"),)),
    ]
    agent, provider = _agent(state, script)
    result = agent.run()
    assert result.observations == [] and state.observations() == []
    rejected = state.events(action="observation.rejected")
    assert len(rejected) == 5
    reasons = " ".join(e.data["reason"] for e in rejected)
    assert "did not succeed (denied)" in reasons
    assert "not an invocation or artifact" in reasons
    assert "not produced by a successful tool invocation" in reasons
    assert "at least one evidence reference" in reasons
    payloads = _payloads(provider.requests[-1])
    assert sum(1 for p in payloads if p.get("status") == "rejected") == 6


def test_tools_outside_the_allowlist_are_refused_without_running(state) -> None:
    ran = []
    register(ToolSpec(
        name="test.m3_hidden", version="1", description="registered but not offered", risk=Risk.READ_ONLY,
        handler=lambda ctx, p: ran.append(1) or ToolOutcome("ran"),
        params={"x": ParamSpec("str", required=False)},
    ))
    script = [
        Reply(tool_calls=(_call("test_m3_hidden", 1), _call("shell_exec", 2, cmd="id"))),
        Reply(tool_calls=(_call("finish", 3, summary="done"),)),
    ]
    agent, _ = _agent(state, script)
    agent.run()
    assert ran == [] and state.invocations() == []
    refused = state.events(action="agent.tool_refused")
    assert [e.data["tool"] for e in refused] == ["test_m3_hidden", "shell_exec"]


def test_repeated_identical_calls_are_not_rerun(state) -> None:
    apk = _apk(state)
    script = [
        Reply(tool_calls=(_call("apk_inventory", 1, apk=apk),)),
        Reply(tool_calls=(_call("apk_inventory", 2, apk=apk),)),
        Reply(tool_calls=(_call("finish", 3, summary="done"),)),
    ]
    agent, provider = _agent(state, script)
    agent.run()
    assert len(state.invocations()) == 1
    assert "identical call already made" in provider.requests[-1].messages[-1].content


# -- consolidation gate (M6 slice 6) ----------------------------------------------

_EXTENDED_AREAS = ("identity", "app-flags", "exported-components", "permissions", "package-structure",
                   "signing", "native-code", "network-config", "component-code")


def _cover_all(start: int):
    """One Reply recording a gap for every EXTENDED area, numbered from ``start``."""
    return Reply(tool_calls=tuple(
        _call("record_coverage", start + i, area=a, status="gap", note="needs code or runtime review")
        for i, a in enumerate(_EXTENDED_AREAS)
    ))


def test_root_cannot_finish_while_an_expected_area_is_unrecorded(state) -> None:
    script = [
        Reply(tool_calls=(_call("finish", 1, summary="done early"),)),  # refused: nothing recorded
        _cover_all(10),
        Reply(tool_calls=(_call("finish", 99, summary="all areas recorded"),)),
    ]
    agent, provider = _agent(state, script, limits=AgentLimits(max_finish_nudges=3))  # gate on
    result = agent.run()
    assert result.reason is StopReason.FINISHED and state.session().status is SessionStatus.COMPLETED
    nudges = state.events(action="agent.consolidation_nudge")
    assert len(nudges) == 1 and set(nudges[0].data["areas"]) == set(_EXTENDED_AREAS)
    # The refusal names the unrecorded areas and tells the model to record coverage first.
    refused = _payloads(provider.requests[1])[-1]
    assert refused["status"] == "refused" and "record a coverage status" in refused["error"]
    assert {c["area"] for c in state.coverage_history()} == set(_EXTENDED_AREAS)


def test_consolidation_gate_opens_after_the_nudge_limit(state) -> None:
    # A model that keeps trying to finish without recording coverage is let through after the cap,
    # rather than looping forever.
    agent, _ = _agent(state, [Reply(tool_calls=(_call("finish", i, summary="s"),)) for i in range(5)],
                      limits=AgentLimits(max_finish_nudges=1))
    result = agent.run()
    assert result.reason is StopReason.FINISHED and result.steps == 2
    assert len(state.events(action="agent.consolidation_nudge")) == 1


def test_gate_disabled_lets_a_bare_finish_end_the_run(state) -> None:
    agent, _ = _agent(state, [Reply(tool_calls=(_call("finish", 1, summary="s"),))],
                      limits=AgentLimits(max_finish_nudges=0))
    assert agent.run().reason is StopReason.FINISHED
    assert state.events(action="agent.consolidation_nudge") == []


def test_gathering_without_consolidating_is_steered(state) -> None:
    apk = _apk(state)
    script = [
        Reply(tool_calls=(_call("apk_inventory", 1, apk=apk), _call("apk_manifest", 2, apk=apk))),  # 2 read-only
        Reply(tool_calls=(_call("finish", 3, summary="done"),)),
    ]
    agent, provider = _agent(state, script, limits=AgentLimits(max_gather_streak=2))
    result = agent.run()
    assert result.reason is StopReason.FINISHED
    assert len(state.events(action="agent.consolidation_cadence")) == 1
    # The next request carries the steer telling the agent to consolidate.
    assert "consolidate what you already have" in provider.requests[1].messages[-1].content


def test_a_consolidation_action_resets_the_gather_streak(state) -> None:
    apk = _apk(state)
    script = [
        Reply(tool_calls=(_call("apk_inventory", 1, apk=apk),)),  # streak 1
        lambda req: Reply(tool_calls=(_call("record_observation", 2, title="t", detail="d",
                                            evidence=[_inv(req, "apk.inventory")]),)),  # resets to 0
        Reply(tool_calls=(_call("apk_manifest", 3, apk=apk),)),  # streak 1, below the cap
        Reply(tool_calls=(_call("finish", 4, summary="s"),)),
    ]
    agent, _ = _agent(state, script, limits=AgentLimits(max_gather_streak=2))
    assert agent.run().reason is StopReason.FINISHED
    assert state.events(action="agent.consolidation_cadence") == []


def _three_gather_then(apk: str, *rest):
    """A script that makes 3 successful read-only calls, records all coverage, then `rest`."""
    return [
        Reply(tool_calls=(_call("apk_inventory", 1, apk=apk), _call("apk_manifest", 2, apk=apk))),
        lambda req: Reply(tool_calls=(_call("artifact_read", 3, artifact=_art(req, "manifest-xml")),)),
        _cover_all(10),
        *rest,
    ]


def test_finish_refused_when_evidence_gathered_but_nothing_recorded(state) -> None:
    apk = _apk(state)
    script = _three_gather_then(
        apk,
        Reply(tool_calls=(_call("finish", 20, summary="early"),)),  # refused: 3 ok calls, 0 observations/findings
        lambda req: Reply(tool_calls=(_call("record_observation", 21, title="Debuggable",
                                            detail="android:debuggable is true", component="manifest",
                                            evidence=[_inv(req, "apk.manifest")]),)),
        Reply(tool_calls=(_call("finish", 22, summary="done"),)),
    )
    agent, provider = _agent(state, script, limits=AgentLimits(max_finish_nudges=3))
    result = agent.run()
    assert result.reason is StopReason.FINISHED and len(state.observations()) == 1
    assert len(state.events(action="agent.consolidation_nudge")) == 1
    errors = [p.get("error", "") for rq in provider.requests for p in _payloads(rq)]
    assert any("no observation or finding" in e for e in errors)


def test_empty_handed_gate_opens_after_the_nudge_limit(state) -> None:
    apk = _apk(state)
    script = _three_gather_then(
        apk,
        Reply(tool_calls=(_call("finish", 20, summary="s"),)),  # refused once, then the gate opens
        Reply(tool_calls=(_call("finish", 21, summary="s"),)),
    )
    agent, _ = _agent(state, script, limits=AgentLimits(max_finish_nudges=1))
    assert agent.run().reason is StopReason.FINISHED
    assert len(state.events(action="agent.consolidation_nudge")) == 1
    assert state.observations() == []


# -- bounded execution -------------------------------------------------------------


def test_step_limit_pauses_the_session(state) -> None:
    script = [Reply(tool_calls=(_call("add_question", i, question=f"q{i}"),)) for i in range(10)]
    agent, _ = _agent(state, script, limits=AgentLimits(max_steps=3))
    result = agent.run()
    assert result.reason is StopReason.MAX_STEPS and result.steps == 3
    assert state.session().status is SessionStatus.PAUSED
    # Three from the steps, two from the recording-only closing calls (which are not steps).
    assert len(state.questions()) == 5


def test_no_progress_stops_the_run(state) -> None:
    agent, provider = _agent(state, [Reply("thinking…")] * 10, limits=AgentLimits(max_idle_turns=3))
    result = agent.run()
    assert result.reason is StopReason.NO_PROGRESS and result.steps == 3
    assert "calling a tool" in provider.requests[1].messages[-1].content


def test_failing_tools_count_as_no_progress(state) -> None:
    script = [Reply(tool_calls=(_call("apk_inventory", i, apk="a-20260101T000000-000000"),)) for i in range(10)]
    agent, _ = _agent(state, script, limits=AgentLimits(max_idle_turns=2, max_repeat_calls=5))
    assert agent.run().reason is StopReason.NO_PROGRESS


def test_budget_exhaustion_uses_one_closing_call(state) -> None:
    Ledger(state).set_limits(max_cost_micros=None, max_tokens=10_000, closing_reserve_pct=50)
    script = [Reply(tool_calls=(_call("add_question", 1, question="What remains?"), _call("finish", 2, summary="s")))]
    agent, provider = _agent(state, script, limits=AgentLimits(max_output_tokens=4000))
    result = agent.run()
    assert result.reason is StopReason.BUDGET and result.status is SessionStatus.PAUSED
    assert len(provider.requests) == 1  # only the closing call reached the provider
    assert {t.name for t in provider.requests[0].tools} == {
        "record_observation", "add_question", "record_coverage", "resolve_question", "propose_finding",
        "update_finding", "propose_exploit", "finish"}
    entries = Ledger(state).entries()
    assert [e["purpose"] for e in entries] == ["closing"]
    assert len(state.questions()) == 1
    s = Ledger(state).summary()
    assert s["settled_tokens"] <= 10_000


def test_budget_too_small_for_anything(state) -> None:
    Ledger(state).set_limits(max_cost_micros=None, max_tokens=100)
    agent, provider = _agent(state, [Reply("x")])
    result = agent.run()
    assert result.reason is StopReason.BUDGET and provider.requests == []
    assert state.events(action="agent.closing_skipped")


def test_cancellation_mid_call_settles_and_pauses(state) -> None:
    cancel = CancelToken()

    def interrupt(req):
        cancel.cancel("operator interrupt")
        return Reply(tool_calls=(_call("add_question", 1, question="never recorded"),))

    agent, _ = _agent(state, [interrupt], cancel=cancel)
    result = agent.run()
    assert result.reason is StopReason.CANCELLED and result.status is SessionStatus.PAUSED
    assert state.questions() == []  # a cancelled response is not acted on
    assert all(e["status"] != "reserved" for e in Ledger(state).entries())


def test_provider_error_pauses(state) -> None:
    agent, _ = _agent(state, [ProviderError(ErrorKind.AUTH, "bad key", sent=False)])
    result = agent.run()
    assert result.reason is StopReason.PROVIDER_ERROR and "auth" in result.detail
    assert state.session().status is SessionStatus.PAUSED


def test_operator_stop_during_run_ends_partial(state) -> None:
    def stop(req):
        state.set_status(SessionStatus.STOPPING, reason="operator stop")
        return Reply(tool_calls=(_call("add_question", 1, question="q"),))

    agent, provider = _agent(state, [stop, Reply("unused")])
    result = agent.run()
    assert result.reason is StopReason.SESSION_INACTIVE
    assert state.session().status is SessionStatus.PARTIAL
    assert len(provider.requests) == 1


def test_context_is_compacted(state) -> None:
    apk = _apk(state)
    script = [
        Reply(tool_calls=(_call("apk_manifest", 1, apk=apk),)),
        lambda req: Reply(tool_calls=(_call("artifact_read", 2, artifact=_art(req, "manifest-xml")),)),
        Reply(tool_calls=(_call("finish", 3, summary="s"),)),
    ]
    agent, provider = _agent(state, script, limits=AgentLimits(context_tool_chars=500))
    agent.run()
    last = provider.requests[-1]
    tool_msgs = [m.content for m in last.messages if m.role is Role.TOOL]
    assert json.loads(tool_msgs[0])["elided"] is True
    assert json.loads(tool_msgs[0])["invocation_id"].startswith("i-")


# -- lifecycle, recovery and locking ---------------------------------------------------


def test_resume_carries_durable_state_not_chat_history(state) -> None:
    apk = _apk(state)
    first = [
        Reply(tool_calls=(_call("apk_manifest", 1, apk=apk),)),
        lambda req: Reply(tool_calls=(_call("record_observation", 2, title="Debuggable build", detail="d",
                                            evidence=[_inv(req, "apk.manifest")]),)),
    ]
    agent, _ = _agent(state, first, limits=AgentLimits(max_steps=2))
    assert agent.run().status is SessionStatus.PAUSED
    [obs] = state.observations()

    agent2, provider2 = _agent(state, [Reply(tool_calls=(_call("finish", 1, summary="resumed and done"),))])
    result = agent2.run()
    assert result.status is SessionStatus.COMPLETED
    briefing = provider2.requests[0].messages[1].content
    assert obs["id"] in briefing and "apk.manifest" in briefing
    assert len(provider2.requests[0].messages) == 2  # no replay of the earlier conversation


def test_terminal_session_cannot_run(state) -> None:
    state.set_status(SessionStatus.CANCELLED, reason="t")
    agent, _ = _agent(state, [])
    with pytest.raises(AgentError, match="cancelled"):
        agent.run()


def test_only_one_runner_per_session(state) -> None:
    agent, provider = _agent(state, [Reply("x")])
    with runner_lock(state.dir):
        with pytest.raises(RunnerBusy):
            agent.run()
    assert provider.requests == []
    with runner_lock(state.dir):  # released after the failed attempt
        pass


def test_crash_recovery_reconciles_spend(state) -> None:
    # Simulate a runner that died mid-call: session running, reservation outstanding.
    state.set_status(SessionStatus.RUNNING, reason="t")
    Ledger(state).reserve(actor="root", provider="mock", model="m", pricing=None,
                          input_tokens=100, max_output_tokens=100)
    agent, _ = _agent(state, [Reply(tool_calls=(_call("finish", 1, summary="s"),))])
    agent.run()
    assert state.events(action="agent.recovered")
    assert state.events(action="budget.reconciled")
    assert [e["status"] for e in Ledger(state).entries()][0] == "interrupted"


# -- report ------------------------------------------------------------------------


def test_report_counts_match_records_and_evidence_resolves(state) -> None:
    agent, _ = _agent(state, _happy_script(_apk(state)))
    agent.run()
    report = build_report(state, generated_at="2026-12-10T00:00:00Z")
    c = report["counts"]
    assert c["observations"] == len(state.observations()) == 2
    assert c["open_questions"] == len(state.questions(status="open")) == 1
    assert c["tool_invocations"] == len(state.invocations())
    assert c["confirmed_findings"] == 0 and report["findings"] == []
    for o in report["observations"]:
        assert o["evidence_valid"]
        assert all(ev["type"] in ("invocation", "artifact") for ev in o["evidence"])
    assert report["target"]["manifest"]["package_matches_scope"] is True
    assert report["tools_used"] == {"apk.inventory": "1", "apk.manifest": "2", "artifact.read": "1"}

    md = render_markdown(report)
    assert md == render_markdown(build_report(state, generated_at="2026-12-10T00:00:00Z"))  # deterministic
    for heading in ("## Summary", "## Scope and authorization", "## Limitations", "## Findings",
                    "## Observations (unverified)", "## Open questions", "## Model usage"):
        assert heading in md
    assert "## Findings\n\nNone recorded." in md and "model-written, unverified" in md
    assert API_KEY not in md


def test_report_renders_for_an_untouched_session(state) -> None:
    report = build_report(state)
    md = render_markdown(report)
    assert "not complete: session status is initializing" in md
    assert "No agent run has been made" in md
    assert report["counts"]["agent_runs"] == 0


def test_report_flags_tampered_evidence(state) -> None:
    agent, _ = _agent(state, _happy_script(_apk(state)))
    agent.run()
    art = next(a for a in state.artifacts() if a.kind == "apk-manifest")
    state.artifact_path(art).write_text("tampered")
    md = render_markdown(build_report(state))
    assert "MODIFIED OR MISSING" in md


def test_observations_are_immutable(state) -> None:
    import sqlite3

    agent, _ = _agent(state, _happy_script(_apk(state)))
    agent.run()
    with pytest.raises(sqlite3.DatabaseError, match="immutable"):
        state._conn.execute("UPDATE observations SET title = 'x'")
    with pytest.raises(sqlite3.DatabaseError, match="immutable"):
        state._conn.execute("DELETE FROM observations")


# -- CLI ---------------------------------------------------------------------------


@pytest.fixture
def cli_env(monkeypatch, tmp_path: Path):
    from droidreaver import session_cli

    store = SessionStore(tmp_path / "cli-sessions")
    cfg = {"settings": {}, "agent": {"provider": "mock", "model": "m"}}
    monkeypatch.setattr(session_cli, "_store", lambda: (store, cfg))
    apk = tmp_path / "cli.apk"
    apk.write_bytes(fixture_apk())
    return store, apk


def _cli(*args: str):
    from droidreaver.cli import main

    return CliRunner().invoke(main, ["--no-banner", "session", *args])


def test_cli_run_stop_report(cli_env, monkeypatch, tmp_path: Path) -> None:
    store, apk = cli_env
    assert _cli("init", str(apk), "--package", PKG, "--authorized-by", "lab", "--yes").exit_code == 0
    [sid] = store.list_ids()

    r = _cli("run", sid, "--yes")
    assert r.exit_code == 2 and "no budget" in r.output

    assert _cli("budget", sid, "--tokens", "1000000", "--yes").exit_code == 0
    r = _cli("run", sid)
    assert r.exit_code == 2 and "must be confirmed" in r.output

    from droidreaver.providers import factory

    with store.open(sid) as st:
        apk_id = _apk(st)
    script = [
        Reply(tool_calls=(_call("apk_manifest", 1, apk=apk_id),)),
        lambda req: Reply(tool_calls=(_call("record_observation", 2, title="Debuggable", detail="d",
                                            evidence=[_inv(req, "apk.manifest")]),)),
    ]
    monkeypatch.setattr(factory, "build_provider", lambda settings, env=None: MockProvider(script))
    r = _cli("run", sid, "--yes", "--max-steps", "2")
    assert r.exit_code == 0, r.output
    assert "max-steps" in r.output and "paused" in r.output

    r = _cli("show", sid)
    assert r.exit_code == 0 and "Observations" in r.output and "Debuggable" in r.output

    r = _cli("stop", sid)
    assert r.exit_code == 0 and "partial" in r.output
    assert _cli("stop", sid).exit_code == 1

    out = tmp_path / "report.md"
    r = _cli("report", sid, "-o", str(out))
    assert r.exit_code == 0, r.output
    assert "Debuggable" in out.read_text(encoding="utf-8")
    r = _cli("report", sid, "--format", "json")
    assert json.loads(r.output)["counts"]["observations"] == 1
    with store.open(sid) as st:
        assert len(st.artifacts(kind="report")) == 2
        assert len(st.events(action="report.rendered")) == 2


def test_cli_stop_before_any_run(cli_env) -> None:
    store, apk = cli_env
    _cli("init", str(apk), "--package", PKG, "--authorized-by", "lab", "--yes")
    [sid] = store.list_ids()
    r = _cli("stop", sid)
    assert r.exit_code == 0 and "cancelled" in r.output


# -- fixes from the first live run ---------------------------------------------------


def test_omitted_defaults_count_as_the_same_call(state) -> None:
    apk = _apk(state)
    script = [
        Reply(tool_calls=(_call("apk_manifest", 1, apk=apk),)),
        lambda req: Reply(tool_calls=(_call("artifact_read", 2, artifact=_art(req, "apk-manifest")),)),
        lambda req: Reply(tool_calls=(_call("artifact_read", 3, artifact=_art(req, "apk-manifest"), offset=0, length=4000),)),
        Reply(tool_calls=(_call("finish", 4, summary="s"),)),
    ]
    agent, provider = _agent(state, script)
    agent.run()
    assert [r["tool"] for r in state.invocations()] == ["apk.manifest", "artifact.read"]
    assert "identical call already made" in provider.requests[-1].messages[-1].content


def test_manifest_result_carries_component_details(state) -> None:
    agent, provider = _agent(state, [Reply(tool_calls=(_call("apk_manifest", 1, apk=_apk(state)),)),
                                     Reply(tool_calls=(_call("finish", 2, summary="s"),))])
    agent.run()
    payload = _payloads(provider.requests[-1])[0]
    lines = payload["data"]["components"]
    assert lines[0].startswith("activity com.example.app.DeepLinkActivity exported no permission")
    assert any("provider com.example.app.DataProvider exported" in l and "authorities=com.example.app.data" in l
               for l in lines)
    assert any("filter[VIEW | example://open]" in l for l in lines)
    assert "com.google.android.geo.API_KEY" in payload["data"]["meta_data_names"]


def test_oversized_results_shrink_lists_instead_of_dropping_data() -> None:
    from droidreaver.assessment.agent import _fit

    payload = {"invocation_id": "i-1", "summary": "s",
               "data": {"components": [f"activity c{i} " + "x" * 80 for i in range(200)], "debuggable": True}}
    out = json.loads(_fit(payload, 3000))
    assert len(json.dumps(out)) <= 3000
    assert out["data"]["debuggable"] is True and 0 < len(out["data"]["components"]) < 200
    assert "components_truncated" in out["data"]


def test_transcripts_store_deltas_that_rebuild_the_exact_request(state) -> None:
    from droidreaver.assessment.llm import load_request_messages

    agent, provider = _agent(state, _happy_script(_apk(state)))
    agent.run()
    transcripts = [e.data["transcript"] for e in state.events(action="model.call")]
    assert len(transcripts) == len(provider.requests) == 4
    last = json.loads(state.artifact_path(state.artifact(transcripts[-1])).read_text())
    assert last["request"]["continues"] == transcripts[-2]
    assert last["request"]["prefix_messages"] > 0
    assert len(last["request"]["messages"]) < len(provider.requests[-1].messages)
    for tid, req in zip(transcripts, provider.requests):
        rebuilt = load_request_messages(state, tid)
        assert [m["content"] for m in rebuilt] == [m.content for m in req.messages]


def test_operator_instruction_is_injected_mid_run(state) -> None:
    """A note stored mid-run (the live view's per-agent input) reaches the agent's next request."""
    from droidreaver.assessment.agent import OPERATOR_INSTRUCTION, _operator_instructions
    from droidreaver.assessment.models import Event

    apk = _apk(state)

    def send_note(_req):
        state.add_event(Event(session_id=state.session().id, actor="operator",
                              action=OPERATOR_INSTRUCTION, result="root", data={"text": "check the webviews"}))
        return Reply(tool_calls=(_call("apk_inventory", 1, apk=apk),))

    script = [
        send_note,
        Reply(tool_calls=(_call("finish", 2, summary="done"),)),
    ]
    agent, provider = _agent(state, script)
    agent.run()

    # The note was stored before the second model call, so that request carries it as a user message.
    second = provider.requests[1]
    assert any("check the webviews" in m.content for m in second.messages if m.role is Role.USER)
    assert _operator_instructions(state, "root") == ["check the webviews"]
    assert [e for e in state.events(action="operator.instruction_received")]


# -- worker thread (engage live view) --------------------------------------------


def test_a_run_on_a_worker_thread_uses_the_state_opened_by_the_main_thread(state) -> None:
    # The engage view opens the session in the main thread and runs the agent on its
    # own thread. Regression: the connection refused use from another thread.
    import threading

    agent, _ = _agent(state, _happy_script(_apk(state)))
    out: dict = {}

    def work() -> None:
        try:
            out["result"] = agent.run()
        except BaseException as e:  # noqa: BLE001 - surfaced below
            out["error"] = e

    t = threading.Thread(target=work, name="engage-run")
    t.start()
    t.join(timeout=30)
    assert not t.is_alive()
    assert "error" not in out, repr(out.get("error"))
    assert out["result"].reason is StopReason.FINISHED
    assert state.session().status is SessionStatus.COMPLETED  # main thread reads it back
    assert len(state.observations()) == 2


def test_engage_view_runs_a_real_session_on_its_worker_thread(state) -> None:
    # The path that crashed: `engage` without --plain, the Textual view over a real
    # session, with the agent as the view's worker.
    import asyncio

    tui = pytest.importorskip("droidreaver.assessment.tui")
    if not tui.available():
        pytest.skip("textual (the ui extra) is not installed")
    agent, _ = _agent(state, _happy_script(_apk(state)))
    source = tui.RealSource(state.dir)

    async def scenario() -> None:
        app = tui.EngageApp(source, worker=agent.run, close_when_worker_done=True, poll_interval=0.05)
        async with app.run_test(size=(120, 40)):
            for _ in range(500):
                await asyncio.sleep(0.02)
                if not app._worker_running:
                    break
        assert app._worker_exc is None, repr(app._worker_exc)
        assert app.result.reason is StopReason.FINISHED

    try:
        asyncio.run(scenario())
    finally:
        source.close()
    assert state.session().status is SessionStatus.COMPLETED


def test_operator_reply_is_recorded_raw_and_asked_for(state) -> None:
    from droidreaver.assessment.agent import OPERATOR_INSTRUCTION
    from droidreaver.assessment.models import Event

    apk = _apk(state)
    key = "AKIA" + "ABCDEFGHIJKLMNOP"  # built at runtime: no literal secret in the repo

    def send_note(_req):
        state.add_event(Event(session_id=state.session().id, actor="operator",
                              action=OPERATOR_INSTRUCTION, result="root", data={"text": "what key did you see?"}))
        return Reply(tool_calls=(_call("apk_inventory", 1, apk=apk),))

    script = [send_note, Reply(content=f"I saw {key} in strings.xml.", tool_calls=(_call("finish", 2, summary="d"),))]
    agent, provider = _agent(state, script)
    agent.run()

    injected = [m.content for m in provider.requests[1].messages if "what key did you see?" in m.content]
    assert injected and "answer the operator" in injected[0]
    # The live conversation is never redacted: the operator's reply is shown exactly.
    [reply] = state.events(action="operator.reply")
    assert key in reply.data["text"] and "[REDACTED" not in reply.data["text"]


def test_a_queued_worker_still_gets_a_note_sent_to_it_before_it_started(state) -> None:
    """A worker that waits for a pool slot must not skip notes addressed to it meanwhile."""
    from droidreaver.assessment.agent import OPERATOR_INSTRUCTION, WorkerAgent
    from droidreaver.assessment.models import Event

    agent, _ = _agent(state, [])
    add = lambda target, text: state.add_event(Event(  # noqa: E731
        session_id=state.session().id, actor="operator", action=OPERATOR_INSTRUCTION,
        result=target, data={"text": text}))
    add("all", "old note for everyone")
    add("w-x", "note for the queued worker")
    worker = {"id": "w-x", "max_steps": 3, "objective": "o", "areas": [], "skills": [], "context": []}
    w = WorkerAgent(agent, worker)
    messages: list = []
    w._inject_instructions(messages)
    texts = [m.content for m in messages]
    assert any("note for the queued worker" in t for t in texts)
    assert not any("old note for everyone" in t for t in texts)


def test_engage_view_shows_the_operators_message_and_the_agents_answer(state) -> None:
    """Regression (live engage run): text typed to an agent never appeared and no answer came back.

    End to end over a real session: the view's input stores the note, the running agent
    reads it at its next step and answers, and both land in the conversation pane.
    """
    import asyncio
    import time

    tui = pytest.importorskip("droidreaver.assessment.tui")
    if not tui.available():
        pytest.skip("textual (the ui extra) is not installed")
    from droidreaver.assessment.agent import OPERATOR_INSTRUCTION

    apk = _apk(state)

    def wait_for_note(_req):
        for _ in range(400):  # the agent's own connection; the view writes through another one
            if state.events(action=OPERATOR_INSTRUCTION):
                break
            time.sleep(0.01)
        return Reply(tool_calls=(_call("apk_inventory", 1, apk=apk),))

    script = [
        wait_for_note,
        Reply(content="On it: checking the WebViews next.", tool_calls=(_call("finish", 2, summary="done"),)),
    ]
    agent, _ = _agent(state, script)
    source = tui.RealSource(state.dir)

    def painted(app) -> str:
        return " | ".join(f"{' '.join(sorted(w.classes))}:{w.body}" for w in app.query(tui.ChatMessage))

    async def scenario() -> None:
        app = tui.EngageApp(source, worker=agent.run, close_when_worker_done=False, poll_interval=0.05)
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause()
            app.query_one("#message", tui.ChatInput).text = "check the webviews"
            await pilot.press("enter")
            await pilot.pause()
            assert "user:check the webviews" in painted(app)  # echoed at once, as YOU
            for _ in range(500):
                await asyncio.sleep(0.02)
                if not app._worker_running:
                    break
            await asyncio.sleep(0.15)  # a few more polls
            await pilot.pause()
            assert app._worker_exc is None, repr(app._worker_exc)
            assert "On it: checking the WebViews next." in painted(app)
            app.exit()

    try:
        asyncio.run(scenario())
    finally:
        source.close()


def test_install_unblocks_failed_dependent_calls(state) -> None:
    # A code.native call that failed only because radare2 was missing must become retryable once
    # radare2 is installed mid-run: the dedup log otherwise refuses the identical call forever.
    state.set_status(SessionStatus.RUNNING, actor="system")
    agent, _ = _agent(state, [])
    res = ToolGateway(state, prereq_check=lambda n: False).invoke(
        "code.native", {"apk": _apk(state), "lib": "lib/arm64-v8a/libil2cpp.so"}, actor="root")
    assert res.status.value != "ok"  # failed for lack of radare2
    agent._calls.put("k", 1, res.invocation_id)
    agent._own_calls["k"] = "i-old"

    # Installing an unrelated tool clears nothing.
    assert agent._clear_failed_dependents("il2cppdumper") is None
    assert agent._calls.get("k") == (1, res.invocation_id)

    # Installing the missing prerequisite clears the failed call so it can be re-issued.
    note = agent._clear_failed_dependents("radare2")
    assert note and "code.native" in note and "radare2" in note
    assert agent._calls.get("k") == (0, "")
    assert "k" not in agent._own_calls


def test_install_does_not_clear_successful_calls(state) -> None:
    # A successful call stays deduped after an install; only failures are reopened.
    state.set_status(SessionStatus.RUNNING, actor="system")
    agent, _ = _agent(state, [])
    ok = ToolGateway(state, prereq_check=lambda n: True).invoke(
        "apk.inventory", {"apk": _apk(state)}, actor="root")
    assert ok.status.value == "ok"
    agent._calls.put("k", 1, ok.invocation_id)
    assert agent._clear_failed_dependents("radare2") is None
    assert agent._calls.get("k") == (1, ok.invocation_id)
