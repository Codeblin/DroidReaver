"""A `proven` exploit must demonstrate the claim, not merely reach a gate the server refused,
and a run the provider ends for lack of credit is named as that in the report."""

from __future__ import annotations

import pytest

from droidreaver.assessment.agent import StopReason
from droidreaver.assessment.models import Event, ToolResult, ToolStatus, new_id, utc_now
from droidreaver.assessment.report import build_report
from droidreaver.providers.base import ErrorKind, ProviderError
from droidreaver.providers.mock import Reply
from tests.test_agent import _agent, _apk, _call, sid, state, store  # noqa: F401 - fixtures
from tests.test_exploits import _finding, _live_inv  # noqa: F401 - fixtures


def _http_inv(state, status: int, reason: str = "") -> str:
    """Record a successful net.http invocation that returned ``status``."""
    iid = new_id("i")
    res = ToolResult(invocation_id=iid, tool="net.http", tool_version="2", status=ToolStatus.OK,
                     started_at=utc_now(), finished_at=utc_now(), summary=f"GET -> {status}",
                     data={"status": status, "reason": reason, "url": "https://api.example.com/v1"})
    state.record_invocation(session_id=state.session().id, params={}, result=res, actor="root")
    return iid


# -- proven requires a real demonstration ----------------------------------------------


@pytest.mark.parametrize("status", [401, 403, 429, 451])
def test_a_refused_http_response_cannot_prove_an_exploit(state, status) -> None:
    fid = _finding(state)
    gate = _http_inv(state, status, "Forbidden")
    with pytest.raises(Exception) as e:  # StoreError
        state.add_exploit(session_id=state.session().id, actor="root", title="t", technique="http",
                          claim="The private record is returned.", finding_ids=[fid], evidence=[gate])
    assert "precondition" in str(e.value) and str(status) in str(e.value)


def test_a_refused_response_still_backs_an_attempted_record(state) -> None:
    fid = _finding(state)
    gate = _http_inv(state, 403, "Forbidden")
    eid = state.add_exploit(session_id=state.session().id, actor="root", title="t", technique="http",
                            claim="Tried the endpoint; it is gated.", finding_ids=[fid], evidence=[gate],
                            state="attempted")
    assert state.exploit(eid)["state"] == "attempted"


def test_an_accepted_response_proves_an_exploit(state) -> None:
    fid = _finding(state)
    ok = _http_inv(state, 200, "OK")
    eid = state.add_exploit(session_id=state.session().id, actor="root", title="t", technique="http",
                            claim="The private record is returned without auth.", finding_ids=[fid], evidence=[ok])
    assert state.exploit(eid)["state"] == "proven"


def test_a_gate_plus_a_real_demonstration_is_proven(state) -> None:
    fid = _finding(state)
    # A 403 on one call and a device action that carried the claim out: the demonstration stands.
    evidence = [_http_inv(state, 403), _live_inv(state, "device.run_as")]
    eid = state.add_exploit(session_id=state.session().id, actor="root", title="t", technique="mixed",
                            claim="Read the private file via run-as after the gate.", finding_ids=[fid],
                            evidence=evidence)
    assert state.exploit(eid)["state"] == "proven"


def test_proven_evidence_problem_is_none_for_a_device_action(state) -> None:
    assert state.proven_evidence_problem([_live_inv(state)]) is None


# -- a provider credit failure is named --------------------------------------------------


def test_a_run_the_provider_ends_for_lack_of_credit_is_named(state) -> None:
    _apk(state)
    agent, provider = _agent(state, [ProviderError(ErrorKind.QUOTA, "HTTP 429: insufficient balance", sent=False)],
                             max_retries=0)
    result = agent.run()
    assert result.reason is StopReason.PROVIDER_QUOTA
    [run] = build_report(state)["runs"]
    assert run["reason"] == "provider-quota"
    text = " ".join(build_report(state)["limitations"])
    assert "out of credit or over its plan limit" in text


def test_an_unclean_stop_after_a_credit_error_is_named(state) -> None:
    sidv = state.session().id
    state.add_event(Event(session_id=sidv, actor="root", action="agent.started", result="ok",
                          data={"provider": "zai", "model": "glm-4.6", "limits": {}}))
    state.add_event(Event(session_id=sidv, actor="root", action="model.call", result="error",
                          data={"error": "quota"}))
    # No agent.stopped: the process was killed. The report names the credit failure, not "did not stop cleanly".
    [run] = build_report(state)["runs"]
    assert run["stopped_at"] is None and run["reason"] == "provider-quota"


def test_an_unclean_stop_without_a_credit_error_stays_generic(state) -> None:
    sidv = state.session().id
    state.add_event(Event(session_id=sidv, actor="root", action="agent.started", result="ok",
                          data={"provider": "zai", "model": "glm-4.6", "limits": {}}))
    state.add_event(Event(session_id=sidv, actor="root", action="model.call", result="ok", data={}))
    [run] = build_report(state)["runs"]
    assert run["reason"] == "did not stop cleanly"
