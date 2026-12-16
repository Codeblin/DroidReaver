"""M8 slice 3 (gate: policy consistency across interfaces).

The same call is refused the same way through the CLI (`session tool`), the agent's
path (the gateway, as the agent calls it, and one real mock-agent run) and MCP. MCP
is never more permissive: it does not even queue consequential actions.
"""

from __future__ import annotations

import json

import pytest
from click.testing import CliRunner

from droidreaver.assessment.gateway import ToolGateway
from droidreaver.assessment.mcp_server import McpServer
from droidreaver.assessment.models import Depth, Scope, SessionStatus
from droidreaver.assessment.store import SessionStore, sha256_file
from droidreaver.providers.mock import Reply
from tests.axml_builder import fixture_apk
from tests.test_agent import PKG, _agent, _call, _payloads

DEVICE, OTHER = "emulator-5554", "emulator-9999"
FOREIGN_ARTIFACT = "a-20200101T000000-abcdef"


@pytest.fixture
def env(tmp_path, monkeypatch):
    from droidreaver import session_cli
    from droidreaver.assessment import gateway as gw

    # adb need not be installed for policy checks: every interface gets the same prerequisite answer.
    monkeypatch.setattr(session_cli, "ToolGateway", lambda st, **kw: gw.ToolGateway(st, prereq_check=lambda n: True))
    store = SessionStore(tmp_path / "sessions")
    monkeypatch.setattr(session_cli, "_store", lambda: (store, {"settings": {}, "agent": {}}))
    apk = tmp_path / "app.apk"
    apk.write_bytes(fixture_apk())
    s = store.create(apk, Scope(sha256_file(apk), PKG, "lab", confirmed_at="t", permitted_devices=(DEVICE,)),
                     depth=Depth.EXTENDED, droidreaver_version="t")
    return store, s.id


def _cli(sid: str, tool: str, params: dict) -> tuple[str, str | None]:
    from droidreaver.cli import main

    args = ["--no-banner", "session", "tool", sid, tool, "--json"]
    for k, v in params.items():
        args += ["-p", f"{k}={v}"]
    r = CliRunner().invoke(main, args)
    d = json.loads(r.stdout[r.stdout.index("{"):])
    return d["status"], d.get("error_category")


def _gateway(state, tool: str, params: dict) -> tuple[str, str | None]:
    r = ToolGateway(state, prereq_check=lambda n: True).invoke(tool, params, actor="root")  # as the agent calls it
    return r.status.value, (r.error_category.value if r.error_category else None)


def _mcp(state, tool: str, params: dict) -> tuple[str, str | None]:
    srv = McpServer(state, gateway=ToolGateway(state, prereq_check=lambda n: True), log=lambda m: None)
    reply = srv.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                        "params": {"name": tool.replace(".", "_"), "arguments": params}})
    if "error" in reply:
        return "rpc-error", str(reply["error"]["code"])
    text = reply["result"]["content"][0]["text"]
    try:
        p = json.loads(text)
    except ValueError:
        return "refused", None  # refused before the gateway (consequential)
    return p["status"], p.get("error_category")


CASES = [
    ("missing required parameter", "apk.manifest", {}),
    ("artifact not in this session", "apk.manifest", {"apk": FOREIGN_ARTIFACT}),
    ("device outside scope", "device.probe", {"device": OTHER}),
    ("wrong parameter type", "artifact.read", {"artifact": "x", "offset": "not-a-number"}),
]


@pytest.mark.parametrize("label, tool, params", CASES, ids=[c[0] for c in CASES])
def test_the_same_call_is_refused_the_same_way_everywhere(env, label, tool, params) -> None:
    store, sid = env
    cli = _cli(sid, tool, params)
    with store.open(sid) as st:
        via_agent = _gateway(st, tool, params)
        via_mcp = _mcp(st, tool, params)
        assert not any(r["status"] == "ok" for r in st.invocations())
    assert cli[0] == "denied", label
    assert cli == via_agent == via_mcp, f"{label}: cli={cli} agent={via_agent} mcp={via_mcp}"


def test_an_inactive_session_refuses_tools_everywhere(env) -> None:
    store, sid = env
    with store.open(sid) as st:
        st.set_status(SessionStatus.RUNNING, actor="system")
        st.set_status(SessionStatus.PAUSED, actor="operator")
        apk = st.artifacts(kind="apk")[0].id
    cli = _cli(sid, "apk.manifest", {"apk": apk})
    with store.open(sid) as st:
        assert cli == _gateway(st, "apk.manifest", {"apk": apk}) == _mcp(st, "apk.manifest", {"apk": apk})
        assert cli[0] == "denied"


def test_unknown_tools_run_nowhere(env) -> None:
    store, sid = env
    assert _cli(sid, "apk.nope", {})[0] == "denied"
    with store.open(sid) as st:
        assert _gateway(st, "apk.nope", {})[0] == "denied"
        assert _mcp(st, "apk.nope", {}) == ("rpc-error", "-32602")
        assert not any(r["status"] == "ok" for r in st.invocations())


def test_consequential_actions_are_queued_by_cli_and_agent_but_never_by_mcp(env) -> None:
    store, sid = env
    params = {"device": DEVICE, "component": ".MainActivity"}
    assert _cli(sid, "device.start_activity", params)[0] == "pending"
    with store.open(sid) as st:
        st.set_status(SessionStatus.RUNNING, actor="system")
        assert _gateway(st, "device.start_activity", {**params, "component": ".Other"})[0] == "pending"
        queued = len(st.approvals())
        assert _mcp(st, "device.start_activity", {**params, "component": ".Third"}) == ("refused", None)
        assert len(st.approvals()) == queued == 2  # MCP queued nothing


def test_a_real_agent_run_gets_the_same_refusals(env) -> None:
    store, sid = env
    with store.open(sid) as st:
        from droidreaver.assessment.budget import Ledger

        Ledger(st).set_limits(max_cost_micros=None, max_tokens=2_000_000)
        seen: list[dict] = []

        def finish(req):
            seen.extend(_payloads(req))
            return Reply(tool_calls=(_call("finish", 9, summary="done"),))

        mcp_view = sorted([_mcp(st, "apk.manifest", {"apk": FOREIGN_ARTIFACT}), _mcp(st, "apk.manifest", {})])
        script = [
            Reply(tool_calls=(_call("apk_manifest", 1, apk=FOREIGN_ARTIFACT), _call("apk_manifest", 2))),
            finish,
        ]
        agent, _ = _agent(st, script)
        agent.run()
        agent_view = sorted((p["status"], p.get("error_category")) for p in seen if p.get("tool") == "apk.manifest")
    assert agent_view == mcp_view == [("denied", "invalid-params"), ("denied", "out-of-scope")]
