"""M8 slice 2: the stdio MCP server is read-only, goes through the gateway and redacts what it returns."""

from __future__ import annotations

import io
import json

import pytest
from click.testing import CliRunner

from droidreaver.assessment.gateway import ToolGateway
from droidreaver.assessment.mcp_server import (
    INVALID_PARAMS,
    METHOD_NOT_FOUND,
    UNSUPPORTED_VERSION,
    McpServer,
    serve,
)
from droidreaver.assessment.models import SessionStatus
from tests.axml_builder import API_KEY
from tests.test_agent import PKG, sid, state, store  # noqa: F401 (fixtures)

MODERN = {"_meta": {"io.modelcontextprotocol/protocolVersion": "2026-07-28",
                    "io.modelcontextprotocol/clientInfo": {"name": "t", "version": "1"},
                    "io.modelcontextprotocol/clientCapabilities": {}}}


def _server(state) -> McpServer:
    return McpServer(state, gateway=ToolGateway(state, prereq_check=lambda name: True), log=lambda m: None)


def _rpc(server: McpServer, method: str, params: dict | None = None, rid: int = 1) -> dict:
    msg = {"jsonrpc": "2.0", "id": rid, "method": method}
    if params is not None:
        msg["params"] = params
    return server.handle(msg)


def _apk(state) -> str:
    return state.artifacts(kind="apk")[0].id


def test_legacy_initialize_and_modern_discover(state) -> None:
    srv = _server(state)
    r = _rpc(srv, "initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                                  "clientInfo": {"name": "c", "version": "1"}})["result"]
    assert r["protocolVersion"] == "2025-06-18" and r["serverInfo"]["name"] == "droidreaver"
    assert _apk(state) in r["instructions"] and PKG in r["instructions"] and "untrusted data" in r["instructions"]
    assert r["capabilities"]["tools"] == {"listChanged": False}
    assert srv.handle({"jsonrpc": "2.0", "method": "notifications/initialized"}) is None
    assert _rpc(srv, "initialize", {"protocolVersion": "1999-01-01"})["result"]["protocolVersion"] == "2025-11-25"

    d = _rpc(srv, "server/discover", MODERN)["result"]
    assert "2026-07-28" in d["supportedVersions"] and d["resultType"] == "complete"
    assert d["_meta"]["io.modelcontextprotocol/serverInfo"]["name"] == "droidreaver"
    assert d["cacheScope"] == "private" and d["ttlMs"] > 0


def test_unsupported_version_and_unknown_method(state) -> None:
    srv = _server(state)
    err = _rpc(srv, "tools/list", {"_meta": {"io.modelcontextprotocol/protocolVersion": "1900-01-01"}})["error"]
    assert err["code"] == UNSUPPORTED_VERSION and err["data"]["requested"] == "1900-01-01"
    assert "2026-07-28" in err["data"]["supported"]
    assert _rpc(srv, "sampling/createMessage")["error"]["code"] == METHOD_NOT_FOUND
    assert srv.handle({"id": 1, "method": "x"})["error"]["code"] == -32600  # no jsonrpc field


def test_tools_list_is_read_only_and_stable(state) -> None:
    srv = _server(state)
    tools = _rpc(srv, "tools/list", MODERN)["result"]["tools"]
    names = [t["name"] for t in tools]
    assert names == sorted(names) and "apk_manifest" in names and "artifact_read" in names
    assert not any(n.startswith("device_") for n in names)  # no device in scope
    for t in tools:
        assert t["annotations"]["readOnlyHint"] is True and t["inputSchema"]["type"] == "object"


def test_device_scope_adds_only_read_only_device_tools(store, tmp_path) -> None:
    from droidreaver.assessment.models import Depth, Scope
    from droidreaver.assessment.store import sha256_file
    from tests.axml_builder import fixture_apk

    apk = tmp_path / "d.apk"
    apk.write_bytes(fixture_apk())
    s = store.create(apk, Scope(sha256_file(apk), PKG, "lab", confirmed_at="t", permitted_devices=("emulator-5554",)),
                     depth=Depth.EXTENDED, droidreaver_version="t")
    with store.open(s.id) as st:
        names = [t["name"] for t in _rpc(_server(st), "tools/list")["result"]["tools"]]
    assert "device_probe" in names and "device_logcat" in names
    assert not {"device_start_activity", "device_run_as", "device_backup", "device_query_provider"} & set(names)


def test_tool_calls_go_through_the_gateway_as_mcp_and_are_redacted(state) -> None:
    srv = _server(state)
    r = _rpc(srv, "tools/call", {"name": "apk_manifest", "arguments": {"apk": _apk(state)}})["result"]
    assert r["isError"] is False
    payload = json.loads(r["content"][0]["text"])
    assert payload["status"] == "ok" and payload["tool"] == "apk.manifest"
    inv = state.invocation(payload["invocation_id"])
    assert inv["actor"] == "mcp"
    xml = next(a["id"] for a in payload["artifacts"] if a["kind"] == "manifest-xml")
    r = _rpc(srv, "tools/call", {"name": "artifact_read", "arguments": {"artifact": xml}})["result"]
    text = r["content"][0]["text"]
    assert API_KEY not in text and "[REDACTED:google-api-key]" in text


def test_consequential_and_unknown_tools_are_refused_without_queuing(state) -> None:
    srv = _server(state)
    r = _rpc(srv, "tools/call", {"name": "device_start_activity",
                                 "arguments": {"device": "emulator-5554", "component": ".Main"}})["result"]
    assert r["isError"] is True and "not available over MCP" in r["content"][0]["text"]
    r = _rpc(srv, "tools/call", {"name": "device.backup", "arguments": {}})["result"]
    assert r["isError"] is True
    assert state.approvals() == [] and state.invocations() == []  # nothing queued, nothing recorded
    assert _rpc(srv, "tools/call", {"name": "rm_rf", "arguments": {}})["error"]["code"] == INVALID_PARAMS
    assert _rpc(srv, "tools/call", {"name": "apk_manifest", "arguments": []})["error"]["code"] == INVALID_PARAMS


def test_a_paused_session_refuses_tools_but_serves_resources(state) -> None:
    state.set_status(SessionStatus.RUNNING, actor="system")
    state.set_status(SessionStatus.PAUSED, actor="operator")
    srv = _server(state)
    r = _rpc(srv, "tools/call", {"name": "apk_manifest", "arguments": {"apk": _apk(state)}})["result"]
    assert r["isError"] is True and json.loads(r["content"][0]["text"])["status"] == "denied"
    text = _rpc(srv, "resources/read", {"uri": "droidreaver://session"})["result"]["contents"][0]["text"]
    assert json.loads(text)["status"] == "paused"


def test_resources_list_and_read(state) -> None:
    srv = _server(state)
    _rpc(srv, "tools/call", {"name": "apk_manifest", "arguments": {"apk": _apk(state)}})
    res = _rpc(srv, "resources/list")["result"]["resources"]
    uris = [r["uri"] for r in res]
    assert {"droidreaver://session", "droidreaver://findings", "droidreaver://coverage",
            "droidreaver://report"} <= set(uris)
    art = next(u for u in uris if u.startswith("droidreaver://artifact/"))
    assert f"droidreaver://artifact/{_apk(state)}" not in uris  # the APK itself is not a readable resource
    text = _rpc(srv, "resources/read", {"uri": art})["result"]["contents"][0]["text"]
    assert API_KEY not in text
    report = _rpc(srv, "resources/read", {"uri": "droidreaver://report"})["result"]["contents"][0]
    assert report["mimeType"] == "text/markdown" and PKG in report["text"]
    for bad in ("droidreaver://nope", f"droidreaver://artifact/{_apk(state)}", "file:///etc/passwd"):
        assert _rpc(srv, "resources/read", {"uri": bad})["error"]["code"] == INVALID_PARAMS
    tmpl = _rpc(srv, "resources/templates/list")["result"]["resourceTemplates"]
    assert tmpl[0]["uriTemplate"] == "droidreaver://artifact/{id}"


def test_stdio_framing(state) -> None:
    srv = _server(state)
    lines = "\n".join([
        json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-11-25"}}),
        json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}),
        "",
        "{not json",
        json.dumps([{"jsonrpc": "2.0", "id": 2, "method": "ping"}]),
        json.dumps({"jsonrpc": "2.0", "id": 3, "method": "ping"}),
    ]) + "\n"
    out = io.StringIO()
    serve(srv, io.StringIO(lines), out)
    replies = [json.loads(line) for line in out.getvalue().splitlines()]
    assert [r.get("id") for r in replies] == [1, None, None, 3]
    assert replies[1]["error"]["code"] == -32700 and replies[2]["error"]["code"] == -32600
    assert all("\n" not in line for line in out.getvalue().splitlines())


def test_cli_serve_speaks_only_protocol_on_stdout(monkeypatch, store, sid) -> None:
    from droidreaver import session_cli
    from droidreaver.cli import main

    monkeypatch.setattr(session_cli, "_store", lambda: (store, {"settings": {}, "agent": {}}))
    import droidreaver.mcp_cli as mcp_cli

    monkeypatch.setattr(mcp_cli, "_store", lambda: (store, {"settings": {}, "agent": {}}))
    stdin = "\n".join(json.dumps(m) for m in [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-11-25"}},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
    ]) + "\n"
    try:  # Click < 8.2 mixes stderr into stdout unless told not to; 8.2+ always keeps them apart
        runner = CliRunner(mix_stderr=False)
    except TypeError:
        runner = CliRunner()
    r = runner.invoke(main, ["--no-banner", "mcp", "serve", sid], input=stdin)
    assert r.exit_code == 0, r.output
    replies = [json.loads(line) for line in r.stdout.splitlines() if line.strip()]
    assert [x["id"] for x in replies] == [1, 2] and replies[1]["result"]["tools"]
    assert "serving session" in r.stderr


@pytest.mark.parametrize("bad", [None, "x", 5])
def test_non_object_params_are_invalid(state, bad) -> None:
    srv = _server(state)
    reply = srv.handle({"jsonrpc": "2.0", "id": 9, "method": "tools/list", "params": bad})
    assert (bad is None and "result" in reply) or reply["error"]["code"] == INVALID_PARAMS
