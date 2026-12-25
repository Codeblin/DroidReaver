"""net.capture is a passive, observe-only, device+network-scoped traffic capture tool.

Slice 1 of the active-interception plane. mitmproxy runs as an arsenal tool (not a core
dependency); here mitmdump resolution and the subprocess are stubbed, and the addon's JSONL
inventory is fed to the pure summarizer and to the handler via a fake capture run.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from droidreaver.assessment.adapters import net_intercept as NI
from droidreaver.assessment.agent import NETWORK_DEVICE_TOOLS, default_tools
from droidreaver.assessment.gateway import ToolFailure, ToolGateway
from droidreaver.assessment.models import (
    Depth,
    ErrorCategory,
    NetworkPolicy,
    Scope,
    SessionStatus,
    ToolStatus,
)
from droidreaver.assessment.proc import ProcResult
from droidreaver.assessment.store import SessionStore, sha256_file
from tests.axml_builder import fixture_apk

PKG = "com.example.app"
SERIAL = "emulator-5554"


# -- summarize_flows (pure) ------------------------------------------------------------

def _line(**kw) -> str:
    base = {"method": "GET", "scheme": "https", "host": "api.example.com", "port": 443,
            "path": "/v1/thing", "status": 200, "content_type": "application/json",
            "req_bytes": 10, "resp_bytes": 20, "tls": True}
    base.update(kw)
    return json.dumps(base)


def test_summarize_flags_scope_and_sorts_in_scope_first() -> None:
    lines = [
        _line(host="analytics.thirdparty.com", path="/t"),
        _line(host="api.example.com", path="/a"),
    ]
    out = NI.summarize_flows(lines, frozenset({"api.example.com"}))
    assert out["flow_count"] == 2 and out["in_scope_count"] == 1
    assert out["flows"][0]["host"] == "api.example.com" and out["flows"][0]["in_scope"] is True
    assert out["flows"][1]["in_scope"] is False
    assert set(out["hosts_seen"]) == {"api.example.com", "analytics.thirdparty.com"}
    assert out["https_decrypted"] is True


def test_summarize_skips_malformed_lines_and_blanks() -> None:
    out = NI.summarize_flows(["", "not json", "[1,2,3]", _line()], frozenset({"api.example.com"}))
    assert out["flow_count"] == 1  # only the one valid dict record


def test_summarize_https_not_decrypted_when_no_status() -> None:
    out = NI.summarize_flows([_line(status=None)], frozenset())
    assert out["https_decrypted"] is False


def test_summarize_truncates_but_counts_all() -> None:
    lines = [_line(path=f"/{i}") for i in range(NI.MAX_FLOWS_SUMMARIZED + 5)]
    out = NI.summarize_flows(lines, frozenset({"api.example.com"}))
    assert out["flow_count"] == NI.MAX_FLOWS_SUMMARIZED + 5
    assert out["truncated"] is True and len(out["flows"]) == NI.MAX_FLOWS_SUMMARIZED


# -- handler (mitmdump + proc stubbed) -------------------------------------------------

@pytest.fixture
def state(tmp_path: Path):
    apk = tmp_path / "app.apk"
    apk.write_bytes(fixture_apk())
    scope = Scope(apk_sha256=sha256_file(apk), package_name=PKG, authorized_by="me", confirmed_at="t",
                  network=NetworkPolicy.LAB_ONLY, lab_hosts=("api.example.com",),
                  permitted_devices=(SERIAL,))
    store = SessionStore(tmp_path / "sessions")
    s = store.create(apk, scope, depth=Depth.EXTENDED, droidreaver_version="t")
    with store.open(s.id) as st:
        st.set_status(SessionStatus.RUNNING, actor="system")
        yield st


def _stub_capture(monkeypatch, inventory_lines: list[str], write_flow: bool = True):
    monkeypatch.setattr(NI, "_resolve_mitmdump", lambda: (["mitmdump"], {}))

    def fake_run(argv, *, timeout_s, cwd=None, env=None, **kw):
        # Emulate the addon writing the inventory, and mitmdump writing the flow file.
        inv = Path(env["MITM_INVENTORY"])
        inv.write_text("\n".join(inventory_lines), encoding="utf-8")
        if write_flow:
            # -w <path> is the last arg pair.
            flow_path = Path(argv[argv.index("-w") + 1])
            flow_path.write_bytes(b"\x00mitm-flow-bytes")
        return ProcResult(returncode=0, stdout="", stderr="", timed_out=True, duration_s=float(timeout_s))

    monkeypatch.setattr(NI, "run_argv", fake_run)


def _ctx(state):
    from droidreaver.assessment.gateway import ToolContext
    return ToolContext(state=state, session=state.session(), invocation_id="inv1", artifacts={},
                       timeout_s=NI.MAX_SECONDS + 15.0)


def test_capture_records_inventory_and_flow_artifact(monkeypatch, state) -> None:
    _stub_capture(monkeypatch, [_line(host="api.example.com"), _line(host="cdn.other.com")])
    out = NI._capture_handler(_ctx(state), {"device": SERIAL, "seconds": 10})
    assert out.data["flow_count"] == 2 and out.data["in_scope_count"] == 1
    assert out.data["device"] == SERIAL
    kinds = {f.kind for f in out.files}
    assert NI.INVENTORY_KIND in kinds and NI.FLOW_KIND in kinds


def test_capture_warns_when_no_flows(monkeypatch, state) -> None:
    _stub_capture(monkeypatch, [], write_flow=False)
    out = NI._capture_handler(_ctx(state), {"device": SERIAL, "seconds": 10})
    assert out.data["flow_count"] == 0
    assert any("no flows captured" in w for w in out.warnings)
    assert all(f.kind != NI.FLOW_KIND for f in out.files)  # empty flow file not attached


def test_capture_warns_on_undecrypted_https(monkeypatch, state) -> None:
    # HTTPS seen but no status => not decrypted (ciphertext / pinning).
    _stub_capture(monkeypatch, [_line(scheme="https", status=None)])
    out = NI._capture_handler(_ctx(state), {"device": SERIAL, "seconds": 10})
    assert any("none decrypted" in w for w in out.warnings)


def test_capture_requires_device(monkeypatch, state) -> None:
    _stub_capture(monkeypatch, [])
    with pytest.raises(ToolFailure):
        NI._capture_handler(_ctx(state), {"seconds": 10})


def test_capture_bounds_seconds_and_port(monkeypatch, state) -> None:
    _stub_capture(monkeypatch, [])
    for params in ({"device": SERIAL, "seconds": 1}, {"device": SERIAL, "seconds": 9999},
                   {"device": SERIAL, "listen_port": 0}, {"device": SERIAL, "listen_port": 70000}):
        with pytest.raises(ToolFailure):
            NI._capture_handler(_ctx(state), params)


# -- offering --------------------------------------------------------------------------

def _scope(network: NetworkPolicy, devices: tuple[str, ...]) -> Scope:
    return Scope(apk_sha256="a" * 64, package_name=PKG, authorized_by="me", confirmed_at="t",
                 network=network, lab_hosts=("api.example.com",) if network is NetworkPolicy.LAB_ONLY else (),
                 permitted_devices=devices)


def test_capture_offered_only_with_device_and_network() -> None:
    assert "net.capture" in default_tools(_scope(NetworkPolicy.LAB_ONLY, (SERIAL,)))
    # no device
    assert "net.capture" not in default_tools(_scope(NetworkPolicy.LAB_ONLY, ()))
    # no network
    assert "net.capture" not in default_tools(_scope(NetworkPolicy.NONE, (SERIAL,)))
    assert NETWORK_DEVICE_TOOLS == ("net.capture", "net.tamper")


# ========================= Slice 2: replay / fuzz / tamper ============================

def _stub_send(monkeypatch, responder):
    """Stub net.http's request engine; responder(method, url, body, headers) -> response dict."""
    def fake(method, url, body, headers):
        base = {"status": 200, "reason": "OK", "content_type": "application/json", "location": "",
                "bytes": 0, "truncated": False, "body": b""}
        base.update(responder(method, url, body, headers))
        return base
    monkeypatch.setattr("droidreaver.assessment.adapters.net_http._do_request", fake)


# -- net.replay ------------------------------------------------------------------------

def test_replay_sends_modified_and_records(monkeypatch, state) -> None:
    _stub_send(monkeypatch, lambda m, u, b, h: {"status": 200, "bytes": 50, "body": b"ok"})
    out = NI._replay_handler(_ctx(state),
                             {"host": "api.example.com", "path": "/v1/x", "headers": "x-protect: abc"})
    assert out.data["modified"]["status"] == 200
    assert any(f.kind == NI.REPLAY_KIND and f.filename == "replay.json" for f in out.files)


def test_replay_with_without_flags_no_effect(monkeypatch, state) -> None:
    # Same response with and without the dropped header => the tool must warn, not claim a gate.
    _stub_send(monkeypatch, lambda m, u, b, h: {"status": 403, "bytes": 42, "body": b"x"})
    out = NI._replay_handler(_ctx(state),
                             {"host": "api.example.com", "path": "/function/",
                              "headers": "x-protect: abc", "drop_headers": "x-protect"})
    assert out.data["baseline"]["status"] == 403
    assert any("did NOT change the response" in w for w in out.warnings)


def test_replay_with_without_detects_gate(monkeypatch, state) -> None:
    def responder(m, u, b, h):
        return {"status": 200, "bytes": 80} if any(k.lower() == "x-protect" for k in h) \
            else {"status": 403, "bytes": 42}
    _stub_send(monkeypatch, responder)
    out = NI._replay_handler(_ctx(state),
                             {"host": "api.example.com", "path": "/v1/data",
                              "headers": "x-protect: abc", "drop_headers": "x-protect"})
    assert out.data["modified"]["status"] == 200 and out.data["baseline"]["status"] == 403
    assert not any("did NOT change" in w for w in out.warnings)


def test_replay_rejects_bad_method(monkeypatch, state) -> None:
    _stub_send(monkeypatch, lambda m, u, b, h: {})
    with pytest.raises(ToolFailure):
        NI._replay_handler(_ctx(state), {"host": "api.example.com", "method": "DELETE"})


# -- net.fuzz --------------------------------------------------------------------------

def test_fuzz_applies_values_and_flags_anomaly(monkeypatch, state) -> None:
    monkeypatch.setattr("time.sleep", lambda *_: None)
    seen: list[str] = []

    def responder(m, u, b, h):
        seen.append(u)
        # one value "999" returns a different status/size
        return {"status": 200, "bytes": 100} if "999" not in u else {"status": 500, "bytes": 7}
    _stub_send(monkeypatch, responder)
    out = NI._fuzz_handler(_ctx(state),
                           {"host": "api.example.com", "path": "/item", "field": "path",
                            "values": "1\n2\n999"})
    assert out.data["count"] == 3 and out.data["anomaly_count"] == 1
    assert any(u.endswith("/item/999") for u in seen)


def test_fuzz_query_and_header_fields(monkeypatch, state) -> None:
    monkeypatch.setattr("time.sleep", lambda *_: None)
    captured: list[tuple] = []
    _stub_send(monkeypatch, lambda m, u, b, h: captured.append((u, dict(h))) or {"status": 200, "bytes": 1})
    NI._fuzz_handler(_ctx(state), {"host": "api.example.com", "path": "/s", "field": "query:q",
                                   "values": "a\nb"})
    assert captured[0][0].endswith("/s?q=a")
    captured.clear()
    _stub_send(monkeypatch, lambda m, u, b, h: captured.append((u, dict(h))) or {"status": 200, "bytes": 1})
    NI._fuzz_handler(_ctx(state), {"host": "api.example.com", "field": "header:X-Try", "values": "v1"})
    assert captured[0][1].get("X-Try") == "v1"


def test_fuzz_requires_field_and_values_and_caps(monkeypatch, state) -> None:
    _stub_send(monkeypatch, lambda m, u, b, h: {"status": 200})
    with pytest.raises(ToolFailure):
        NI._fuzz_handler(_ctx(state), {"host": "api.example.com", "values": "a"})  # no field
    with pytest.raises(ToolFailure):
        NI._fuzz_handler(_ctx(state), {"host": "api.example.com", "field": "path", "values": ""})
    with pytest.raises(ToolFailure):
        NI._fuzz_handler(_ctx(state), {"host": "api.example.com", "field": "path",
                                       "values": "\n".join(str(i) for i in range(NI.MAX_FUZZ_VALUES + 1))})


# -- net.tamper: rule validation (pure) ------------------------------------------------

def test_validate_rules_ok() -> None:
    raw = json.dumps([{"match": {"host": "api.example.com", "path_contains": "/v1"},
                       "set_response_status": 200}])
    rules = NI.validate_rules(raw, frozenset({"api.example.com"}))
    assert rules[0]["set_response_status"] == 200


def test_validate_rules_rejects_out_of_scope_host() -> None:
    raw = json.dumps([{"match": {"host": "evil.com"}, "set_response_status": 200}])
    with pytest.raises(ToolFailure):
        NI.validate_rules(raw, frozenset({"api.example.com"}))


def test_validate_rules_requires_host_action_and_bounds() -> None:
    hosts = frozenset({"api.example.com"})
    for raw in (
        "not json",
        "[]",
        json.dumps([{"set_response_status": 200}]),  # no match.host
        json.dumps([{"match": {"host": "api.example.com"}}]),  # no action
        json.dumps([{"match": {"host": "api.example.com"}, "bogus": 1}]),  # unknown key
        json.dumps([{"match": {"host": "api.example.com"}, "set_response_status": 1}] * (NI.MAX_RULES + 1)),
    ):
        with pytest.raises(ToolFailure):
            NI.validate_rules(raw, hosts)


# -- net.tamper: handler (mitmdump stubbed) --------------------------------------------

def test_tamper_applies_and_records_changes(monkeypatch, state) -> None:
    monkeypatch.setattr(NI, "_resolve_mitmdump", lambda: (["mitmdump"], {}))

    def fake_run(argv, *, timeout_s, cwd=None, env=None, **kw):
        Path(env["MITM_CHANGES"]).write_text(
            json.dumps({"phase": "request", "host": "api.example.com", "path": "/v1/x",
                        "change": "remove_request_header", "name": "x-protect"}) + "\n", encoding="utf-8")
        Path(argv[argv.index("-w") + 1]).write_bytes(b"\x00flow")
        return ProcResult(returncode=0, stdout="", stderr="", timed_out=True, duration_s=float(timeout_s))

    monkeypatch.setattr(NI, "run_argv", fake_run)
    rules = json.dumps([{"match": {"host": "api.example.com"}, "remove_request_header": "x-protect"}])
    out = NI._tamper_handler(_ctx(state),
                             {"host": "api.example.com", "device": SERIAL, "seconds": 10, "rules": rules})
    assert out.data["changes_applied"] == 1 and out.data["rule_count"] == 1
    kinds = {f.kind for f in out.files}
    assert NI.TAMPER_KIND in kinds and NI.FLOW_KIND in kinds


def test_tamper_requires_device(monkeypatch, state) -> None:
    monkeypatch.setattr(NI, "_resolve_mitmdump", lambda: (["mitmdump"], {}))
    rules = json.dumps([{"match": {"host": "api.example.com"}, "set_response_status": 200}])
    with pytest.raises(ToolFailure):
        NI._tamper_handler(_ctx(state), {"host": "api.example.com", "rules": rules})


# -- gateway enforcement: consequential + scope-bound ----------------------------------

def test_replay_in_scope_is_queued_for_approval(state) -> None:
    # CONSEQUENTIAL and not lab-auto => the gateway queues it; it never silently egresses.
    r = ToolGateway(state, prereq_check=lambda n: True).invoke(
        "net.replay", {"host": "api.example.com", "path": "/"}, actor="root")
    assert r.status is ToolStatus.PENDING


def test_replay_out_of_scope_host_denied(state) -> None:
    r = ToolGateway(state, prereq_check=lambda n: True).invoke(
        "net.replay", {"host": "evil.com", "path": "/"}, actor="root")
    assert r.status is ToolStatus.DENIED and r.error_category is ErrorCategory.OUT_OF_SCOPE


def test_tamper_out_of_scope_host_denied(state) -> None:
    rules = json.dumps([{"match": {"host": "evil.com"}, "set_response_status": 200}])
    r = ToolGateway(state, prereq_check=lambda n: True).invoke(
        "net.tamper", {"host": "evil.com", "device": SERIAL, "rules": rules}, actor="root")
    assert r.status is ToolStatus.DENIED and r.error_category is ErrorCategory.OUT_OF_SCOPE


# -- offering for slice 2 --------------------------------------------------------------

def test_slice2_tools_offered_by_policy() -> None:
    with_dev = default_tools(_scope(NetworkPolicy.LAB_ONLY, (SERIAL,)))
    assert {"net.replay", "net.fuzz", "net.tamper"} <= set(with_dev)
    # replay/fuzz are host-only egress; offered without a device too
    no_dev = default_tools(_scope(NetworkPolicy.LAB_ONLY, ()))
    assert "net.replay" in no_dev and "net.fuzz" in no_dev and "net.tamper" not in no_dev
    # nothing offered without a network
    none = default_tools(_scope(NetworkPolicy.NONE, (SERIAL,)))
    assert not ({"net.replay", "net.fuzz", "net.tamper"} & set(none))
