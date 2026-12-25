"""B4 foundation: net.http is a bounded, host-scoped, consequential egress tool."""

from __future__ import annotations

from pathlib import Path

import pytest

from droidreaver.assessment.adapters import net_http as N
from droidreaver.assessment.agent import NETWORK_TOOLS, default_tools
from droidreaver.assessment.gateway import ToolFailure, ToolGateway
from droidreaver.assessment.models import (
    Depth,
    ErrorCategory,
    NetworkPolicy,
    Scope,
    SessionStatus,
    ToolStatus,
)
from droidreaver.assessment.store import SessionStore, sha256_file
from tests.axml_builder import fixture_apk

PKG = "com.example.app"


# -- handler (direct; ctx is unused by the handler) ------------------------------------

def test_handler_reports_status_and_stores_body(monkeypatch) -> None:
    monkeypatch.setattr(N, "_do_request", lambda m, u, b, h=None: {
        "status": 200, "reason": "OK", "content_type": "application/json",
        "location": "", "bytes": 4, "truncated": False, "body": b'{}\n ',
    })
    out = N._handler(None, {"host": "api.example.com", "path": "/users/1"})
    assert out.data["status"] == 200 and out.data["url"] == "https://api.example.com/users/1"
    kinds = {f.kind for f in out.files}
    assert "http-response" in kinds and "http-meta" in kinds


def test_handler_does_not_follow_redirects_but_reports_them(monkeypatch) -> None:
    monkeypatch.setattr(N, "_do_request", lambda m, u, b, h=None: {
        "status": 302, "reason": "Found", "content_type": "", "location": "https://evil.com/",
        "bytes": 0, "truncated": False, "body": b"",
    })
    out = N._handler(None, {"host": "api.example.com"})
    assert out.data["status"] == 302
    assert any("NOT followed" in w for w in out.warnings)


def test_handler_rejects_bad_method_scheme_and_path() -> None:
    for params in (
        {"host": "api.example.com", "method": "DELETE"},
        {"host": "api.example.com", "scheme": "ftp"},
        {"host": "api.example.com", "path": "no-leading-slash"},
    ):
        with pytest.raises(ToolFailure):
            N._handler(None, params)


# -- scope enforcement + offering ------------------------------------------------------

@pytest.fixture
def state(tmp_path: Path):
    apk = tmp_path / "app.apk"
    apk.write_bytes(fixture_apk())
    scope = Scope(apk_sha256=sha256_file(apk), package_name=PKG, authorized_by="me", confirmed_at="t",
                  network=NetworkPolicy.LAB_ONLY, lab_hosts=("api.example.com",))
    store = SessionStore(tmp_path / "sessions")
    s = store.create(apk, scope, depth=Depth.EXTENDED, droidreaver_version="t")
    with store.open(s.id) as st:
        st.set_status(SessionStatus.RUNNING, actor="system")
        yield st


def test_out_of_scope_host_is_denied_under_strict_lab_only(state) -> None:
    # LAB_ONLY is a strict allow-list: a host not listed is refused at the gateway.
    r = ToolGateway(state, prereq_check=lambda n: True).invoke(
        "net.http", {"host": "evil.com", "path": "/"}, actor="root")
    assert r.status is ToolStatus.DENIED and r.error_category is ErrorCategory.OUT_OF_SCOPE


def test_in_scope_consequential_call_is_queued_for_approval(state) -> None:
    # Consequential + not lab-auto => the gateway queues it (never silently egresses).
    r = ToolGateway(state, prereq_check=lambda n: True).invoke(
        "net.http", {"host": "api.example.com", "path": "/"}, actor="root")
    assert r.status is ToolStatus.PENDING


def test_net_http_offered_for_lab_only_and_discretionary_but_not_none() -> None:
    lab = Scope(apk_sha256="a" * 64, package_name=PKG, authorized_by="me", confirmed_at="t",
                network=NetworkPolicy.LAB_ONLY, lab_hosts=("api.example.com",))
    disc = Scope(apk_sha256="a" * 64, package_name=PKG, authorized_by="me", confirmed_at="t",
                 network=NetworkPolicy.DISCRETIONARY)
    no_net = Scope(apk_sha256="a" * 64, package_name=PKG, authorized_by="me", confirmed_at="t",
                   network=NetworkPolicy.NONE)
    assert "net.http" in default_tools(lab)
    assert "net.http" in default_tools(disc)
    assert "net.http" not in default_tools(no_net)
    # net.http plus the active-interception egress tools (net.replay / net.fuzz).
    assert NETWORK_TOOLS == ("net.http", "net.replay", "net.fuzz")


# -- discretionary egress: discovered host -> per-call approval -> recorded in scope ---

@pytest.fixture
def disc_state(tmp_path: Path):
    apk = tmp_path / "app.apk"
    apk.write_bytes(fixture_apk())
    scope = Scope(apk_sha256=sha256_file(apk), package_name=PKG, authorized_by="me", confirmed_at="t",
                  network=NetworkPolicy.DISCRETIONARY)
    store = SessionStore(tmp_path / "sessions")
    s = store.create(apk, scope, depth=Depth.EXTENDED, droidreaver_version="t")
    with store.open(s.id) as st:
        st.set_status(SessionStatus.RUNNING, actor="system")
        yield st


def test_discovered_host_is_queued_not_denied(disc_state) -> None:
    # Under DISCRETIONARY an unlisted host is proposed for approval rather than refused.
    r = ToolGateway(disc_state, prereq_check=lambda n: True).invoke(
        "net.http", {"host": "discovered.example.com", "path": "/", "reason": "open Firebase DB"}, actor="root")
    assert r.status is ToolStatus.PENDING
    assert not disc_state.session().scope.permits_host("discovered.example.com")  # not yet authorized


def test_approving_a_discovered_host_runs_it_and_records_the_host(disc_state, monkeypatch) -> None:
    from droidreaver.assessment.adapters import net_http as N
    from droidreaver.assessment.models import ApprovalStatus, OPERATOR_ACTOR
    monkeypatch.setattr(N, "_do_request", lambda m, u, b, h=None: {
        "status": 200, "reason": "OK", "content_type": "application/json",
        "location": "", "bytes": 2, "truncated": False, "body": b"{}",
    })
    gw = ToolGateway(disc_state, prereq_check=lambda n: True)
    pending = gw.invoke("net.http", {"host": "discovered.example.com", "path": "/.json"}, actor="root")
    approval_id = pending.data["approval_id"]
    disc_state.decide_approval(approval_id, actor=OPERATOR_ACTOR, approve=True)
    results = gw.run_approved(actor="system")
    assert len(results) == 1 and results[0][1].status is ToolStatus.OK
    # The operator's approval recorded the host into the scope, for the report and later checks.
    assert disc_state.session().scope.permits_host("discovered.example.com")
    actions = [e.action for e in disc_state.events()]
    assert "scope.host_authorized" in actions


def test_discretionary_read_only_host_tool_still_denies_out_of_scope(disc_state, monkeypatch) -> None:
    # A read-only tool cannot be approval-gated, so an unlisted host is refused even under DISCRETIONARY.
    from droidreaver.assessment import gateway as gw_mod
    from droidreaver.assessment.gateway import ParamSpec, ToolOutcome, ToolSpec
    from droidreaver.assessment.models import Risk
    spec = ToolSpec("test.read_host", "1", "read-only host probe", Risk.READ_ONLY,
                    lambda ctx, p: ToolOutcome(summary="ok"),
                    params={"host": ParamSpec("host", description="host")})
    monkeypatch.setitem(gw_mod._SPECS, "test.read_host", spec)
    r = ToolGateway(disc_state, prereq_check=lambda n: True).invoke(
        "test.read_host", {"host": "evil.com"}, actor="root")
    assert r.status is ToolStatus.DENIED and r.error_category is ErrorCategory.OUT_OF_SCOPE


# -- request headers -------------------------------------------------------------------


def test_headers_are_sent_recorded_and_shown_to_the_operator(monkeypatch) -> None:
    sent: dict = {}

    def fake(method, url, body, headers=None):
        sent.update(headers)
        return {"status": 200, "reason": "OK", "content_type": "", "location": "", "bytes": 0, "truncated": False,
                "body": b""}

    monkeypatch.setattr(N, "_do_request", fake)
    params = {"host": "api.example.com", "headers": "x-protect: abc:1\nAccept: application/json\n"}
    out = N._handler(None, params)
    assert sent == {"x-protect": "abc:1", "Accept": "application/json"}
    assert b'"x-protect": "abc:1"' in next(f.payload for f in out.files if f.kind == "http-meta")
    assert "with x-protect: abc:1; Accept: application/json" in N.SPEC.preview(params)


@pytest.mark.parametrize("headers", [
    "Host: internal.example.net", "host : x", "Content-Length: 5", "Transfer-Encoding: chunked", "Proxy-Authorization: x",
    "Connection: upgrade", "no colon", "bad name: x", ": x", "X-A: 1\rHost: evil.com", "X-A: 1\nX-a: 2",
    "X-A: \x00", "\n".join(f"X-{i}: 1" for i in range(31)),
])
def test_headers_that_could_leave_the_scope_or_break_the_request_are_refused(headers) -> None:
    with pytest.raises(ToolFailure):
        N._handler(None, {"host": "api.example.com", "headers": headers})


def test_the_generic_user_agent_stays_unless_the_agent_sets_one(monkeypatch) -> None:
    import requests

    seen: list = []

    def fake(method, url, **kw):
        seen.append(kw["headers"])
        raise requests.Timeout()

    monkeypatch.setattr(requests, "request", fake)
    for headers in ({}, {"user-agent": "okhttp/4"}):
        with pytest.raises(ToolFailure):
            N._do_request("GET", "https://api.example.com/", "", headers)
    assert seen == [{"User-Agent": b"DroidReaver"}, {"user-agent": b"okhttp/4"}]
