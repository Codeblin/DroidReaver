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
    monkeypatch.setattr(N, "_do_request", lambda m, u, b: {
        "status": 200, "reason": "OK", "content_type": "application/json",
        "location": "", "bytes": 4, "truncated": False, "body": b'{}\n ',
    })
    out = N._handler(None, {"host": "api.example.com", "path": "/users/1"})
    assert out.data["status"] == 200 and out.data["url"] == "https://api.example.com/users/1"
    kinds = {f.kind for f in out.files}
    assert "http-response" in kinds and "http-meta" in kinds


def test_handler_does_not_follow_redirects_but_reports_them(monkeypatch) -> None:
    monkeypatch.setattr(N, "_do_request", lambda m, u, b: {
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


def test_out_of_scope_host_is_denied_before_any_request(state) -> None:
    r = ToolGateway(state, prereq_check=lambda n: True).invoke(
        "net.http", {"host": "evil.com", "path": "/"}, actor="root")
    assert r.status is ToolStatus.DENIED and r.error_category is ErrorCategory.OUT_OF_SCOPE


def test_in_scope_consequential_call_is_queued_for_approval(state) -> None:
    # Consequential + not lab-auto => the gateway queues it (never silently egresses).
    r = ToolGateway(state, prereq_check=lambda n: True).invoke(
        "net.http", {"host": "api.example.com", "path": "/"}, actor="root")
    assert r.status is ToolStatus.PENDING


def test_net_http_offered_only_with_a_network_policy() -> None:
    with_net = Scope(apk_sha256="a" * 64, package_name=PKG, authorized_by="me", confirmed_at="t",
                     network=NetworkPolicy.LAB_ONLY, lab_hosts=("api.example.com",))
    no_net = Scope(apk_sha256="a" * 64, package_name=PKG, authorized_by="me", confirmed_at="t",
                   network=NetworkPolicy.NONE)
    assert "net.http" in default_tools(with_net)
    assert "net.http" not in default_tools(no_net)
    assert NETWORK_TOOLS == ("net.http",)
