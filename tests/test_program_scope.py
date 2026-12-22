"""B5: program-scope host model and gateway enforcement for active/network work."""

from __future__ import annotations

from pathlib import Path

import pytest

from droidreaver.assessment import gateway as gw
from droidreaver.assessment.gateway import ParamSpec, ToolGateway, ToolOutcome, ToolSpec
from droidreaver.assessment.models import (
    Depth,
    NetworkPolicy,
    Risk,
    Scope,
    SessionStatus,
    _host_matches,
    _normalize_host,
)
from droidreaver.assessment.store import SessionStore, sha256_file
from droidreaver.assessment.models import ErrorCategory
from droidreaver.assessment.gateway import ToolStatus
from tests.axml_builder import fixture_apk

PKG = "com.example.app"
TOOL = "test.http_probe"


# -- host matching (pure) --------------------------------------------------------------

def test_normalize_host_strips_scheme_port_and_path() -> None:
    assert _normalize_host("https://API.Example.com:443/v1/users?x=1") == "api.example.com"
    assert _normalize_host("user@host.example.com") == "host.example.com"
    assert _normalize_host("example.com.") == "example.com"


def test_host_matches_exact_and_wildcard() -> None:
    assert _host_matches("api.example.com", "api.example.com")
    assert not _host_matches("evil.com", "api.example.com")
    assert _host_matches("api.example.com", "*.example.com")
    assert _host_matches("example.com", "*.example.com")  # apex included
    assert _host_matches("a.b.example.com", "*.example.com")
    assert not _host_matches("example.com.evil.com", "*.example.com")


def test_permits_host_respects_policy_wildcards_and_exclusions() -> None:
    scope = Scope(
        apk_sha256="a" * 64, package_name=PKG, authorized_by="me", confirmed_at="t",
        network=NetworkPolicy.LAB_ONLY, lab_hosts=("*.example.com", "api.other.com"),
        exclusions=("admin.example.com",),
    )
    assert scope.permits_host("api.example.com")
    assert scope.permits_host("https://api.other.com/login")
    assert not scope.permits_host("api.notinscope.com")
    assert not scope.permits_host("admin.example.com")  # exclusion wins over the wildcard


def test_network_none_permits_no_host() -> None:
    scope = Scope(apk_sha256="a" * 64, package_name=PKG, authorized_by="me", confirmed_at="t",
                  network=NetworkPolicy.NONE)
    assert not scope.permits_host("api.example.com")


# -- gateway enforcement ---------------------------------------------------------------

@pytest.fixture
def state(tmp_path: Path, monkeypatch):
    apk = tmp_path / "app.apk"
    apk.write_bytes(fixture_apk())
    scope = Scope(
        apk_sha256=sha256_file(apk), package_name=PKG, authorized_by="me", confirmed_at="t",
        network=NetworkPolicy.LAB_ONLY, lab_hosts=("api.example.com",), exclusions=(),
    )
    store = SessionStore(tmp_path / "sessions")
    s = store.create(apk, scope, depth=Depth.EXTENDED, droidreaver_version="t")
    # A read-only tool with a host param, so the host-scope check runs with no approval machinery.
    spec = ToolSpec(
        TOOL, "1", "probe an authorized backend host", Risk.READ_ONLY,
        lambda ctx, p: ToolOutcome(summary=f"probed {p['host']}", data={"host": p["host"]}),
        params={"host": ParamSpec("host", description="backend host")},
    )
    monkeypatch.setitem(gw._SPECS, TOOL, spec)
    with store.open(s.id) as st:
        st.set_status(SessionStatus.RUNNING, actor="system")
        yield st


def test_in_scope_host_is_allowed(state) -> None:
    r = ToolGateway(state, prereq_check=lambda n: True).invoke(TOOL, {"host": "api.example.com"}, actor="root")
    assert r.status is ToolStatus.OK


def test_out_of_scope_host_is_denied_at_the_gateway(state) -> None:
    r = ToolGateway(state, prereq_check=lambda n: True).invoke(TOOL, {"host": "evil.com"}, actor="root")
    assert r.status is ToolStatus.DENIED and r.error_category is ErrorCategory.OUT_OF_SCOPE


# -- authorize_host: recording an operator-authorized discovered host --------------------

def test_authorize_host_adds_normalizes_and_is_idempotent(state) -> None:
    assert state.authorize_host("https://New.Example.net:443/path") is True  # normalized, added
    scope = state.session().scope
    assert "new.example.net" in scope.lab_hosts and scope.permits_host("new.example.net")
    assert state.authorize_host("new.example.net") is False  # already in scope
    assert state.authorize_host("api.example.com") is False  # pre-authorized lab host


def test_authorize_host_refused_under_network_none(tmp_path: Path) -> None:
    apk = tmp_path / "app.apk"
    apk.write_bytes(fixture_apk())
    scope = Scope(apk_sha256=sha256_file(apk), package_name=PKG, authorized_by="me", confirmed_at="t",
                  network=NetworkPolicy.NONE)
    store = SessionStore(tmp_path / "s2")
    s = store.create(apk, scope, depth=Depth.EXTENDED, droidreaver_version="t")
    with store.open(s.id) as st:
        assert st.authorize_host("api.example.com") is False
        assert st.session().scope.lab_hosts == ()
