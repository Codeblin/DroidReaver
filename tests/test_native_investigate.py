"""Item 4: native.investigate runs an external agent (REA brain) over a .so, approval-gated.

The external agent, REA and Ghidra are never run here; a fake brain executable (via a faked
run_argv) writes a canned evidence bundle, exactly like the fake-binary tests for code.native.
"""

from __future__ import annotations

import io
import json
import zipfile
from pathlib import Path

import pytest

from droidreaver.assessment.adapters import arsenal, native_investigate as NI
from droidreaver.assessment.adapters.arsenal_install import INSTALLABLE_CATEGORIES
from droidreaver.assessment.agent import default_tools
from droidreaver.assessment.gateway import ToolContext, ToolFailure, ToolGateway
from droidreaver.assessment.models import (
    ApprovalStatus,
    ErrorCategory,
    OPERATOR_ACTOR,
    Depth,
    Scope,
    SessionStatus,
    ToolStatus,
)
from droidreaver.assessment.proc import ProcResult
from droidreaver.assessment.store import SessionStore, sha256_file

PKG = "com.example.app"
LIB = "lib/arm64-v8a/libfoo.so"
OBJECTIVE = "locate the root/license check and how it decides"
# Built at runtime so secret scanning never flags it.
FAKE_KEY = "zai-" + "test-" + "key-0123456789"


def _apk_with_lib(tmp_path: Path) -> Path:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("AndroidManifest.xml", b"\x03\x00\x08\x00")
        zf.writestr(LIB, b"\x7fELF" + b"\x00" * 64)
    apk = tmp_path / "app.apk"
    apk.write_bytes(buf.getvalue())
    return apk


def _fake_brain(write_evidence: bool = True):
    """A stand-in run_argv: writes an evidence bundle into the scratch dir and returns a transcript."""

    def fake(argv, *, timeout_s, cwd=None, env=None, **kw):
        assert cwd is not None
        # The extracted lib and the MCP config are in the scratch dir the brain runs in.
        assert (Path(cwd) / "libfoo.so").is_file()
        assert (Path(cwd) / "rea-mcp.json").is_file()
        # The prompt is on stdin: in argv, cmd.exe would truncate and interpret it on Windows.
        assert OBJECTIVE in kw["stdin_data"] and not any(OBJECTIVE in a for a in argv)
        # Provider wiring reached the subprocess env (GLM via Z.ai by default).
        assert env["ANTHROPIC_AUTH_TOKEN"] == FAKE_KEY
        assert env["ANTHROPIC_MODEL"] == "glm-4.6"
        if write_evidence:
            (Path(cwd) / NI.EVIDENCE_FILE).write_text(
                json.dumps({"findings": [{"claim": "root check at sym.checkRoot",
                                          "evidence": ["0x1234 bl sym.ptrace"]}]}),
                encoding="utf-8")
        return ProcResult(returncode=0, stdout='{"result":"found a root check in checkRoot"}',
                          stderr="", timed_out=False, duration_s=0.2)

    return fake


@pytest.fixture
def make_state(tmp_path: Path):
    apk = _apk_with_lib(tmp_path)
    store = SessionStore(tmp_path / "sessions")

    def _make(*, allow_rea_agent: bool = True):
        s = store.create(
            apk,
            Scope(sha256_file(apk), PKG, "lab", confirmed_at="t", allow_rea_agent=allow_rea_agent),
            depth=Depth.EXTENDED, droidreaver_version="t")
        cm = store.open(s.id)
        st = cm.__enter__()
        st.set_status(SessionStatus.RUNNING, actor="system")
        return st

    return _make


@pytest.fixture(autouse=True)
def _fakes(monkeypatch):
    monkeypatch.setattr(arsenal, "_resolve",
                        lambda name: ((["rea"] if name == "rea-agents" else ["claude"]), {}))
    monkeypatch.setattr(NI, "detect_platform", lambda: "linux")
    monkeypatch.setenv("GHIDRA_INSTALL_DIR", "/opt/ghidra")
    monkeypatch.setenv(NI.ENV_API_KEY, FAKE_KEY)
    monkeypatch.delenv(NI.ENV_MODEL, raising=False)
    monkeypatch.delenv(NI.ENV_BASE_URL, raising=False)


def _apk_id(state) -> str:
    return state.artifacts(kind="apk")[0].id


def _ctx(state, params) -> ToolContext:
    ref = state.artifacts(kind="apk")[0]
    return ToolContext(state=state, session=state.session(), invocation_id="i-test",
                       artifacts={"apk": ref}, timeout_s=NI.TIMEOUT_S)


# -- gating & offering ---------------------------------------------------------------------

def test_offered_only_when_allowance_on() -> None:
    base = dict(apk_sha256="a" * 64, package_name=PKG, authorized_by="me", confirmed_at="t")
    assert "native.investigate" not in default_tools(Scope(**base))
    assert "native.investigate" in default_tools(Scope(allow_rea_agent=True, **base))


def test_not_agent_installable() -> None:
    # The brain and the RE backend are never in the agent-installable subset.
    assert "native_re" not in INSTALLABLE_CATEGORIES


# -- approval gating -----------------------------------------------------------------------

def test_consequential_call_is_queued_with_disclaimer(make_state, monkeypatch) -> None:
    monkeypatch.setattr(NI, "run_argv", _fake_brain())
    st = make_state(allow_rea_agent=True)
    r = ToolGateway(st, prereq_check=lambda n: True).invoke(
        "native.investigate", {"apk": _apk_id(st), "lib": LIB, "objective": OBJECTIVE}, actor="root")
    assert r.status is ToolStatus.PENDING  # never auto-run, even though a scope is "lab"
    pending = st.approvals(status=ApprovalStatus.PENDING.value)
    assert pending and "OUTSIDE DroidReaver's budget ledger" in pending[0]["preview"]
    assert "decompiled native code" in pending[0]["preview"]


def test_approved_run_investigates_and_stores_untrusted_output(make_state, monkeypatch) -> None:
    monkeypatch.setattr(NI, "run_argv", _fake_brain())
    st = make_state(allow_rea_agent=True)
    gw = ToolGateway(st, prereq_check=lambda n: True)
    r = gw.invoke("native.investigate", {"apk": _apk_id(st), "lib": LIB, "objective": OBJECTIVE},
                  actor="root")
    st.decide_approval(r.data["approval_id"], actor=OPERATOR_ACTOR, approve=True)
    results = gw.run_approved(actor="root")
    assert len(results) == 1
    _, res = results[0]
    assert res.status is ToolStatus.OK
    assert res.data["evidence"] is True and res.data["brain"] == "claude-code"
    kinds = {a.kind for a in st.artifacts()}
    assert {"native-investigation", "native-evidence", "native-meta"} <= kinds
    assert "UNTRUSTED" in res.summary and "live" in res.summary


def test_missing_ghidra_is_reported_before_asking_for_approval(make_state) -> None:
    st = make_state()
    r = ToolGateway(st, prereq_check=lambda n: n != "ghidra").invoke(
        "native.investigate", {"apk": _apk_id(st), "lib": LIB, "objective": OBJECTIVE}, actor="root")
    assert r.status is ToolStatus.ERROR and "ghidra" in r.summary
    assert not st.approvals()


def test_windows_is_refused_before_the_brain_starts(make_state, monkeypatch) -> None:
    # REA declines ELF targets with Ghidra on Windows, so a run there could only waste money.
    monkeypatch.setattr(NI, "detect_platform", lambda: "windows")
    monkeypatch.setattr(NI, "run_argv", lambda *a, **k: pytest.fail("the brain was started"))
    st = make_state()
    with pytest.raises(ToolFailure, match="WSL2"):
        NI._handler(_ctx(st, {}), {"apk": _apk_id(st), "lib": LIB, "objective": OBJECTIVE})


# -- handler guards ------------------------------------------------------------------------

def test_handler_refuses_when_allowance_off(make_state, monkeypatch) -> None:
    monkeypatch.setattr(NI, "run_argv", _fake_brain())
    st = make_state(allow_rea_agent=False)
    with pytest.raises(ToolFailure) as ei:
        NI._handler(_ctx(st, {}), {"apk": _apk_id(st), "lib": LIB, "objective": OBJECTIVE})
    assert ei.value.category is ErrorCategory.POLICY_DENIED


def test_missing_ghidra_is_a_clear_error(make_state, monkeypatch) -> None:
    monkeypatch.setattr(NI, "run_argv", _fake_brain())
    monkeypatch.delenv("GHIDRA_INSTALL_DIR", raising=False)
    monkeypatch.setattr("droidreaver.ghidra.managed_install_dir", lambda cfg: None)
    st = make_state(allow_rea_agent=True)
    with pytest.raises(ToolFailure) as ei:
        NI._handler(_ctx(st, {}), {"apk": _apk_id(st), "lib": LIB, "objective": OBJECTIVE})
    assert ei.value.category is ErrorCategory.UNAVAILABLE


def test_missing_api_key_is_a_clear_error(make_state, monkeypatch) -> None:
    monkeypatch.setattr(NI, "run_argv", _fake_brain())
    monkeypatch.delenv(NI.ENV_API_KEY, raising=False)
    st = make_state(allow_rea_agent=True)
    with pytest.raises(ToolFailure) as ei:
        NI._handler(_ctx(st, {}), {"apk": _apk_id(st), "lib": LIB, "objective": OBJECTIVE})
    assert ei.value.category is ErrorCategory.UNAVAILABLE


def test_objective_required(make_state, monkeypatch) -> None:
    monkeypatch.setattr(NI, "run_argv", _fake_brain())
    st = make_state(allow_rea_agent=True)
    with pytest.raises(ToolFailure) as ei:
        NI._handler(_ctx(st, {}), {"apk": _apk_id(st), "lib": LIB, "objective": "  "})
    assert ei.value.category is ErrorCategory.INVALID_PARAMS


def test_non_lib_path_refused(make_state, monkeypatch) -> None:
    monkeypatch.setattr(NI, "run_argv", _fake_brain())
    st = make_state(allow_rea_agent=True)
    for bad in ("classes.dex", "../etc/passwd", "lib/arm64-v8a/app.txt"):
        with pytest.raises(ToolFailure):
            NI._handler(_ctx(st, {}), {"apk": _apk_id(st), "lib": bad, "objective": OBJECTIVE})


def test_runs_without_evidence_bundle(make_state, monkeypatch) -> None:
    # The brain may not export a bundle; the transcript alone is still stored.
    monkeypatch.setattr(NI, "run_argv", _fake_brain(write_evidence=False))
    st = make_state(allow_rea_agent=True)
    out = NI._handler(_ctx(st, {}), {"apk": _apk_id(st), "lib": LIB, "objective": OBJECTIVE})
    assert out.data["evidence"] is False
    assert {f.kind for f in out.files} == {"native-investigation", "native-meta"}
