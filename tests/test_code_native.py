"""B3b: code.native runs read-only radare2 over a native lib extracted from the APK."""

from __future__ import annotations

import io
import zipfile
from pathlib import Path

import pytest

from droidreaver.assessment.adapters import arsenal, code_native as CN
from droidreaver.assessment.agent import DEFAULT_TOOLS
from droidreaver.assessment.gateway import ToolFailure, ToolGateway
from droidreaver.assessment.models import Depth, Scope, SessionStatus, ToolStatus, ErrorCategory
from droidreaver.assessment.proc import ProcResult
from droidreaver.assessment.store import SessionStore, sha256_file

PKG = "com.example.app"
LIB = "lib/arm64-v8a/libfoo.so"


def _apk_with_lib(tmp_path: Path) -> Path:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("AndroidManifest.xml", b"\x03\x00\x08\x00")
        zf.writestr("classes.dex", b"dex\n035\x00")
        zf.writestr(LIB, b"\x7fELF" + b"\x00" * 64)
    apk = tmp_path / "app.apk"
    apk.write_bytes(buf.getvalue())
    return apk


@pytest.fixture
def state(tmp_path: Path, monkeypatch):
    apk = _apk_with_lib(tmp_path)
    store = SessionStore(tmp_path / "sessions")
    s = store.create(apk, Scope(sha256_file(apk), PKG, "lab", confirmed_at="t"),
                     depth=Depth.EXTENDED, droidreaver_version="t")
    # Fake radare2: resolve to a stub and return canned analysis output (no real binary).
    monkeypatch.setattr(arsenal, "_resolve", lambda name: (["r2"], {}))
    monkeypatch.setattr(CN, "run_argv", lambda argv, **kw: ProcResult(
        returncode=0, stdout="arch x86\nsym.Java_com_x_foo\nstr.secret_key\n", stderr="",
        timed_out=False, duration_s=0.1))
    with store.open(s.id) as st:
        st.set_status(SessionStatus.RUNNING, actor="system")
        yield st


def _apk_id(state) -> str:
    return state.artifacts(kind="apk")[0].id


def test_native_analysis_runs_and_stores_output(state) -> None:
    r = ToolGateway(state, prereq_check=lambda n: True).invoke(
        "code.native", {"apk": _apk_id(state), "lib": LIB}, actor="root")
    assert r.status is ToolStatus.OK
    assert r.data["lines"] == 3
    assert r.artifacts  # stored output files
    assert "native-analysis" in {a.kind for a in state.artifacts()}


def test_missing_lib_is_a_clear_error(state) -> None:
    r = ToolGateway(state, prereq_check=lambda n: True).invoke(
        "code.native", {"apk": _apk_id(state), "lib": "lib/arm64-v8a/nope.so"}, actor="root")
    assert r.status is ToolStatus.ERROR and r.error_category is ErrorCategory.INVALID_PARAMS


def test_non_lib_path_is_refused(tmp_path: Path) -> None:
    for bad in ("classes.dex", "../etc/passwd", "lib/arm64-v8a/app.txt"):
        with pytest.raises(ToolFailure):
            CN._extract_lib(_apk_with_lib(tmp_path), bad, tmp_path)


def test_radare2_timeout_surfaces(state, monkeypatch) -> None:
    monkeypatch.setattr(CN, "run_argv", lambda argv, **kw: ProcResult(
        returncode=None, stdout="", stderr="", timed_out=True, duration_s=999.0))
    r = ToolGateway(state, prereq_check=lambda n: True).invoke(
        "code.native", {"apk": _apk_id(state), "lib": LIB}, actor="root")
    assert r.status is ToolStatus.TIMEOUT and r.error_category is ErrorCategory.TIMEOUT


def test_code_native_is_a_default_tool() -> None:
    assert "code.native" in DEFAULT_TOOLS
