"""code.il2cpp runs Il2CppDumper over libil2cpp.so + global-metadata.dat from the APK (read-only)."""

from __future__ import annotations

import io
import zipfile
from pathlib import Path

import pytest

from droidreaver.assessment.adapters import arsenal, code_il2cpp as IL
from droidreaver.assessment.agent import DEFAULT_TOOLS
from droidreaver.assessment.gateway import ToolFailure, ToolGateway
from droidreaver.assessment.models import Depth, ErrorCategory, Scope, SessionStatus, ToolStatus
from droidreaver.assessment.proc import ProcResult
from droidreaver.assessment.store import SessionStore, sha256_file

PKG = "com.example.app"
LIB = "lib/arm64-v8a/libil2cpp.so"
META = "assets/bin/Data/Managed/Metadata/global-metadata.dat"

_DUMP_CS = (
    "// Namespace: Game.Net\n"
    "public class ApiClient {\n"
    "\t// RVA: 0x1000 VA: 0x1000\n\tpublic void Login() { }\n"
    "\t// RVA: 0x1100 VA: 0x1100\n\tpublic string get_ApiKey() { }\n"
    "}\n"
)


def _apk(tmp_path: Path, *, with_meta: bool = True) -> Path:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("AndroidManifest.xml", b"\x03\x00\x08\x00")
        zf.writestr(LIB, b"\x7fELF" + b"\x00" * 64)
        if with_meta:
            zf.writestr(META, b"\xaf\x1b\xb1\xfa" + b"\x00" * 32)  # il2cpp metadata magic + padding
    apk = tmp_path / "app.apk"
    apk.write_bytes(buf.getvalue())
    return apk


def _fake_dumper_writes_dump(argv, **kw) -> ProcResult:
    # Il2CppDumper is called as <exe> <lib> <metadata> <out_dir>; write dump.cs into out_dir.
    out_dir = Path(argv[-1])
    (out_dir / "dump.cs").write_text(_DUMP_CS, encoding="utf-8")
    (out_dir / "script.json").write_text('{"ScriptMethod": []}', encoding="utf-8")
    return ProcResult(returncode=0, stdout="Done!", stderr="", timed_out=False, duration_s=0.2)


@pytest.fixture
def state(tmp_path: Path, monkeypatch):
    apk = _apk(tmp_path)
    store = SessionStore(tmp_path / "sessions")
    s = store.create(apk, Scope(sha256_file(apk), PKG, "lab", confirmed_at="t"),
                     depth=Depth.DEEP, droidreaver_version="t")
    monkeypatch.setattr(arsenal, "_resolve", lambda name: (["Il2CppDumper"], {}))
    monkeypatch.setattr(IL, "run_argv", _fake_dumper_writes_dump)
    with store.open(s.id) as st:
        st.set_status(SessionStatus.RUNNING, actor="system")
        yield st


def _apk_id(state) -> str:
    return state.artifacts(kind="apk")[0].id


def test_il2cpp_dump_runs_and_stores_output(state) -> None:
    r = ToolGateway(state, prereq_check=lambda n: True).invoke(
        "code.il2cpp", {"apk": _apk_id(state), "lib": LIB}, actor="root")
    assert r.status is ToolStatus.OK
    assert r.data["methods"] == 2  # two "// RVA:" lines
    assert r.data["classes"] >= 1
    kinds = {a.kind for a in state.artifacts()}
    assert "il2cpp-dump" in kinds and "il2cpp-meta" in kinds


def test_metadata_auto_found_at_standard_path(state) -> None:
    with zipfile.ZipFile(state.artifact_path(state.artifacts(kind="apk")[0])) as zf:
        assert IL._find_metadata(zf, "") == META


def test_missing_metadata_is_a_clear_error(tmp_path: Path, monkeypatch) -> None:
    apk = _apk(tmp_path, with_meta=False)
    store = SessionStore(tmp_path / "sessions")
    s = store.create(apk, Scope(sha256_file(apk), PKG, "lab", confirmed_at="t"),
                     depth=Depth.DEEP, droidreaver_version="t")
    monkeypatch.setattr(arsenal, "_resolve", lambda name: (["Il2CppDumper"], {}))
    monkeypatch.setattr(IL, "run_argv", _fake_dumper_writes_dump)
    with store.open(s.id) as st:
        st.set_status(SessionStatus.RUNNING, actor="system")
        r = ToolGateway(st, prereq_check=lambda n: True).invoke(
            "code.il2cpp", {"apk": st.artifacts(kind="apk")[0].id, "lib": LIB}, actor="root")
        assert r.status is ToolStatus.ERROR and r.error_category is ErrorCategory.INVALID_PARAMS


def test_no_dump_produced_is_a_failure(state, monkeypatch) -> None:
    # Il2CppDumper ran but wrote no dump.cs (e.g. unsupported metadata version).
    monkeypatch.setattr(IL, "run_argv", lambda argv, **kw: ProcResult(
        returncode=1, stdout="", stderr="Metadata version not supported", timed_out=False, duration_s=0.1))
    r = ToolGateway(state, prereq_check=lambda n: True).invoke(
        "code.il2cpp", {"apk": _apk_id(state), "lib": LIB}, actor="root")
    assert r.status is ToolStatus.ERROR and r.error_category is ErrorCategory.UNAVAILABLE


def test_nonzero_exit_still_ok_if_dump_written(state, monkeypatch) -> None:
    # Il2CppDumper often exits non-zero on a final interactive key read after writing dump.cs.
    def dump_then_fail(argv, **kw):
        _fake_dumper_writes_dump(argv, **kw)
        return ProcResult(returncode=1, stdout="", stderr="Cannot read keys", timed_out=False, duration_s=0.2)
    monkeypatch.setattr(IL, "run_argv", dump_then_fail)
    r = ToolGateway(state, prereq_check=lambda n: True).invoke(
        "code.il2cpp", {"apk": _apk_id(state), "lib": LIB}, actor="root")
    assert r.status is ToolStatus.OK and r.data["methods"] == 2


def test_timeout_surfaces(state, monkeypatch) -> None:
    monkeypatch.setattr(IL, "run_argv", lambda argv, **kw: ProcResult(
        returncode=None, stdout="", stderr="", timed_out=True, duration_s=999.0))
    r = ToolGateway(state, prereq_check=lambda n: True).invoke(
        "code.il2cpp", {"apk": _apk_id(state), "lib": LIB}, actor="root")
    assert r.status is ToolStatus.TIMEOUT and r.error_category is ErrorCategory.TIMEOUT


def test_non_lib_path_is_refused(tmp_path: Path) -> None:
    with zipfile.ZipFile(_apk(tmp_path)) as zf:
        for bad in ("classes.dex", "../etc/passwd", "lib/arm64-v8a/app.txt"):
            with pytest.raises(ToolFailure):
                IL._extract_lib(zf, bad, tmp_path)


def test_code_il2cpp_is_a_default_tool() -> None:
    assert "code.il2cpp" in DEFAULT_TOOLS


def _dump_artifact_id(state) -> str:
    ToolGateway(state, prereq_check=lambda n: True).invoke(
        "code.il2cpp", {"apk": _apk_id(state), "lib": LIB}, actor="root")
    return next(a.id for a in state.artifacts() if a.kind == "il2cpp-dump")


def test_dump_is_searchable_with_code_search(state) -> None:
    # The whole point of the dump is finding crypto/endpoints/keys in it; code.search must reach it.
    dump = _dump_artifact_id(state)
    gw = ToolGateway(state, prereq_check=lambda n: True)
    literal = gw.invoke("code.search", {"artifact": dump, "pattern": "get_ApiKey"}, actor="root")
    assert literal.status is ToolStatus.OK and literal.data["matches"] >= 1
    assert any("get_ApiKey" in h for h in literal.data["results"])
    rx = gw.invoke("code.search",
                   {"artifact": dump, "pattern": r"get_[A-Za-z]+", "regex": True}, actor="root")
    assert rx.status is ToolStatus.OK and rx.data["matches"] >= 1
    assert any("get_ApiKey" in h for h in rx.data["results"])


def test_dump_is_readable_with_artifact_read(state) -> None:
    dump = _dump_artifact_id(state)
    r = ToolGateway(state, prereq_check=lambda n: True).invoke(
        "artifact.read", {"artifact": dump, "length": 300}, actor="root")
    assert r.status is ToolStatus.OK and "ApiClient" in r.data["text"]
