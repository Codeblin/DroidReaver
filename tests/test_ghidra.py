"""Managed Ghidra install, the JDK it needs, and how native.investigate finds both."""

from __future__ import annotations

import hashlib
import os
import subprocess
import zipfile
from pathlib import Path

import pytest

from droidreaver import doctor, ghidra, installer
from droidreaver.assessment.adapters import native_investigate as NI
from droidreaver.assessment.gateway import ToolFailure
from droidreaver.config import META_KEY
from droidreaver.installer import DownloadVerificationError
from droidreaver.registry import get_tool
from droidreaver.runtime import build_run_env, resolve_executable

ASSET = "ghidra_12.2_PUBLIC_20261022.zip"
REQ = ghidra.JavaRequirement(25)


@pytest.fixture
def cfg(tmp_path, monkeypatch) -> dict:
    monkeypatch.delenv("GHIDRA_INSTALL_DIR", raising=False)
    monkeypatch.delenv("JAVA_HOME", raising=False)
    # Hide the JDKs of the machine running the tests.
    monkeypatch.setattr(ghidra, "_home_of", lambda java: None)
    monkeypatch.setattr(ghidra, "_standard_jdk_homes", lambda env: iter(()))
    return {
        "settings": {"install_dir": ".droidreaver/tools"}, "pins": {}, "ignored": {"tools": []},
        "active": {}, META_KEY: {"root": str(tmp_path), "path": str(tmp_path / "droidreaver.toml")},
    }


def _zip(path: Path) -> bytes:
    root = "ghidra_12.2_PUBLIC"
    files = {
        "ghidraRun": 0o755, "ghidraRun.bat": 0o644,
        "support/analyzeHeadless": 0o755, "support/analyzeHeadless.bat": 0o644,
        "support/launch.sh": 0o755,
        "Ghidra/Features/Decompiler/os/linux_x86_64/decompile": 0o755,
        "Ghidra/application.properties": 0o644,
    }
    with zipfile.ZipFile(path, "w") as zf:
        for name, mode in files.items():
            info = zipfile.ZipInfo(f"{root}/{name}")
            info.create_system = 3
            info.external_attr = (0o100000 | mode) << 16
            body = ("application.version=12.2\napplication.java.min=25\napplication.java.max=\n"
                    if name.endswith(".properties") else "#!/bin/sh\necho ran\n")
            zf.writestr(info, body)
    return path.read_bytes()


def _release(digest: str, *, extra_assets: int = 0) -> dict:
    asset = {"name": ASSET, "browser_download_url": f"https://example.invalid/{ASSET}"}
    return {
        "tag_name": "Ghidra_12.2_build",
        "body": f"* What's New\n\nSHA-256: `{digest}`\n",
        "assets": [asset, *({"name": f"other{i}.zip"} for i in range(extra_assets))],
    }


@pytest.fixture
def upstream(tmp_path, monkeypatch):
    """A fake GitHub serving one Ghidra release; returns a setter for the published hash."""
    data = _zip(tmp_path / "upstream.zip")
    state = {"release": _release(hashlib.sha256(data).hexdigest()), "urls": []}

    class _Resp:
        headers = {"content-length": str(len(data))}

        def raise_for_status(self):
            pass

        def iter_content(self, chunk_size):
            yield data

        def json(self):
            return state["release"]

    def get(url, **kw):
        state["urls"].append(url)
        return _Resp()

    monkeypatch.setattr(installer.requests, "get", get)
    monkeypatch.setattr(installer, "get_latest_github_release", lambda repo: state["release"])
    installer._latest_version_cache.clear()
    yield state
    installer._latest_version_cache.clear()


def _jdk(home: Path, version: str, *, javac: bool = True, arch: str = "x86_64") -> Path:
    suffix = ".exe" if ghidra.detect_platform() == "windows" else ""
    (home / "bin").mkdir(parents=True)
    for name in ("java", *(("javac",) if javac else ())):
        (home / "bin" / f"{name}{suffix}").write_text("", encoding="utf-8")
    (home / "release").write_text(f'JAVA_VERSION="{version}"\nOS_ARCH="{arch}"\n', encoding="utf-8")
    return home


# -- install -------------------------------------------------------------------------------

def test_install_unpacks_verifies_and_is_found(cfg, upstream, capsys) -> None:
    installer.install_tool("ghidra", cfg)
    found = ghidra.managed_install_dir(cfg)
    assert found is not None and found.name == "ghidra_12.2_PUBLIC"
    tool = get_tool("ghidra")
    assert installer.get_tool_version(tool, cfg) == "12.2"
    assert '"verified": true' in (found.parents[1] / ".droidreaver-install.json").read_text()
    for name in ("ghidraRun", "analyzeHeadless"):
        assert Path(resolve_executable(cfg, tool, name)[0]).is_file()
    assert build_run_env(cfg)["GHIDRA_INSTALL_DIR"] == str(found)
    # No suitable JDK: the install stands, and says what is still needed.
    assert "JDK 25" in capsys.readouterr().out


@pytest.mark.skipif(os.name != "posix", reason="execute bits are a POSIX concept")
def test_install_keeps_execute_bits_and_launches(cfg, upstream) -> None:
    installer.install_tool("ghidra", cfg)
    root = ghidra.managed_install_dir(cfg)
    assert os.access(root / "support/launch.sh", os.X_OK)
    assert os.access(root / "Ghidra/Features/Decompiler/os/linux_x86_64/decompile", os.X_OK)
    assert not os.access(root / "Ghidra/application.properties", os.X_OK)
    argv = resolve_executable(cfg, get_tool("ghidra"), "analyzeHeadless")
    assert subprocess.run(argv, capture_output=True, text=True).stdout == "ran\n"


def test_wrong_published_hash_is_refused(cfg, upstream) -> None:
    upstream["release"] = _release("0" * 64)
    with pytest.raises(DownloadVerificationError):
        installer.install_tool("ghidra", cfg)
    assert ghidra.managed_install_dir(cfg) is None


def test_pinned_version_uses_ghidras_tag_format(cfg, upstream) -> None:
    installer.install_tool("ghidra", cfg, version="12.2")
    assert upstream["urls"][0].endswith("/releases/tags/Ghidra_12.2_build")


def test_update_is_a_no_op_at_the_latest_version(cfg, upstream) -> None:
    installer.install_tool("ghidra", cfg)
    downloads = len(upstream["urls"])
    assert installer.update_tool("ghidra", cfg) == ("12.2", "12.2")
    assert len(upstream["urls"]) == downloads


def test_notes_hash_ignored_when_ambiguous() -> None:
    assert installer._checksum_from_notes(_release("a" * 64), ASSET) == "a" * 64
    assert installer._checksum_from_notes(_release("a" * 64, extra_assets=1), ASSET) is None


def test_version_check_never_launches_ghidra(cfg, monkeypatch) -> None:
    # `ghidraRun --version` would open the GUI, including for a copy that is only on PATH.
    monkeypatch.setattr(installer, "get_installed_version",
                        lambda *a, **k: pytest.fail("Ghidra was executed"))
    monkeypatch.setattr(installer, "is_binary_available", lambda name: True)
    assert installer.get_tool_version(get_tool("ghidra"), cfg) is None


def test_windows_wraps_the_bat_not_the_shell_script(tmp_path, monkeypatch) -> None:
    _zip(tmp_path / "g.zip")
    installer._extract_archive(tmp_path / "g.zip", tmp_path / "out")
    monkeypatch.setattr(installer, "detect_platform", lambda: "windows")
    found = installer._find_executable_in_tree(tmp_path / "out", "analyzeHeadless")
    assert found.name == "analyzeHeadless.bat"


# -- JDK -----------------------------------------------------------------------------------

def test_requirement_is_read_from_the_install(tmp_path) -> None:
    props = tmp_path / "Ghidra" / "application.properties"
    props.parent.mkdir()
    props.write_text("application.java.min=21\napplication.java.max=24\n", encoding="utf-8")
    req = ghidra.java_requirement(tmp_path)
    assert [v for v in (17, 21, 24, 25) if req.accepts(v)] == [21, 24]
    assert ghidra.java_requirement(tmp_path / "nowhere") is None


def test_unsuitable_java_is_not_accepted(cfg, tmp_path) -> None:
    for home in (_jdk(tmp_path / "old", "21.0.2"),
                 _jdk(tmp_path / "jre", "25.0.1", javac=False),
                 _jdk(tmp_path / "x86", "25.0.1", arch="x86"),
                 tmp_path / "missing"):
        assert ghidra.find_jdk(REQ, cfg, {"JAVA_HOME": str(home)}) is None, home.name


def test_newer_jdk_found_when_an_old_one_is_first(cfg, tmp_path, monkeypatch) -> None:
    old, new = _jdk(tmp_path / "old", "17.0.9"), _jdk(tmp_path / "new", "25")
    monkeypatch.setattr(ghidra, "_home_of", lambda java: old)
    monkeypatch.setattr(ghidra, "_standard_jdk_homes", lambda env: iter((old, new)))
    assert ghidra.find_jdk(REQ, cfg, {"JAVA_HOME": str(old)}) == new


def test_doctor_reports_each_state(cfg, upstream, tmp_path, monkeypatch) -> None:
    assert doctor.check_ghidra(cfg).status == "info"
    installer.install_tool("ghidra", cfg)
    missing = doctor.check_ghidra(cfg)
    assert missing.status == "warn" and "JDK 25" in missing.fix
    monkeypatch.setenv("JAVA_HOME", str(_jdk(tmp_path / "jdk", "25.0.1")))
    assert doctor.check_ghidra(cfg).status == "ok"
    monkeypatch.setenv("GHIDRA_INSTALL_DIR", str(tmp_path / "typo"))
    assert doctor.check_ghidra(cfg).status == "warn"


# -- native.investigate --------------------------------------------------------------------

@pytest.fixture
def agent_cfg(cfg, monkeypatch):
    monkeypatch.setattr("droidreaver.config.load_config", lambda path=None: cfg)
    monkeypatch.setattr("droidreaver.assessment.gateway.detect_platform", lambda: "linux")
    return cfg


def test_investigate_uses_the_managed_install(agent_cfg, upstream, tmp_path, monkeypatch) -> None:
    installer.install_tool("ghidra", agent_cfg)
    jdk = _jdk(tmp_path / "jdk", "25.0.1")
    monkeypatch.setenv("JAVA_HOME", str(jdk))
    env = NI._engine_env()
    assert env == {"GHIDRA_INSTALL_DIR": str(ghidra.managed_install_dir(agent_cfg)),
                   "JAVA_HOME": str(jdk)}
    assert NI._mcp_config(["rea"], env)["mcpServers"]["rea"]["env"] == env
    monkeypatch.setenv("GHIDRA_INSTALL_DIR", str(tmp_path / "own-copy"))
    assert NI._engine_env()["GHIDRA_INSTALL_DIR"] == str(tmp_path / "own-copy")


def test_investigate_stops_early_without_ghidra_or_jdk(agent_cfg, upstream) -> None:
    with pytest.raises(ToolFailure, match="droidreaver install ghidra"):
        NI._engine_env()
    installer.install_tool("ghidra", agent_cfg)
    with pytest.raises(ToolFailure, match="JDK 25"):
        NI._engine_env()


def test_prerequisite_is_met_by_either_kind_of_install(agent_cfg, upstream, tmp_path, monkeypatch) -> None:
    from droidreaver.assessment.gateway import _default_prereq_check

    assert not _default_prereq_check("ghidra")
    monkeypatch.setenv("GHIDRA_INSTALL_DIR", str(tmp_path))
    assert _default_prereq_check("ghidra")
    monkeypatch.delenv("GHIDRA_INSTALL_DIR")
    installer.install_tool("ghidra", agent_cfg)
    assert _default_prereq_check("ghidra")
    assert "JDK 25" in ghidra.missing_jdk(agent_cfg)


def test_windows_prefers_the_cmd_shim_npm_installs(tmp_path, monkeypatch) -> None:
    from droidreaver import runtime

    for name in ("rea", "rea.cmd"):
        (tmp_path / name).write_text("", encoding="utf-8")
    monkeypatch.setattr(runtime, "detect_platform", lambda: "windows")
    assert runtime._find_binary_in_dir(tmp_path, "rea").name == "rea.cmd"


def test_agent_requests_ghidra_then_investigates_in_one_run(
    agent_cfg, upstream, tmp_path, monkeypatch,
) -> None:
    """The engage flow: investigate (Ghidra missing), request it, approve, investigate again."""
    from droidreaver.assessment import agent as agent_mod
    from droidreaver.assessment.adapters import arsenal
    from droidreaver.assessment.budget import Ledger
    from droidreaver.assessment.gateway import ToolGateway, _default_prereq_check
    from droidreaver.assessment.llm import AccountedModel
    from droidreaver.assessment.models import ApprovalStatus, Depth, Scope
    from droidreaver.assessment.proc import ProcResult
    from droidreaver.assessment.store import OPERATOR_ACTOR, SessionStore, sha256_file
    from droidreaver.providers import ToolCall
    from droidreaver.providers.mock import MockProvider, Reply

    monkeypatch.setenv("JAVA_HOME", str(_jdk(tmp_path / "jdk", "25.0.1")))
    monkeypatch.setenv(NI.ENV_API_KEY, "fake-" + "key")
    monkeypatch.setattr(arsenal, "_resolve", lambda name: ([name], {}))
    brain_env: list[dict] = []

    def brain(argv, *, env, **kw):
        brain_env.append(env)
        return ProcResult(returncode=0, stdout="found it", stderr="", timed_out=False, duration_s=0.1)

    monkeypatch.setattr(NI, "run_argv", brain)
    apk = tmp_path / "app.apk"
    with zipfile.ZipFile(apk, "w") as zf:
        zf.writestr("AndroidManifest.xml", b"\x03\x00\x08\x00")
        zf.writestr("lib/arm64-v8a/libfoo.so", b"\x7fELF" + b"\x00" * 64)
    scope = Scope(sha256_file(apk), "com.example.app", "lab", confirmed_at="t",
                  allow_tool_install=True)
    store = SessionStore(tmp_path / "sessions")
    session = store.create(apk, scope, depth=Depth.BASIC, droidreaver_version="t")

    with store.open(session.id) as st:
        Ledger(st).set_limits(max_cost_micros=None, max_tokens=2_000_000)
        investigate = {"apk": st.artifacts(kind="apk")[0].id, "lib": "lib/arm64-v8a/libfoo.so",
                       "objective": "how is the secret checked"}

        def turn(name, **args):
            return Reply(tool_calls=(ToolCall(f"c-{name}", name, args),))

        asked: list[str] = []

        def operator_approves(_seconds):
            for a in st.approvals(status=ApprovalStatus.PENDING.value):
                asked.append(a["tool"])
                st.decide_approval(a["id"], actor=OPERATOR_ACTOR, approve=True)

        monkeypatch.setattr(agent_mod.time, "sleep", operator_approves)
        provider = MockProvider([
            turn("native_investigate", **investigate),
            turn("arsenal_install", tool="ghidra"),
            turn("finish", summary="waiting"),
            turn("native_investigate", **investigate),  # the identical call must be allowed again
            *[turn("finish", summary="done") for _ in range(8)],
        ])
        gateway = ToolGateway(st, prereq_check=lambda n: n != "ghidra" or _default_prereq_check(n))
        agent = agent_mod.SupervisedAgent(
            st, AccountedModel(st, provider, pricing=None, max_retries=0), gateway=gateway,
            wait_for_approvals=True)
        assert "native.investigate" in agent._tools  # offered although Ghidra is missing
        agent.run()

        assert asked == ["arsenal.install", "native.investigate"]
        statuses = [r["status"] for r in st.invocations() if r["tool"] == "native.investigate"]
        assert statuses[0] == "error" and statuses[-1] == "ok"
    assert brain_env[0]["GHIDRA_INSTALL_DIR"] == str(ghidra.managed_install_dir(agent_cfg))
