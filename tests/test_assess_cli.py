"""The run command (`engage`), guided provider setup (`agent setup`) and latest-session defaults."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from click.testing import CliRunner

from droidreaver.assessment.models import SessionStatus
from droidreaver.assessment.budget import Ledger
from droidreaver.assessment.store import SessionStore
from droidreaver.providers import ToolCall
from droidreaver.providers.factory import build_provider
from droidreaver.providers.mock import MockProvider, Reply
from tests.axml_builder import fixture_apk

PKG = "com.example.app"
_REAL_BUILD_PROVIDER = build_provider  # the `env` fixture replaces it


def _cli(*args: str):
    from droidreaver.cli import main

    return CliRunner().invoke(main, ["--no-banner", *args])


@pytest.fixture
def cfg_path(monkeypatch, tmp_path: Path) -> Path:
    from droidreaver import config

    path = tmp_path / "cfg" / "droidreaver.toml"
    monkeypatch.setattr(config, "default_config_path", lambda: path)
    for var in ("DROIDREAVER_ZAI_API_KEY", "DROIDREAVER_OPENAI_COMPAT_API_KEY"):
        monkeypatch.delenv(var, raising=False)
    return path


@pytest.fixture
def env(monkeypatch, tmp_path: Path, cfg_path: Path):
    """Sessions in tmp, provider 'mock' configured, scripted provider for runs."""
    from droidreaver import session_cli
    from droidreaver.providers import factory

    store = SessionStore(tmp_path / "sessions")
    cfg = {"settings": {}, "agent": {"provider": "mock", "model": "m"}}
    monkeypatch.setattr(session_cli, "_store", lambda: (store, cfg))
    r = _cli("agent", "setup", "--provider", "mock", "--model", "m")
    assert r.exit_code == 0, r.output
    script: list = []
    monkeypatch.setattr(factory, "build_provider", lambda settings, env=None: MockProvider(script))
    apk = tmp_path / "app.apk"
    apk.write_bytes(fixture_apk())
    return store, apk, script


# Extended depth expects a status for each of these areas; the consolidation gate (enabled by the
# CLI run) refuses finish until every one is recorded.
_EXTENDED_AREAS = ("identity", "app-flags", "exported-components", "permissions", "package-structure",
                   "signing", "native-code", "network-config", "component-code")


def _finish_script(script: list) -> None:
    script.extend([
        Reply(tool_calls=(ToolCall("c1", "apk_inventory", {"apk": "placeholder"}),)),
        Reply(tool_calls=tuple(
            ToolCall(f"cov{i}", "record_coverage",
                     {"area": a, "status": "gap", "note": "overview only in this run"})
            for i, a in enumerate(_EXTENDED_AREAS)
        )),
        # The first finish is sent back once, because every area was left as a gap.
        Reply(tool_calls=(ToolCall("c2", "finish", {"summary": "Looked at the package."}),)),
        Reply(tool_calls=(ToolCall("c3", "finish", {"summary": "Looked at the package."}),)),
    ])


# -- engage: checks before anything is created ------------------------------------------


@pytest.mark.parametrize("command", ["assess", "pentest"])
def test_the_old_run_commands_are_gone(env, command: str) -> None:
    store, apk, _ = env
    r = _cli(command, str(apk), "--yes")
    assert r.exit_code == 2 and f"No such command '{command}'" in r.output
    assert store.list_ids() == []


def _saved_budget(store) -> None:
    from droidreaver.config import load_config, save_config

    cfg = load_config()
    cfg["agent"]["default_budget_usd"] = "3"
    save_config(cfg)


@pytest.mark.parametrize("saved, flags, limit", [
    (False, [], None),  # nothing set: no limit
    (True, ["-b", "none"], None),  # the saved default is switched off for this run
])
def test_engage_runs_without_a_budget_when_none_is_set(env, tmp_path, monkeypatch, saved, flags, limit) -> None:
    store, apk, script = env
    monkeypatch.chdir(tmp_path)
    if saved:
        _saved_budget(store)
    _finish_script(script)
    r = _cli("engage", "-t", str(apk), "--authorized-by", "lab", "--yes", "--plain", "-o", "r.md", *flags)
    assert r.exit_code == 0, r.output
    assert "no limit (set one with -b)" in r.output and "as many workers as needed, all at the same time" in r.output
    [session_id] = store.list_ids()
    with store.open(session_id) as st:
        limits = Ledger(st).limits()
        started = st.last_event("agent.started").data["limits"]
        assert limits.max_cost_micros is limit and limits.max_tokens is None
        assert started["max_steps"] is None and started["max_workers"] is None and started["worker_max_steps"] is None


def test_engage_checks_the_provider_before_creating_a_session(env) -> None:
    store, apk, _ = env
    # zai configured, key missing: refused before a session exists.
    assert _cli("agent", "setup", "--provider", "zai", "--model", "glm-4.6", "--no-pricing", "--yes").exit_code == 0
    from droidreaver.providers import factory

    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(factory, "build_provider", _REAL_BUILD_PROVIDER)
        r = _cli("engage", "-t", str(apk), "--authorized-by", "lab", "--max-tokens", "1000", "--yes")
    assert r.exit_code == 2 and "DROIDREAVER_ZAI_API_KEY" in r.output
    assert store.list_ids() == []


def test_engage_money_budget_needs_pricing(env) -> None:
    store, apk, _ = env
    r = _cli("engage", "-t", str(apk), "--authorized-by", "lab", "--budget-usd", "0.5", "--yes")
    assert r.exit_code == 2 and "needs pricing" in r.output
    assert store.list_ids() == []


def test_engage_without_confirmation_creates_nothing(env) -> None:
    store, apk, _ = env
    r = _cli("engage", "-t", str(apk), "--authorized-by", "lab", "--max-tokens", "1000")
    assert r.exit_code == 2 and "must be confirmed" in r.output
    assert store.list_ids() == []


# -- engage: scope and output flags -------------------------------------------------------


def _engage(apk: Path, *extra: str):
    return _cli("engage", "-t", str(apk), "--authorized-by", "lab", "--max-tokens", "500000", "-w", "0",
                "--plain", "-y", *extra)


def test_engage_scope_flags_reach_the_scope_and_the_summary(env, tmp_path: Path) -> None:
    store, apk, script = env
    _finish_script(script)
    r = _engage(apk, "--extended", "--also-package", "com.example.helper", "--lab-host", "*.example.com",
                "--exclude", "prod.example.com", "--note", "ticket 42", "-o", str(tmp_path / "r.md"))
    assert r.exit_code == 0, r.output
    for shown in ("com.example.helper", "*.example.com", "prod.example.com", "ticket 42", "as-is"):
        assert shown in r.output
    [sid] = store.list_ids()
    with store.open(sid) as st:
        scope = st.session().scope
    assert scope.permits_package("com.example.helper") and scope.authorization_note == "ticket 42"
    assert scope.permits_host("api.example.com") and not scope.permits_host("prod.example.com")
    assert scope.permitted_devices == () and scope.lab_auto is False


def test_engage_defaults_to_discretionary_egress(env) -> None:
    from droidreaver.assessment.models import NetworkPolicy
    store, apk, script = env
    _finish_script(script)
    r = _engage(apk, "--extended")
    assert r.exit_code == 0, r.output
    assert "discretionary" in r.output  # the start summary says so
    [sid] = store.list_ids()
    with store.open(sid) as st:
        scope = st.session().scope
    assert scope.network is NetworkPolicy.DISCRETIONARY and scope.lab_hosts == ()


def test_engage_no_network_disables_egress(env) -> None:
    from droidreaver.assessment.agent import default_tools
    from droidreaver.assessment.models import NetworkPolicy
    store, apk, script = env
    _finish_script(script)
    r = _engage(apk, "--extended", "--no-network")
    assert r.exit_code == 0, r.output
    [sid] = store.list_ids()
    with store.open(sid) as st:
        scope = st.session().scope
    assert scope.network is NetworkPolicy.NONE
    assert "net.http" not in default_tools(scope)


def test_engage_no_network_conflicts_with_lab_host(env) -> None:
    store, apk, script = env
    r = _engage(apk, "--no-network", "--lab-host", "api.example.com")
    assert r.exit_code != 0
    assert "cannot be combined" in r.output


def test_engage_package_overrides_the_manifest_and_says_so(env, tmp_path: Path) -> None:
    store, apk, script = env
    _finish_script(script)
    r = _engage(apk, "--package", "com.other.app", "-o", str(tmp_path / "r.md"))
    assert r.exit_code == 0, r.output
    assert "manifest says" in r.output
    [sid] = store.list_ids()
    with store.open(sid) as st:
        assert st.session().scope.package_name == "com.other.app"


def test_engage_package_must_match_a_package_target(env) -> None:
    store, _apk, _ = env
    r = _cli("engage", "-t", "com.dev.ai", "-d", "emulator-5554", "--package", "com.other.app", "-y")
    assert r.exit_code == 2 and "--also-package" in r.output
    assert store.list_ids() == []


def test_engage_devices_repeat_and_auto(monkeypatch) -> None:
    import click

    from droidreaver import device
    from droidreaver.assess_cli import _resolve_devices

    connected = ["emulator-5554"]
    monkeypatch.setattr(device, "list_devices", lambda cfg: connected)
    assert _resolve_devices(()) == ()  # a connected device is never used unless asked for
    assert _resolve_devices(("a", "b", "a")) == ("a", "b")
    assert _resolve_devices(("auto",)) == ("emulator-5554",)
    with pytest.raises(click.UsageError, match="combined"):
        _resolve_devices(("auto", "a"))
    connected.append("emulator-5556")
    with pytest.raises(click.UsageError, match="2 devices"):
        _resolve_devices(("auto",))
    connected.clear()
    with pytest.raises(click.UsageError, match="no device is connected"):
        _resolve_devices(("auto",))


def test_engage_writes_markdown_when_asked_even_with_a_browser(env, tmp_path: Path, monkeypatch) -> None:
    from droidreaver.assessment import pdf

    _store, apk, script = env
    script.extend([Reply("thinking")] * 5)  # no tool calls: the run stops early and still gets a report
    monkeypatch.setattr(pdf, "find_browser", lambda explicit=None: Path("chrome"))
    monkeypatch.chdir(tmp_path)
    out = tmp_path / "r.md"
    r = _engage(apk, "-o", str(out))
    assert r.exit_code == 0, r.output
    assert "no-progress" in r.output and "not complete" in out.read_text(encoding="utf-8")
    assert not list(tmp_path.glob("*.pdf"))


def test_engage_refuses_an_output_type_it_cannot_write(env, tmp_path: Path) -> None:
    store, apk, _ = env
    r = _engage(apk, "-o", str(tmp_path / "r.docx"))
    assert r.exit_code == 2 and ".pdf" in r.output
    assert store.list_ids() == []


@pytest.mark.parametrize("flag, redacted", [("--redact-report", True), ("--no-redact-report", False)])
def test_engage_redact_flag_answers_the_question(env, tmp_path: Path, monkeypatch, flag, redacted) -> None:
    from droidreaver import assess_cli

    store, apk, script = env
    _finish_script(script)

    def asked() -> bool:
        raise AssertionError("the flag already answered this")

    monkeypatch.setattr(assess_cli, "_ask_redact_report", asked)
    r = _engage(apk, flag, "-o", str(tmp_path / "r.md"))
    assert r.exit_code == 0, r.output
    [sid] = store.list_ids()
    with store.open(sid) as st:
        [ev] = st.events(action="report.rendered")
    assert ev.data["redacted"] is redacted


# -- latest-session defaults ---------------------------------------------------------------


def test_session_commands_default_to_the_latest_session(env) -> None:
    store, apk, _ = env
    for _ in range(2):
        assert _cli("session", "init", str(apk), "--package", PKG, "--authorized-by", "lab", "--yes").exit_code == 0
    first, latest = store.list_ids()

    r = _cli("session", "show")
    assert r.exit_code == 0 and f"Using the latest session {latest}" in r.output

    r = _cli("session", "report", "--format", "json")
    assert r.exit_code == 0
    body = r.output[r.output.index("{"):]
    assert json.loads(body)["session"]["id"] == latest

    r = _cli("session", "stop")  # not a terminal: needs --yes when the ID is implied
    assert r.exit_code == 2
    assert _cli("session", "stop", "--yes").exit_code == 0
    with store.open(latest) as st:
        assert st.session().status is SessionStatus.CANCELLED
    with store.open(first) as st:
        assert st.session().status is SessionStatus.INITIALIZING
    assert _cli("session", "stop", first).exit_code == 0  # explicit ID: no prompt


def test_latest_session_when_there_is_none(env) -> None:
    r = _cli("session", "show")
    assert r.exit_code == 1 and "No sessions yet" in r.output


# -- agent setup ---------------------------------------------------------------------------


def test_agent_setup_writes_config_with_pricing(cfg_path) -> None:
    from droidreaver.config import load_config
    from droidreaver.providers.factory import load_agent_settings

    r = _cli("agent", "setup", "--provider", "zai", "--model", "glm-4.6",
             "--input-price", "0.6", "--output-price", "2.2", "--cached-price", "0.11")
    assert r.exit_code == 0, r.output
    assert "DROIDREAVER_ZAI_API_KEY is not set" in r.output and "setx" in r.output
    settings = load_agent_settings(load_config())
    assert settings.provider == "zai" and settings.model == "glm-4.6"
    assert str(settings.pricing.input_per_mtok) == "0.6" and str(settings.pricing.cached_input_per_mtok) == "0.11"
    text = cfg_path.read_text(encoding="utf-8")
    assert "api_key" not in text.lower()

    # An existing section is not replaced without --yes.
    r = _cli("agent", "setup", "--provider", "mock", "--model", "m")
    assert r.exit_code == 1 and "Unchanged" in r.output
    assert load_agent_settings(load_config()).provider == "zai"
    assert _cli("agent", "setup", "--provider", "mock", "--model", "m", "--yes").exit_code == 0
    assert load_agent_settings(load_config()).provider == "mock"


def test_agent_setup_keeps_other_config(cfg_path) -> None:
    from droidreaver.config import load_config, save_config

    cfg = load_config()
    cfg.setdefault("settings", {})["install_dir"] = "custom-dir"
    save_config(cfg)
    assert _cli("agent", "setup", "--provider", "zai", "--model", "glm-4.6", "--no-pricing").exit_code == 0
    cfg = load_config()
    assert cfg["settings"]["install_dir"] == "custom-dir" and "pricing" not in cfg["agent"]


@pytest.mark.parametrize("args, hint", [
    (["--provider", "zai", "--model", "x", "--input-price", "abc", "--output-price", "1"], "not a number"),
    (["--provider", "zai", "--model", "x", "--input-price", "-1", "--output-price", "1"], "negative"),
    (["--provider", "openai-compatible", "--model", "x", "--base-url", "http://insecure", "--no-pricing"], "https"),
    (["--provider", "openai-compatible", "--model", "x", "--no-pricing"], "required"),
])
def test_agent_setup_rejects_bad_input(cfg_path, args, hint) -> None:
    r = _cli("agent", "setup", *args)
    assert r.exit_code != 0 and hint in r.output


def test_agent_setup_reports_a_key_that_is_set(cfg_path, monkeypatch) -> None:
    monkeypatch.setenv("DROIDREAVER_ZAI_API_KEY", "x" * 8)
    r = _cli("agent", "setup", "--provider", "zai", "--model", "glm-4.6", "--no-pricing")
    assert r.exit_code == 0 and "is set" in r.output and "x" * 8 not in r.output


def test_agent_setup_fills_in_known_prices(cfg_path) -> None:
    from droidreaver.config import load_config
    from droidreaver.providers.factory import load_agent_settings

    r = _cli("agent", "setup", "--provider", "zai", "--model", "glm-4.6")
    assert r.exit_code == 0, r.output
    assert "Known prices" in r.output and "docs.z.ai" in r.output
    p = load_agent_settings(load_config()).pricing
    assert (str(p.input_per_mtok), str(p.cached_input_per_mtok), str(p.output_per_mtok)) == ("0.6", "0.11", "2.2")

    # Explicit prices win; unknown models get none.
    _cli("agent", "setup", "--provider", "zai", "--model", "glm-4.6", "--input-price", "1", "--output-price", "3",
         "--yes")
    p = load_agent_settings(load_config()).pricing
    assert p.input_per_mtok == 1 and p.cached_input_per_mtok is None
    r = _cli("agent", "setup", "--provider", "zai", "--model", "glm-unknown", "--yes")
    assert r.exit_code == 0 and load_agent_settings(load_config()).pricing is None


# -- engage ---------------------------------------------------------------------------


def test_engage_with_an_apk_path_runs_and_reports(env, tmp_path: Path, monkeypatch) -> None:
    from droidreaver.assessment import pdf

    store, apk, script = env
    _finish_script(script)
    monkeypatch.setattr(pdf, "find_browser", lambda explicit=None: None)  # force the Markdown fallback
    monkeypatch.chdir(tmp_path)
    r = _cli("engage", "-target", str(apk), "-basic", "-max-tokens", "500000",
             "-authorized-by", "lab", "-workers", "0", "-y")
    assert r.exit_code == 0, r.output
    [sid] = store.list_ids()
    assert "Results" in r.output  # ROOT's end summary
    report = tmp_path / f"{PKG}-{sid}-report.md"
    assert report.is_file()
    with store.open(sid) as st:
        assert st.session().scope.package_name == PKG
        assert st.session().depth.value == "basic"


def test_engage_accepts_gnu_style_and_short_flags(env, tmp_path: Path, monkeypatch) -> None:
    from droidreaver.assessment import pdf

    store, apk, script = env
    _finish_script(script)
    monkeypatch.setattr(pdf, "find_browser", lambda explicit=None: None)
    monkeypatch.chdir(tmp_path)
    # Long GNU flags and short aliases: -t target, --basic depth, -w workers, -y yes.
    r = _cli("engage", "-t", str(apk), "--basic", "--max-tokens", "500000",
             "--authorized-by", "lab", "-w", "0", "-y")
    assert r.exit_code == 0, r.output
    [sid] = store.list_ids()
    with store.open(sid) as st:
        assert st.session().scope.package_name == PKG and st.session().depth.value == "basic"


def test_engage_allow_tool_install_reaches_scope(env, tmp_path: Path, monkeypatch) -> None:
    from droidreaver.assessment import pdf

    store, apk, script = env
    _finish_script(script)
    monkeypatch.setattr(pdf, "find_browser", lambda explicit=None: None)
    monkeypatch.chdir(tmp_path)
    r = _cli("engage", "-t", str(apk), "--basic", "--max-tokens", "500000",
             "--authorized-by", "lab", "-w", "0", "--allow-tool-install", "-y")
    assert r.exit_code == 0, r.output
    [sid] = store.list_ids()
    with store.open(sid) as st:
        assert st.session().scope.allow_tool_install is True


def test_engage_without_the_flag_keeps_install_off(env, tmp_path: Path, monkeypatch) -> None:
    from droidreaver.assessment import pdf

    store, apk, script = env
    _finish_script(script)
    monkeypatch.setattr(pdf, "find_browser", lambda explicit=None: None)
    monkeypatch.chdir(tmp_path)
    r = _cli("engage", "-t", str(apk), "--basic", "--max-tokens", "500000",
             "--authorized-by", "lab", "-w", "0", "-y")
    assert r.exit_code == 0, r.output
    [sid] = store.list_ids()
    with store.open(sid) as st:
        assert st.session().scope.allow_tool_install is False


def test_engage_demo_needs_no_model_or_device(cfg_path, monkeypatch) -> None:
    # --demo runs the scripted dashboard without a configured model; --plain just advances it.
    from droidreaver.assessment import demo as demo_mod

    ran = {"plain": None}

    def fake_run_demo(console, *, plain=False):
        ran["plain"] = plain

    monkeypatch.setattr(demo_mod, "run_demo", fake_run_demo)
    r = _cli("engage", "--demo", "--plain")
    assert r.exit_code == 0, r.output
    assert ran["plain"] is True


def test_engage_demo_falls_back_to_basic_view_without_textual(cfg_path, monkeypatch) -> None:
    # If the ui extra is missing, --demo still runs (the basic rich view) and says so.
    from droidreaver.assessment import demo as demo_mod
    from droidreaver.assessment import tui

    monkeypatch.setattr(tui, "available", lambda: False)
    calls = {"n": 0}
    monkeypatch.setattr(demo_mod, "run_demo", lambda console, *, plain=False: calls.__setitem__("n", calls["n"] + 1))
    r = _cli("engage", "--demo")
    assert r.exit_code == 0, r.output
    assert calls["n"] == 1 and "pip install droidreaver[ui]" in r.output


def test_engage_requires_the_ui_extra_for_the_live_view(env, monkeypatch) -> None:
    # A real engagement without --plain needs Textual; error clearly if it is missing.
    from droidreaver.assessment import tui

    store, apk, script = env
    monkeypatch.setattr(tui, "available", lambda: False)
    r = _cli("engage", "-t", str(apk), "--basic", "--max-tokens", "500000", "--authorized-by", "lab", "-y")
    assert r.exit_code != 0
    assert "pip install droidreaver[ui]" in r.output


def test_engage_writes_a_password_locked_pdf_when_a_browser_is_present(env, tmp_path: Path, monkeypatch) -> None:
    import io

    from droidreaver.assessment import pdf

    store, apk, script = env
    _finish_script(script)

    # A fake browser + printer so the test never needs a real Chrome.
    def fake_print(html, browser, timeout_s=0):
        from pypdf import PdfWriter
        w = PdfWriter(); w.add_blank_page(width=200, height=200)
        buf = io.BytesIO(); w.write(buf)
        return pdf.PdfResult(buf.getvalue(), sandboxed=True)

    monkeypatch.setattr(pdf, "find_browser", lambda explicit=None: Path("chrome"))
    monkeypatch.setattr(pdf, "html_to_pdf", fake_print)
    monkeypatch.chdir(tmp_path)
    r = _cli("engage", "-target", str(apk), "-basic", "-max-tokens", "500000",
             "-authorized-by", "lab", "-workers", "0", "-y")
    assert r.exit_code == 0, r.output
    [sid] = store.list_ids()
    out = tmp_path / f"{PKG}-{sid}-report.pdf"
    assert out.is_file() and "Password" in r.output
    from pypdf import PdfReader
    assert PdfReader(str(out)).is_encrypted
    # The key is persisted so a frozen/closed window can never trap it: a sidecar key file
    # next to the PDF, and the session store itself.
    key_file = tmp_path / f"{PKG}-{sid}-report.pdf.key.txt"
    assert key_file.is_file()
    with store.open(sid) as st:
        [ev] = [e for e in st.events(action="report.locked")]
    password = ev.data["password"]
    assert password and password in key_file.read_text()
    assert len(PdfReader(str(out), password=password).pages) == 1  # the stored password opens it

    # `session report-key` recovers the password from the store (no window needed).
    rk = _cli("session", "report-key", sid)
    assert rk.exit_code == 0, rk.output
    assert password in rk.output


def test_engage_stores_an_operator_instruction_for_every_agent(env, tmp_path: Path, monkeypatch) -> None:
    from droidreaver.assessment.agent import _operator_instructions

    store, apk, script = env
    _finish_script(script)
    monkeypatch.chdir(tmp_path)
    r = _cli("engage", "-target", str(apk), "-extended", "-max-tokens", "500000",
             "-authorized-by", "lab", "-workers", "0", "-instruction", "ignore intents", "-y")
    assert r.exit_code == 0, r.output
    [sid] = store.list_ids()
    with store.open(sid) as st:
        assert _operator_instructions(st, "root") == ["ignore intents"]


@pytest.mark.parametrize("flag, expected", [([], False), (["-mask-provider"], True)])
def test_engage_mask_provider_flag_threads_to_the_model(env, tmp_path: Path, monkeypatch, flag, expected) -> None:
    # Provider-egress masking is off by default (agent sees raw); --mask-provider turns it on.
    from droidreaver.assessment import llm

    store, apk, script = env
    _finish_script(script)
    monkeypatch.chdir(tmp_path)
    seen: list[bool] = []
    real = llm.AccountedModel

    def spy(*a, **k):
        seen.append(bool(k.get("mask_provider")))
        return real(*a, **k)

    monkeypatch.setattr(llm, "AccountedModel", spy)
    r = _cli("engage", "-target", str(apk), "-basic", "-max-tokens", "500000",
             "-authorized-by", "lab", "-workers", "0", "-y", *flag)
    assert r.exit_code == 0, r.output
    assert seen and all(m is expected for m in seen)


def test_engage_report_is_unredacted_by_default(env, tmp_path: Path, monkeypatch) -> None:
    # Non-interactive (and the default answer) means the report is the full findings.
    store, apk, script = env
    _finish_script(script)
    monkeypatch.chdir(tmp_path)
    r = _cli("engage", "-target", str(apk), "-basic", "-max-tokens", "500000",
             "-authorized-by", "lab", "-workers", "0", "-y")
    assert r.exit_code == 0, r.output
    assert "unredacted" in r.output.lower()
    [sid] = store.list_ids()
    with store.open(sid) as st:
        [ev] = [e for e in st.events(action="report.rendered")] or st.events(action="report.locked")
    assert ev.data.get("redacted") is False


def test_engage_errors_clearly_when_no_model_is_configured(cfg_path, tmp_path: Path, monkeypatch) -> None:
    apk = tmp_path / "app.apk"
    apk.write_bytes(fixture_apk())
    r = _cli("engage", "-target", str(apk), "-basic", "-y")
    assert r.exit_code != 0
    assert "agent setup" in r.output


def test_engage_needs_a_device_for_a_package_target(env, tmp_path: Path, monkeypatch) -> None:
    store, apk, script = env
    r = _cli("engage", "-target", "com.dev.ai", "-basic", "-max-tokens", "500000", "-authorized-by", "lab", "-y")
    assert r.exit_code != 0
    assert "device" in r.output.lower()
