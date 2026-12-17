"""M8 slice 4: provider presets (OpenRouter, OpenAI, local) and the native Anthropic client."""

from __future__ import annotations

import json
from decimal import Decimal
from pathlib import Path

import pytest
import requests
from click.testing import CliRunner

from droidreaver.providers import (
    Capabilities,
    ErrorKind,
    Message,
    ModelRequest,
    ProviderError,
    Role,
    ToolCall,
    ToolDef,
    Usage,
    UsageSource,
)
from droidreaver.providers.anthropic import ANTHROPIC_VERSION, AnthropicProvider, to_messages
from droidreaver.providers.factory import (
    OLLAMA_BASE_URL,
    PRESETS,
    build_provider,
    capability_issues,
    load_agent_settings,
)
from droidreaver.providers.openai_compat import OpenAICompatProvider, check_base_url, is_loopback_url

# Built at runtime so secret scanners never see a key-shaped literal.
KEY = "-".join(["sk", "ant", "test", "0123456789" * 2])
CAPS = Capabilities(tool_calls=True, max_output_tokens=1000)


class FakeResponse:
    def __init__(self, status: int, body) -> None:
        self.status_code = status
        self._body = body
        self.text = body if isinstance(body, str) else json.dumps(body)

    def json(self):
        if isinstance(self._body, str):
            raise ValueError("not json")
        return self._body


class FakeHTTP:
    def __init__(self, result) -> None:
        self.result = result
        self.calls: list[dict] = []

    def post(self, url, json=None, headers=None, timeout=None):  # noqa: A002 - mirror requests
        self.calls.append({"url": url, "json": json, "headers": headers, "timeout": timeout})
        if isinstance(self.result, Exception):
            raise self.result
        return self.result


def _anthropic(result) -> tuple[AnthropicProvider, FakeHTTP]:
    http = FakeHTTP(result)
    p = AnthropicProvider(name="anthropic", base_url="https://api.anthropic.com/v1", api_key=KEY,
                          model="claude-opus-5-5", capabilities=CAPS, session=http)
    return p, http


def _ok(content, stop="end_turn", **usage) -> dict:
    return {
        "id": "msg_1", "type": "message", "role": "assistant", "model": "claude-opus-5-5",
        "content": content, "stop_reason": stop,
        "usage": {"input_tokens": 50, "output_tokens": 20, **usage},
    }


# -- Anthropic: request ---------------------------------------------------------


def test_anthropic_request_wire_format() -> None:
    p, http = _anthropic(FakeResponse(200, _ok([{"type": "text", "text": "hi"}])))
    req = ModelRequest(
        messages=(
            Message(Role.SYSTEM, "sys"),
            Message(Role.USER, "brief"),
            Message(Role.ASSISTANT, "looking", tool_calls=(
                ToolCall("t1", "apk_inventory", {"apk": "a-1"}),
                ToolCall("t2", "apk_manifest", {}),
            )),
            Message(Role.TOOL, "r1", tool_call_id="t1"),
            Message(Role.TOOL, "r2", tool_call_id="t2"),
            Message(Role.USER, "Continue."),
        ),
        max_output_tokens=500,
        tools=(ToolDef("apk_inventory", "inventory", {"type": "object", "properties": {}}),),
        temperature=0.2,
    )
    p.complete(req)
    call = http.calls[0]
    assert call["url"] == "https://api.anthropic.com/v1/messages"
    assert call["headers"]["x-api-key"] == KEY and "Authorization" not in call["headers"]
    assert call["headers"]["anthropic-version"] == ANTHROPIC_VERSION
    body = call["json"]
    assert body["model"] == "claude-opus-5-5" and body["max_tokens"] == 500
    assert body["system"] == "sys"
    assert "temperature" not in body and "thinking" not in body and "stream" not in body
    assert body["tools"] == [{"name": "apk_inventory", "description": "inventory",
                              "input_schema": {"type": "object", "properties": {}}}]
    assert body["tool_choice"] == {"type": "auto"}
    msgs = body["messages"]
    assert [m["role"] for m in msgs] == ["user", "assistant", "user"]
    assert msgs[1]["content"] == [
        {"type": "text", "text": "looking"},
        {"type": "tool_use", "id": "t1", "name": "apk_inventory", "input": {"apk": "a-1"}},
        {"type": "tool_use", "id": "t2", "name": "apk_manifest", "input": {}},
    ]
    # Both results of the turn share one user message, before the nudge text.
    assert msgs[2]["content"] == [
        {"type": "tool_result", "tool_use_id": "t1", "content": "r1"},
        {"type": "tool_result", "tool_use_id": "t2", "content": "r2"},
        {"type": "text", "text": "Continue."},
    ]
    assert KEY not in json.dumps(body)


def test_anthropic_message_mapping_edge_cases() -> None:
    system, msgs = to_messages((
        Message(Role.SYSTEM, "a"),
        Message(Role.SYSTEM, "b"),
        Message(Role.USER, "q"),
        Message(Role.ASSISTANT, "   "),  # empty turn: dropped, the user turns merge
        Message(Role.USER, "again"),
    ))
    assert system == "a\n\nb"
    assert msgs == [{"role": "user", "content": [{"type": "text", "text": "q"}, {"type": "text", "text": "again"}]}]


def test_anthropic_refuses_locally_without_sending() -> None:
    p, http = _anthropic(None)
    with pytest.raises(ProviderError) as e:
        p.complete(ModelRequest((Message(Role.USER, "q"),), 5000))
    assert e.value.kind is ErrorKind.UNSUPPORTED and e.value.sent is False
    with pytest.raises(ProviderError, match="no user or assistant"):
        p.complete(ModelRequest((Message(Role.SYSTEM, "only"),), 10))
    assert http.calls == []


# -- Anthropic: response --------------------------------------------------------


def test_anthropic_response_parsing() -> None:
    content = [
        {"type": "thinking", "thinking": "", "signature": "sig"},
        {"type": "text", "text": "Checking "},
        {"type": "text", "text": "the manifest."},
        {"type": "tool_use", "id": "toolu_1", "name": "apk_manifest", "input": {"apk": "a-1"}},
        {"type": "tool_use", "id": "toolu_2", "name": "x", "input": "not-an-object"},
        {"type": "some_future_block"},
    ]
    p, _ = _anthropic(FakeResponse(200, _ok(content, stop="tool_use",
                                            cache_read_input_tokens=400, cache_creation_input_tokens=10)))
    r = p.complete(ModelRequest((Message(Role.USER, "q"),), 10))
    assert r.content == "Checking the manifest."
    assert r.tool_calls[0] == ToolCall("toolu_1", "apk_manifest", {"apk": "a-1"})
    assert r.tool_calls[1].arguments == {"_unparsed": "not-an-object"}
    assert r.finish_reason == "tool_use" and r.response_id == "msg_1" and r.provider == "anthropic"
    # Contract: input_tokens includes cache reads and writes; reads are the cached subset.
    assert r.usage == Usage(input_tokens=460, output_tokens=20, cached_input_tokens=400)


def test_anthropic_refusal_and_context_window() -> None:
    p, _ = _anthropic(FakeResponse(200, _ok([], stop="refusal")))
    r = p.complete(ModelRequest((Message(Role.USER, "q"),), 10))
    assert r.finish_reason == "refusal" and r.content == "" and r.tool_calls == ()
    p, _ = _anthropic(FakeResponse(200, _ok([], stop="model_context_window_exceeded")))
    with pytest.raises(ProviderError) as e:
        p.complete(ModelRequest((Message(Role.USER, "q"),), 10))
    assert e.value.kind is ErrorKind.CONTEXT_LENGTH and e.value.usage.input_tokens == 50


def test_anthropic_protocol_errors() -> None:
    for body in ("<html>", {"type": "message"}, ["list"]):
        p, _ = _anthropic(FakeResponse(200, body))
        with pytest.raises(ProviderError) as e:
            p.complete(ModelRequest((Message(Role.USER, "q"),), 10))
        assert e.value.kind is ErrorKind.PROTOCOL
    body = _ok([{"type": "text", "text": "x"}])
    del body["usage"]
    p, _ = _anthropic(FakeResponse(200, body))
    assert p.complete(ModelRequest((Message(Role.USER, "q"),), 10)).usage.source is UsageSource.UNKNOWN


def _err(kind: str, message: str) -> dict:
    return {"type": "error", "error": {"type": kind, "message": message}}


@pytest.mark.parametrize("status, body, kind, sent", [
    (401, _err("authentication_error", "invalid x-api-key"), ErrorKind.AUTH, False),
    (403, _err("permission_error", "no access"), ErrorKind.AUTH, False),
    (400, _err("invalid_request_error", "Your credit balance is too low"), ErrorKind.QUOTA, False),
    (429, _err("rate_limit_error", "slow down"), ErrorKind.RATE_LIMIT, False),
    (400, _err("invalid_request_error", "prompt is too long: 1200000 tokens > 1000000"), ErrorKind.CONTEXT_LENGTH,
     False),
    (400, _err("invalid_request_error", "tools.0.name: bad"), ErrorKind.BAD_REQUEST, False),
    (500, _err("api_error", "internal"), ErrorKind.SERVER, True),
    (529, _err("overloaded_error", "Overloaded"), ErrorKind.SERVER, True),
])
def test_anthropic_http_errors_are_classified(status, body, kind, sent) -> None:
    p, _ = _anthropic(FakeResponse(status, body))
    with pytest.raises(ProviderError) as e:
        p.complete(ModelRequest((Message(Role.USER, "q"),), 10))
    assert (e.value.kind, e.value.status, e.value.sent) == (kind, status, sent)


def test_anthropic_key_never_leaks() -> None:
    p, _ = _anthropic(requests.ConnectionError(f"proxy said {KEY}"))
    with pytest.raises(ProviderError) as e:
        p.complete(ModelRequest((Message(Role.USER, "q"),), 10))
    assert e.value.kind is ErrorKind.NETWORK and e.value.sent is False
    assert KEY not in str(e.value) and "[REDACTED]" in str(e.value)
    p, _ = _anthropic(FakeResponse(401, _err("authentication_error", f"bad key {KEY}")))
    with pytest.raises(ProviderError) as e:
        p.complete(ModelRequest((Message(Role.USER, "q"),), 10))
    assert KEY not in str(e.value)
    assert KEY not in repr(p)
    with pytest.raises(ProviderError, match="API key"):
        AnthropicProvider(name="anthropic", base_url="https://x", api_key="", model="m", capabilities=CAPS)
    with pytest.raises(ProviderError, match="https"):
        AnthropicProvider(name="anthropic", base_url="http://localhost:8080", api_key=KEY, model="m",
                          capabilities=CAPS)


# -- presets ----------------------------------------------------------------------


def _settings(provider: str, **agent):
    return load_agent_settings({"agent": {"provider": provider, "model": "m", **agent}})


@pytest.mark.parametrize("provider, url, env", [
    ("openrouter", "https://openrouter.ai/api/v1/chat/completions", "DROIDREAVER_OPENROUTER_API_KEY"),
    ("openai", "https://api.openai.com/v1/chat/completions", "DROIDREAVER_OPENAI_API_KEY"),
    ("anthropic", "https://api.anthropic.com/v1/messages", "DROIDREAVER_ANTHROPIC_API_KEY"),
])
def test_keyed_presets_build_and_need_their_env_key(provider, url, env) -> None:
    assert PRESETS[provider].key_env == env
    with pytest.raises(ProviderError, match=env):
        build_provider(_settings(provider), env={})
    p = build_provider(_settings(provider), env={env: KEY})
    assert p._url == url and KEY not in repr(p)
    assert isinstance(p, AnthropicProvider if provider == "anthropic" else OpenAICompatProvider)


def test_openai_preset_sends_max_completion_tokens() -> None:
    p = build_provider(_settings("openai"), env={"DROIDREAVER_OPENAI_API_KEY": KEY})
    http = FakeHTTP(FakeResponse(200, {"choices": [{"message": {"content": "OK"}, "finish_reason": "stop"}]}))
    p._http = http
    p.complete(ModelRequest((Message(Role.USER, "q"),), 64))
    body = http.calls[0]["json"]
    assert body["max_completion_tokens"] == 64 and "max_tokens" not in body
    q = build_provider(_settings("openrouter"), env={"DROIDREAVER_OPENROUTER_API_KEY": KEY})
    q._http = http
    q.complete(ModelRequest((Message(Role.USER, "q"),), 64))
    assert http.calls[1]["json"]["max_tokens"] == 64


def test_local_preset_needs_no_key_and_sends_none() -> None:
    s = _settings("local")
    assert s.base_url == OLLAMA_BASE_URL
    p = build_provider(s, env={})
    http = FakeHTTP(FakeResponse(200, {"choices": [{"message": {"content": "OK"}, "finish_reason": "stop"}]}))
    p._http = http
    p.complete(ModelRequest((Message(Role.USER, "q"),), 64))
    assert http.calls[0]["url"] == "http://localhost:11434/v1/chat/completions"
    assert "Authorization" not in http.calls[0]["headers"]
    # An optional key (some local gateways want one) is still sent only as a header.
    p = build_provider(s, env={"DROIDREAVER_LOCAL_API_KEY": KEY})
    p._http = http
    p.complete(ModelRequest((Message(Role.USER, "q"),), 64))
    assert http.calls[1]["headers"]["Authorization"] == f"Bearer {KEY}"


@pytest.mark.parametrize("url, ok", [
    ("http://localhost:1234/v1", True),
    ("http://127.0.0.1:11434/v1", True),
    ("http://[::1]:11434/v1", True),
    ("https://gpu-box.lan/v1", True),
    ("http://192.168.1.20:11434/v1", False),
    ("http://localhost.evil.example/v1", False),
    ("http://user@evil.example/v1?localhost", False),
])
def test_plain_http_only_on_loopback_for_local(url, ok) -> None:
    s = _settings("local", base_url=url)
    if ok:
        build_provider(s, env={})
    else:
        with pytest.raises(ProviderError, match="localhost"):
            build_provider(s, env={})


def test_plain_http_refused_for_remote_presets() -> None:
    for provider in ("openrouter", "openai", "openai-compatible", "zai"):
        with pytest.raises(ProviderError, match="https"):
            build_provider(_settings(provider, base_url="http://localhost:8080/v1"), env={PRESETS[provider].key_env: KEY})
    assert is_loopback_url("http://LOCALHOST:1/x") and not is_loopback_url("http://[bad")
    with pytest.raises(ProviderError):
        check_base_url("x", "ftp://localhost/")


# -- capability mismatches ------------------------------------------------------


def test_capability_issues() -> None:
    priced = {"m": {"input_per_mtok": 1, "output_per_mtok": 1}}
    s = _settings("zai", pricing=priced, max_output_tokens=1024)
    p = build_provider(s, env={"DROIDREAVER_ZAI_API_KEY": KEY})
    issues = capability_issues(s, p.capabilities(), max_output_tokens=4096)
    assert [lvl for lvl, _ in issues] == ["error"] and "4096" in issues[0][1]

    s = _settings("anthropic")
    issues = capability_issues(s, PRESETS["anthropic"].capabilities, max_output_tokens=4096)
    assert issues == [("warning", "no pricing for m: USD budgets cannot be enforced")]

    no_tools = Capabilities(tool_calls=False, max_output_tokens=8192, context_window=8192)
    levels = [lvl for lvl, _ in capability_issues(_settings("local"), no_tools, max_output_tokens=4096)]
    assert levels == ["error", "warning", "info"]
    s = _settings("local", pricing={"m": {"input_per_mtok": 0, "output_per_mtok": 0}})
    assert [lvl for lvl, _ in capability_issues(s, PRESETS["local"].capabilities, max_output_tokens=4096)] == ["info"]
    s = _settings("local", pricing=priced)
    assert "imaginary" in capability_issues(s, PRESETS["local"].capabilities, max_output_tokens=4096)[-1][1]
    assert capability_issues(_settings("mock"), no_tools, max_output_tokens=4096) == []


# -- CLI ---------------------------------------------------------------------------


def test_model_check_reports_mismatch_and_sends_nothing(monkeypatch, tmp_path: Path) -> None:
    from droidreaver import session_cli
    from droidreaver.assessment.models import Depth, Scope
    from droidreaver.assessment.store import SessionStore, sha256_file
    from droidreaver.cli import main
    from droidreaver.providers import openai_compat

    store = SessionStore(tmp_path / "sessions")
    apk = tmp_path / "a.apk"
    apk.write_bytes(b"PK\x05\x06" + b"\x00" * 18)
    sid = store.create(apk, Scope(sha256_file(apk), "com.example.app", "lab", confirmed_at="t"),
                       depth=Depth.BASIC, droidreaver_version="t").id
    cfg = {"settings": {}, "agent": {"provider": "openrouter", "model": "m", "max_output_tokens": 1024}}
    monkeypatch.setattr(session_cli, "_store", lambda: (store, cfg))
    monkeypatch.setenv("DROIDREAVER_OPENROUTER_API_KEY", KEY)
    sent: list = []
    monkeypatch.setattr(openai_compat.requests.Session, "post", lambda *a, **k: sent.append(a) or None)
    r = CliRunner().invoke(main, ["--no-banner", "session", "model-check", sid])
    assert r.exit_code == 2, r.output
    assert "error:" in r.output and "Not sent" in r.output and "no pricing" in r.output
    assert sent == [] and KEY not in r.output


@pytest.fixture
def cfg_path(monkeypatch, tmp_path: Path) -> Path:
    from droidreaver import config

    path = tmp_path / "cfg" / "droidreaver.toml"
    monkeypatch.setattr(config, "default_config_path", lambda: path)
    for p in PRESETS.values():
        monkeypatch.delenv(p.key_env, raising=False)
    return path


def _setup(*args: str):
    from droidreaver.cli import main

    return CliRunner().invoke(main, ["--no-banner", "agent", "setup", *args])


def test_agent_setup_local_is_free_and_keyless(cfg_path) -> None:
    from droidreaver.config import load_config

    r = _setup("--provider", "local", "--model", "qwen3:8b", "--base-url", "http://localhost:1234/v1")
    assert r.exit_code == 0, r.output
    assert "No API key needed" in r.output and "not set" not in r.output
    s = load_agent_settings(load_config())
    assert s.base_url == "http://localhost:1234/v1"
    assert (s.pricing.input_per_mtok, s.pricing.output_per_mtok) == (0, 0)


def test_agent_setup_anthropic_known_prices_and_cmd_hint(cfg_path) -> None:
    from droidreaver.config import load_config

    r = _setup("--provider", "anthropic", "--model", "claude-opus-5-5")
    assert r.exit_code == 0, r.output
    assert "Known prices" in r.output and "platform.claude.com" in r.output
    assert "set DROIDREAVER_ANTHROPIC_API_KEY=" in r.output  # cmd form
    p = load_agent_settings(load_config()).pricing
    assert (p.input_per_mtok, p.cached_input_per_mtok, p.output_per_mtok) == (4, Decimal("0.2"), 20)


@pytest.mark.parametrize("args, hint", [
    (["--provider", "local", "--model", "m", "--base-url", "http://192.168.1.5:11434/v1"], "localhost"),
    (["--provider", "openrouter", "--model", "m", "--base-url", "http://localhost/v1", "--no-pricing"], "https"),
])
def test_agent_setup_base_url_rules(cfg_path, args, hint) -> None:
    r = _setup(*args)
    assert r.exit_code != 0 and hint in r.output
