"""M2: provider contracts, OpenAI-compatible wire format, config and credentials."""

from __future__ import annotations

import json
import os
from decimal import Decimal

import pytest
import requests

from droidreaver.config import load_config, save_config
from droidreaver.providers import (
    Capabilities,
    CancelToken,
    ErrorKind,
    Message,
    ModelRequest,
    Pricing,
    ProviderError,
    Role,
    ToolCall,
    ToolDef,
    Usage,
    UsageSource,
)
from droidreaver.providers.base import estimate_input_tokens
from droidreaver.providers.factory import build_provider, load_agent_settings
from droidreaver.providers.mock import MockProvider, Reply
from droidreaver.providers.openai_compat import ZAI_BASE_URL, OpenAICompatProvider

KEY = "sk-test-0123456789abcdef"
CAPS = Capabilities(tool_calls=True, max_output_tokens=1000)


# -- pricing -----------------------------------------------------------------


def test_pricing_costs_are_exact_and_bounded() -> None:
    p = Pricing.from_mapping({"input_per_mtok": 0.6, "cached_input_per_mtok": "0.11", "output_per_mtok": 2.2})
    assert p.input_per_mtok == Decimal("0.6")
    # 1M input + 1M output at list price = $2.80
    assert p.max_cost_micros(1_000_000, 1_000_000) == 2_800_000
    # 1 token rounds *up* for reservations
    assert p.max_cost_micros(1, 0) == 1
    usage = Usage(input_tokens=1_000_000, output_tokens=0, cached_input_tokens=500_000)
    assert p.cost_micros(usage) == 300_000 + 55_000
    # cached can never exceed input
    assert p.cost_micros(Usage(10, 0, cached_input_tokens=99)) == p.cost_micros(Usage(10, 0, 10))


def test_pricing_without_cached_rate_uses_input_rate() -> None:
    p = Pricing.from_mapping({"input_per_mtok": 1, "output_per_mtok": 1})
    assert p.cost_micros(Usage(1_000_000, 0, cached_input_tokens=1_000_000)) == 1_000_000


@pytest.mark.parametrize("bad", [{}, {"input_per_mtok": 1}, {"input_per_mtok": -1, "output_per_mtok": 1}])
def test_pricing_validation(bad) -> None:
    with pytest.raises(ValueError):
        Pricing.from_mapping(bad)


def test_estimate_input_tokens_grows_with_content() -> None:
    small = ModelRequest((Message(Role.USER, "hi"),), 10)
    big = ModelRequest((Message(Role.USER, "x" * 3000),), 10)
    assert 0 < estimate_input_tokens(small) < estimate_input_tokens(big)


# -- mock --------------------------------------------------------------------


def test_mock_provider_scripts_replies_and_errors() -> None:
    err = ProviderError(ErrorKind.RATE_LIMIT, "slow down", sent=False)
    m = MockProvider([Reply("a", output_tokens=50), err, lambda req: Reply(f"saw {len(req.messages)}")])
    req = ModelRequest((Message(Role.USER, "q"),), max_output_tokens=20)
    r = m.complete(req)
    assert r.content == "a" and r.usage.output_tokens == 20  # capped at max_output_tokens
    with pytest.raises(ProviderError):
        m.complete(req)
    assert m.complete(req).content == "saw 1"
    with pytest.raises(ProviderError, match="exhausted"):
        m.complete(req)
    tok = CancelToken()
    tok.cancel("stop")
    with pytest.raises(ProviderError) as e:
        MockProvider([Reply()]).complete(req, tok)
    assert e.value.kind is ErrorKind.CANCELLED and e.value.sent is False


# -- OpenAI-compatible -------------------------------------------------------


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


def _provider(result, **kw) -> tuple[OpenAICompatProvider, FakeHTTP]:
    http = FakeHTTP(result)
    p = OpenAICompatProvider(
        name="zai", base_url=ZAI_BASE_URL, api_key=KEY, model="glm-4.6",
        capabilities=kw.pop("caps", CAPS), session=http, **kw,
    )
    return p, http


def _ok_body(**msg) -> dict:
    return {
        "id": "resp-1",
        "model": "glm-4.6",
        "choices": [{"message": {"role": "assistant", **msg}, "finish_reason": msg.pop("_finish", "stop")}],
        "usage": {"prompt_tokens": 120, "completion_tokens": 30, "prompt_tokens_details": {"cached_tokens": 100}},
    }


def test_request_wire_format() -> None:
    p, http = _provider(FakeResponse(200, _ok_body(content="hi")))
    req = ModelRequest(
        messages=(
            Message(Role.SYSTEM, "sys"),
            Message(Role.ASSISTANT, "", tool_calls=(ToolCall("c1", "apk_inventory", {"apk": "a-1"}),)),
            Message(Role.TOOL, "result", tool_call_id="c1"),
        ),
        max_output_tokens=500,
        tools=(ToolDef("apk_inventory", "inventory", {"type": "object", "properties": {}}),),
        temperature=0.2,
    )
    p.complete(req)
    call = http.calls[0]
    assert call["url"] == "https://api.z.ai/api/paas/v4/chat/completions"
    assert call["headers"]["Authorization"] == f"Bearer {KEY}"
    body = call["json"]
    assert body["model"] == "glm-4.6" and body["max_tokens"] == 500 and body["stream"] is False
    assert body["tool_choice"] == "auto"
    assert body["tools"][0]["function"]["name"] == "apk_inventory"
    assert body["messages"][1]["tool_calls"][0]["function"]["arguments"] == '{"apk": "a-1"}'
    assert body["messages"][2] == {"role": "tool", "content": "result", "tool_call_id": "c1"}
    assert body["temperature"] == 0.2
    assert KEY not in json.dumps(body)


@pytest.mark.parametrize("args", ['{"apk": "a-1"}', {"apk": "a-1"}])
def test_response_parsing_with_tool_calls(args) -> None:
    body = _ok_body(content=None, tool_calls=[{"id": "c9", "type": "function",
                                               "function": {"name": "apk_inventory", "arguments": args}}])
    body["choices"][0]["finish_reason"] = "tool_calls"
    p, _ = _provider(FakeResponse(200, body))
    r = p.complete(ModelRequest((Message(Role.USER, "q"),), 10))
    assert r.tool_calls == (ToolCall("c9", "apk_inventory", {"apk": "a-1"}),)
    assert r.content == "" and r.finish_reason == "tool_calls"
    assert r.usage == Usage(120, 30, 100)
    assert r.response_id == "resp-1"


def test_malformed_tool_arguments_are_kept_not_executed() -> None:
    body = _ok_body(content="", tool_calls=[{"id": "c", "function": {"name": "x", "arguments": "{nope"}}])
    p, _ = _provider(FakeResponse(200, body))
    r = p.complete(ModelRequest((Message(Role.USER, "q"),), 10))
    assert r.tool_calls[0].arguments == {"_unparsed": "{nope"}


def test_missing_usage_is_unknown() -> None:
    body = _ok_body(content="x")
    del body["usage"]
    p, _ = _provider(FakeResponse(200, body))
    assert p.complete(ModelRequest((Message(Role.USER, "q"),), 10)).usage.source is UsageSource.UNKNOWN


@pytest.mark.parametrize(
    "status, body, kind, sent",
    [
        (401, {"error": {"code": 1001, "message": "bad key"}}, ErrorKind.AUTH, False),
        (402, {"code": 1113, "message": "Insufficient balance"}, ErrorKind.QUOTA, False),
        (400, {"code": 1113, "message": "Insufficient balance or no resource package"}, ErrorKind.QUOTA, False),
        (429, {"code": 1302, "message": "rate limit"}, ErrorKind.RATE_LIMIT, False),
        (429, {"code": 1308, "message": "Usage limit reached for 5 hour. It will reset at 10:00"}, ErrorKind.QUOTA, False),
        (429, {"code": 1310, "message": "Weekly/Monthly Limit Exhausted."}, ErrorKind.QUOTA, False),
        (500, "upstream exploded", ErrorKind.SERVER, True),
        (400, {"message": "invalid model"}, ErrorKind.BAD_REQUEST, False),
        (400, {"message": "context length exceeded"}, ErrorKind.CONTEXT_LENGTH, False),
    ],
)
def test_http_errors_are_classified(status, body, kind, sent) -> None:
    p, _ = _provider(FakeResponse(status, body))
    with pytest.raises(ProviderError) as e:
        p.complete(ModelRequest((Message(Role.USER, "q"),), 10))
    assert e.value.kind is kind
    assert e.value.status == status
    assert e.value.sent is sent


def test_transport_errors_and_key_scrubbing() -> None:
    p, _ = _provider(requests.Timeout(f"read timed out for key {KEY}"))
    with pytest.raises(ProviderError) as e:
        p.complete(ModelRequest((Message(Role.USER, "q"),), 10))
    assert e.value.kind is ErrorKind.TIMEOUT and e.value.sent is True and e.value.retryable
    assert KEY not in str(e.value) and "[REDACTED]" in str(e.value)

    p, _ = _provider(requests.ConnectionError("refused"))
    with pytest.raises(ProviderError) as e:
        p.complete(ModelRequest((Message(Role.USER, "q"),), 10))
    assert e.value.kind is ErrorKind.NETWORK and e.value.sent is False

    p, _ = _provider(FakeResponse(401, {"message": f"key {KEY} invalid"}))
    with pytest.raises(ProviderError) as e:
        p.complete(ModelRequest((Message(Role.USER, "q"),), 10))
    assert KEY not in str(e.value)


def test_non_json_and_empty_choices() -> None:
    p, _ = _provider(FakeResponse(200, "<html>"))
    with pytest.raises(ProviderError) as e:
        p.complete(ModelRequest((Message(Role.USER, "q"),), 10))
    assert e.value.kind is ErrorKind.PROTOCOL
    p, _ = _provider(FakeResponse(200, {"choices": [], "usage": {"prompt_tokens": 5, "completion_tokens": 0}}))
    with pytest.raises(ProviderError) as e:
        p.complete(ModelRequest((Message(Role.USER, "q"),), 10))
    assert e.value.kind is ErrorKind.PROTOCOL and e.value.usage.input_tokens == 5


def test_context_window_finish_reason() -> None:
    body = _ok_body(content="")
    body["choices"][0]["finish_reason"] = "model_context_window_exceeded"
    p, _ = _provider(FakeResponse(200, body))
    with pytest.raises(ProviderError) as e:
        p.complete(ModelRequest((Message(Role.USER, "q"),), 10))
    assert e.value.kind is ErrorKind.CONTEXT_LENGTH


def test_local_rejections_are_not_sent() -> None:
    p, http = _provider(FakeResponse(200, _ok_body(content="x")),
                        caps=Capabilities(tool_calls=False, max_output_tokens=100))
    for req in (
        ModelRequest((Message(Role.USER, "q"),), 101),
        ModelRequest((Message(Role.USER, "q"),), 10, tools=(ToolDef("t", "d", {}),)),
    ):
        with pytest.raises(ProviderError) as e:
            p.complete(req)
        assert e.value.kind is ErrorKind.UNSUPPORTED and e.value.sent is False
    tok = CancelToken()
    tok.cancel()
    with pytest.raises(ProviderError):
        p.complete(ModelRequest((Message(Role.USER, "q"),), 10), tok)
    assert http.calls == []


def test_provider_construction_guards() -> None:
    with pytest.raises(ProviderError, match="API key"):
        OpenAICompatProvider(name="z", base_url=ZAI_BASE_URL, api_key="", model="m", capabilities=CAPS)
    with pytest.raises(ProviderError, match="https"):
        OpenAICompatProvider(name="z", base_url="http://x", api_key=KEY, model="m", capabilities=CAPS)
    p, _ = _provider(None)
    assert KEY not in repr(p) and KEY not in str(vars(p).get("_url"))


# -- config / factory --------------------------------------------------------


def _agent_cfg(**agent) -> dict:
    return {"settings": {}, "agent": {"provider": "zai", "model": "glm-4.6", **agent}}


def test_load_settings_and_build_zai() -> None:
    cfg = _agent_cfg(pricing={"glm-4.6": {"input_per_mtok": 0.6, "output_per_mtok": 2.2}}, max_output_tokens=4096)
    s = load_agent_settings(cfg)
    assert s.base_url == ZAI_BASE_URL
    assert s.pricing.output_per_mtok == Decimal("2.2")
    p = build_provider(s, env={"DROIDREAVER_ZAI_API_KEY": KEY})
    assert p.capabilities().max_output_tokens == 4096
    assert p.model == "glm-4.6"
    assert KEY not in json.dumps(s.describe())


@pytest.mark.parametrize(
    "cfg, fragment",
    [
        ({"settings": {}}, "no model provider"),
        (_agent_cfg(api_key=KEY), "credential"),
        (_agent_cfg(token="x"), "credential"),
        (_agent_cfg(provider="skynet"), "unknown provider"),
        (_agent_cfg(model=""), "model is required"),
        (_agent_cfg(pricing={"glm-4.6": {"input_per_mtok": 1}}), "pricing"),
    ],
)
def test_bad_agent_config(cfg, fragment) -> None:
    with pytest.raises(ProviderError, match=fragment):
        load_agent_settings(cfg)


def test_missing_env_key_and_base_url() -> None:
    with pytest.raises(ProviderError, match="DROIDREAVER_ZAI_API_KEY"):
        build_provider(load_agent_settings(_agent_cfg()), env={})
    s = load_agent_settings({"agent": {"provider": "openai-compatible", "model": "m"}})
    with pytest.raises(ProviderError, match="base_url"):
        build_provider(s, env={"DROIDREAVER_OPENAI_COMPAT_API_KEY": KEY})


def test_mock_provider_from_config() -> None:
    p = build_provider(load_agent_settings({"agent": {"provider": "mock", "model": "m"}}))
    assert isinstance(p, MockProvider)


def test_agent_section_survives_config_save(tmp_path) -> None:
    path = tmp_path / "droidreaver.toml"
    path.write_text(
        '[settings]\nadb_path = "adb"\n\n[agent]\nprovider = "zai"\nmodel = "glm-4.6"\n\n'
        '[agent.pricing."glm-4.6"]\ninput_per_mtok = 0.6\noutput_per_mtok = 2.2\n',
        encoding="utf-8",
    )
    cfg = load_config(path)
    save_config(cfg, path)
    again = load_config(path)
    assert again["agent"]["model"] == "glm-4.6"
    assert again["agent"]["pricing"]["glm-4.6"]["output_per_mtok"] == 2.2


# -- live (opt-in) -----------------------------------------------------------


@pytest.mark.provider_live
@pytest.mark.skipif(
    os.environ.get("DROIDREAVER_LIVE_PROVIDER") != "1" or not os.environ.get("DROIDREAVER_ZAI_API_KEY"),
    reason="set DROIDREAVER_LIVE_PROVIDER=1 and DROIDREAVER_ZAI_API_KEY to call the real API",
)
def test_live_zai_minimal_call() -> None:
    model = os.environ.get("DROIDREAVER_LIVE_MODEL", "glm-4.6")
    p = build_provider(load_agent_settings(_agent_cfg(model=model)))
    r = p.complete(ModelRequest((Message(Role.USER, "Reply with the single word OK."),), 64))
    assert r.usage.source is UsageSource.REPORTED
    assert r.usage.input_tokens > 0


def test_mock_reply_carries_reasoning() -> None:
    m = MockProvider([Reply(content="answer", reasoning="my thinking")])
    r = m.complete(ModelRequest((Message(Role.USER, "q"),), 10))
    assert r.reasoning == "my thinking" and r.content == "answer"


def test_openai_compat_parses_reasoning_content() -> None:
    body = _ok_body(content="the answer", reasoning_content="step-by-step thinking")
    p, _ = _provider(FakeResponse(200, body))
    r = p.complete(ModelRequest((Message(Role.USER, "q"),), 10))
    assert r.reasoning == "step-by-step thinking" and r.content == "the answer"


def test_openai_compat_reasoning_defaults_to_empty() -> None:
    p, _ = _provider(FakeResponse(200, _ok_body(content="hi")))
    r = p.complete(ModelRequest((Message(Role.USER, "q"),), 10))
    assert r.reasoning == ""
