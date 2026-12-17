"""Build a provider from the ``[agent]`` config section.

Example ``droidreaver.toml``::

    [agent]
    provider = "zai"
    model = "glm-4.6"

    [agent.pricing."glm-4.6"]        # USD per 1M tokens, from the provider's pricing page
    input_per_mtok = 0.6
    cached_input_per_mtok = 0.11
    output_per_mtok = 2.2

API keys are read from the environment only (``DROIDREAVER_<PROVIDER>_API_KEY``,
for example ``DROIDREAVER_ZAI_API_KEY``) and are refused if found in the config
file. The ``local`` preset (Ollama, LM Studio) needs no key and is the only one
that accepts plain http, and then only for a server on this machine.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Any

from droidreaver.providers.base import Capabilities, ErrorKind, Pricing, Provider, ProviderError
from droidreaver.providers.anthropic import ANTHROPIC_BASE_URL, AnthropicProvider
from droidreaver.providers.openai_compat import ZAI_BASE_URL, OpenAICompatProvider

OPENROUTER_BASE_URL = "https://openrouter.ai/api/v1"
OPENAI_BASE_URL = "https://api.openai.com/v1"
OLLAMA_BASE_URL = "http://localhost:11434/v1"  # LM Studio: http://localhost:1234/v1


@dataclass(frozen=True)
class ProviderPreset:
    base_url: str | None
    key_env: str
    capabilities: Capabilities
    wire: str = "openai"  # "openai" (Chat Completions) or "anthropic" (Messages API)
    requires_key: bool = True
    local: bool = False  # a server on this machine: plain http allowed on loopback only
    max_tokens_field: str = "max_tokens"


PRESETS: dict[str, ProviderPreset] = {
    # https://docs.z.ai/api-reference/llm/chat-completion — tool_choice is "auto" only,
    # max_tokens up to 131072, context window not published.
    "zai": ProviderPreset(
        base_url=ZAI_BASE_URL,
        key_env="DROIDREAVER_ZAI_API_KEY",
        capabilities=Capabilities(tool_calls=True, max_output_tokens=131_072),
    ),
    "openai-compatible": ProviderPreset(
        base_url=None,
        key_env="DROIDREAVER_OPENAI_COMPAT_API_KEY",
        capabilities=Capabilities(tool_calls=True, max_output_tokens=32_768),
    ),
    # https://openrouter.ai/docs/api/reference/overview — OpenAI-compatible, routes to many vendors.
    "openrouter": ProviderPreset(
        base_url=OPENROUTER_BASE_URL,
        key_env="DROIDREAVER_OPENROUTER_API_KEY",
        capabilities=Capabilities(tool_calls=True, max_output_tokens=32_768),
    ),
    # OpenAI's own API takes max_completion_tokens; its reasoning models reject max_tokens.
    "openai": ProviderPreset(
        base_url=OPENAI_BASE_URL,
        key_env="DROIDREAVER_OPENAI_API_KEY",
        capabilities=Capabilities(tool_calls=True, max_output_tokens=32_768),
        max_tokens_field="max_completion_tokens",
    ),
    # Native Messages API, not the OpenAI-compatible layer.
    "anthropic": ProviderPreset(
        base_url=ANTHROPIC_BASE_URL,
        key_env="DROIDREAVER_ANTHROPIC_API_KEY",
        capabilities=Capabilities(tool_calls=True, max_output_tokens=32_000),
        wire="anthropic",
    ),
    # https://docs.ollama.com/api/openai-compatibility — tool calls depend on the model you pulled.
    "local": ProviderPreset(
        base_url=OLLAMA_BASE_URL,
        key_env="DROIDREAVER_LOCAL_API_KEY",
        capabilities=Capabilities(tool_calls=True, max_output_tokens=8_192),
        requires_key=False,
        local=True,
    ),
}

_KEY_LIKE = ("api_key", "apikey", "key", "token", "secret")


@dataclass(frozen=True)
class AgentSettings:
    provider: str
    model: str
    base_url: str | None
    pricing: Pricing | None
    timeout_s: float
    max_output_tokens: int | None

    def describe(self) -> dict[str, Any]:
        return {
            "provider": self.provider,
            "model": self.model,
            "base_url": self.base_url,
            "pricing": self.pricing.to_dict() if self.pricing else None,
            "timeout_s": self.timeout_s,
            "max_output_tokens": self.max_output_tokens,
        }


def _config_error(msg: str) -> ProviderError:
    return ProviderError(ErrorKind.CONFIG, msg, sent=False)


def load_agent_settings(config: dict[str, Any]) -> AgentSettings:
    section = config.get("agent")
    if not isinstance(section, dict) or not section.get("provider"):
        raise _config_error(
            "no model provider configured; add an [agent] section with provider and model "
            "to droidreaver.toml"
        )
    for k in section:
        if k.lower() in _KEY_LIKE:
            raise _config_error(
                f"[agent].{k} looks like a credential; API keys must not be stored in the config. "
                "Remove it and use the environment variable instead."
            )
    provider = str(section["provider"])
    if provider not in PRESETS and provider != "mock":
        raise _config_error(f"unknown provider {provider!r}; choose one of: {', '.join([*PRESETS, 'mock'])}")
    model = str(section.get("model") or "")
    if not model:
        raise _config_error("[agent].model is required")

    pricing = None
    table = section.get("pricing") or {}
    if isinstance(table, dict) and model in table:
        try:
            pricing = Pricing.from_mapping(table[model])
        except (ValueError, TypeError, ArithmeticError) as e:
            raise _config_error(f"[agent.pricing.\"{model}\"]: {e}") from None

    max_out = section.get("max_output_tokens")
    return AgentSettings(
        provider=provider,
        model=model,
        base_url=section.get("base_url") or (PRESETS[provider].base_url if provider in PRESETS else None),
        pricing=pricing,
        timeout_s=float(section.get("timeout_s", 120)),
        max_output_tokens=int(max_out) if max_out is not None else None,
    )


def build_provider(settings: AgentSettings, *, env: dict[str, str] | None = None) -> Provider:
    if settings.provider == "mock":
        from droidreaver.providers.mock import MockProvider, Reply

        # Offline development only: answers "OK" with token-free usage.
        return MockProvider([Reply("OK", input_tokens=0, output_tokens=0)] * 10_000, model=settings.model)
    preset = PRESETS[settings.provider]
    if not settings.base_url:
        raise _config_error(f"[agent].base_url is required for provider {settings.provider!r}")
    environ = os.environ if env is None else env
    key = environ.get(preset.key_env, "")
    if not key and preset.requires_key:
        raise _config_error(f"set the {preset.key_env} environment variable to use {settings.provider}")
    caps = preset.capabilities
    if settings.max_output_tokens:
        caps = Capabilities(
            tool_calls=caps.tool_calls,
            max_output_tokens=min(caps.max_output_tokens, settings.max_output_tokens),
            context_window=caps.context_window,
            forced_tool_choice=caps.forced_tool_choice,
        )
    if preset.wire == "anthropic":
        return AnthropicProvider(
            name=settings.provider,
            base_url=settings.base_url,
            api_key=key,
            model=settings.model,
            capabilities=caps,
            timeout_s=settings.timeout_s,
        )
    return OpenAICompatProvider(
        name=settings.provider,
        base_url=settings.base_url,
        api_key=key,
        model=settings.model,
        capabilities=caps,
        timeout_s=settings.timeout_s,
        requires_key=preset.requires_key,
        local=preset.local,
        max_tokens_field=preset.max_tokens_field,
    )


def capability_issues(settings: AgentSettings, caps: Capabilities, *, max_output_tokens: int) -> list[tuple[str, str]]:
    """Problems that would stop or weaken an agent run, found before anything is sent.

    Returns ``(level, message)`` pairs; level ``"error"`` means a run would be refused.
    """
    issues: list[tuple[str, str]] = []
    if settings.provider == "mock":
        return issues
    if not caps.tool_calls:
        issues.append(("error", f"{settings.provider} is configured without tool calls; the agent needs them"))
    if caps.max_output_tokens < max_output_tokens:
        issues.append((
            "error",
            f"the agent asks for up to {max_output_tokens} output tokens per call but the provider limit is "
            f"{caps.max_output_tokens}; raise [agent].max_output_tokens to at least {max_output_tokens}",
        ))
    if caps.context_window is not None and caps.context_window < 32_000:
        issues.append(("warning", f"context window {caps.context_window} tokens is small for an assessment"))
    preset = PRESETS.get(settings.provider)
    if preset is not None and preset.local:
        issues.append((
            "info",
            "local server: nothing leaves this machine, and whether tool calls work depends on the model loaded",
        ))
        if settings.pricing is not None and (settings.pricing.input_per_mtok or settings.pricing.output_per_mtok):
            issues.append(("warning", "pricing is set for a local model; USD budgets will count imaginary cost"))
    elif settings.pricing is None:
        issues.append(("warning", f"no pricing for {settings.model}: USD budgets cannot be enforced"))
    return issues
