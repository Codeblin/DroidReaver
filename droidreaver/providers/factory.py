"""Build a provider from the ``[agent]`` config section.

Example ``droidreaver.toml``::

    [agent]
    provider = "zai"
    model = "glm-4.6"

    [agent.pricing."glm-4.6"]        # USD per 1M tokens, from the provider's pricing page
    input_per_mtok = 0.6
    cached_input_per_mtok = 0.11
    output_per_mtok = 2.2

API keys are read from the environment only (``DROIDREAVER_ZAI_API_KEY``) and
are refused if found in the config file.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Any

from droidreaver.providers.base import Capabilities, ErrorKind, Pricing, Provider, ProviderError
from droidreaver.providers.openai_compat import ZAI_BASE_URL, OpenAICompatProvider


@dataclass(frozen=True)
class ProviderPreset:
    base_url: str | None
    key_env: str
    capabilities: Capabilities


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
    if not key:
        raise _config_error(f"set the {preset.key_env} environment variable to use {settings.provider}")
    caps = preset.capabilities
    if settings.max_output_tokens:
        caps = Capabilities(
            tool_calls=caps.tool_calls,
            max_output_tokens=min(caps.max_output_tokens, settings.max_output_tokens),
            context_window=caps.context_window,
            forced_tool_choice=caps.forced_tool_choice,
        )
    return OpenAICompatProvider(
        name=settings.provider,
        base_url=settings.base_url,
        api_key=key,
        model=settings.model,
        capabilities=caps,
        timeout_s=settings.timeout_s,
    )
