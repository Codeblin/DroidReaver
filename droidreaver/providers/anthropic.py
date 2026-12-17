"""Native Anthropic Messages API provider (``POST /v1/messages``).

Non-streaming, ``requests`` only (no vendor SDK, no new dependency). Like the
OpenAI-compatible client, the key is held in memory, sent only in the
``x-api-key`` header and scrubbed from any text that could reach logs.

Mapping to the provider contract:

* ``Role.SYSTEM`` messages become the top-level ``system`` string.
* An assistant turn becomes ``text`` and ``tool_use`` blocks; each ``Role.TOOL``
  reply becomes a ``tool_result`` block, and consecutive replies share one
  ``user`` message (the API expects all results of a turn together).
* ``thinking`` blocks in responses are not kept or replayed. The agent elides
  old tool results to bound its context, which is a history edit, and on models
  that bind thinking blocks to the exact history a replayed block would then be
  rejected. Leaving every thinking block out is accepted by those checks.
* ``temperature`` is not sent: API version 2026-10-21 rejects sampling
  parameters on every model.
* ``usage.input_tokens`` excludes cache reads and writes on this API; the
  contract counts them in ``input_tokens`` with reads as ``cached_input_tokens``.
"""

from __future__ import annotations

from typing import Any

import requests

from droidreaver.providers.base import (
    Capabilities,
    CancelToken,
    ErrorKind,
    Message,
    ModelRequest,
    ModelResponse,
    ProviderError,
    Role,
    ToolCall,
    Usage,
    UsageSource,
)
from droidreaver.providers.openai_compat import check_base_url, classify_http_error, error_detail

ANTHROPIC_BASE_URL = "https://api.anthropic.com/v1"
ANTHROPIC_VERSION = "2026-10-21"


class AnthropicProvider:
    def __init__(
        self,
        *,
        name: str,
        base_url: str,
        api_key: str,
        model: str,
        capabilities: Capabilities,
        timeout_s: float = 120.0,
        session: requests.Session | None = None,
    ) -> None:
        if not api_key:
            raise ProviderError(ErrorKind.CONFIG, f"{name}: no API key configured", sent=False)
        check_base_url(name, base_url)
        self.name = name
        self.model = model
        self._url = base_url.rstrip("/") + "/messages"
        self.__key = api_key
        self._caps = capabilities
        self._timeout = timeout_s
        self._http = session or requests.Session()

    def __repr__(self) -> str:  # never show the key
        return f"AnthropicProvider(name={self.name!r}, model={self.model!r}, url={self._url!r})"

    def capabilities(self) -> Capabilities:
        return self._caps

    # -- wire format ---------------------------------------------------------

    def _payload(self, request: ModelRequest) -> dict[str, Any]:
        if request.tools and not self._caps.tool_calls:
            raise ProviderError(ErrorKind.UNSUPPORTED, f"{self.model} does not support tool calls", sent=False)
        if request.max_output_tokens > self._caps.max_output_tokens:
            raise ProviderError(
                ErrorKind.UNSUPPORTED,
                f"max_output_tokens {request.max_output_tokens} exceeds {self._caps.max_output_tokens}",
                sent=False,
            )
        system, messages = to_messages(request.messages)
        if not messages:
            raise ProviderError(ErrorKind.BAD_REQUEST, "request has no user or assistant messages", sent=False)
        body: dict[str, Any] = {
            "model": self.model,
            "max_tokens": request.max_output_tokens,
            "messages": messages,
        }
        if system:
            body["system"] = system
        if request.tools:
            body["tools"] = [
                {"name": t.name, "description": t.description, "input_schema": t.parameters}
                for t in request.tools
            ]
            body["tool_choice"] = {"type": "auto"}
        return body

    def complete(self, request: ModelRequest, cancel: CancelToken | None = None) -> ModelResponse:
        if cancel is not None and cancel.cancelled:
            raise ProviderError(ErrorKind.CANCELLED, "cancelled before sending", sent=False)
        body = self._payload(request)
        try:
            resp = self._http.post(
                self._url,
                json=body,
                headers={
                    "x-api-key": self.__key,
                    "anthropic-version": ANTHROPIC_VERSION,
                    "Content-Type": "application/json",
                },
                timeout=self._timeout,
            )
        except requests.Timeout as e:
            raise ProviderError(ErrorKind.TIMEOUT, self._scrub(f"request timed out: {e}")) from None
        except requests.ConnectionError as e:
            raise ProviderError(ErrorKind.NETWORK, self._scrub(f"connection failed: {e}"), sent=False) from None
        except requests.RequestException as e:
            raise ProviderError(ErrorKind.NETWORK, self._scrub(f"request failed: {e}")) from None

        if resp.status_code >= 400:
            raise classify_http_error(resp.status_code, self._scrub(error_detail(resp)))
        try:
            data = resp.json()
        except ValueError:
            raise ProviderError(ErrorKind.PROTOCOL, "response is not JSON", status=resp.status_code) from None
        if not isinstance(data, dict):
            raise ProviderError(ErrorKind.PROTOCOL, "response is not an object", status=resp.status_code)
        return self._parse(data)

    def _parse(self, data: dict[str, Any]) -> ModelResponse:
        usage = _usage(data.get("usage"))
        blocks = data.get("content")
        if not isinstance(blocks, list):
            raise ProviderError(ErrorKind.PROTOCOL, "response has no content", usage=usage)
        texts: list[str] = []
        calls: list[ToolCall] = []
        for b in blocks:
            if not isinstance(b, dict):
                continue
            kind = b.get("type")
            if kind == "text":
                texts.append(str(b.get("text") or ""))
            elif kind == "tool_use":
                args = b.get("input")
                if not isinstance(args, dict):
                    args = {"_unparsed": str(args)[:2000]}
                calls.append(ToolCall(id=str(b.get("id", "")), name=str(b.get("name", "")), arguments=args))
            # thinking, redacted_thinking and unknown blocks are ignored (see module docstring)
        stop = str(data.get("stop_reason") or "")
        if stop == "model_context_window_exceeded":
            raise ProviderError(ErrorKind.CONTEXT_LENGTH, "context window exceeded", usage=usage)
        return ModelResponse(
            content="".join(texts),
            tool_calls=tuple(calls),
            finish_reason=stop,
            usage=usage,
            provider=self.name,
            model=str(data.get("model") or self.model),
            response_id=str(data.get("id") or ""),
        )

    def _scrub(self, text: str) -> str:
        return text.replace(self.__key, "[REDACTED]") if self.__key else text


def to_messages(messages: tuple[Message, ...]) -> tuple[str, list[dict[str, Any]]]:
    """Translate contract messages to ``(system, messages)`` for the Messages API."""
    system: list[str] = []
    out: list[dict[str, Any]] = []

    def add(role: str, blocks: list[dict[str, Any]]) -> None:
        if not blocks:
            return
        if out and out[-1]["role"] == role:
            out[-1]["content"].extend(blocks)  # same-role turns are merged into one
        else:
            out.append({"role": role, "content": list(blocks)})

    for m in messages:
        if m.role is Role.SYSTEM:
            if m.content:
                system.append(m.content)
        elif m.role is Role.USER:
            add("user", [{"type": "text", "text": m.content}] if m.content else [])
        elif m.role is Role.TOOL:
            add("user", [{"type": "tool_result", "tool_use_id": m.tool_call_id or "", "content": m.content}])
        else:
            blocks: list[dict[str, Any]] = []
            if m.content.strip():
                blocks.append({"type": "text", "text": m.content})
            blocks += [{"type": "tool_use", "id": c.id, "name": c.name, "input": c.arguments} for c in m.tool_calls]
            add("assistant", blocks)
    # Inside one user message, tool results must come before any text.
    for msg in out:
        if msg["role"] == "user":
            msg["content"].sort(key=lambda b: b.get("type") != "tool_result")
    return "\n\n".join(system), out


def _usage(raw: Any) -> Usage:
    if not isinstance(raw, dict):
        return Usage(source=UsageSource.UNKNOWN)
    try:
        fresh = int(raw.get("input_tokens") or 0)
        read = int(raw.get("cache_read_input_tokens") or 0)
        written = int(raw.get("cache_creation_input_tokens") or 0)
        return Usage(
            input_tokens=fresh + read + written,
            output_tokens=int(raw.get("output_tokens") or 0),
            cached_input_tokens=read,
        )
    except (TypeError, ValueError):
        return Usage(source=UsageSource.UNKNOWN)
