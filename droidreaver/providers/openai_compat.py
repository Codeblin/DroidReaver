"""OpenAI-compatible Chat Completions provider (used for Z.ai's general API).

Non-streaming, ``requests`` only (no vendor SDK). The API key is held in
memory, sent only in the Authorization header, and scrubbed from any text
that could reach logs or the session.
"""

from __future__ import annotations

import json
from typing import Any
from urllib.parse import urlsplit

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

ZAI_BASE_URL = "https://api.z.ai/api/paas/v4"
_ERROR_BODY_LIMIT = 300
LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})


def is_loopback_url(url: str) -> bool:
    try:
        host = (urlsplit(url).hostname or "").lower()
    except ValueError:
        return False
    return host in LOOPBACK_HOSTS


def check_base_url(name: str, url: str, *, allow_loopback_http: bool = False) -> None:
    """https everywhere; plain http only for a local server on this machine, when allowed."""
    if url.startswith("https://"):
        return
    if allow_loopback_http and url.startswith("http://") and is_loopback_url(url):
        return
    hint = " (plain http is accepted only for localhost, 127.0.0.1 or ::1)" if allow_loopback_http else ""
    raise ProviderError(ErrorKind.CONFIG, f"{name}: base_url must use https{hint}", sent=False)


def error_detail(resp: requests.Response) -> str:
    try:
        err = resp.json()
        if isinstance(err, dict):
            inner = err.get("error", err)
            return str(inner.get("message") or inner) if isinstance(inner, dict) else str(inner)
        return str(err)
    except ValueError:
        return resp.text


def classify_http_error(status: int, detail: str) -> ProviderError:
    """Map an HTTP error to the provider contract. ``detail`` must already be scrubbed."""
    detail = detail[:_ERROR_BODY_LIMIT]
    lowered = detail.lower()
    if status in (401, 403):
        kind = ErrorKind.AUTH
    elif status == 402 or any(w in lowered for w in ("balance", "quota", "insufficient", "usage limit",
                                                     "limit exhausted")):  # a plan's limit: waiting does not help
        kind = ErrorKind.QUOTA
    elif status == 429:
        kind = ErrorKind.RATE_LIMIT
    elif status in (408, 504):
        kind = ErrorKind.TIMEOUT
    elif status >= 500:
        kind = ErrorKind.SERVER
    elif ("context" in lowered and ("length" in lowered or "window" in lowered)) or "prompt is too long" in lowered:
        kind = ErrorKind.CONTEXT_LENGTH
    else:
        kind = ErrorKind.BAD_REQUEST
    # 4xx responses are rejected before generation; treat them as unbilled.
    return ProviderError(kind, f"HTTP {status}: {detail}", status=status, sent=status >= 500)


class OpenAICompatProvider:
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
        extra_body: dict[str, Any] | None = None,
        requires_key: bool = True,
        local: bool = False,
        max_tokens_field: str = "max_tokens",
    ) -> None:
        if requires_key and not api_key:
            raise ProviderError(ErrorKind.CONFIG, f"{name}: no API key configured", sent=False)
        # A local server (Ollama, LM Studio) may use plain http, but only on this machine.
        check_base_url(name, base_url, allow_loopback_http=local)
        if max_tokens_field not in ("max_tokens", "max_completion_tokens"):
            raise ProviderError(ErrorKind.CONFIG, f"{name}: unknown max_tokens_field", sent=False)
        self.name = name
        self.model = model
        self._url = base_url.rstrip("/") + "/chat/completions"
        self.__key = api_key
        self._caps = capabilities
        self._timeout = timeout_s
        self._http = session or requests.Session()
        self._extra = dict(extra_body or {})
        self._max_field = max_tokens_field

    def __repr__(self) -> str:  # never show the key
        return f"OpenAICompatProvider(name={self.name!r}, model={self.model!r}, url={self._url!r})"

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
        body: dict[str, Any] = {
            **self._extra,
            "model": self.model,
            "messages": [_message_out(m) for m in request.messages],
            self._max_field: request.max_output_tokens,
            "stream": False,
        }
        if request.temperature is not None:
            body["temperature"] = request.temperature
        if request.tools:
            body["tools"] = [
                {
                    "type": "function",
                    "function": {"name": t.name, "description": t.description, "parameters": t.parameters},
                }
                for t in request.tools
            ]
            body["tool_choice"] = "auto"
        return body

    def complete(self, request: ModelRequest, cancel: CancelToken | None = None) -> ModelResponse:
        if cancel is not None and cancel.cancelled:
            raise ProviderError(ErrorKind.CANCELLED, "cancelled before sending", sent=False)
        body = self._payload(request)
        headers = {"Content-Type": "application/json"}
        if self.__key:
            headers["Authorization"] = f"Bearer {self.__key}"
        try:
            resp = self._http.post(
                self._url,
                json=body,
                headers=headers,
                timeout=self._timeout,
            )
        except requests.Timeout as e:
            # The provider may have processed (and billed) the request.
            raise ProviderError(ErrorKind.TIMEOUT, self._scrub(f"request timed out: {e}")) from None
        except requests.ConnectionError as e:
            raise ProviderError(ErrorKind.NETWORK, self._scrub(f"connection failed: {e}"), sent=False) from None
        except requests.RequestException as e:
            raise ProviderError(ErrorKind.NETWORK, self._scrub(f"request failed: {e}")) from None

        if resp.status_code >= 400:
            raise self._http_error(resp)
        try:
            data = resp.json()
        except ValueError:
            raise ProviderError(ErrorKind.PROTOCOL, "response is not JSON", status=resp.status_code) from None
        return self._parse(data)

    def _parse(self, data: dict[str, Any]) -> ModelResponse:
        usage = _usage(data.get("usage"))
        try:
            choice = data["choices"][0]
            msg = choice.get("message") or {}
        except (KeyError, IndexError, TypeError):
            raise ProviderError(ErrorKind.PROTOCOL, "response has no choices", usage=usage) from None
        calls = []
        for raw in msg.get("tool_calls") or []:
            fn = raw.get("function") or {}
            args = fn.get("arguments")
            if isinstance(args, str):
                try:
                    args = json.loads(args) if args.strip() else {}
                except ValueError:
                    args = {"_unparsed": args[:2000]}
            if not isinstance(args, dict):
                args = {"_unparsed": str(args)[:2000]}
            calls.append(ToolCall(id=str(raw.get("id", "")), name=str(fn.get("name", "")), arguments=args))
        finish = str(choice.get("finish_reason") or "")
        if finish == "model_context_window_exceeded":
            raise ProviderError(ErrorKind.CONTEXT_LENGTH, "context window exceeded", usage=usage)
        return ModelResponse(
            content=str(msg.get("content") or ""),
            tool_calls=tuple(calls),
            finish_reason=finish,
            usage=usage,
            provider=self.name,
            model=str(data.get("model") or self.model),
            response_id=str(data.get("id") or ""),
            # Some OpenAI-compatible providers put the model's thinking on a separate field
            # (reasoning_content: DeepSeek/Z.ai-style; reasoning: others). Capture either.
            reasoning=str(msg.get("reasoning_content") or msg.get("reasoning") or ""),
        )

    def _http_error(self, resp: requests.Response) -> ProviderError:
        return classify_http_error(resp.status_code, self._scrub(error_detail(resp)))

    def _scrub(self, text: str) -> str:
        return text.replace(self.__key, "[REDACTED]") if self.__key else text


def _message_out(m: Message) -> dict[str, Any]:
    out: dict[str, Any] = {"role": m.role.value, "content": m.content}
    if m.role is Role.TOOL:
        out["tool_call_id"] = m.tool_call_id or ""
    if m.tool_calls:
        out["tool_calls"] = [
            {
                "id": c.id,
                "type": "function",
                "function": {"name": c.name, "arguments": json.dumps(c.arguments)},
            }
            for c in m.tool_calls
        ]
    return out


def _usage(raw: Any) -> Usage:
    if not isinstance(raw, dict):
        return Usage(source=UsageSource.UNKNOWN)
    try:
        inp = int(raw.get("prompt_tokens") or 0)
        out = int(raw.get("completion_tokens") or 0)
        details = raw.get("prompt_tokens_details") or {}
        cached = int(details.get("cached_tokens") or 0) if isinstance(details, dict) else 0
        cdetails = raw.get("completion_tokens_details") or {}
        reasoning = cdetails.get("reasoning_tokens") if isinstance(cdetails, dict) else None
        return Usage(
            input_tokens=inp,
            output_tokens=out,
            cached_input_tokens=min(cached, inp),
            reasoning_tokens=int(reasoning) if reasoning is not None else None,
        )
    except (TypeError, ValueError):
        return Usage(source=UsageSource.UNKNOWN)
