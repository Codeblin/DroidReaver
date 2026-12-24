"""Provider-neutral contracts for model calls (blueprint 11).

Nothing outside ``droidreaver.providers`` should know which vendor is in use.
Providers translate these types to and from their wire format, normalize
usage and classify errors. They never touch targets, budgets or session state.
"""

from __future__ import annotations

import threading
from dataclasses import dataclass, field
from decimal import ROUND_CEILING, ROUND_HALF_UP, Decimal
from enum import Enum
from typing import Any, Protocol


class Role(str, Enum):
    SYSTEM = "system"
    USER = "user"
    ASSISTANT = "assistant"
    TOOL = "tool"


@dataclass(frozen=True)
class ToolCall:
    id: str
    name: str
    arguments: dict[str, Any]


@dataclass(frozen=True)
class Message:
    role: Role
    content: str = ""
    tool_calls: tuple[ToolCall, ...] = ()
    tool_call_id: str | None = None  # set on Role.TOOL replies


@dataclass(frozen=True)
class ToolDef:
    """A function the model may call. ``parameters`` is a JSON Schema object."""

    name: str
    description: str
    parameters: dict[str, Any]


@dataclass(frozen=True)
class ModelRequest:
    messages: tuple[Message, ...]
    max_output_tokens: int
    tools: tuple[ToolDef, ...] = ()
    temperature: float | None = None


class UsageSource(str, Enum):
    REPORTED = "reported"  # provider returned token counts
    ESTIMATED = "estimated"  # we computed them
    UNKNOWN = "unknown"  # no reliable numbers (e.g. timeout after sending)


@dataclass(frozen=True)
class Usage:
    input_tokens: int = 0
    output_tokens: int = 0
    cached_input_tokens: int = 0  # subset of input_tokens billed at the cached rate
    reasoning_tokens: int | None = None  # only when the provider reports it
    source: UsageSource = UsageSource.REPORTED

    @property
    def total_tokens(self) -> int:
        return self.input_tokens + self.output_tokens


@dataclass(frozen=True)
class ModelResponse:
    content: str
    tool_calls: tuple[ToolCall, ...]
    finish_reason: str
    usage: Usage
    provider: str
    model: str
    response_id: str = ""
    # The model's natural-language reasoning / thinking, when the provider exposes it on a
    # separate channel (e.g. extended thinking, reasoning_content). Empty when it does not;
    # the model's visible narration is then ``content``. Treated as untrusted text downstream.
    reasoning: str = ""


@dataclass(frozen=True)
class Capabilities:
    tool_calls: bool
    max_output_tokens: int
    context_window: int | None = None  # None = not published by the provider
    forced_tool_choice: bool = False  # False = only "auto"


class ErrorKind(str, Enum):
    AUTH = "auth"
    RATE_LIMIT = "rate-limit"
    QUOTA = "quota"  # insufficient balance / plan limit
    BAD_REQUEST = "bad-request"
    CONTEXT_LENGTH = "context-length"
    TIMEOUT = "timeout"
    NETWORK = "network"
    SERVER = "server"
    CANCELLED = "cancelled"
    UNSUPPORTED = "unsupported"
    CONFIG = "config"
    PROTOCOL = "protocol"  # response we could not interpret


RETRYABLE = frozenset({ErrorKind.RATE_LIMIT, ErrorKind.TIMEOUT, ErrorKind.NETWORK, ErrorKind.SERVER})


class ProviderError(Exception):
    def __init__(
        self,
        kind: ErrorKind,
        message: str,
        *,
        status: int | None = None,
        sent: bool = True,
        usage: Usage | None = None,
    ) -> None:
        super().__init__(message)
        self.kind = kind
        self.status = status
        # Whether the request may have reached the provider (and been billed).
        self.sent = sent
        self.usage = usage

    @property
    def retryable(self) -> bool:
        return self.kind in RETRYABLE


class CancelToken:
    """Cooperative cancellation shared by the scheduler, UI and providers."""

    def __init__(self) -> None:
        self._event = threading.Event()
        self.reason = ""

    def cancel(self, reason: str = "") -> None:
        self.reason = reason
        self._event.set()

    def reset(self) -> None:
        """Allow new work after a pause that the operator lifted."""
        self.reason = ""
        self._event.clear()

    @property
    def cancelled(self) -> bool:
        return self._event.is_set()


MICROS = Decimal(1_000_000)


@dataclass(frozen=True)
class Pricing:
    """USD per one million tokens. Entered by the operator (prices change)."""

    input_per_mtok: Decimal
    output_per_mtok: Decimal
    cached_input_per_mtok: Decimal | None = None

    @classmethod
    def from_mapping(cls, data: dict[str, Any]) -> Pricing:
        def dec(key: str) -> Decimal | None:
            if key not in data or data[key] is None:
                return None
            value = Decimal(str(data[key]))
            if value < 0:
                raise ValueError(f"{key} must not be negative")
            return value

        inp, out = dec("input_per_mtok"), dec("output_per_mtok")
        if inp is None or out is None:
            raise ValueError("pricing needs input_per_mtok and output_per_mtok")
        return cls(inp, out, dec("cached_input_per_mtok"))

    def to_dict(self) -> dict[str, str | None]:
        return {
            "input_per_mtok": str(self.input_per_mtok),
            "output_per_mtok": str(self.output_per_mtok),
            "cached_input_per_mtok": (
                str(self.cached_input_per_mtok) if self.cached_input_per_mtok is not None else None
            ),
        }

    def _usd(self, input_tokens: int, output_tokens: int, cached: int) -> Decimal:
        cached = min(cached, input_tokens)
        cached_rate = self.cached_input_per_mtok if self.cached_input_per_mtok is not None else self.input_per_mtok
        return (
            Decimal(input_tokens - cached) * self.input_per_mtok
            + Decimal(cached) * cached_rate
            + Decimal(output_tokens) * self.output_per_mtok
        ) / MICROS

    def max_cost_micros(self, input_tokens: int, output_tokens: int) -> int:
        """Upper bound in micro-USD (no cache discount, rounded up)."""
        usd = self._usd(input_tokens, output_tokens, 0)
        return int((usd * MICROS).to_integral_value(rounding=ROUND_CEILING))

    def cost_micros(self, usage: Usage) -> int:
        usd = self._usd(usage.input_tokens, usage.output_tokens, usage.cached_input_tokens)
        return int((usd * MICROS).to_integral_value(rounding=ROUND_HALF_UP))


class Provider(Protocol):
    name: str
    model: str

    def capabilities(self) -> Capabilities: ...

    def complete(self, request: ModelRequest, cancel: CancelToken | None = None) -> ModelResponse: ...


def estimate_input_tokens(request: ModelRequest) -> int:
    """Deliberately generous estimate (~3 chars per token) used only for reservations."""
    chars = 0
    for m in request.messages:
        chars += len(m.content) + 16
        for c in m.tool_calls:
            chars += len(c.name) + len(str(c.arguments)) + 16
    for t in request.tools:
        chars += len(t.name) + len(t.description) + len(str(t.parameters)) + 16
    return chars // 3 + 64
