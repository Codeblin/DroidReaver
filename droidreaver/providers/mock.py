"""Deterministic scripted provider for tests and offline development."""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
from typing import Callable, Iterable, Union

from droidreaver.providers.base import (
    Capabilities,
    CancelToken,
    ErrorKind,
    ModelRequest,
    ModelResponse,
    ProviderError,
    ToolCall,
    Usage,
)


@dataclass(frozen=True)
class Reply:
    """One scripted model turn."""

    content: str = ""
    tool_calls: tuple[ToolCall, ...] = ()
    input_tokens: int = 10
    output_tokens: int = 5
    cached_input_tokens: int = 0
    finish_reason: str = ""
    reasoning: str = ""


Step = Union[Reply, ProviderError, Callable[[ModelRequest], "Reply | ProviderError"]]


@dataclass
class MockProvider:
    script: Iterable[Step] = ()
    name: str = "mock"
    model: str = "mock-1"
    caps: Capabilities = field(
        default_factory=lambda: Capabilities(tool_calls=True, max_output_tokens=4096, context_window=32_000)
    )

    def __post_init__(self) -> None:
        self._queue: deque[Step] = deque(self.script)
        self.requests: list[ModelRequest] = []

    def capabilities(self) -> Capabilities:
        return self.caps

    def complete(self, request: ModelRequest, cancel: CancelToken | None = None) -> ModelResponse:
        if cancel is not None and cancel.cancelled:
            raise ProviderError(ErrorKind.CANCELLED, "cancelled before sending", sent=False)
        self.requests.append(request)
        if not self._queue:
            raise ProviderError(ErrorKind.PROTOCOL, "mock script exhausted", sent=False)
        step = self._queue.popleft()
        if callable(step) and not isinstance(step, (Reply, ProviderError)):
            step = step(request)
        if isinstance(step, ProviderError):
            raise step
        out = min(step.output_tokens, request.max_output_tokens)
        return ModelResponse(
            content=step.content,
            tool_calls=step.tool_calls,
            finish_reason=step.finish_reason or ("tool_calls" if step.tool_calls else "stop"),
            usage=Usage(step.input_tokens, out, step.cached_input_tokens),
            provider=self.name,
            model=self.model,
            response_id=f"mock-{len(self.requests)}",
            reasoning=step.reasoning,
        )
