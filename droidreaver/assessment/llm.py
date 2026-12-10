"""Accounted model access: the only path from agent code to a provider.

``AccountedModel.complete`` enforces, in order: the session accepts new work,
the call is not cancelled, the provider supports the request, the budget can
cover the worst case. Then it calls the provider, settles actual usage and
records an event. Retries are finite and each attempt is accounted separately.

Prompt and response text are not written to the event log; only identities,
token counts and cost. (Transcripts get their own storage and redaction rules
in a later milestone.)
"""

from __future__ import annotations

import time
from typing import Callable

from droidreaver.assessment.budget import (
    BudgetExhausted,
    Ledger,
    Purpose,
    micros_to_usd,
)
from droidreaver.assessment.gateway import ACTIVE_STATUSES
from droidreaver.assessment.models import Event
from droidreaver.assessment.store import SessionState
from droidreaver.providers.base import (
    CancelToken,
    ErrorKind,
    ModelRequest,
    ModelResponse,
    Pricing,
    Provider,
    ProviderError,
    estimate_input_tokens,
)


class SessionInactive(RuntimeError):
    """The session is paused, stopping or finished; no new model calls."""


class AccountedModel:
    def __init__(
        self,
        state: SessionState,
        provider: Provider,
        *,
        pricing: Pricing | None,
        actor: str = "root",
        max_retries: int = 2,
        backoff_s: float = 2.0,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        if max_retries < 0:
            raise ValueError("max_retries must be >= 0")
        self.state = state
        self.provider = provider
        self.pricing = pricing
        self.actor = actor
        self.max_retries = max_retries
        self.backoff_s = backoff_s
        self._sleep = sleep
        self.ledger = Ledger(state)
        self._session_id = state.session().id

    def _event(self, action: str, result: str, correlation: str, **data: object) -> None:
        self.state.add_event(
            Event(
                session_id=self._session_id,
                actor=self.actor,
                action=action,
                result=result,
                correlation_id=correlation,
                data={"provider": self.provider.name, "model": self.provider.model, **data},
            )
        )

    def complete(
        self,
        request: ModelRequest,
        *,
        cancel: CancelToken | None = None,
        purpose: Purpose = Purpose.WORK,
    ) -> ModelResponse:
        caps = self.provider.capabilities()
        if request.max_output_tokens < 1:
            raise ProviderError(ErrorKind.BAD_REQUEST, "max_output_tokens must be >= 1", sent=False)
        if request.max_output_tokens > caps.max_output_tokens:
            raise ProviderError(
                ErrorKind.UNSUPPORTED,
                f"max_output_tokens {request.max_output_tokens} exceeds provider limit {caps.max_output_tokens}",
                sent=False,
            )
        if request.tools and not caps.tool_calls:
            raise ProviderError(ErrorKind.UNSUPPORTED, f"{self.provider.model} does not support tool calls", sent=False)

        attempt = 0
        while True:
            status = self.state.session().status
            if status not in ACTIVE_STATUSES:
                raise SessionInactive(f"session is {status.value}; no new model calls")
            if cancel is not None and cancel.cancelled:
                raise ProviderError(ErrorKind.CANCELLED, f"cancelled: {cancel.reason}", sent=False)

            res = self.ledger.reserve(
                actor=self.actor,
                provider=self.provider.name,
                model=self.provider.model,
                pricing=self.pricing,
                input_tokens=estimate_input_tokens(request),
                max_output_tokens=request.max_output_tokens,
                purpose=purpose,
            )  # BudgetExhausted propagates: a normal stop condition

            try:
                response = self.provider.complete(request, cancel)
            except ProviderError as e:
                self.ledger.fail(res, error=f"{e.kind.value}: {e}", sent=e.sent, usage=e.usage)
                self._event("model.call", "error", res.id, error=e.kind.value, attempt=attempt, sent=e.sent)
                retry = e.retryable and attempt < self.max_retries and not (cancel and cancel.cancelled)
                if not retry:
                    raise
                self._sleep(self.backoff_s * (2**attempt))
                attempt += 1
                continue
            except BaseException as e:
                # Unexpected failure inside the provider: assume it may have been sent.
                self.ledger.fail(res, error=f"internal: {type(e).__name__}", sent=True)
                self._event("model.call", "error", res.id, error="internal", attempt=attempt)
                raise

            cost = self.ledger.settle(res, response.usage)
            self._event(
                "model.call",
                "ok",
                res.id,
                attempt=attempt,
                input_tokens=response.usage.input_tokens,
                output_tokens=response.usage.output_tokens,
                usage_source=response.usage.source.value,
                cost_usd=micros_to_usd(cost),
                finish_reason=response.finish_reason,
            )
            if cancel is not None and cancel.cancelled:
                # Paid for, but the caller asked to stop: don't act on it.
                raise ProviderError(ErrorKind.CANCELLED, f"cancelled: {cancel.reason}", sent=True)
            return response


__all__ = ["AccountedModel", "BudgetExhausted", "SessionInactive"]
