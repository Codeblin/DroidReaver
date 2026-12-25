"""Accounted model access: the only path from agent code to a provider.

``AccountedModel.complete`` enforces, in order: the session accepts new work,
the call is not cancelled, the provider supports the request, the budget can
cover the worst case. Then it calls the provider, settles actual usage and
records an event. Retries are finite and each attempt is accounted separately.

Provider-egress masking (secrets, credentials, e-mail addresses removed from
every outgoing message before it reaches the provider) is opt-in via
``mask_provider`` and off by default: the agent reasons over the raw tool output.
Turn it on to keep secrets off the third-party provider, at the cost of some of
that context. Prompt and response text are not written to the event log; each
call's request and response are stored as a ``transcript`` artifact instead, so
the operator can see exactly what was sent to the third party (masked only when
``mask_provider`` is on). A transcript holds only the messages that are new since
the previous call and points to that call's transcript; ``load_request_messages``
rebuilds the full request.
"""

from __future__ import annotations

import json
import random
import threading
import time
from dataclasses import replace
from typing import Any, Callable

from droidreaver.assessment.budget import (
    BudgetExhausted,
    Ledger,
    Purpose,
    micros_to_usd,
)
from droidreaver.assessment.gateway import ACTIVE_STATUSES
from droidreaver.assessment.models import Event
from droidreaver.assessment.redact import redact
from droidreaver.assessment.store import SessionState
from droidreaver.providers.base import (
    CancelToken,
    ErrorKind,
    ModelRequest,
    Message,
    ModelResponse,
    Pricing,
    Provider,
    ProviderError,
    estimate_input_tokens,
)


INTERRUPT_POLL_S = 0.25
# A provider that limits requests or concurrency turns calls away while many agents run. That passes,
# so it is waited out much longer than other errors.
RATE_LIMIT_RETRIES = 12
RATE_LIMIT_WAIT_S = 30.0


class SessionInactive(RuntimeError):
    """The session is paused, stopping or finished; no new model calls."""


class CallInterrupted(RuntimeError):
    """The caller stopped waiting for the answer. The call may still be billed; see ``settle_interrupted``."""

    def __init__(self, box: list[tuple[ModelResponse | None, BaseException | None]], done: threading.Event) -> None:
        super().__init__("interrupted")
        self.box, self.done = box, done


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
        record_transcripts: bool = True,
        mask_provider: bool = False,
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
        self.record_transcripts = record_transcripts
        # When True, secrets and personal data are masked out of every message before it
        # leaves for the provider (and in the stored transcript). Off by default: the agent
        # reasons over the raw tool output, which is what finds many issues. Turning it on
        # trades some of that signal for keeping secrets off the third-party provider.
        self.mask_provider = mask_provider
        self._interrupted: list[tuple[Any, CallInterrupted]] = []  # (reservation, call) not yet accounted
        self._last_sent: list[dict[str, Any]] = []
        self._last_transcript: str | None = None
        self.ledger = Ledger(state)
        self._session_id = state.session().id

    def for_actor(self, actor: str, state: SessionState | None = None) -> AccountedModel:
        """Same provider, pricing and retry policy, accounted under another actor (a worker ID).

        ``state`` is the worker's own connection to the session when it runs in another thread.
        The provider object is shared, so it must be safe to call from several threads.
        """
        return AccountedModel(
            state or self.state, self.provider, pricing=self.pricing, actor=actor, max_retries=self.max_retries,
            backoff_s=self.backoff_s, sleep=self._sleep, record_transcripts=self.record_transcripts,
            mask_provider=self.mask_provider,
        )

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
        interrupt: Callable[[], bool] | None = None,
    ) -> ModelResponse:
        """One accounted call. ``interrupt`` is asked while waiting; when it is true the answer is
        abandoned with ``CallInterrupted``, and its cost is recorded once the provider reports it."""
        self.settle_interrupted()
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

        # Provider-egress masking is opt-in (see ``mask_provider``). Off by default, the
        # request goes to the provider as-is and nothing is counted as redacted.
        if self.mask_provider:
            request, redactions = _redact_request(request)
        else:
            redactions = {}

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
                response = self._send(request, cancel, interrupt)
            except CallInterrupted as e:
                self._interrupted.append((res, e))
                self._event("model.interrupted", "ok", res.id)
                raise
            except ProviderError as e:
                self.ledger.fail(res, error=f"{e.kind.value}: {e}", sent=e.sent, usage=e.usage)
                transcript = self._transcript(res.id, request, None, f"{e.kind.value}: {e}") if e.sent else None
                self._event(
                    "model.call", "error", res.id, error=e.kind.value, attempt=attempt, sent=e.sent,
                    redactions=redactions, transcript=transcript,
                )
                limited = e.kind is ErrorKind.RATE_LIMIT and self.max_retries > 0
                retries = max(self.max_retries, RATE_LIMIT_RETRIES) if limited else self.max_retries
                if not e.retryable or attempt >= retries or (cancel and cancel.cancelled):
                    raise
                delay = self.backoff_s * (2**attempt)
                if limited:
                    # Spread out, so agents turned away together do not come back together.
                    delay = min(delay, RATE_LIMIT_WAIT_S) * random.uniform(0.75, 1.25)
                    self._event("model.rate_limited", "ok", res.id, attempt=attempt, wait_s=round(delay, 1))
                self._pause(delay, cancel, interrupt)
                attempt += 1
                continue
            except BaseException as e:
                # Unexpected failure inside the provider: assume it may have been sent.
                self.ledger.fail(res, error=f"internal: {type(e).__name__}", sent=True)
                self._event("model.call", "error", res.id, error="internal", attempt=attempt)
                raise

            cost = self.ledger.settle(res, response.usage)
            transcript = self._transcript(res.id, request, response, None)
            self._event(
                "model.call",
                "ok",
                res.id,
                attempt=attempt,
                redactions=redactions,
                transcript=transcript,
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

    def _pause(self, seconds: float, cancel: CancelToken | None, interrupt: Callable[[], bool] | None) -> None:
        """Wait before a retry, unless the run is stopped or the operator writes."""
        while seconds > 0 and not (cancel and cancel.cancelled):
            if interrupt is not None and interrupt():
                raise CallInterrupted([], threading.Event())  # nothing was sent, so there is nothing to account for
            self._sleep(min(seconds, 1.0))
            seconds -= 1.0

    def _send(self, request: ModelRequest, cancel: CancelToken | None,
              interrupt: Callable[[], bool] | None) -> ModelResponse:
        if interrupt is None:
            return self.provider.complete(request, cancel)
        box: list[tuple[ModelResponse | None, BaseException | None]] = []
        done = threading.Event()

        def call() -> None:
            try:
                box.append((self.provider.complete(request, cancel), None))
            except BaseException as e:  # noqa: BLE001 - raised again on the caller's thread
                box.append((None, e))
            finally:
                done.set()

        threading.Thread(target=call, name="droidreaver-model", daemon=True).start()
        while not done.wait(INTERRUPT_POLL_S):
            if interrupt():
                raise CallInterrupted(box, done)
        response, error = box[0]
        if error is not None:
            raise error
        assert response is not None
        return response

    def settle_interrupted(self, wait_s: float | None = None) -> None:
        """Account for interrupted calls that have ended by now.

        With ``wait_s`` (the agent ends) the rest gets that long, and is then charged at its reserved
        maximum, because the provider may still bill it.
        """
        deadline = time.monotonic() + (wait_s or 0)
        left = []
        for res, call in self._interrupted:
            if not call.done.wait(max(deadline - time.monotonic(), 0) if wait_s else 0):
                if wait_s is None:
                    left.append((res, call))
                else:
                    self.ledger.fail(res, error="interrupted by the operator", sent=True)
                continue
            response, error = call.box[0]
            if response is not None:
                self.ledger.settle(res, response.usage)
            elif isinstance(error, ProviderError):
                self.ledger.fail(res, error=f"{error.kind.value}: {error}", sent=error.sent, usage=error.usage)
            else:
                self.ledger.fail(res, error=f"internal: {type(error).__name__}", sent=True)
        self._interrupted = left

    def _transcript(
        self, reservation_id: str, request: ModelRequest, response: ModelResponse | None, error: str | None
    ) -> str | None:
        if not self.record_transcripts:
            return None
        messages = [_message_dict(m) for m in request.messages]
        common = 0
        if self._last_transcript is not None:
            for prev, cur in zip(self._last_sent, messages):
                if prev != cur:
                    break
                common += 1
        record: dict[str, Any] = {
            "reservation": reservation_id,
            "provider": self.provider.name,
            "model": self.provider.model,
            "request": {
                "max_output_tokens": request.max_output_tokens,
                "tools": [t.name for t in request.tools],
                # The request was the first `prefix_messages` messages of `continues`, then `messages`.
                "continues": self._last_transcript if common else None,
                "prefix_messages": common,
                "messages": messages[common:],
            },
            "response": None,
            "error": error,
        }
        if response is not None:
            record["response"] = {
                "content": response.content,
                "reasoning": response.reasoning,
                "tool_calls": [{"id": c.id, "name": c.name, "arguments": c.arguments} for c in response.tool_calls],
                "finish_reason": response.finish_reason,
                "response_id": response.response_id,
            }
        ref = self.state.store_bytes(
            json.dumps(record, indent=1, default=str).encode("utf-8"),
            filename="transcript.json",
            kind="transcript",
            origin=reservation_id,
            session_id=self._session_id,
        )
        self._last_sent = messages
        self._last_transcript = ref.id
        return ref.id


def load_request_messages(state: SessionState, transcript_id: str) -> list[dict[str, Any]]:
    """Every message sent in the call recorded by ``transcript_id``, oldest first."""
    chain: list[dict[str, Any]] = []
    seen: set[str] = set()
    current: str | None = transcript_id
    while current:
        if current in seen:
            raise ValueError(f"transcript chain loops at {current}")
        seen.add(current)
        ref = state.artifact(current)
        if ref is None or ref.kind != "transcript":
            raise ValueError(f"{current} is not a transcript of this session")
        record = json.loads(state.artifact_path(ref).read_text(encoding="utf-8"))
        chain.append(record["request"])
        current = record["request"].get("continues")
    messages: list[dict[str, Any]] = []
    for req in reversed(chain):
        messages = messages[: req.get("prefix_messages", 0)] + req["messages"]
    return messages


def _message_dict(m: Message) -> dict[str, Any]:
    d: dict[str, Any] = {"role": m.role.value, "content": m.content}
    if m.tool_calls:
        d["tool_calls"] = [{"id": c.id, "name": c.name, "arguments": c.arguments} for c in m.tool_calls]
    if m.tool_call_id:
        d["tool_call_id"] = m.tool_call_id
    return d


def _redact_value(value: Any, counts: dict[str, int]) -> Any:
    if isinstance(value, str):
        r = redact(value)
        for k, n in r.counts.items():
            counts[k] = counts.get(k, 0) + n
        return r.text
    if isinstance(value, dict):
        return {k: _redact_value(v, counts) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_redact_value(v, counts) for v in value]
    return value


def _redact_request(request: ModelRequest) -> tuple[ModelRequest, dict[str, int]]:
    """Copy of ``request`` with every message's text and tool arguments redacted."""
    counts: dict[str, int] = {}
    messages = []
    for m in request.messages:
        calls = tuple(replace(c, arguments=_redact_value(c.arguments, counts)) for c in m.tool_calls)
        messages.append(replace(m, content=_redact_value(m.content, counts), tool_calls=calls))
    return replace(request, messages=tuple(messages)), counts


__all__ = ["AccountedModel", "BudgetExhausted", "SessionInactive"]
