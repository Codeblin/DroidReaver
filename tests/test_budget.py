"""M2: budget ledger, reservations, concurrency and accounted model calls."""

from __future__ import annotations

import json
import threading
from pathlib import Path

import pytest
from click.testing import CliRunner

from droidreaver.assessment.budget import (
    BudgetExhausted,
    Ledger,
    LedgerError,
    PricingRequired,
    Purpose,
)
from droidreaver.assessment.llm import AccountedModel, CallInterrupted, SessionInactive
from droidreaver.assessment.models import Depth, Scope, SessionStatus
from droidreaver.assessment.store import SessionStore, sha256_file
from droidreaver.providers import (
    CancelToken,
    ErrorKind,
    Message,
    ModelRequest,
    Pricing,
    ProviderError,
    Role,
    Usage,
    UsageSource,
)
from droidreaver.providers.mock import MockProvider, Reply

# $1 per 1M tokens in and out: 1 token = 1 micro-USD, easy arithmetic.
FLAT = Pricing.from_mapping({"input_per_mtok": 1, "output_per_mtok": 1})
PROMPT = "SECRET-PROMPT-TEXT"


@pytest.fixture
def store(tmp_path: Path) -> SessionStore:
    return SessionStore(tmp_path / "sessions")


@pytest.fixture
def sid(store: SessionStore, tmp_path: Path) -> str:
    apk = tmp_path / "a.apk"
    apk.write_bytes(b"PK\x05\x06" + b"\x00" * 18)
    scope = Scope(sha256_file(apk), "com.example.app", "lab", confirmed_at="t")
    return store.create(apk, scope, depth=Depth.BASIC, droidreaver_version="t").id


@pytest.fixture
def state(store, sid):
    with store.open(sid) as st:
        yield st


def _reserve(ledger: Ledger, n_in: int = 100, n_out: int = 100, **kw):
    return ledger.reserve(actor=kw.pop("actor", "root"), provider="mock", model="m",
                          pricing=kw.pop("pricing", FLAT), input_tokens=n_in, max_output_tokens=n_out, **kw)


# -- ledger ------------------------------------------------------------------


def test_unlimited_by_default(state) -> None:
    ledger = Ledger(state)
    assert ledger.limits().max_cost_micros is None
    res = _reserve(ledger, pricing=None)
    assert res.cost_micros is None
    assert ledger.settle(res, Usage(10, 5)) is None
    s = ledger.summary()
    assert s["unpriced_calls"] == 1 and s["settled_tokens"] == 15


def test_reserve_settle_and_release_unused(state) -> None:
    ledger = Ledger(state)
    ledger.set_limits(max_cost_micros=10_000, max_tokens=None, closing_reserve_pct=0)
    res = _reserve(ledger, 1000, 4000)
    assert res.cost_micros == 5000
    assert ledger.summary()["reserved_cost_usd"] == "0.005000"
    assert ledger.settle(res, Usage(1000, 200, cached_input_tokens=0)) == 1200
    s = ledger.summary()
    assert s["settled_cost_usd"] == "0.001200"
    assert s["reserved_cost_usd"] == "0.000000"
    assert s["remaining_cost_usd"] == "0.008800"
    with pytest.raises(LedgerError, match="not outstanding"):
        ledger.settle(res, Usage(1, 1))


def test_money_limit_without_pricing_fails_closed(state) -> None:
    ledger = Ledger(state)
    ledger.set_limits(max_cost_micros=1_000_000, max_tokens=None)
    with pytest.raises(PricingRequired):
        _reserve(ledger, pricing=None)
    # A token-only budget works without pricing.
    ledger.set_limits(max_cost_micros=None, max_tokens=1000)
    _reserve(ledger, pricing=None)


def test_exhaustion_and_closing_reserve(state) -> None:
    ledger = Ledger(state)
    ledger.set_limits(max_cost_micros=1000, max_tokens=None, closing_reserve_pct=20)
    ledger.settle(_reserve(ledger, 400, 400), Usage(400, 400))  # 800 spent = all work budget
    with pytest.raises(BudgetExhausted, match="available for work"):
        _reserve(ledger, 50, 50)
    # Closing work may use the reserved 20%.
    res = _reserve(ledger, 100, 100, purpose=Purpose.CLOSING)
    ledger.settle(res, Usage(100, 100))
    with pytest.raises(BudgetExhausted):
        _reserve(ledger, 1, 1, purpose=Purpose.CLOSING)
    assert [e.result for e in state.events(action="budget.exhausted")] == ["refused", "refused"]


def test_token_limit(state) -> None:
    ledger = Ledger(state)
    ledger.set_limits(max_cost_micros=None, max_tokens=1000, closing_reserve_pct=0)
    _reserve(ledger, 400, 400)
    with pytest.raises(BudgetExhausted, match="tokens"):
        _reserve(ledger, 100, 101)


def test_unknown_usage_is_charged_at_reservation(state) -> None:
    ledger = Ledger(state)
    res = _reserve(ledger, 100, 900)
    assert ledger.settle(res, Usage(source=UsageSource.UNKNOWN)) == 1000
    s = ledger.summary()
    assert s["unknown_usage_calls"] == 1 and s["settled_tokens"] == 1000


def test_failures(state) -> None:
    ledger = Ledger(state)
    ledger.fail(_reserve(ledger), error="rate-limit", sent=False)
    ledger.fail(_reserve(ledger, 100, 100), error="timeout", sent=True)
    ledger.fail(_reserve(ledger, 100, 100), error="protocol", sent=True, usage=Usage(10, 0))
    s = ledger.summary()
    assert s["calls_by_status"] == {"released": 1, "failed": 2}
    assert s["settled_cost_usd"] == "0.000210"  # 200 (charged at reservation) + 10 (reported)


def test_limits_are_validated_and_audited(state) -> None:
    ledger = Ledger(state)
    with pytest.raises(LedgerError):
        ledger.set_limits(max_cost_micros=-1, max_tokens=None)
    with pytest.raises(LedgerError):
        ledger.set_limits(max_cost_micros=None, max_tokens=None, closing_reserve_pct=90)
    ledger.set_limits(max_cost_micros=8_000_000, max_tokens=None, reason="client approved $8")
    [ev] = state.events(action="budget.limits")
    assert ev.actor == "operator"
    assert ev.data["to"]["max_cost_usd"] == "8.000000"
    assert ev.data["reason"] == "client approved $8"


def test_interrupted_reservations_are_charged_not_replayed(state) -> None:
    ledger = Ledger(state)
    _reserve(ledger, 100, 100)
    _reserve(ledger, 50, 50)
    assert ledger.reconcile_interrupted() == 2
    s = ledger.summary()
    assert s["calls_by_status"] == {"interrupted": 2}
    assert s["settled_tokens"] == 300 and s["reserved_tokens"] == 0
    assert ledger.reconcile_interrupted() == 0
    assert len(state.events(action="budget.reconciled")) == 1


def test_concurrent_reservations_never_overspend(store, sid) -> None:
    with store.open(sid) as st:
        Ledger(st).set_limits(max_cost_micros=10_000, max_tokens=None, closing_reserve_pct=0)

    granted: list[str] = []
    refused: list[str] = []
    lock = threading.Lock()
    start = threading.Barrier(12)

    def worker(i: int) -> None:
        with store.open(sid) as st:  # each worker has its own connection
            ledger = Ledger(st)
            start.wait()
            for _ in range(5):
                try:
                    res = _reserve(ledger, 500, 500, actor=f"w{i}")  # 1000 micros each
                except BudgetExhausted:
                    with lock:
                        refused.append(f"w{i}")
                    continue
                with lock:
                    granted.append(res.id)

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(12)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert len(granted) == 10  # exactly $0.01 / $0.001
    assert len(refused) == 60 - 10
    with store.open(sid) as st:
        s = Ledger(st).summary()
    assert s["reserved_cost_usd"] == "0.010000"
    assert s["remaining_cost_usd"] == "0.000000"


# -- accounted model ---------------------------------------------------------


def _req(n_out: int = 50) -> ModelRequest:
    return ModelRequest((Message(Role.USER, PROMPT),), n_out)


def test_successful_call_is_settled_and_audited_without_content(state) -> None:
    m = AccountedModel(state, MockProvider([Reply("answer", input_tokens=40, output_tokens=7)]), pricing=FLAT)
    r = m.complete(_req())
    assert r.content == "answer"
    s = m.ledger.summary()
    assert s["settled_cost_usd"] == "0.000047"
    [ev] = state.events(action="model.call")
    assert ev.result == "ok" and ev.data["output_tokens"] == 7 and ev.actor == "root"
    raw = json.dumps([e.data for e in state.events()]) + json.dumps(m.ledger.entries())
    assert PROMPT not in raw and "answer" not in raw


def test_retry_on_retryable_error_then_success(state) -> None:
    sleeps: list[float] = []
    provider = MockProvider([
        ProviderError(ErrorKind.RATE_LIMIT, "429", sent=False),
        ProviderError(ErrorKind.SERVER, "500", sent=True),
        Reply("ok"),
    ])
    m = AccountedModel(state, provider, pricing=FLAT, max_retries=2, backoff_s=1, sleep=sleeps.append)
    assert m.complete(_req()).content == "ok"
    # About 1 s after the rate limit (agents do not come back together), then 2 s, one second at a time.
    assert 2.75 <= sum(sleeps) <= 3.25 and max(sleeps) <= 1
    assert m.ledger.summary()["calls_by_status"] == {"released": 1, "failed": 1, "settled": 1}


def test_retries_are_finite(state) -> None:
    errs = [ProviderError(ErrorKind.TIMEOUT, "t") for _ in range(5)]
    provider = MockProvider(errs)
    m = AccountedModel(state, provider, pricing=FLAT, max_retries=1, sleep=lambda s: None)
    with pytest.raises(ProviderError):
        m.complete(_req())
    assert len(provider.requests) == 2


def test_a_rate_limit_is_waited_out_longer_than_other_errors(state) -> None:
    sleeps: list[float] = []
    provider = MockProvider([ProviderError(ErrorKind.RATE_LIMIT, "1302", sent=False)] * 8 + [Reply("ok")])
    m = AccountedModel(state, provider, pricing=FLAT, max_retries=1, sleep=sleeps.append)
    assert m.complete(_req()).content == "ok"
    waits = [e.data["wait_s"] for e in state.events(action="model.rate_limited")]
    assert len(waits) == 8 and max(waits) <= 37.5 and abs(sum(waits) - sum(sleeps)) < 1
    assert m.ledger.summary()["calls_by_status"] == {"released": 8, "settled": 1}


def test_the_wait_for_a_rate_limit_ends_when_the_run_is_stopped_or_a_message_arrives(state) -> None:
    limited = [ProviderError(ErrorKind.RATE_LIMIT, "1302", sent=False)] * 20
    cancel = CancelToken()
    m = AccountedModel(state, MockProvider(limited), pricing=FLAT, sleep=lambda s: cancel.cancel("stop"))
    with pytest.raises(ProviderError) as e:
        m.complete(_req(), cancel=cancel)
    assert e.value.kind is ErrorKind.CANCELLED
    m = AccountedModel(state, MockProvider(limited), pricing=FLAT, sleep=lambda s: None)
    with pytest.raises(CallInterrupted):
        m.complete(_req(), interrupt=lambda: True)
    m.settle_interrupted(0.01)
    assert set(m.ledger.summary()["calls_by_status"]) == {"released"}


def test_non_retryable_error_raises_immediately(state) -> None:
    provider = MockProvider([ProviderError(ErrorKind.AUTH, "401", sent=False), Reply("never")])
    m = AccountedModel(state, provider, pricing=FLAT, sleep=lambda s: None)
    with pytest.raises(ProviderError) as e:
        m.complete(_req())
    assert e.value.kind is ErrorKind.AUTH
    assert len(provider.requests) == 1


def test_budget_exhaustion_stops_before_provider(state) -> None:
    Ledger(state).set_limits(max_cost_micros=10, max_tokens=None, closing_reserve_pct=0)
    provider = MockProvider([Reply()])
    with pytest.raises(BudgetExhausted):
        AccountedModel(state, provider, pricing=FLAT).complete(_req())
    assert provider.requests == []


@pytest.mark.parametrize("path", [[SessionStatus.RUNNING, SessionStatus.PAUSED], [SessionStatus.CANCELLED]])
def test_inactive_session_refuses_calls(state, path) -> None:
    for s in path:
        state.set_status(s)
    provider = MockProvider([Reply()])
    with pytest.raises(SessionInactive):
        AccountedModel(state, provider, pricing=FLAT).complete(_req())
    assert provider.requests == []


def test_cancellation_before_and_during_call(state) -> None:
    tok = CancelToken()
    tok.cancel("operator stop")
    provider = MockProvider([Reply()])
    with pytest.raises(ProviderError, match="operator stop"):
        AccountedModel(state, provider, pricing=FLAT).complete(_req(), cancel=tok)
    assert provider.requests == []

    tok2 = CancelToken()

    def cancel_mid_flight(request):
        tok2.cancel("stop pressed")
        return Reply("late", input_tokens=5, output_tokens=5)

    m = AccountedModel(state, MockProvider([cancel_mid_flight]), pricing=FLAT)
    with pytest.raises(ProviderError) as e:
        m.complete(_req(), cancel=tok2)
    assert e.value.kind is ErrorKind.CANCELLED and e.value.sent is True
    # The call still happened and is paid for.
    assert m.ledger.summary()["settled_cost_usd"] == "0.000010"


def test_request_validation_before_reserving(state) -> None:
    m = AccountedModel(state, MockProvider([Reply()]), pricing=FLAT)
    with pytest.raises(ProviderError, match="exceeds"):
        m.complete(_req(n_out=10_000))
    with pytest.raises(ProviderError, match=">= 1"):
        m.complete(_req(n_out=0))
    assert m.ledger.entries() == []


def test_unexpected_provider_crash_is_charged(state) -> None:
    class Broken(MockProvider):
        def complete(self, request, cancel=None):
            raise RuntimeError("bug")

    m = AccountedModel(state, Broken(), pricing=FLAT)
    with pytest.raises(RuntimeError):
        m.complete(_req())
    assert m.ledger.summary()["calls_by_status"] == {"failed": 1}


# -- CLI ---------------------------------------------------------------------


@pytest.fixture
def cli_env(monkeypatch, tmp_path: Path):
    from droidreaver import session_cli

    store = SessionStore(tmp_path / "sessions")
    cfg = {
        "settings": {},
        "agent": {"provider": "mock", "model": "m",
                  "pricing": {"m": {"input_per_mtok": 1, "output_per_mtok": 1}}},
    }
    monkeypatch.setattr(session_cli, "_store", lambda: (store, cfg))
    apk = tmp_path / "app.apk"
    apk.write_bytes(b"PK\x05\x06" + b"\x00" * 18)
    return store, apk


def _cli(*args: str):
    from droidreaver.cli import main

    return CliRunner().invoke(main, ["--no-banner", "session", *args])


def test_cli_budget_flow(cli_env, monkeypatch) -> None:
    store, apk = cli_env
    r = _cli("init", str(apk), "--package", "com.example.app", "--authorized-by", "lab",
             "--budget-usd", "8", "--max-tokens", "500000", "--yes")
    assert r.exit_code == 0, r.output
    assert "$8.000000" in r.output
    [sid] = store.list_ids()

    r = _cli("budget", sid, "--json")
    assert json.loads(r.output)["limits"]["max_cost_usd"] == "8.000000"
    assert _cli("budget", sid).exit_code == 0

    r = _cli("budget", sid, "--usd", "20")
    assert r.exit_code == 2 and "must be confirmed" in r.output

    r = _cli("budget", sid, "--usd", "20", "--tokens", "none", "--reason", "scope grew", "--yes")
    assert r.exit_code == 0, r.output
    with store.open(sid) as st:
        lim = Ledger(st).limits()
        assert (lim.max_cost_micros, lim.max_tokens) == (20_000_000, None)
        assert st.events(action="budget.limits")[-1].data["reason"] == "scope grew"

    assert _cli("init", str(apk), "--package", "com.example.app", "--authorized-by", "lab",
                "--budget-usd", "-3", "--yes").exit_code != 0

    from droidreaver.providers import factory

    monkeypatch.setattr(factory, "build_provider",
                        lambda settings, env=None: MockProvider([Reply("OK", input_tokens=12, output_tokens=1)]))
    r = _cli("model-check", sid)
    assert r.exit_code == 0, r.output
    assert "OK" in r.output
    with store.open(sid) as st:
        assert Ledger(st).summary()["settled_cost_usd"] == "0.000013"


def test_cli_model_check_without_config(cli_env, monkeypatch) -> None:
    store, apk = cli_env
    from droidreaver import session_cli

    _cli("init", str(apk), "--package", "com.example.app", "--authorized-by", "lab", "--yes")
    [sid] = store.list_ids()
    monkeypatch.setattr(session_cli, "_store", lambda: (store, {"settings": {}}))
    r = _cli("model-check", sid)
    assert r.exit_code == 2 and "no model provider configured" in r.output
