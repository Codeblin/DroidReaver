"""M5 slice 2 gate: bounded parallel workers.

Workers run concurrently, each on its own SQLite connection, within a
concurrency limit. These tests make workers overlap on purpose (barriers) and
check that there is no overspend, no duplicated spend (model or tool), no lost
evidence, no recursive spawning, and that pause, stop and cancellation reach
workers that are running.
"""

from __future__ import annotations

import json
import sqlite3
import threading
import time
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

import pytest

from droidreaver.assessment import agent as agent_mod
from droidreaver.assessment.agent import (
    DEFAULT_TOOLS,
    AgentLimits,
    StopReason,
    SupervisedAgent,
)
from droidreaver.assessment.budget import BudgetExhausted, Ledger
from droidreaver.assessment.gateway import ParamSpec, ToolOutcome, ToolSpec, get_spec, register
from droidreaver.assessment.llm import AccountedModel
from droidreaver.assessment.models import Depth, Risk, Scope, SessionStatus, WorkerStatus
from droidreaver.assessment.report import build_report, render_markdown
from droidreaver.assessment.store import SCHEMA_VERSION, SessionState, SessionStore, sha256_file
from droidreaver.providers import CancelToken, Role, ToolCall
from droidreaver.providers.base import (
    Capabilities,
    ErrorKind,
    ModelRequest,
    ModelResponse,
    ProviderError,
    Usage,
)
from droidreaver.providers.mock import Reply
from tests.axml_builder import fixture_apk

PKG = "com.example.app"
WAIT_S = 10  # upper bound for barriers; a passing run takes milliseconds


@pytest.fixture
def store(tmp_path: Path) -> SessionStore:
    return SessionStore(tmp_path / "sessions")


@pytest.fixture
def state(store: SessionStore, tmp_path: Path):
    apk = tmp_path / "app.apk"
    apk.write_bytes(fixture_apk())
    s = store.create(apk, Scope(sha256_file(apk), PKG, "lab", confirmed_at="t"),
                     depth=Depth.EXTENDED, droidreaver_version="t")
    with store.open(s.id) as st:
        Ledger(st).set_limits(max_cost_micros=None, max_tokens=2_000_000)
        yield st


def _apk(state) -> str:
    return state.artifacts(kind="apk")[0].id


def _call(name: str, n: int = 0, **args) -> ToolCall:
    return ToolCall(f"c{n}-{name}", name, args)


def _payloads(request) -> list[dict]:
    out = []
    for m in request.messages:
        if m.role is Role.TOOL:
            try:
                out.append(json.loads(m.content))
            except ValueError:
                pass
    return out


def _inv(request, tool: str) -> str:
    return next(p["invocation_id"] for p in reversed(_payloads(request))
                if p.get("tool") == tool and p["status"] == "ok")


Step = Callable[[ModelRequest], "Reply | ProviderError"] | Reply


@dataclass
class RoutedProvider:
    """Thread-safe scripted provider. Each request goes to the script of the actor
    whose marker appears in its first user message (a worker's objective), or to
    the root script. Unlike the sequential mock, the order across actors does not matter."""

    root: list[Step]
    workers: dict[str, list[Step]] = field(default_factory=dict)
    name: str = "mock"
    model: str = "mock-1"

    def __post_init__(self) -> None:
        self._lock = threading.Lock()
        self._queues = {"root": deque(self.root), **{k: deque(v) for k, v in self.workers.items()}}
        self.calls: list[tuple[str, int]] = []  # (route, thread id)

    def capabilities(self) -> Capabilities:
        return Capabilities(tool_calls=True, max_output_tokens=4096, context_window=32_000)

    def _route(self, request: ModelRequest) -> str:
        briefing = next((m.content for m in request.messages if m.role is Role.USER), "")
        return next((k for k in self.workers if k in briefing), "root")

    def complete(self, request: ModelRequest, cancel: CancelToken | None = None) -> ModelResponse:
        if cancel is not None and cancel.cancelled:
            raise ProviderError(ErrorKind.CANCELLED, "cancelled before sending", sent=False)
        route = self._route(request)
        with self._lock:
            self.calls.append((route, threading.get_ident()))
            queue = self._queues[route]
            if not queue:
                raise ProviderError(ErrorKind.PROTOCOL, f"script for {route} exhausted", sent=False)
            step = queue.popleft()
        if not isinstance(step, (Reply, ProviderError)):
            step = step(request)
        if isinstance(step, ProviderError):
            raise step
        return ModelResponse(
            content=step.content, tool_calls=step.tool_calls,
            finish_reason="tool_calls" if step.tool_calls else "stop",
            usage=Usage(step.input_tokens, min(step.output_tokens, request.max_output_tokens), 0),
            provider=self.name, model=self.model, response_id="r",
        )


def _agent(state, provider, *, parallel: int = 3, workers: int = 4, **kw) -> SupervisedAgent:
    model = AccountedModel(state, provider, pricing=kw.pop("pricing", None), max_retries=0)
    limits = kw.pop("limits", None) or AgentLimits(max_workers=workers, max_parallel_workers=parallel)
    return SupervisedAgent(state, model, limits=limits, **kw)


def _delegate(n: int, task: str, **kw) -> ToolCall:
    return _call("delegate", n, objective=f"{task}: examine one part of the app.", max_steps=kw.pop("max_steps", 4),
                 **kw)


def _barrier_step(barrier: threading.Barrier, reply: Reply) -> Step:
    def step(req):
        barrier.wait(WAIT_S)  # BrokenBarrierError unless the workers really overlap
        return reply
    return step


@pytest.fixture
def connections(monkeypatch):
    """Record which thread opens which worker connection."""
    opened: list[tuple[int, int]] = []

    class Tracking(SessionState):
        def __init__(self, session_dir: Path) -> None:
            super().__init__(session_dir)
            opened.append((threading.get_ident(), id(self)))

    monkeypatch.setattr(agent_mod, "SessionState", Tracking)
    return opened


# -- running in parallel --------------------------------------------------------------


def test_workers_run_concurrently_each_on_its_own_connection(state, connections) -> None:
    apk = _apk(state)
    tools = ["apk_inventory", "apk_manifest", "apk_network_config"]
    barrier = threading.Barrier(3)
    seen: dict = {}

    def worker(i: int) -> list[Step]:
        return [
            _barrier_step(barrier, Reply(tool_calls=(_call(tools[i], 10 + i, apk=apk),))),
            lambda req: Reply(tool_calls=(
                _call("record_observation", 20 + i, title=f"Fact {i}", detail="From the tool result.",
                      component="package", evidence=[_inv(req, tools[i].replace("_", ".", 1))]),
                _call("finish", 30 + i, summary=f"worker {i} done"),
            )),
        ]

    def root_sees_results(req):
        seen["results"] = [p for p in _payloads(req) if "worker_id" in p]
        return Reply(tool_calls=(_call("finish", 99, summary="done"),))

    provider = RoutedProvider(
        root=[Reply(tool_calls=tuple(_delegate(i, f"task-{i}") for i in range(3))), root_sees_results],
        workers={f"task-{i}": worker(i) for i in range(3)},
    )
    result = _agent(state, provider).run()

    assert result.reason is StopReason.FINISHED and result.status is SessionStatus.COMPLETED
    workers = state.workers()
    assert [w["status"] for w in workers] == ["completed"] * 3
    # Each worker ran in a pool thread on its own connection.
    main = threading.get_ident()
    assert len(connections) == 3 and len({c for _, c in connections}) == 3
    assert all(t != main for t, _ in connections)
    worker_threads = {t for route, t in provider.calls if route != "root"}
    assert main not in worker_threads and len(worker_threads) >= 2
    # Results come back to the root in the order of its delegate calls, with their own records.
    assert [r["worker_id"] for r in seen["results"]] == [w["id"] for w in workers]
    assert all(len(r["observations"]) == 1 for r in seen["results"])
    # Tool runs and observations are attributed to the worker that made them.
    by_tool = {r["tool"]: r["actor"] for r in state.invocations()}
    assert by_tool == {tools[i].replace("_", ".", 1): workers[i]["id"] for i in range(3)}
    assert sorted(o["actor"] for o in state.observations()) == sorted(w["id"] for w in workers)
    invoked = state.events(action="tool.invoked")
    assert {e.actor for e in invoked} == {w["id"] for w in workers}


def test_concurrency_limit_is_respected_and_extra_workers_wait_queued(state, store) -> None:
    lock = threading.Lock()
    running = {"now": 0, "max": 0}
    queued_seen: list[int] = []
    sid = state.session().id

    def busy(req):
        with lock:
            running["now"] += 1
            running["max"] = max(running["max"], running["now"])
        with store.open(sid) as other:  # a separate connection, as another process would use
            for _ in range(500):  # the first workers may run before the root has created the last one
                if len(other.workers()) == 4:
                    break
                time.sleep(0.01)
            queued_seen.append(sum(w["status"] == "queued" for w in other.workers()))
        time.sleep(0.15)
        with lock:
            running["now"] -= 1
        return Reply(tool_calls=(_call("finish", 1, summary="ok"),))

    provider = RoutedProvider(
        root=[Reply(tool_calls=tuple(_delegate(i, f"task-{i}") for i in range(4))),
              Reply(tool_calls=(_call("finish", 9, summary="done"),))],
        workers={f"task-{i}": [busy] for i in range(4)},
    )
    _agent(state, provider, parallel=2, workers=4).run()

    assert running["max"] == 2  # overlapped, never more than the limit
    assert max(queued_seen) >= 1  # the others waited as queued, holding their allocation
    assert [w["status"] for w in state.workers()] == ["completed"] * 4


def test_without_a_limit_every_worker_runs_at_once(state) -> None:
    together = threading.Barrier(7)
    seen: list[str] = []

    def meet(_req):
        together.wait(20)  # passes only when all seven run at the same time
        return Reply(tool_calls=(_call("finish", 1, summary="ok"),))

    def start(req):
        seen.append(req.messages[1].content)
        return Reply(tool_calls=tuple(_delegate(i, f"task-{i}") for i in range(7)))

    provider = RoutedProvider(root=[start, Reply(tool_calls=(_call("finish", 9, summary="done"),))],
                              workers={f"task-{i}": [meet] for i in range(7)})
    _agent(state, provider, limits=AgentLimits(max_workers=None, max_parallel_workers=None)).run()
    assert [w["status"] for w in state.workers()] == ["completed"] * 7
    assert "as many as you start" in seen[0]


def test_parallel_limit_is_the_operators_only(state) -> None:
    provider = RoutedProvider(root=[])
    assert _agent(state, provider, parallel=3, workers=1).parallel == 1
    assert _agent(state, provider, parallel=99, workers=8).parallel == 8
    assert _agent(state, provider, parallel=0, workers=2).parallel == 1


def test_parallelism_is_announced_in_the_briefing_only_when_enabled(state) -> None:
    seen: list = []

    def capture(req):
        seen.append(req.messages[1].content)
        return Reply(tool_calls=(_call("finish", 1, summary="x"),))

    _agent(state, RoutedProvider(root=[capture]), parallel=3, workers=3).run()
    assert "run in parallel, up to 3 at a time" in seen[0]


# -- budget: no overspend, no duplicated spend ------------------------------------------


def test_ledger_holds_under_concurrent_reservations_from_many_connections(state, store) -> None:
    """Eight workers and the root reserve at once, each on its own connection."""
    ledger = Ledger(state)
    ledger.set_limits(max_cost_micros=None, max_tokens=200_000, closing_reserve_pct=10)
    workers = [ledger.create_worker(objective=f"w{i}", areas=[], skills=[], context=[], max_steps=50,
                                    share_pct=10) for i in range(8)]
    for w in workers:
        state.start_worker(w["id"], actor="root")
    sid = state.session().id
    granted: dict[str, list[int]] = {}
    errors: list[BaseException] = []
    start = threading.Barrier(9)

    def spend(actor: str) -> None:
        try:
            with store.open(sid) as own:
                lg = Ledger(own)
                start.wait(WAIT_S)
                mine = granted.setdefault(actor, [])
                while True:
                    try:
                        res = lg.reserve(actor=actor, provider="m", model="m", pricing=None,
                                         input_tokens=700, max_output_tokens=300)
                    except BudgetExhausted:
                        return
                    lg.settle(res, Usage(600, 250))
                    mine.append(850)
        except BaseException as e:  # noqa: BLE001 - reported below
            errors.append(e)

    threads = [threading.Thread(target=spend, args=(a,)) for a in [w["id"] for w in workers] + ["root"]]
    for t in threads:
        t.start()
    for t in threads:
        t.join(60)
    assert not errors

    entries = ledger.entries()
    assert all(e["status"] == "settled" for e in entries)  # every reservation closed exactly once
    assert len(entries) == sum(len(v) for v in granted.values())
    total = sum(e["charged_tokens"] for e in entries)
    assert total <= 180_000  # never past the work budget (closing reserve untouched)
    for w in workers:
        spent = sum(e["charged_tokens"] for e in entries if e["actor"] == w["id"])
        alloc = state.worker(w["id"])["alloc_tokens"]
        assert spent <= alloc and alloc - spent < 2000  # its own allocation, less one call kept to close
    # The root could only use what no worker had earmarked.
    root_spent = sum(e["charged_tokens"] for e in entries if e["actor"] == "root")
    earmarked = sum(state.worker(w["id"])["alloc_tokens"] for w in workers)
    assert root_spent <= 180_000 - earmarked


def test_sessions_use_wal_and_a_lock_timeout_is_reported_as_such(state) -> None:
    """Windows CI once showed "cannot rollback - no transaction is active" instead of the
    real error: BEGIN IMMEDIATE timed out and the rollback of a transaction that never
    started hid it."""
    from droidreaver.assessment.models import Event

    assert state._conn.execute("PRAGMA journal_mode").fetchone()[0] == "wal"
    other = sqlite3.connect(state.dir / "state.db", isolation_level=None)
    other.execute("BEGIN IMMEDIATE")  # another writer holds the lock
    try:
        state._conn.execute("PRAGMA busy_timeout = 50")
        with pytest.raises(sqlite3.OperationalError, match="locked"):
            state.add_event(Event(session_id=state.session().id, actor="t", action="t", result="t"))
        assert not state._conn.in_transaction
    finally:
        other.execute("ROLLBACK")
        other.close()
    state.add_event(Event(session_id=state.session().id, actor="t", action="t", result="ok"))


def test_parallel_workers_cannot_exceed_their_allocations(state) -> None:
    Ledger(state).set_limits(max_cost_micros=None, max_tokens=300_000, closing_reserve_pct=10)
    barrier = threading.Barrier(3)

    # Reported usage stays below what each call reserves (estimated input + max output),
    # as with a provider that honours max_tokens.
    def expensive(req):
        return Reply(tool_calls=(_call("add_question", 1, question="Needs dynamic testing?"),),
                     input_tokens=6_000)

    def worker() -> list[Step]:
        # The first turn overlaps; then each keeps spending until its allocation refuses the next call.
        return [_barrier_step(barrier, Reply(tool_calls=(_call("add_question", 0, question="Start?"),),
                                             input_tokens=6_000))] + [expensive] * 20

    provider = RoutedProvider(
        root=[Reply(tool_calls=tuple(_delegate(i, f"task-{i}", max_steps=12, budget_share_pct=20)
                                     for i in range(3))),
              Reply(tool_calls=(_call("finish", 9, summary="done"),))],
        workers={f"task-{i}": worker() for i in range(3)},
    )
    result = _agent(state, provider, parallel=3, workers=3).run()

    ledger = Ledger(state)
    assert result.reason is StopReason.FINISHED
    for w in state.workers():
        assert w["status"] == WorkerStatus.BUDGET_EXHAUSTED.value
        _, tokens = ledger.worker_usage(w["id"])
        assert 0 < tokens <= w["alloc_tokens"]
    s = ledger.summary()
    assert s["reserved_tokens"] == 0 and s["earmarked_tokens"] == 0
    assert s["settled_tokens"] <= 300_000


_SLOW_RUNS: list[int] = []


def _slow_tool() -> str:
    if get_spec("test.slow_scan") is None:
        def handler(ctx, params):
            _SLOW_RUNS.append(threading.get_ident())
            time.sleep(0.3)
            return ToolOutcome("scanned", data={"value": params.get("target", "")})

        register(ToolSpec(name="test.slow_scan", version="1", description="slow read-only test tool",
                          risk=Risk.READ_ONLY, handler=handler,
                          params={"target": ParamSpec("str", required=False, default="all")}))
    return "test.slow_scan"


def test_identical_tool_calls_from_parallel_workers_run_once(state) -> None:
    tool = _slow_tool()
    _SLOW_RUNS.clear()
    barrier = threading.Barrier(3)
    results: dict[int, dict] = {}

    def worker(i: int) -> list[Step]:
        # Same call; {} and {"target": "all"} are the same request once defaults are filled in.
        args = {"target": "all"} if i else {}
        return [
            _barrier_step(barrier, Reply(tool_calls=(_call("test_slow_scan", i, **args),))),
            lambda req: (results.__setitem__(i, _payloads(req)[-1]),
                         Reply(tool_calls=(_call("finish", 10 + i, summary="ok"),)))[1],
        ]

    provider = RoutedProvider(
        root=[Reply(tool_calls=tuple(_delegate(i, f"task-{i}") for i in range(3))),
              Reply(tool_calls=(_call("finish", 9, summary="done"),))],
        workers={f"task-{i}": worker(i) for i in range(3)},
    )
    _agent(state, provider, tools=DEFAULT_TOOLS + (tool,)).run()

    assert len(_SLOW_RUNS) == 1  # ran once although three workers asked at the same moment
    assert [r["tool"] for r in state.invocations()] == [tool]
    assert sum(1 for r in results.values() if r.get("reused")) == 2
    assert len({r["invocation_id"] for r in results.values()}) == 1
    assert len(state.events(action="agent.tool_reused")) == 2


# -- no lost evidence, cancellation, pause and stop ---------------------------------------


def _stop_scenario(state, trigger: Callable[[CancelToken], None]):
    """Three parallel workers. Two record an observation and then sit in a model call; the
    third triggers a stop once they are there. Returns the run result and, per waiting
    worker, whether the cancellation reached it while it was in that call."""
    apk = _apk(state)
    cancel = CancelToken()
    log: dict = {}
    ready = threading.Barrier(3)  # all three workers are running
    recorded = threading.Barrier(3)  # both waiters have recorded their observation

    def stopper() -> list[Step]:
        def start(req):
            ready.wait(WAIT_S)
            return Reply(tool_calls=(_call("add_question", 1, question="Stopper started"),))

        def trigger_stop(req):
            recorded.wait(WAIT_S)
            trigger(cancel)
            return Reply(tool_calls=(_call("finish", 2, summary="triggered"),))
        return [start, trigger_stop]

    def waiter(key: str) -> list[Step]:
        def start(req):
            ready.wait(WAIT_S)
            return Reply(tool_calls=(_call("apk_inventory", 1, apk=apk),))

        def record(req):
            return Reply(tool_calls=(_call("record_observation", 2, title=f"Kept {key}", detail="d",
                                           component="package", evidence=[_inv(req, "apk.inventory")]),))

        def wait_for_cancel(req):
            recorded.wait(WAIT_S)
            log[key] = cancel._event.wait(WAIT_S)  # True when the cancellation reached this call
            return Reply(tool_calls=(_call("add_question", 3, question="never recorded"),))
        return [start, record, wait_for_cancel]

    provider = RoutedProvider(
        root=[Reply(tool_calls=(_delegate(1, "stopper"), _delegate(2, "waiter-a"), _delegate(3, "waiter-b")))],
        workers={"stopper": stopper(), "waiter-a": waiter("waiter-a"), "waiter-b": waiter("waiter-b")},
    )
    result = _agent(state, provider, parallel=3, workers=3, cancel=cancel).run()
    statuses = {w["objective"].split(":")[0]: w["status"] for w in state.workers()}
    return result, log, statuses


def _assert_nothing_lost(state) -> None:
    titles = sorted(o["title"] for o in state.observations())
    assert titles == ["Kept waiter-a", "Kept waiter-b"]  # recorded before the stop, still there
    assert [q["text"] for q in state.questions()] == ["Stopper started"]
    s = Ledger(state).summary()
    assert s["reserved_tokens"] == 0 and s["earmarked_tokens"] == 0  # nothing outstanding
    assert all(WorkerStatus(w["status"]) not in (WorkerStatus.QUEUED, WorkerStatus.RUNNING)
               for w in state.workers())


def test_ctrl_c_cancellation_reaches_running_workers(state) -> None:
    result, log, statuses = _stop_scenario(state, lambda cancel: cancel.cancel("operator interrupt"))
    assert log == {"waiter-a": True, "waiter-b": True}
    assert result.reason is StopReason.CANCELLED and result.status is SessionStatus.PAUSED
    assert statuses == {"stopper": "cancelled", "waiter-a": "cancelled", "waiter-b": "cancelled"}
    _assert_nothing_lost(state)


def _other_process(state, new: SessionStatus) -> Callable[[CancelToken], None]:
    def trigger(_cancel) -> None:
        with SessionState(state.dir) as other:  # like `session pause` / `session stop` in another terminal
            other.set_status(new, reason="operator")
    return trigger


def test_pause_from_another_process_reaches_running_workers(state) -> None:
    result, log, statuses = _stop_scenario(state, _other_process(state, SessionStatus.PAUSED))
    assert log == {"waiter-a": True, "waiter-b": True}  # the root's watch cancelled them mid-call
    assert result.reason is StopReason.SESSION_INACTIVE and result.status is SessionStatus.PAUSED
    assert state.events(action="worker.cancel_requested")
    assert statuses == {"stopper": "completed", "waiter-a": "cancelled", "waiter-b": "cancelled"}
    _assert_nothing_lost(state)


def test_stop_from_another_process_reaches_running_workers_and_ends_partial(state) -> None:
    result, log, _ = _stop_scenario(state, _other_process(state, SessionStatus.STOPPING))
    assert log == {"waiter-a": True, "waiter-b": True}
    assert result.reason is StopReason.SESSION_INACTIVE and result.status is SessionStatus.PARTIAL
    _assert_nothing_lost(state)


def test_a_crashing_worker_stops_the_others_and_leaves_no_active_worker(state, monkeypatch) -> None:
    ready = threading.Barrier(2)
    cancel = CancelToken()
    log: dict = {}

    def boom(req):
        ready.wait(WAIT_S)
        raise RuntimeError("bug in a worker")

    def patient(req):
        ready.wait(WAIT_S)
        log["cancelled"] = cancel._event.wait(WAIT_S)
        return Reply(tool_calls=(_call("finish", 1, summary="x"),))

    provider = RoutedProvider(
        root=[Reply(tool_calls=(_delegate(1, "crasher"), _delegate(2, "patient")))],
        workers={"crasher": [boom], "patient": [patient]},
    )
    with pytest.raises(RuntimeError, match="bug in a worker"):
        _agent(state, provider, parallel=2, workers=2, cancel=cancel).run()
    assert log["cancelled"] is True
    statuses = sorted(w["status"] for w in state.workers())
    assert statuses == ["cancelled", "failed"]
    assert state.session().status is SessionStatus.PAUSED
    assert Ledger(state).summary()["reserved_tokens"] == 0


# -- no recursive spawning ------------------------------------------------------------------


def test_parallel_workers_cannot_spawn_workers(state) -> None:
    barrier = threading.Barrier(3)

    def worker(i: int) -> list[Step]:
        return [
            _barrier_step(barrier, Reply(tool_calls=(_call("delegate", 1, objective="grandchild"),))),
            Reply(tool_calls=(_call("finish", 2, summary="ok"),)),
        ]

    provider = RoutedProvider(
        root=[Reply(tool_calls=tuple(_delegate(i, f"task-{i}") for i in range(3))),
              Reply(tool_calls=(_call("finish", 9, summary="done"),))],
        workers={f"task-{i}": worker(i) for i in range(3)},
    )
    _agent(state, provider, workers=8).run()
    assert len(state.workers()) == 3  # no grandchildren
    refused = state.events(action="worker.spawn_refused")
    assert len(refused) == 3 and {e.actor for e in refused} == {w["id"] for w in state.workers()}
    assert "grandchild" not in json.dumps([w["objective"] for w in state.workers()])


# -- minimum budget per worker --------------------------------------------------------------


def test_minimum_allocation_raises_small_shares_and_refuses_when_too_little_is_left(state) -> None:
    ledger = Ledger(state)
    ledger.set_limits(max_cost_micros=None, max_tokens=100_000, closing_reserve_pct=0)
    w = ledger.create_worker(objective="a", areas=[], skills=[], context=[], max_steps=2, share_pct=5,
                             min_tokens=20_000)
    assert w["alloc_tokens"] == 20_000  # 5 % would be 5,000; raised to the floor
    ledger.create_worker(objective="b", areas=[], skills=[], context=[], max_steps=2, share_pct=100,
                         min_tokens=20_000)  # takes the remaining 80,000
    with pytest.raises(BudgetExhausted, match="needs at least 20,000"):
        ledger.create_worker(objective="c", areas=[], skills=[], context=[], max_steps=2, share_pct=50,
                             min_tokens=20_000)
    ledger.set_limits(max_cost_micros=1_000_000, max_tokens=None, closing_reserve_pct=0)
    with pytest.raises(BudgetExhausted, match="cost"):
        ledger.create_worker(objective="d", areas=[], skills=[], context=[], max_steps=2, share_pct=50,
                             min_cost_micros=2_000_000)


def test_root_cannot_create_a_worker_too_small_to_make_calls(state) -> None:
    Ledger(state).set_limits(max_cost_micros=None, max_tokens=30_000, closing_reserve_pct=0)
    seen: dict = {}
    provider = RoutedProvider(root=[
        Reply(tool_calls=(_delegate(1, "tiny", budget_share_pct=10),)),
        lambda req: (seen.__setitem__("r", _payloads(req)[-1]),
                     Reply(tool_calls=(_call("finish", 2, summary="x"),)))[1],
    ])
    agent = _agent(state, provider, limits=AgentLimits(max_workers=2, max_output_tokens=1024, worker_min_calls=8))
    agent.run()
    assert seen["r"]["status"] == "refused" and "needs at least" in seen["r"]["error"]
    assert state.workers() == []


def test_worker_floor_follows_limits_and_pricing(state) -> None:
    from droidreaver.providers import Pricing

    flat = Pricing.from_mapping({"input_per_mtok": 1, "output_per_mtok": 1})
    a = _agent(state, RoutedProvider(root=[]), limits=AgentLimits(max_workers=1, worker_min_calls=2))
    cost, tokens = a._worker_floor()
    assert cost is None and tokens > 2 * 4096
    b = _agent(state, RoutedProvider(root=[]), pricing=flat, limits=AgentLimits(max_workers=1, worker_min_calls=2))
    cost, tokens2 = b._worker_floor()
    assert tokens2 == tokens and cost == tokens  # $1 per million tokens: one token is one micro-USD
    c = _agent(state, RoutedProvider(root=[]), limits=AgentLimits(max_workers=1, worker_min_calls=0))
    assert c._worker_floor() == (None, None)


# -- tool runs per actor, schema migration, report ------------------------------------------------


def test_tool_runs_are_recorded_under_the_actor(state) -> None:
    from droidreaver.assessment.gateway import ToolGateway

    gw = ToolGateway(state)
    r1 = gw.invoke("apk.inventory", {"apk": _apk(state)}, actor="w-x")
    r2 = gw.invoke("apk.inventory", {"apk": _apk(state)})
    assert state.invocation(r1.invocation_id)["actor"] == "w-x"
    assert state.invocation(r2.invocation_id)["actor"] == "system"
    assert [e.actor for e in state.events(action="tool.invoked")] == ["w-x", "system"]


def test_schema_v5_databases_gain_the_invocation_actor_column(state) -> None:
    from droidreaver.assessment.gateway import ToolGateway

    db = state.dir / "state.db"
    gw_result = ToolGateway(state).invoke("apk.inventory", {"apk": _apk(state)})
    # Rebuild tool_invocations the way schema v5 created it (no actor column).
    raw = sqlite3.connect(db)
    raw.executescript(
        "CREATE TABLE old AS SELECT id, session_id, tool, tool_version, status, started_at, finished_at,"
        " params_json, result_json FROM tool_invocations; DROP TABLE tool_invocations;"
        " ALTER TABLE old RENAME TO tool_invocations;"
    )
    raw.close()
    with SessionState(state.dir) as reopened:
        assert reopened.invocation(gw_result.invocation_id)["actor"] == "system"
        cols = [r["name"] for r in reopened._conn.execute("PRAGMA table_info(tool_invocations)")]
        assert cols.count("actor") == 1
        version = reopened._conn.execute("SELECT value FROM meta WHERE key = 'schema_version'").fetchone()[0]
        assert version == str(SCHEMA_VERSION)
    with SessionState(state.dir) as again:  # idempotent
        assert again.invocations()[0]["actor"] == "system"


def test_report_counts_tool_runs_per_worker(state) -> None:
    apk = _apk(state)
    provider = RoutedProvider(
        root=[Reply(tool_calls=(_call("apk_manifest", 1, apk=apk),)),
              Reply(tool_calls=(_delegate(2, "task-a"), _delegate(3, "task-b"))),
              Reply(tool_calls=(_call("finish", 9, summary="done"),))],
        workers={
            "task-a": [Reply(tool_calls=(_call("apk_inventory", 4, apk=apk),)),
                       Reply(tool_calls=(_call("finish", 5, summary="a"),))],
            "task-b": [Reply(tool_calls=(_call("finish", 6, summary="b"),))],
        },
    )
    _agent(state, provider, parallel=2).run()
    report = build_report(state)
    assert [w["tool_runs"] for w in report["workers"]] == [1, 0]
    assert report["format_version"] == "14"
    md = render_markdown(report)
    assert "| Tool runs |" in md


# -- CLI --------------------------------------------------------------------------------------


def _cli_env(monkeypatch, tmp_path: Path):
    from click.testing import CliRunner

    from droidreaver import session_cli
    from droidreaver.cli import main

    store = SessionStore(tmp_path / "cli-sessions")
    cfg = {"settings": {}, "agent": {"provider": "mock", "model": "m"}}
    monkeypatch.setattr(session_cli, "_store", lambda: (store, cfg))
    apk = tmp_path / "cli.apk"
    apk.write_bytes(fixture_apk())

    def cli(*args: str):
        return CliRunner().invoke(main, ["--no-banner", "session", *args])

    assert cli("init", str(apk), "--package", PKG, "--authorized-by", "lab", "--yes").exit_code == 0
    return store, cli


def test_cli_run_with_parallel_workers(monkeypatch, tmp_path: Path) -> None:
    from droidreaver.providers import factory

    store, cli = _cli_env(monkeypatch, tmp_path)
    [sid] = store.list_ids()
    assert cli("budget", sid, "--tokens", "1000000", "--yes").exit_code == 0
    provider = RoutedProvider(
        root=[Reply(tool_calls=(_delegate(1, "task-a", max_steps=1), _delegate(2, "task-b", max_steps=1))),
              Reply(tool_calls=(_call("finish", 3, summary="done"),))],
        workers={"task-a": [Reply(tool_calls=(_call("finish", 4, summary="a"),))],
                 "task-b": [Reply(tool_calls=(_call("finish", 5, summary="b"),))]},
    )
    monkeypatch.setattr(factory, "build_provider", lambda settings, env=None: provider)
    r = cli("run", sid, "--yes", "--workers", "2", "--parallel", "2")
    assert r.exit_code == 0, r.output
    assert "up to 2 at a time" in " ".join(r.output.replace("│", " ").split())  # the panel wraps lines
    with store.open(sid) as st:
        assert [w["status"] for w in st.workers()] == ["completed", "completed"]
        started = st.events(action="agent.started")[-1]
        assert started.data["limits"]["max_parallel_workers"] == 2
    assert cli("run", sid, "--yes", "--parallel", "-1").exit_code == 2  # out of range


def test_cli_pause(monkeypatch, tmp_path: Path) -> None:
    store, cli = _cli_env(monkeypatch, tmp_path)
    [sid] = store.list_ids()
    r = cli("pause", sid)
    assert r.exit_code == 1 and "Only a running session" in r.output
    with store.open(sid) as st:
        st.set_status(SessionStatus.RUNNING, reason="t")
    r = cli("pause")  # latest session by default
    assert r.exit_code == 0, r.output
    with store.open(sid) as st:
        assert st.session().status is SessionStatus.PAUSED
        ev = st.events(action="session.status")[-1]
        assert ev.actor == "operator" and ev.data["reason"] == "paused by operator"


# -- delegation guidance and visibility (after the first live run) ------------------------------


def test_root_is_told_to_delegate_open_areas_when_workers_are_enabled(state) -> None:
    seen: list = []

    def capture(req):
        seen.append(req)
        return Reply(tool_calls=(_call("finish", 1, summary="x"),))

    _agent(state, RoutedProvider(root=[capture]), parallel=2, workers=2).run()
    system, briefing = seen[0].messages[0].content, seen[0].messages[1].content
    assert "expects you to use them" in system and "in the same turn" in system
    assert "Expected areas not yet recorded (candidates for workers): identity, app-flags" in briefing


def test_delegation_guidance_is_absent_without_workers(state) -> None:
    seen: list = []

    def capture(req):
        seen.append(req)
        return Reply(tool_calls=(_call("finish", 1, summary="x"),))

    _agent(state, RoutedProvider(root=[capture]), limits=AgentLimits()).run()
    assert "expects you to use them" not in seen[0].messages[0].content
    assert "candidates for workers" not in seen[0].messages[1].content


def test_report_shows_workers_allowed_and_flags_unused_delegation(state) -> None:
    _agent(state, RoutedProvider(root=[Reply(tool_calls=(_call("finish", 1, summary="x"),))]),
           parallel=2, workers=2).run()
    report = build_report(state)
    assert report["runs"][0]["workers_allowed"] == 2 and report["runs"][0]["workers_used"] == 0
    assert any("did not delegate" in item for item in report["limitations"])
    assert "| 0 / 2 (up to 2 in parallel) |" in render_markdown(report)


def test_report_shows_delegation_off_and_used(state) -> None:
    # First run without workers stops on no progress (paused); the second, with workers, resumes it.
    _agent(state, RoutedProvider(root=[Reply(tool_calls=(_call("add_question", 1, question="q?"),)),
                                       Reply("idle"), Reply("idle"), Reply("idle")]),
           limits=AgentLimits()).run()
    provider = RoutedProvider(
        root=[Reply(tool_calls=(_delegate(1, "task-a"),)), Reply(tool_calls=(_call("finish", 2, summary="d"),))],
        workers={"task-a": [Reply(tool_calls=(_call("finish", 3, summary="a"),))]},
    )
    _agent(state, provider, parallel=1, workers=2).run()
    report = build_report(state)
    assert [(r["workers_allowed"], r["workers_used"]) for r in report["runs"]] == [(0, 0), (2, 1)]
    assert not any("did not delegate" in item for item in report["limitations"])
    md = render_markdown(report)
    assert "| off |" in md and "| 1 / 2 |" in md
