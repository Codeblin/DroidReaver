"""Session budget ledger (blueprint 05).

Every model request is bracketed by a reservation and a settlement:

1. ``reserve`` atomically sets aside the *maximum* the call could cost, using
   operator-entered pricing and the request's output limit. It runs inside a
   ``BEGIN IMMEDIATE`` transaction, so concurrent workers (each with their own
   connection) cannot spend the same remaining budget.
2. ``settle`` records provider-reported usage and releases the unused part.
   Unknown usage is charged at the reserved amount (fail closed).
3. ``release`` returns a reservation that was never sent.

Money is stored as integer micro-USD. Outstanding reservations from a crashed
run are charged, never replayed (``reconcile_interrupted``).

Limits only change by explicit operator action, and each change is an event.

Delegated workers (M5) get an allocation carved out of the remaining work
budget when they are created (``create_worker``). Until a worker ends, the
unspent part of its allocation is earmarked: other actors cannot reserve it, and
the worker itself cannot reserve more than its allocation. So two workers can
never spend the same remaining budget.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from decimal import Decimal
from enum import Enum
from typing import Any

from droidreaver.assessment.models import (
    WORKER_ACTIVE,
    Event,
    WorkerStatus,
    new_id,
    utc_now,
)
from droidreaver.assessment.store import SessionState
from droidreaver.providers.base import Pricing, Usage, UsageSource

DEFAULT_CLOSING_RESERVE_PCT = 10


class Purpose(str, Enum):
    WORK = "work"  # investigation; may not touch the closing reserve
    CLOSING = "closing"  # consolidation / reporting; may use the closing reserve


class LedgerStatus(str, Enum):
    RESERVED = "reserved"
    SETTLED = "settled"
    RELEASED = "released"
    FAILED = "failed"  # sent but errored; charged
    INTERRUPTED = "interrupted"  # found outstanding after a crash; charged


class LedgerError(RuntimeError):
    pass


class BudgetExhausted(LedgerError):
    """A normal terminal condition: stop issuing new model calls."""


class PricingRequired(LedgerError):
    """A money limit is set but this model has no pricing; refuse rather than guess."""


@dataclass(frozen=True)
class BudgetLimits:
    max_cost_micros: int | None = None
    max_tokens: int | None = None
    closing_reserve_pct: int = DEFAULT_CLOSING_RESERVE_PCT

    def to_dict(self) -> dict[str, Any]:
        return {
            "max_cost_usd": micros_to_usd(self.max_cost_micros),
            "max_tokens": self.max_tokens,
            "closing_reserve_pct": self.closing_reserve_pct,
        }


@dataclass(frozen=True)
class Reservation:
    id: str
    actor: str
    purpose: Purpose
    provider: str
    model: str
    cost_micros: int | None
    tokens: int
    pricing: Pricing | None


def usd_to_micros(usd: Decimal | float | str | None) -> int | None:
    if usd is None:
        return None
    value = Decimal(str(usd))
    if value < 0:
        raise ValueError("budget must not be negative")
    return int(value * 1_000_000)


def micros_to_usd(micros: int | None) -> str | None:
    if micros is None:
        return None
    return f"{Decimal(micros) / Decimal(1_000_000):.6f}"


class Ledger:
    def __init__(self, state: SessionState) -> None:
        self.state = state
        self._session_id = state.session().id

    # -- limits --------------------------------------------------------------

    def limits(self) -> BudgetLimits:
        row = self.state._conn.execute("SELECT * FROM budget_limits WHERE id = 1").fetchone()
        if row is None:
            return BudgetLimits()
        return BudgetLimits(row["max_cost_micros"], row["max_tokens"], row["closing_reserve_pct"])

    def set_limits(
        self,
        *,
        max_cost_micros: int | None,
        max_tokens: int | None,
        closing_reserve_pct: int = DEFAULT_CLOSING_RESERVE_PCT,
        actor: str = "operator",
        reason: str = "",
    ) -> BudgetLimits:
        if max_cost_micros is not None and max_cost_micros < 0:
            raise LedgerError("max cost must not be negative")
        if max_tokens is not None and max_tokens < 0:
            raise LedgerError("max tokens must not be negative")
        if not 0 <= closing_reserve_pct <= 50:
            raise LedgerError("closing reserve must be between 0 and 50 percent")
        old = self.limits()
        new = BudgetLimits(max_cost_micros, max_tokens, closing_reserve_pct)
        with self.state._tx() as c:
            c.execute(
                "INSERT INTO budget_limits(id, max_cost_micros, max_tokens, closing_reserve_pct, updated_at)"
                " VALUES (1, ?, ?, ?, ?) ON CONFLICT(id) DO UPDATE SET"
                " max_cost_micros = excluded.max_cost_micros, max_tokens = excluded.max_tokens,"
                " closing_reserve_pct = excluded.closing_reserve_pct, updated_at = excluded.updated_at",
                (max_cost_micros, max_tokens, closing_reserve_pct, utc_now()),
            )
            self.state._append_event(
                c,
                Event(
                    session_id=self._session_id,
                    actor=actor,
                    action="budget.limits",
                    result="ok",
                    data={"from": old.to_dict(), "to": new.to_dict(), "reason": reason},
                ),
            )
        return new

    # -- accounting ----------------------------------------------------------

    @staticmethod
    def _committed(c, actor: str | None = None) -> tuple[int, int]:
        """Cost and tokens already spent or set aside (micro-USD, tokens), optionally for one actor."""
        sql = (
            "SELECT"
            " COALESCE(SUM(CASE WHEN status = 'reserved' THEN COALESCE(reserved_cost_micros, 0)"
            "                   ELSE COALESCE(cost_micros, 0) END), 0) AS cost,"
            " COALESCE(SUM(CASE WHEN status = 'reserved' THEN reserved_tokens"
            "                   ELSE COALESCE(charged_tokens, 0) END), 0) AS tokens"
            " FROM usage_ledger WHERE status != 'released'"
        )
        row = c.execute(sql + " AND actor = ?", (actor,)).fetchone() if actor else c.execute(sql).fetchone()
        return int(row["cost"]), int(row["tokens"])

    @classmethod
    def _earmarked(cls, c, *, exclude: str | None = None) -> tuple[int, int]:
        """Unspent allocations of active workers (other than ``exclude``)."""
        cost = tokens = 0
        active = [s.value for s in WORKER_ACTIVE]
        for w in c.execute(
            "SELECT id, alloc_cost_micros, alloc_tokens FROM workers WHERE status IN (?, ?)", active
        ):
            if w["id"] == exclude:
                continue
            spent_cost, spent_tokens = cls._committed(c, w["id"])
            if w["alloc_cost_micros"] is not None:
                cost += max(w["alloc_cost_micros"] - spent_cost, 0)
            if w["alloc_tokens"] is not None:
                tokens += max(w["alloc_tokens"] - spent_tokens, 0)
        return cost, tokens

    def reserve(
        self,
        *,
        actor: str,
        provider: str,
        model: str,
        pricing: Pricing | None,
        input_tokens: int,
        max_output_tokens: int,
        purpose: Purpose = Purpose.WORK,
    ) -> Reservation:
        limits = self.limits()
        if limits.max_cost_micros is not None and pricing is None:
            raise PricingRequired(
                f"a money limit is set but there is no pricing for {provider}/{model}; "
                "add it under [agent.pricing] or use a token-only budget"
            )
        cost = pricing.max_cost_micros(input_tokens, max_output_tokens) if pricing else None
        tokens = input_tokens + max_output_tokens
        res = Reservation(new_id("u"), actor, purpose, provider, model, cost, tokens, pricing)

        exhausted: str | None = None
        with self.state._tx() as c:
            spent_cost, spent_tokens = self._committed(c)
            held_cost, held_tokens = self._earmarked(c, exclude=actor)
            spent_cost += held_cost
            spent_tokens += held_tokens
            keep = 0 if purpose is Purpose.CLOSING else limits.closing_reserve_pct
            exhausted = self._allocation_problem(c, actor, cost, tokens, purpose)
            if exhausted is None and limits.max_cost_micros is not None:
                available = limits.max_cost_micros * (100 - keep) // 100
                if spent_cost + (cost or 0) > available:
                    exhausted = (
                        f"cost: {micros_to_usd(spent_cost)} committed + {micros_to_usd(cost)} requested "
                        f"> {micros_to_usd(available)} available for {purpose.value}"
                    )
            if exhausted is None and limits.max_tokens is not None:
                available = limits.max_tokens * (100 - keep) // 100
                if spent_tokens + tokens > available:
                    exhausted = (
                        f"tokens: {spent_tokens} committed + {tokens} requested "
                        f"> {available} available for {purpose.value}"
                    )
            if exhausted is None:
                c.execute(
                    "INSERT INTO usage_ledger(id, session_id, actor, purpose, provider, model, status,"
                    " reserved_at, reserved_cost_micros, reserved_tokens, pricing_json)"
                    " VALUES (?, ?, ?, ?, ?, ?, 'reserved', ?, ?, ?, ?)",
                    (
                        res.id,
                        self._session_id,
                        actor,
                        purpose.value,
                        provider,
                        model,
                        utc_now(),
                        cost,
                        tokens,
                        json.dumps(pricing.to_dict()) if pricing else None,
                    ),
                )
            else:
                self.state._append_event(
                    c,
                    Event(
                        session_id=self._session_id,
                        actor=actor,
                        action="budget.exhausted",
                        result="refused",
                        data={"detail": exhausted, "purpose": purpose.value},
                    ),
                )
        if exhausted:
            raise BudgetExhausted(exhausted)
        return res

    def _allocation_problem(self, c, actor: str, cost: int | None, tokens: int, purpose: Purpose) -> str | None:
        """Why a worker may not reserve this much, or None. Non-workers have no allocation.

        After its first call a worker keeps enough of its allocation for one more call of the same size,
        so it can still record its results when the money for investigating runs out.
        """
        w = c.execute("SELECT status, alloc_cost_micros, alloc_tokens FROM workers WHERE id = ?",
                      (actor,)).fetchone()
        if w is None:
            return None
        if WorkerStatus(w["status"]) is not WorkerStatus.RUNNING:
            return f"worker {actor} is {w['status']}; no new model calls"
        spent_cost, spent_tokens = self._committed(c, actor)
        keep = 1 if purpose is Purpose.WORK and spent_tokens else 0
        if w["alloc_cost_micros"] is not None and spent_cost + (cost or 0) * (1 + keep) > w["alloc_cost_micros"]:
            return (f"worker allocation (cost): {micros_to_usd(spent_cost)} committed + "
                    f"{micros_to_usd(cost)} requested{' + the same kept to close' if keep else ''} > "
                    f"{micros_to_usd(w['alloc_cost_micros'])}")
        if w["alloc_tokens"] is not None and spent_tokens + tokens * (1 + keep) > w["alloc_tokens"]:
            return (f"worker allocation (tokens): {spent_tokens} committed + {tokens} requested"
                    f"{' + the same kept to close' if keep else ''} > {w['alloc_tokens']}")
        return None

    # -- delegated workers -----------------------------------------------------

    def create_worker(
        self,
        *,
        objective: str,
        areas: list[str],
        skills: list[str],
        context: list[str],
        max_steps: int | None,
        share_pct: int | None,
        actor: str = "root",
        min_cost_micros: int | None = None,
        min_tokens: int | None = None,
    ) -> dict[str, Any]:
        """Queue a worker with an allocation of ``share_pct`` of the remaining work budget.

        The allocation is computed and stored in one transaction, so it can only
        come out of budget nobody else has committed or earmarked.

        With ``share_pct`` None the worker has no allocation of its own: it spends from the session
        budget like every other agent, until that is used up.

        ``min_cost_micros`` / ``min_tokens`` are a floor: a share smaller than the
        floor is raised to it when that much is free, and the worker is refused
        when it is not, instead of creating a worker that cannot make a call.
        """
        if share_pct is not None and not 1 <= share_pct <= 100:
            raise LedgerError("share must be between 1 and 100 percent")
        if max_steps is not None and max_steps < 1:
            raise LedgerError("a worker needs at least one step")
        limits = self.limits()  # without a session limit the worker has no allocation either
        wid = new_id("w")
        with self.state._tx() as c:
            spent_cost, spent_tokens = self._committed(c)
            held_cost, held_tokens = self._earmarked(c)
            keep = limits.closing_reserve_pct
            alloc_cost = alloc_tokens = None
            problem = None
            if limits.max_cost_micros is not None:
                free = max(limits.max_cost_micros * (100 - keep) // 100 - spent_cost - held_cost, 0)
                alloc_cost = free * (100 if share_pct is None else share_pct) // 100
                if min_cost_micros and alloc_cost < min_cost_micros:
                    if free >= min_cost_micros:
                        alloc_cost = min_cost_micros
                    else:
                        problem = (f"not enough work budget (cost) left for a worker: {micros_to_usd(free)} free, "
                                   f"a worker needs at least {micros_to_usd(min_cost_micros)}")
                if problem is None and alloc_cost <= 0:
                    problem = "no work budget (cost) left to allocate"
            if problem is None and limits.max_tokens is not None:
                free = max(limits.max_tokens * (100 - keep) // 100 - spent_tokens - held_tokens, 0)
                alloc_tokens = free * (100 if share_pct is None else share_pct) // 100
                if min_tokens and alloc_tokens < min_tokens:
                    if free >= min_tokens:
                        alloc_tokens = min_tokens
                    else:
                        problem = (f"not enough work budget (tokens) left for a worker: {free:,} free, "
                                   f"a worker needs at least {min_tokens:,}")
                if problem is None and alloc_tokens <= 0:
                    problem = "no work budget (tokens) left to allocate"
            if share_pct is None:
                alloc_cost = alloc_tokens = None
            if problem is None:
                c.execute(
                    "INSERT INTO workers(id, session_id, objective, areas_json, skills_json, context_json,"
                    " status, max_steps, alloc_cost_micros, alloc_tokens, created_at)"
                    " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (wid, self._session_id, objective, json.dumps(areas), json.dumps(skills),
                     json.dumps(context), WorkerStatus.QUEUED.value, max_steps or 0, alloc_cost, alloc_tokens,
                     utc_now()),
                )
            self.state._append_event(
                c,
                Event(
                    session_id=self._session_id,
                    actor=actor,
                    action="worker.created" if problem is None else "worker.refused",
                    result="queued" if problem is None else "refused",
                    correlation_id=wid if problem is None else "",
                    data={"objective": objective[:200], "max_steps": max_steps, "share_pct": share_pct,
                          "min_cost_usd": micros_to_usd(min_cost_micros), "min_tokens": min_tokens,
                          "alloc_cost_usd": micros_to_usd(alloc_cost), "alloc_tokens": alloc_tokens,
                          **({"reason": problem} if problem else {})},
                ),
            )
        if problem:
            raise BudgetExhausted(problem)
        worker = self.state.worker(wid)
        assert worker is not None
        return worker

    def worker_usage(self, worker_id: str) -> tuple[int, int]:
        """(cost micro-USD, tokens) committed by one worker."""
        return self._committed(self.state._conn, worker_id)

    def _close(
        self,
        res: Reservation,
        status: LedgerStatus,
        *,
        usage: Usage | None,
        cost: int | None,
        tokens: int,
        error: str = "",
    ) -> None:
        with self.state._tx() as c:
            cur = c.execute(
                "UPDATE usage_ledger SET status = ?, settled_at = ?, input_tokens = ?, output_tokens = ?,"
                " cached_input_tokens = ?, reasoning_tokens = ?, usage_source = ?, cost_micros = ?,"
                " charged_tokens = ?, error = ? WHERE id = ? AND status = 'reserved'",
                (
                    status.value,
                    utc_now(),
                    usage.input_tokens if usage else None,
                    usage.output_tokens if usage else None,
                    usage.cached_input_tokens if usage else None,
                    usage.reasoning_tokens if usage else None,
                    usage.source.value if usage else UsageSource.UNKNOWN.value,
                    cost,
                    tokens,
                    error[:500] or None,
                    res.id,
                ),
            )
            if cur.rowcount != 1:
                raise LedgerError(f"reservation {res.id} is not outstanding")

    def settle(self, res: Reservation, usage: Usage) -> int | None:
        """Record actual usage. Returns the charged cost in micro-USD (None if unpriced)."""
        if usage.source is UsageSource.UNKNOWN:
            self._close(res, LedgerStatus.SETTLED, usage=usage, cost=res.cost_micros, tokens=res.tokens)
            return res.cost_micros
        cost = res.pricing.cost_micros(usage) if res.pricing else None
        self._close(res, LedgerStatus.SETTLED, usage=usage, cost=cost, tokens=usage.total_tokens)
        return cost

    def fail(self, res: Reservation, *, error: str, sent: bool, usage: Usage | None = None) -> None:
        """Close a reservation whose call failed. Unsent calls cost nothing."""
        if not sent:
            self._close(res, LedgerStatus.RELEASED, usage=None, cost=0, tokens=0, error=error)
        elif usage is not None and usage.source is not UsageSource.UNKNOWN:
            cost = res.pricing.cost_micros(usage) if res.pricing else None
            self._close(res, LedgerStatus.FAILED, usage=usage, cost=cost, tokens=usage.total_tokens, error=error)
        else:
            self._close(res, LedgerStatus.FAILED, usage=None, cost=res.cost_micros, tokens=res.tokens, error=error)

    def release(self, res: Reservation, reason: str = "") -> None:
        self._close(res, LedgerStatus.RELEASED, usage=None, cost=0, tokens=0, error=reason)

    def reconcile_interrupted(self, *, actor: str = "system") -> int:
        """Charge reservations left outstanding by a crash. Never replays the call."""
        with self.state._tx() as c:
            rows = c.execute("SELECT id FROM usage_ledger WHERE status = 'reserved'").fetchall()
            c.execute(
                "UPDATE usage_ledger SET status = 'interrupted', settled_at = ?, usage_source = 'unknown',"
                " cost_micros = reserved_cost_micros, charged_tokens = reserved_tokens,"
                " error = 'interrupted before settlement' WHERE status = 'reserved'",
                (utc_now(),),
            )
            if rows:
                self.state._append_event(
                    c,
                    Event(
                        session_id=self._session_id,
                        actor=actor,
                        action="budget.reconciled",
                        result="ok",
                        data={"interrupted": [r["id"] for r in rows]},
                    ),
                )
        return len(rows)

    # -- reporting -----------------------------------------------------------

    def entries(self) -> list[dict[str, Any]]:
        return [dict(r) for r in self.state._conn.execute("SELECT * FROM usage_ledger ORDER BY reserved_at")]

    def history(self) -> list[tuple[str, int, int]]:
        """(time, cost in micro-USD, tokens) of every charged model call, oldest first."""
        return [(r["settled_at"], r["cost"], r["tokens"]) for r in self.state._conn.execute(
            "SELECT settled_at, COALESCE(cost_micros, 0) AS cost, COALESCE(charged_tokens, 0) AS tokens"
            " FROM usage_ledger WHERE status != 'reserved' AND settled_at IS NOT NULL ORDER BY settled_at, rowid")]

    def summary(self) -> dict[str, Any]:
        c = self.state._conn
        limits = self.limits()
        committed_cost, committed_tokens = self._committed(c)
        held_cost, held_tokens = self._earmarked(c)
        row = c.execute(
            "SELECT"
            " COALESCE(SUM(CASE WHEN status != 'reserved' THEN COALESCE(cost_micros, 0) END), 0) AS settled_cost,"
            " COALESCE(SUM(CASE WHEN status = 'reserved' THEN COALESCE(reserved_cost_micros, 0) END), 0)"
            "   AS reserved_cost,"
            " COALESCE(SUM(CASE WHEN status != 'reserved' THEN COALESCE(charged_tokens, 0) END), 0)"
            "   AS settled_tokens,"
            " COALESCE(SUM(CASE WHEN status = 'reserved' THEN reserved_tokens END), 0) AS reserved_tokens,"
            " COALESCE(SUM(input_tokens), 0) AS input_tokens,"
            " COALESCE(SUM(output_tokens), 0) AS output_tokens,"
            " COALESCE(SUM(cached_input_tokens), 0) AS cached_input_tokens,"
            " SUM(CASE WHEN usage_source = 'unknown' AND status != 'released' THEN 1 ELSE 0 END) AS unknown_usage,"
            " SUM(CASE WHEN cost_micros IS NULL AND status IN ('settled', 'failed') THEN 1 ELSE 0 END)"
            "   AS unpriced_calls"
            " FROM usage_ledger"
        ).fetchone()
        by_status = {
            r["status"]: r["n"]
            for r in c.execute("SELECT status, COUNT(*) AS n FROM usage_ledger GROUP BY status")
        }
        by_actor = {
            r["actor"]: {"calls": r["n"], "cost_usd": micros_to_usd(r["cost"]), "tokens": r["tokens"]}
            for r in c.execute(
                "SELECT actor, COUNT(*) AS n, COALESCE(SUM(cost_micros), 0) AS cost,"
                " COALESCE(SUM(charged_tokens), 0) AS tokens FROM usage_ledger GROUP BY actor"
            )
        }
        return {
            "limits": limits.to_dict(),
            "settled_cost_usd": micros_to_usd(row["settled_cost"]),
            "reserved_cost_usd": micros_to_usd(row["reserved_cost"]),
            "remaining_cost_usd": micros_to_usd(max(limits.max_cost_micros - committed_cost, 0))
            if limits.max_cost_micros is not None
            else None,
            "settled_tokens": row["settled_tokens"],
            "reserved_tokens": row["reserved_tokens"],
            "remaining_tokens": max(limits.max_tokens - committed_tokens, 0)
            if limits.max_tokens is not None
            else None,
            "input_tokens": row["input_tokens"],
            "output_tokens": row["output_tokens"],
            "cached_input_tokens": row["cached_input_tokens"],
            "unknown_usage_calls": row["unknown_usage"] or 0,
            "unpriced_calls": row["unpriced_calls"] or 0,
            "calls_by_status": by_status,
            "by_actor": by_actor,
            "earmarked_cost_usd": micros_to_usd(held_cost),
            "earmarked_tokens": held_tokens,
        }
