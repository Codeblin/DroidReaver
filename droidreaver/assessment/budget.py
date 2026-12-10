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
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from decimal import Decimal
from enum import Enum
from typing import Any

from droidreaver.assessment.models import Event, new_id, utc_now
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
    def _committed(c) -> tuple[int, int]:
        """Cost and tokens already spent or set aside (micro-USD, tokens)."""
        row = c.execute(
            "SELECT"
            " COALESCE(SUM(CASE WHEN status = 'reserved' THEN COALESCE(reserved_cost_micros, 0)"
            "                   ELSE COALESCE(cost_micros, 0) END), 0) AS cost,"
            " COALESCE(SUM(CASE WHEN status = 'reserved' THEN reserved_tokens"
            "                   ELSE COALESCE(charged_tokens, 0) END), 0) AS tokens"
            " FROM usage_ledger WHERE status != 'released'"
        ).fetchone()
        return int(row["cost"]), int(row["tokens"])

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
            keep = 0 if purpose is Purpose.CLOSING else limits.closing_reserve_pct
            if limits.max_cost_micros is not None:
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

    def summary(self) -> dict[str, Any]:
        c = self.state._conn
        limits = self.limits()
        committed_cost, committed_tokens = self._committed(c)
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
        }
