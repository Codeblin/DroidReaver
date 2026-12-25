"""Live view of a session (M7 slice 1, blueprint 09).

``snapshot`` reads a session into plain data; ``render`` turns that data into a
rich renderable. The view is an observer only: it reads the session database
(WAL mode, so it never blocks the runner), never takes the runner lock and never
changes a record. ``LiveObserver`` refreshes a ``rich.live.Live`` from its own
thread and its own database connection, so the agent's thread is untouched.

Titles, tasks and notes shown here were written by the model or come from the
APK; they are rendered as plain text, never as markup.
"""

from __future__ import annotations

import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from rich.console import Group
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from droidreaver.assessment.budget import Ledger
from droidreaver.assessment.depth import profile_for
from droidreaver.assessment.models import ApprovalStatus, SessionStatus, WorkerStatus
from droidreaver.assessment.store import SessionState

RECENT_EVENTS = 12
TEXT_CAP = 90

# The live view refreshes several times a second. It must never re-read the whole
# (growing) event table each tick, so snapshot reads only the current run's events,
# keeps just this bounded tail of the most recent ones (enough to cover the activity
# feed and every agent's recent timeline), and counts the high-volume model.call rows
# with a COUNT instead of loading them. On a long run this keeps each refresh cheap, so
# the UI thread stays responsive instead of starving on an ever-larger read.
SNAPSHOT_TAIL = 600

# Events worth a line in the activity feed. Model calls, artifact bookkeeping and
# budget reservations are counted or summarized elsewhere, not listed.
_FEED_ACTIONS = frozenset({
    "agent.reasoning",
    "agent.started", "agent.stopped", "agent.error", "agent.recovered", "agent.tool_refused",
    "agent.consolidation_nudge", "agent.consolidation_cadence", "agent.waiting", "agent.idle",
    "model.rate_limited", "agent.cut_off", "operator.handed_over", "operator.reply_failed",
    "agent.resumed", "devices.probed",
    "tool.invoked", "tool.denied",
    "observation.recorded", "finding.proposed", "finding.revised", "finding.reviewed",
    "exploit.recorded", "exploit.blocked", "coverage.recorded", "question.opened", "question.resolved", "skill.loaded",
    "approval.requested", "approval.approved", "approval.denied", "approval.executed",
    "worker.created", "worker.started", "worker.ended", "worker.refused", "worker.spawn_refused",
    "budget.exhausted", "session.status",
})

_SEVERITY_ORDER = ("critical", "high", "medium", "low", "info")


def _parse_ts(ts: str | None) -> datetime | None:
    if not ts:
        return None
    try:
        dt = datetime.fromisoformat(ts)
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _cap(text: Any, n: int = TEXT_CAP) -> str:
    s = " ".join(str(text or "").split())
    return s if len(s) <= n else s[: n - 1] + "…"


def _full(text: Any) -> str:
    """What an agent or the operator said, complete and with its line breaks."""
    return str(text or "").strip()


def _said(d: dict[str, Any]) -> str:
    """An agent's turn: its thinking, then what it said. Often only one of them is there."""
    reasoning, narration = _full(d.get("reasoning")), _full(d.get("narration"))
    return "\n\n".join(t for t in (reasoning, narration if narration != reasoning else "") if t)


def _feed_line(e) -> str:
    d = e.data or {}
    a = e.action
    if a == "agent.reasoning":
        return f"thinks: {_cap(d.get('reasoning') or d.get('narration'))}"
    if a == "tool.invoked":
        return f"{d.get('tool', '?')} -> {e.result}"
    if a == "tool.denied":
        return f"{d.get('tool', '?')} denied ({d.get('error_category') or 'policy'})"
    if a == "coverage.recorded":
        return f"coverage {d.get('area', '?')}: {e.result}"
    if a == "observation.recorded":
        return f"observation: {_cap(d.get('title'))}"
    if a == "finding.proposed":
        sev = d.get("suggested_severity")
        return f"finding ({e.result}{', suggests ' + sev if sev else ''}): {_cap(d.get('title'))}"
    if a == "finding.revised":
        return f"finding {e.correlation_id} {d.get('from', '?')} -> {e.result}"
    if a == "finding.reviewed":
        return f"finding {e.correlation_id} reviewed: {e.result}"
    if a == "exploit.recorded":
        return f"exploit {e.result} for finding {', '.join(d.get('findings') or [])}: {_cap(d.get('technique'))}"
    if a == "exploit.blocked":
        return f"finding {e.correlation_id} could not be tried live: {_cap(d.get('reason'))}"
    if a == "approval.requested":
        return f"approval requested: {d.get('tool', '?')} ({e.correlation_id})"
    if a.startswith("approval."):
        return f"approval {e.correlation_id} {a.split('.', 1)[1]}: {e.result}"
    if a == "worker.created":
        return f"worker {e.correlation_id} created"
    if a == "worker.started":
        return f"worker {e.correlation_id} started"
    if a == "worker.ended":
        return f"worker {e.correlation_id} ended: {e.result} ({d.get('stop_reason', '')})"
    if a == "agent.consolidation_nudge":
        return "finish refused: unrecorded areas " + ", ".join(d.get("areas") or [])
    if a == "agent.consolidation_cadence":
        return f"steered to consolidate after {d.get('streak', '?')} read-only calls"
    if a == "agent.tool_refused":
        return f"tool {d.get('tool', '?')} refused: {_cap(d.get('reason'), 60)}"
    if a == "agent.started":
        return "agent run started"
    if a == "agent.stopped":
        return f"agent run stopped: {e.result}" + _why(e.result)
    if a == "agent.waiting":
        return f"waiting for the operator to decide {len(d.get('approvals') or [])} request(s)"
    if a == "agent.idle":
        return f"the work ended ({stop_text(e.result)}); waiting for a message"
    if a == "model.rate_limited":
        return f"the provider's rate limit is reached; trying again in {d.get('wait_s', '?')} s"
    if a == "agent.cut_off":
        return "an answer was cut off at the length limit; the agent goes on"
    if a == "operator.handed_over":
        return f"{d.get('to', '?')} answers your message to {d.get('worker', '?')}, which has ended"
    if a == "operator.reply_failed":
        return "could not answer your message yet; it is read again when the workers are done"
    if a == "agent.resumed":
        return "restarted by the operator"
    if a == "session.status":
        return f"session {d.get('from', '?')} -> {e.result}"
    if a == "skill.loaded":
        return f"skill loaded: {d.get('skill', '?')}"
    if a == "question.opened":
        return f"question: {_cap(d.get('text') or e.correlation_id)}"
    return f"{a}: {e.result}"


def steps_text(steps: Any, limit: Any) -> str:
    """``12/40``, or just ``12`` when there is no step limit."""
    return f"{steps}/{limit}" if limit else f"{steps}"


# Why a run stopped, in plain words (agent.StopReason values).
STOP_TEXT = {
    "finished": "the agent finished its work",
    "max-steps": "it used all its steps",
    "budget": "the budget is used up",
    "cancelled": "it was cancelled",
    "no-progress": "the agent got no new results for several turns in a row",
    "provider-error": "the model provider returned an error",
    "provider-quota": "the model provider refused the call: out of credit or over its plan limit (not DroidReaver's budget)",
    "session-inactive": "the session was paused or stopped",
    "awaiting-approval": "requested actions still need your approval or have not run yet",
}


def stop_text(reason: str | None) -> str:
    return STOP_TEXT.get(reason or "", reason or "")


def _why(reason: str) -> str:
    return f" ({STOP_TEXT[reason]})" if reason in STOP_TEXT and reason != "finished" else ""


def approved_text(snap: dict[str, Any]) -> str:
    """One line for approved actions that have not run, or an empty string."""
    ready = snap.get("approved_not_run") or []
    if not ready:
        return ""
    when = "runs at the agent's next step" if snap.get("active") else "runs when you resume the session"
    return (f"{len(ready)} approved, not run yet ({when}): " + ", ".join(a["tool"] for a in ready[:4])
            + (", …" if len(ready) > 4 else ""))


AGENT_TIMELINE = 200  # timeline entries kept per agent for the conversation pane
OPERATOR_INSTRUCTION = "operator.instruction"  # same action name as agent.OPERATOR_INSTRUCTION


def _timeline_line(e) -> dict[str, Any] | None:
    """One readable step in an agent's own timeline, or None to skip the event.

    ``kind`` groups what the agent did: ``thinks`` (its natural-language reasoning
    and narration for the turn), ``tool`` (it ran a tool), ``tell`` (its own words:
    an observation, a finding claim, a question), ``mark`` (it recorded coverage or
    a review) and ``ask`` (it queued an approval). All text is the model's or the
    APK's, rendered as plain text.
    """
    d = e.data or {}
    a = e.action
    if a == "agent.reasoning":
        return {"kind": "thinks", "text": f"thinks: {_said(d)}"}
    if a == "tool.invoked":
        tool = d.get("tool", "?")
        args = _cap(d.get("args"), 140)
        # Show the concrete action (the command/file/package), not just the tool name.
        text = f"{tool}  {args}" if args else f"{tool} -> {e.result}"
        line: dict[str, Any] = {"kind": "tool", "text": text, "status": e.result}
        detail = _cap(d.get("summary"), 400)
        if detail:
            line["detail"] = detail
        return line
    if a == "tool.denied":
        tool = d.get("tool", "?")
        args = _cap(d.get("args"), 140)
        base = f"{tool}  {args}" if args else tool
        text = f"{base} denied ({d.get('error_category') or 'policy'})"
        line = {"kind": "tool", "text": text, "status": "denied"}
        detail = _cap(d.get("summary"), 400)
        if detail:
            line["detail"] = detail
        return line
    if a == "observation.recorded":
        return {"kind": "tell", "text": f"notes: {_full(d.get('title'))}"}
    if a == "finding.proposed":
        sev = d.get("suggested_severity")
        return {"kind": "tell",
                "text": f"finding ({e.result}{', suggests ' + sev if sev else ''}): {_full(d.get('title'))}"}
    if a == "finding.revised":
        return {"kind": "tell", "text": f"finding {e.correlation_id}: {d.get('from', '?')} -> {e.result}"}
    if a == "exploit.recorded":
        return {"kind": "tell", "text": f"exploit {e.result} for finding {', '.join(d.get('findings') or [])}: "
                                        f"{_full(d.get('technique'))}"}
    if a == "exploit.blocked":
        return {"kind": "tell",
                "text": f"finding {e.correlation_id} could not be tried live: {_full(d.get('reason'))}"}
    if a == "question.opened":
        return {"kind": "tell", "text": f"asks: {_full(d.get('text') or e.correlation_id)}"}
    if a == "coverage.recorded":
        return {"kind": "mark", "text": f"coverage {d.get('area', '?')}: {e.result}"}
    if a == "skill.loaded":
        return {"kind": "mark", "text": f"loaded skill {d.get('skill', '?')}"}
    if a == "approval.requested":
        return {"kind": "ask", "text": f"requests approval: {d.get('tool', '?')} ({e.correlation_id})"}
    if a == "approval.executed":
        lab = " (lab auto)" if d.get("lab_auto") else ""
        return {"kind": "ask", "text": f"action ran{lab}: {d.get('tool', '?')} -> {e.result}"}
    if a == "agent.consolidation_nudge":
        return {"kind": "mark", "text": "steered to consolidate before finishing"}
    if a == "agent.consolidation_cadence":
        return {"kind": "mark", "text": "steered to consolidate after a run of reads"}
    if a == OPERATOR_INSTRUCTION:
        # The operator's own words, shown in the addressed agent's stream (the live
        # view renders "operator: ..." as a YOU message).
        if d.get("file"):
            return {"kind": "tell", "text": f"operator: instruction file {d['file']} "
                                            f"({len(d.get('text') or ''):,} characters)"}
        return {"kind": "tell", "text": f"operator: {_full(d.get('text'))}"}
    if a == "operator.instruction_received":
        return {"kind": "mark", "text": "received your message"}
    if a == "model.rate_limited":
        return {"kind": "mark", "text": f"waits {d.get('wait_s', '?')} s: the provider's rate limit is reached"}
    if a == "agent.cut_off":
        return {"kind": "mark", "text": "the answer was cut off at the length limit; going on"}
    if a == "operator.reply_failed":
        return {"kind": "mark", "text": "could not answer yet; reads your message again when the workers are done"}
    if a == "operator.reply":
        return {"kind": "tell", "text": f"replies: {_full(d.get('text'))}"}
    return None


_TIMELINE_ACTIONS = frozenset({
    "agent.reasoning",
    "tool.invoked", "tool.denied", "observation.recorded", "finding.proposed", "finding.revised",
    "exploit.recorded", "exploit.blocked",
    "question.opened", "coverage.recorded", "skill.loaded", "approval.requested", "approval.executed",
    "agent.consolidation_nudge", "agent.consolidation_cadence",
    OPERATOR_INSTRUCTION, "operator.instruction_received", "operator.reply",
    "operator.reply_failed", "agent.cut_off", "model.rate_limited",
})


def _agents_and_timelines(events, workers, run, awaiting=()):
    """The agent roster (root first, then workers) and each agent's recent timeline."""
    timelines: dict[str, list[dict[str, Any]]] = {}
    answers_for: dict[str, list[str]] = {}  # worker that answers -> the ended ones the operator wrote to
    for e in events:
        if e.action == "operator.handed_over":
            # Shown where the operator wrote, together with the answer below.
            asked = answers_for[str(e.data.get("to"))] = list(e.data.get("asked") or [])
            for t in asked:
                timelines.setdefault(t, []).append({
                    "kind": "mark", "ts": e.ts, "seq": e.seq,
                    "text": "received your message; this agent had ended, so a new one continues its task"})
            continue
        if e.action not in _TIMELINE_ACTIONS:
            continue
        line = _timeline_line(e)
        if line is None:
            continue
        line["ts"] = e.ts
        # A global sequence so the unified conversation timeline can merge every
        # agent's entries back into one ordered stream.
        line["seq"] = e.seq
        if e.action == OPERATOR_INSTRUCTION:
            # Written by the operator, addressed to an agent: file it under the target
            # ("all" reaches the root and every worker).
            targets = ["root", *(w["id"] for w in workers)] if e.result == "all" else [e.result]
            for t in targets:
                timelines.setdefault(t, []).append(dict(line))
            continue
        timelines.setdefault(e.actor, []).append(line)
        if e.action == "operator.reply":
            for t in answers_for.pop(e.actor, []):
                timelines.setdefault(t, []).append(dict(line))

    agents = [{
        "id": "root", "label": "Orchestrator", "role": "Coordinator", "status": "running" if run and run.get(
            "stopped_at") is None and not run.get("idle") else "done",
        "stop_reason": (run or {}).get("idle") or (run or {}).get("reason") or "",
        "steps": (run or {}).get("root_calls", 0), "max_steps": (run or {}).get("max_steps"),
        "timeline": timelines.get("root", [])[-AGENT_TIMELINE:],
    }]
    used: set[str] = set()
    for i, w in enumerate(workers, start=1):
        agents.append({
            "id": w["id"], "label": _short_agent_name(w.get("objective"), w.get("areas"), i, used),
            "role": _cap(w["objective"], 60) or "Worker",
            "status": w["status"], "steps": w["steps"], "max_steps": w["max_steps"],
            "awaiting": w["id"] in awaiting, "stop_reason": w.get("stop_reason") or "",
            "timeline": timelines.get(w["id"], [])[-AGENT_TIMELINE:],
        })
    return agents


# A short role word per coverage area, so a worker gets a descriptive name (e.g.
# "Components", "Storage") instead of "A-01". Falls back to the objective's own words.
_AREA_NAME = {
    "identity": "Identity", "app-flags": "Flags", "exported-components": "Components",
    "permissions": "Permissions", "package-structure": "Structure", "signing": "Signing",
    "native-code": "Native", "network-config": "Network", "component-code": "CodeAudit",
    "data-storage": "Storage", "webviews": "WebViews", "crypto": "Crypto",
}

_NAME_STOP = {"the", "and", "for", "of", "a", "an", "to", "in", "on", "with", "check", "audit",
              "analyze", "analyse", "examine", "review", "assess", "app", "application", "its",
              "inspect", "enumerate", "scan", "test", "probe", "find", "verify", "validate", "map",
              "look", "investigate", "gather", "collect", "identify"}


def _short_agent_name(objective: Any, areas: Any, index: int, used: set[str]) -> str:
    """A short, descriptive worker name derived from its areas (preferred) or objective.
    Deduplicated across workers; falls back to ``A-NN`` if nothing usable is found."""
    name = ""
    for a in (areas or []):
        if a in _AREA_NAME:
            name = _AREA_NAME[a]
            break
    if not name:
        for word in str(objective or "").replace("-", " ").split():
            w = "".join(ch for ch in word if ch.isalnum())
            if len(w) >= 3 and w.lower() not in _NAME_STOP:
                name = w[:1].upper() + w[1:]
                break
    if not name:
        name = f"A-{index:02d}"
    base = name
    n = 2
    while name in used:
        name = f"{base}-{n}"
        n += 1
    used.add(name)
    return name


def snapshot(
    state: SessionState, *, now: datetime | None = None, recent: int = RECENT_EVENTS,
    tail: int = SNAPSHOT_TAIL,
) -> dict[str, Any]:
    """Everything the live view shows, read from the session's records.

    The read is bounded: it finds the current run by its start event, reads only that
    run's events up to the most recent ``tail`` (dropping the bulky ``model.call`` rows,
    which are counted instead), so a refresh costs the same on a long run as on a short
    one and never starves the UI thread.
    """
    now = now or datetime.now(timezone.utc)
    with state.snapshot():
        s = state.session()
        started = state.last_event("agent.started")
        start_seq = started.seq if started is not None else None
        # Only the current run's events, only the recent tail, and never the high-volume
        # model.call rows (they are counted below, not rendered).
        events = state.events(since_seq=start_seq, limit=tail, exclude_actions=("model.call",))
        if started is not None:
            model_calls = state.count_events("model.call", since_seq=start_seq)
            root_calls = state.count_events("model.call", since_seq=start_seq, actor="root")
            stopped = state.last_event("agent.stopped", since_seq=start_seq)
            idle = state.last_event("agent.idle", since_seq=start_seq)
            resumed = state.last_event("agent.resumed", since_seq=start_seq)
            if stopped is not None or (idle and resumed and (resumed.seq or 0) > (idle.seq or 0)):
                idle = None
        else:
            model_calls = root_calls = 0
            stopped = idle = None
        usage = Ledger(state).summary()
        workers = state.workers()
        findings = state.findings()
        outcomes = state.exploit_outcomes() if findings else {}
        observations = state.observations()
        coverage = state.coverage()
        approvals = state.approvals()
        pending = [a for a in approvals if a["status"] == ApprovalStatus.PENDING.value]
        approved = [a for a in approvals if a["status"] == ApprovalStatus.APPROVED.value]
        invocations = state.invocations() if workers else []

    run: dict[str, Any] | None = None
    if started is not None:
        d = started.data or {}
        run = {"started_at": started.ts, "stopped_at": stopped.ts if stopped is not None else None,
               "reason": stopped.result if stopped is not None else None, "provider": d.get("provider"),
               "model": d.get("model"), "max_steps": (d.get("limits") or {}).get("max_steps"),
               "root_calls": root_calls, "model_calls": model_calls, "start_seq": started.seq,
               # The work ended but the dashboard is open: a message restarts it.
               "idle": idle.result if idle is not None else None}
    active = bool(run and run["stopped_at"] is None and s.status is SessionStatus.RUNNING)
    elapsed = None
    if run:
        start = _parse_ts(run["started_at"])
        ended = run["stopped_at"] or (idle.ts if idle is not None else None)
        end = _parse_ts(ended) if ended else now
        if start and end:
            elapsed = max(int((end - start).total_seconds()), 0)

    by_state: dict[str, int] = {}
    by_severity: dict[str, int] = {}
    by_suggested: dict[str, int] = {}
    unreviewed = 0
    for f in findings:
        by_state[f["state"]] = by_state.get(f["state"], 0) + 1
        if f.get("severity"):
            by_severity[f["severity"]] = by_severity.get(f["severity"], 0) + 1
        elif f.get("suggested_severity"):
            by_suggested[f["suggested_severity"]] = by_suggested.get(f["suggested_severity"], 0) + 1
        if f.get("review") == "unreviewed":
            unreviewed += 1

    expected = list(profile_for(s.depth).areas)
    feed = [e for e in events if e.action in _FEED_ACTIONS and (run is None or (e.seq or 0) >= run["start_seq"])]
    run_events = [e for e in events if run is None or (e.seq or 0) >= run["start_seq"]]
    awaiting = {a.get('requested_by') for a in pending}
    agents = _agents_and_timelines(run_events, workers, run, awaiting)
    limits = usage["limits"]
    # A tool whose start event is still an actor's latest event is running right now (the gateway
    # call blocks until it finishes). Surface the most recent one so the live view can show the
    # concrete action in flight - e.g. a 120s Frida run - instead of a blank "thinking" pause.
    in_flight = None
    waiting = False  # an agent has nothing left to do until the operator decides
    if active:
        last_by_actor: dict[str, Any] = {}
        for e in run_events:
            last_by_actor[e.actor] = e
        waiting = bool(pending) and any(e.action == "agent.waiting" for e in last_by_actor.values())
        best_seq = -1
        for e in last_by_actor.values():
            if e.action == "agent.tool_start" and (e.seq or 0) > best_seq:
                best_seq = e.seq or 0
                in_flight = {"actor": e.actor, "tool": e.data.get("tool"),
                             "args": e.data.get("args") or "", "ts": e.ts}
    return {
        "session": {"id": s.id, "package": s.scope.package_name, "depth": s.depth.value, "status": s.status.value,
                    "devices": list(s.scope.permitted_devices)},
        "run": None if run is None else {k: v for k, v in run.items() if k != "start_seq"},
        "active": active,
        "idle": bool(run and run["idle"]),
        "elapsed_s": elapsed,
        "budget": {
            "spent_usd": usage["settled_cost_usd"], "reserved_usd": usage["reserved_cost_usd"],
            "limit_usd": limits.get("max_cost_usd"), "spent_tokens": usage["settled_tokens"],
            "limit_tokens": limits.get("max_tokens"),
        },
        "workers": [{"id": w["id"], "status": w["status"], "objective": _cap(w["objective"], 60),
                     "task": _cap(w["objective"], 400), "areas": list(w.get("areas") or []),
                     "steps": w["steps"], "max_steps": w["max_steps"], "stop_reason": w.get("stop_reason") or "",
                     "summary": _cap(w.get("summary"), 400),
                     "recent_tools": [f"{r['tool']} -> {r['status']}" for r in invocations
                                      if r.get("actor") == w["id"]][-5:]} for w in workers],
        "finding_list": [{"id": f["id"], "state": f["state"], "severity": f.get("severity"),
                          "suggested_severity": f.get("suggested_severity"), "review": f.get("review"),
                          "exploit": outcomes.get(f["id"], {}).get("status", "none"),
                          "exploit_reason": _cap(outcomes.get(f["id"], {}).get("reason"), 200),
                          "title": _cap(f.get("title"), 120)} for f in findings][-50:],
        "findings": {"total": len(findings), "by_state": by_state, "unreviewed": unreviewed,
                     "by_severity": {k: by_severity[k] for k in _SEVERITY_ORDER if k in by_severity},
                     "by_suggested_severity": {k: by_suggested[k] for k in _SEVERITY_ORDER if k in by_suggested}},
        "observations": len(observations),
        "coverage": {"expected": len(expected),
                     "recorded": sum(1 for a in expected if a in coverage),
                     "by_status": _count(coverage[a]["status"] for a in expected if a in coverage),
                     "unrecorded": [a for a in expected if a not in coverage]},
        "waiting": waiting,
        "approved_not_run": [{"id": a["id"], "tool": a.get("tool", "?")} for a in approved],
        "pending_approvals": [{"id": a["id"], "tool": a.get("tool", "?"), "device": a.get("device") or "",
                               "preview": _cap(a.get("preview"), 300)} for a in pending],
        "recent": [{"ts": e.ts, "actor": e.actor, "text": _feed_line(e), "seq": e.seq, "action": e.action}
                   for e in feed[-recent:]],
        "agents": agents,
        "in_flight": in_flight,
    }


def _count(values) -> dict[str, int]:
    out: dict[str, int] = {}
    for v in values:
        out[v] = out.get(v, 0) + 1
    return out


def _clock(seconds: int | None) -> str:
    if seconds is None:
        return "--:--:--"
    h, rem = divmod(seconds, 3600)
    m, sec = divmod(rem, 60)
    return f"{h:02d}:{m:02d}:{sec:02d}"


def _usd(value: Any) -> float | None:
    try:
        return None if value is None else float(value)
    except (TypeError, ValueError):
        return None


def _budget_text(b: dict[str, Any]) -> str:
    spent, limit, reserved = _usd(b["spent_usd"]), _usd(b["limit_usd"]), _usd(b["reserved_usd"])
    parts = []
    if limit is not None or spent:
        parts.append(f"${spent or 0:.2f}" + (f" / ${limit:.2f}" if limit is not None else ""))
    if b["limit_tokens"] is not None or not parts:
        parts.append(f"{b['spent_tokens']:,} tok" + (f" / {b['limit_tokens']:,}" if b["limit_tokens"] else ""))
    if reserved:
        parts.append(f"(${reserved:.2f} reserved)")
    return "  ".join(parts)


def render(snap: dict[str, Any], *, pane: Any = None, footer: Any = None):
    """A rich renderable for one snapshot. Untrusted strings are never parsed as markup."""
    s, run = snap["session"], snap["run"]
    head = Text()
    head.append("DROIDREAVER", style="bold cyan")
    head.append(f" | {s['depth'].capitalize()}")
    if run:
        head.append(f" | {run['provider']}/{run['model']}")
    head.append(f" | {_clock(snap['elapsed_s'])}")
    status_style = "green" if snap["active"] else "yellow"
    doing = " (waiting for your message)" if snap.get("idle") else " (running)" if snap["active"] else ""
    head.append(f" | {s['status']}{doing}", style=status_style)

    line2 = Text(f"Target: {s['package']}  Session: {s['id']}")
    if s["devices"]:
        line2.append(f"  Devices: {', '.join(s['devices'])}")
    line3 = Text(f"Budget: {_budget_text(snap['budget'])}")
    if run:
        steps = f"{run['root_calls']}" + (f"/{run['max_steps']}" if run["max_steps"] else "")
        line3.append(f"   Steps: {steps}   Model calls: {run['model_calls']}")
        if run["reason"]:
            line3.append(f"   Stopped: {run['reason']}" + _why(run["reason"]), style="yellow")

    f, c = snap["findings"], snap["coverage"]
    counts = Text()
    counts.append(f"Findings: {f['total']}", style="bold")
    if f["by_state"]:
        counts.append(" (" + ", ".join(f"{v} {k}" for k, v in sorted(f["by_state"].items())) + ")")
    if f["total"]:
        counts.append(f", {f['unreviewed']} unreviewed")
    counts.append(f"   Observations: {snap['observations']}")
    counts.append(f"   Coverage: {c['recorded']}/{c['expected']}")
    if c["by_status"]:
        counts.append(" (" + ", ".join(f"{v} {k}" for k, v in sorted(c["by_status"].items())) + ")")
    sev = Text()
    if f["by_severity"]:
        sev.append("Severity (tester): " + ", ".join(f"{k} {v}" for k, v in f["by_severity"].items()) + "   ")
    if f["by_suggested_severity"]:
        sev.append("Suggested (agent, unverified): "
                   + ", ".join(f"{k} {v}" for k, v in f["by_suggested_severity"].items()), style="dim")

    parts: list[Any] = [head, line2, line3, counts]
    if sev.plain:
        parts.append(sev)
    if snap["pending_approvals"]:
        parts.append(Text(f"Pending approvals: {len(snap['pending_approvals'])} ("
                          + ", ".join(f"{a['id']} {a['tool']}" for a in snap["pending_approvals"][:4])
                          + (", …" if len(snap["pending_approvals"]) > 4 else "")
                          + ")  review with: droidreaver session approvals", style="magenta"))

    if snap.get("approved_not_run"):
        parts.append(Text(approved_text(snap), style="magenta"))

    if snap["workers"]:
        wt = Table(show_edge=False, header_style="bold cyan", pad_edge=False, expand=True)
        for col in ("Worker", "Status", "Steps", "Task"):
            wt.add_column(col, overflow="ellipsis", no_wrap=True, ratio=1 if col == "Task" else None)
        for w in snap["workers"]:
            style = "green" if w["status"] == WorkerStatus.RUNNING.value else (
                "dim" if w["status"] == WorkerStatus.QUEUED.value else "")
            wt.add_row(Text(w["id"]), Text(w["status"], style=style), Text(steps_text(w["steps"], w["max_steps"])),
                       Text(w["objective"]))
        parts.append(wt)

    feed = Table(show_header=False, show_edge=False, pad_edge=False, box=None, expand=True)
    feed.add_column("time", style="dim", no_wrap=True)
    feed.add_column("actor", style="cyan", no_wrap=True)
    feed.add_column("event", overflow="ellipsis", no_wrap=True, ratio=1)
    for r in snap["recent"]:
        ts = _parse_ts(r["ts"])
        feed.add_row(ts.astimezone().strftime("%H:%M:%S") if ts else "", Text(r["actor"]), Text(r["text"]))
    if not snap["recent"]:
        feed.add_row("", "", Text("no activity yet", style="dim"))
    parts.append(Panel(feed, title="Recent activity", border_style="dim"))
    if c["unrecorded"] and snap["active"]:
        parts.append(Text("Not yet recorded: " + ", ".join(c["unrecorded"]), style="dim"))
    if pane is not None:
        parts.append(pane)
    if footer is not None:
        parts.append(footer)
    return Panel(Group(*parts), border_style="cyan" if snap["active"] else "yellow")


class LiveObserver:
    """Refresh a ``rich.live.Live`` from a session, on its own thread and connection.

    With a ``controller`` and a ``keys`` reader, the same thread also reads keys and
    hands them to the controller, which acts through this thread's connection.
    """

    def __init__(self, session_dir: Path, live, *, interval: float = 1.0, controller=None, keys=None,
                 dashboard: bool = False) -> None:
        self.session_dir = Path(session_dir)
        self.live = live
        self.interval = interval
        self.controller = controller
        self.keys = keys
        self.dashboard = dashboard  # full-screen lazydocker-style layout (alternate screen)
        self.last: dict[str, Any] | None = None
        self._last_sig: Any = None  # skip redundant redraws (they cause flicker)
        self.quit = False
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._loop, name="droidreaver-live", daemon=True)

    def __enter__(self) -> LiveObserver:
        self._thread.start()
        return self

    def __exit__(self, *_exc) -> None:
        self._stop.set()
        self._thread.join(timeout=max(self.interval * 3, 2.0))

    def _controller_sig(self) -> Any:
        c = self.controller
        if c is None:
            return None
        return (c.mode, c.selected, c.input_target, c.input_buffer, c.message, c.confirm)

    def _frame(self, state: SessionState) -> None:
        try:
            self.last = snapshot(state)
            # Redraw only when content or a control changed — never for the
            # ticking clock alone. A full repaint every second is what flickers
            # on a legacy Windows console; an idle screen must not repaint.
            volatile = {"elapsed_s"}
            content = {k: v for k, v in self.last.items() if k not in volatile}
            sig = (content, self._controller_sig())
            if sig == self._last_sig:
                return
            self._last_sig = sig
            if self.dashboard and self.controller is not None:
                from droidreaver.assessment.live_controls import render_dashboard

                size = self.live.console.size
                self.live.update(render_dashboard(self.last, self.controller,
                                                  height=size.height, width=size.width))
            elif self.controller is None:
                self.live.update(render(self.last))
            else:
                self.live.update(render(self.last, pane=self.controller.pane(self.last),
                                        footer=self.controller.footer()))
        except Exception:  # noqa: BLE001 - a busy or mid-migration read; try again next tick
            pass

    def _wait(self, state: SessionState) -> None:
        """Wait one interval; with keys, poll them and redraw after each one handled."""
        if self.controller is None or self.keys is None or not getattr(self.keys, "enabled", False):
            self._stop.wait(self.interval)
            return
        end = time.monotonic() + self.interval
        while not self._stop.is_set() and time.monotonic() < end:
            key = self.keys.read(0.05)
            if key is None:
                continue
            try:
                if self.controller.handle(key, state, self.last or {}):
                    self.quit = True
            except Exception as e:  # noqa: BLE001 - a refused action must not break the view
                self.controller.message = f"error: {e}"
            self._frame(state)

    def _loop(self) -> None:
        try:
            state = SessionState(self.session_dir)
        except Exception:  # noqa: BLE001 - the view must never break the run
            return
        try:
            while True:
                stopping = self._stop.is_set()
                self._frame(state)
                if stopping:
                    break
                self._wait(state)  # a stop request still gets one final frame
        finally:
            state.close()


def results_summary(snap: dict[str, Any]) -> list[str]:
    """ROOT's short, results-only summary lines (no detail): what the run found.

    Built from the snapshot counts, so it never invents anything and costs no model
    tokens. Detail lives in the report; this is the one-glance verdict.
    """
    f, c, b = snap["findings"], snap["coverage"], snap["budget"]
    run = snap["run"] or {}
    lines = []
    status = (run.get("reason") or snap["session"]["status"])
    lines.append(f"Status: {status}  ·  elapsed {_clock(snap['elapsed_s'])}  ·  {_budget_text(b)}")
    if f["total"]:
        by = ", ".join(f"{v} {k}" for k, v in f["by_state"].items())
        sev = ""
        if f["by_severity"]:
            sev = "  severity " + ", ".join(f"{k} {v}" for k, v in f["by_severity"].items())
        elif f["by_suggested_severity"]:
            sev = "  suggested " + ", ".join(f"{k} {v}" for k, v in f["by_suggested_severity"].items()) + " (unverified)"
        lines.append(f"Findings: {f['total']} ({by}){sev}")
        if f["unreviewed"]:
            lines.append(f"{f['unreviewed']} finding(s) await your review before a client report.")
    else:
        lines.append("Findings: none recorded.")
    lines.append(f"Observations: {snap['observations']}  ·  Coverage: {c['recorded']}/{c['expected']} areas"
                 + (" (" + ", ".join(f"{v} {k}" for k, v in c["by_status"].items()) + ")" if c["by_status"] else ""))
    if c["unrecorded"]:
        lines.append("Not covered: " + ", ".join(c["unrecorded"]))
    return lines


def render_summary(snap: dict[str, Any]):
    """A compact 'Results' panel from :func:`results_summary`, for the end of a run."""
    body = Text("\n".join(results_summary(snap)))
    return Panel(body, title="Results — " + snap["session"]["package"], border_style="green")
