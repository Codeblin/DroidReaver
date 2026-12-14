"""Deterministic session report (Markdown and JSON) from stored records only.

Every number is counted from the database, never taken from model prose. The
report renders for any session status, including paused or interrupted runs,
and says plainly what was not done. Model-written text (the agent's summary and
observation details) is labeled as such.
"""

from __future__ import annotations

from typing import Any

from droidreaver.assessment.budget import Ledger
from droidreaver.assessment.depth import AREAS, profile_for
from droidreaver.assessment.models import (
    OPERATOR_ACTOR,
    Review,
    SessionStatus,
    Severity,
    ToolStatus,
    utc_now,
)
from droidreaver.assessment.store import SessionState

REPORT_FORMAT_VERSION = "7"

BASE_LIMITATIONS = (
    "Static analysis of the APK only: no device, runtime or network testing was performed.",
    "Observations are unverified facts about the package and need human review; none has been validated "
    "as exploitable.",
)

# Order of the finding sections in the report (decisions D13, D14). A finding's
# section comes from its state and the operator's review (see ``_section``).
FINDING_SECTIONS = (
    ("confirmed_accepted", "Confirmed (accepted by the reviewer)"),
    ("confirmed", "Confirmed by the agent (not yet reviewed)"),
    ("hypothesis", "Hypotheses (unverified)"),
    ("inconclusive", "Inconclusive (could not be validated)"),
    ("rejected", "Rejected"),
    ("duplicate", "Duplicates"),
    ("disputed", "Disputed (the reviewer rejected the agent's conclusion)"),
)
SEVERITY_ORDER = {s.value: i for i, s in enumerate(Severity)}


def _section(f: dict[str, Any]) -> str:
    if f["review"] == Review.REJECTED.value:
        return "disputed"
    if f["state"] == "confirmed" and f["review"] == Review.ACCEPTED.value:
        return "confirmed_accepted"
    return f["state"]


def _resolve_evidence(state: SessionState, ref: str) -> dict[str, Any]:
    inv = state.invocation(ref)
    if inv is not None:
        return {"id": ref, "type": "invocation", "tool": inv["tool"], "tool_version": inv["tool_version"],
                "status": inv["status"], "artifacts": inv.get("artifacts", [])}
    art = state.artifact(ref)
    if art is not None:
        return {"id": ref, "type": "artifact", "kind": art.kind, "sha256": art.sha256, "path": art.path,
                "origin": art.origin, "intact": state.verify_artifact(art)}
    return {"id": ref, "type": "unresolved"}


def _findings(state: SessionState) -> list[dict[str, Any]]:
    out = []
    for f in state.findings():
        history = state.finding_history(f["id"])
        agent_revs = [h for h in history if h["actor"] != OPERATOR_ACTOR]
        reviewed = f["review"] != Review.UNREVIEWED.value
        # The revision that set the current verdict (a later severity-only change keeps it).
        last_review, previous = None, Review.UNREVIEWED.value
        for h in history:
            if h["review"] != previous:
                last_review, previous = h, h["review"]
        out.append({
            **f,
            "supporting": [_resolve_evidence(state, r) for r in f["supporting"]],
            "refuting": [_resolve_evidence(state, r) for r in f["refuting"]],
            "evidence_problem": state.finding_evidence_problem(f),
            "reviewed": reviewed,
            "reviewed_at": last_review["created_at"] if reviewed and last_review else None,
            "review_reason": last_review["reason"] if reviewed and last_review else None,
            "last_agent_change": ({k: agent_revs[-1][k] for k in ("rev", "actor", "reason")}
                                  if len(agent_revs) > 1 else None),
            "section": _section(f),
            "history": [{k: h[k] for k in ("rev", "actor", "state", "confidence", "reason", "created_at",
                                           "review", "severity", "cvss", "suggested_severity")}
                        for h in history],
        })
    for f in out:
        f["evidence_valid"] = f["evidence_problem"] is None
    return out


def _runs(state: SessionState) -> list[dict[str, Any]]:
    runs: list[dict[str, Any]] = []
    for e in state.events():
        if e.action == "agent.started":
            runs.append({"started_at": e.ts, "provider": e.data.get("provider"), "model": e.data.get("model"),
                         "unavailable_tools": e.data.get("unavailable_tools", []),
                         "workers_allowed": (e.data.get("limits") or {}).get("max_workers", 0),
                         "parallel": (e.data.get("limits") or {}).get("max_parallel_workers", 1),
                         "workers_used": 0, "stopped_at": None, "reason": "did not stop cleanly", "steps": None, "summary": ""})
        elif e.action == "agent.stopped" and runs:
            runs[-1].update(stopped_at=e.ts, reason=e.result, steps=e.data.get("steps"),
                            workers_used=len(e.data.get("workers") or []),
                            summary=e.data.get("summary", ""), detail=e.data.get("detail", ""))
    return runs


def _workers(state: SessionState, observations: list[dict[str, Any]], usage: dict[str, Any]) -> list[dict[str, Any]]:
    """Delegated tasks with counts taken from the records, not from worker prose."""
    obs_by_actor: dict[str, int] = {}
    for o in observations:
        obs_by_actor[o["actor"]] = obs_by_actor.get(o["actor"], 0) + 1
    cov_by_actor: dict[str, int] = {}
    for c in state.coverage_history():
        cov_by_actor[c["actor"]] = cov_by_actor.get(c["actor"], 0) + 1
    q_by_actor: dict[str, int] = {}
    for q in state.questions():
        q_by_actor[q["actor"]] = q_by_actor.get(q["actor"], 0) + 1
    runs_by_actor: dict[str, int] = {}
    for r in state.invocations():
        runs_by_actor[r["actor"]] = runs_by_actor.get(r["actor"], 0) + 1
    out = []
    for w in state.workers():
        spent = usage["by_actor"].get(w["id"], {})
        out.append({
            "id": w["id"], "objective": w["objective"], "areas": w["areas"], "status": w["status"],
            "stop_reason": w["stop_reason"], "steps": w["steps"], "max_steps": w["max_steps"],
            "alloc_tokens": w["alloc_tokens"], "alloc_cost_micros": w["alloc_cost_micros"],
            "calls": spent.get("calls", 0), "tokens": spent.get("tokens", 0), "cost_usd": spent.get("cost_usd"),
            "observations": obs_by_actor.get(w["id"], 0), "coverage_records": cov_by_actor.get(w["id"], 0),
            "questions": q_by_actor.get(w["id"], 0), "tool_runs": runs_by_actor.get(w["id"], 0),
            "summary": w["summary"] or "",
            "follow_ups": w["result"].get("follow_ups", []),
        })
    return out


def _manifest_facts(invocations: list[dict[str, Any]]) -> dict[str, Any] | None:
    ok = [r for r in invocations if r["tool"] == "apk.manifest" and r["status"] == ToolStatus.OK.value]
    if not ok:
        return None
    last = ok[-1]
    return {"invocation_id": last["invocation_id"], **last.get("data", {})}


def _skills_used(state: SessionState) -> list[dict[str, Any]]:
    seen: dict[str, dict[str, Any]] = {}
    for e in state.events(action="skill.loaded"):
        key = f"{e.data.get('skill')}@{e.data.get('version')}"
        seen.setdefault(key, {"id": e.data.get("skill"), "version": e.data.get("version"), "first_loaded": e.ts})
    return list(seen.values())


def _coverage(state: SessionState, depth) -> list[dict[str, Any]]:
    """Every expected area (recorded or not), then any other recorded area."""
    current = state.coverage()
    expected = profile_for(depth).areas
    out = []
    for area_id in list(expected) + [a for a in current if a not in expected]:
        rec = current.get(area_id)
        row: dict[str, Any] = {
            "area": area_id,
            "title": AREAS[area_id].title if area_id in AREAS else area_id,
            "expected": area_id in expected,
            "status": rec["status"] if rec else "not_recorded",
            "note": rec["note"] if rec else "",
            "evidence": [_resolve_evidence(state, r) for r in rec["evidence"]] if rec else [],
            "recorded_at": rec["created_at"] if rec else None,
            "evidence_valid": True,
        }
        if rec and rec["evidence"]:
            row["evidence_valid"] = state.check_evidence(rec["evidence"]) is None
        out.append(row)
    return out


def build_report(state: SessionState, *, generated_at: str | None = None) -> dict[str, Any]:
    with state.snapshot():
        s = state.session()
        invocations = state.invocations()
        observations = state.observations()
        questions = state.questions()
        runs = _runs(state)
        usage = Ledger(state).summary()
        obs_out = []
        for o in observations:
            problem = state.check_evidence(o["evidence"])
            obs_out.append({**o, "evidence": [_resolve_evidence(state, r) for r in o["evidence"]],
                            "evidence_valid": problem is None, "evidence_problem": problem})
        apk = [a.to_dict() for a in state.artifacts(kind="apk")]
        coverage = _coverage(state, s.depth)
        skills_used = _skills_used(state)
        workers = _workers(state, observations, usage)
        findings = _findings(state)

    by_status: dict[str, int] = {}
    tools_used: dict[str, str] = {}
    for r in invocations:
        by_status[r["status"]] = by_status.get(r["status"], 0) + 1
        if r["status"] == ToolStatus.OK.value:
            tools_used[r["tool"]] = r["tool_version"]

    limitations = list(BASE_LIMITATIONS)
    if s.status is not SessionStatus.COMPLETED:
        limitations.insert(0, f"The assessment is not complete: session status is {s.status.value}.")
    if runs and runs[-1]["reason"] not in ("finished",):
        limitations.insert(1, f"The last agent run stopped because: {runs[-1]['reason']}.")
    if not runs:
        limitations.insert(1, "No agent run has been made in this session.")
    unused = [r for r in runs if r["workers_allowed"] and not r["workers_used"] and r["stopped_at"]]
    if unused:
        limitations.append(f"Delegation was enabled in {len(unused)} agent run(s), but the agent did not delegate; "
                           "all work in those runs was done by the root agent.")
    unavailable = sorted({t for r in runs for t in r.get("unavailable_tools", [])})
    if unavailable:
        limitations.append(f"Tools not installed during agent runs: {', '.join(unavailable)}.")
    if "code.decompile" in tools_used:
        limitations.append("Code review used JADX-decompiled Java, which can be incomplete or inexact; "
                           "native code and non-DEX code (e.g. Flutter, React Native bundles) are not covered.")
    invalid = [o["id"] for o in obs_out if not o["evidence_valid"]]
    if invalid:
        limitations.append(f"{len(invalid)} observation(s) have evidence that no longer resolves: {', '.join(invalid)}.")

    not_recorded = [c["area"] for c in coverage if c["expected"] and c["status"] == "not_recorded"]
    if not_recorded:
        limitations.append(
            f"{len(not_recorded)} coverage area(s) expected at {s.depth.value} depth have no status: "
            f"{', '.join(not_recorded)}."
        )
    gaps = [c["area"] for c in coverage if c["status"] == "gap"]
    if gaps:
        limitations.append(f"Coverage gaps (not examined): {', '.join(gaps)}.")
    bad_cov = [c["area"] for c in coverage if not c["evidence_valid"]]
    if bad_cov:
        limitations.append(f"Coverage evidence no longer resolves for: {', '.join(bad_cov)}.")
    cov_counts: dict[str, int] = {}
    for c in coverage:
        if c["expected"]:
            cov_counts[c["status"]] = cov_counts.get(c["status"], 0) + 1

    unfinished = [w["id"] for w in workers if w["status"] != "completed"]
    if unfinished:
        limitations.append(f"{len(unfinished)} worker task(s) did not complete: {', '.join(unfinished)}.")

    by_state: dict[str, int] = {}
    by_review: dict[str, int] = {}
    by_severity: dict[str, int] = {}
    by_suggested: dict[str, int] = {}
    for f in findings:
        if f["suggested_severity"] and not f["severity"]:
            by_suggested[f["suggested_severity"]] = by_suggested.get(f["suggested_severity"], 0) + 1
        by_state[f["state"]] = by_state.get(f["state"], 0) + 1
        by_review[f["review"]] = by_review.get(f["review"], 0) + 1
        if f["severity"]:
            by_severity[f["severity"]] = by_severity.get(f["severity"], 0) + 1
    unreviewed = [f["id"] for f in findings if not f["reviewed"]]
    if not findings:
        limitations.append("No findings were recorded.")
    elif len(unreviewed) == len(findings):
        limitations.append(f"No finding has been reviewed by a human yet ({len(findings)} recorded). Agent-confirmed "
                           "findings rest on the cited evidence only and need operator review before delivery.")
    elif unreviewed:
        limitations.append(f"{len(unreviewed)} of {len(findings)} finding(s) are not yet reviewed by a human: "
                           f"{', '.join(unreviewed)}. Their state is the agent's proposal.")
    disputed = [f["id"] for f in findings if f["review"] == Review.REJECTED.value]
    if disputed:
        limitations.append(f"The reviewer rejected the agent's conclusion for {len(disputed)} finding(s): "
                           f"{', '.join(disputed)}. They are listed separately as disputed.")
    no_severity = [f["id"] for f in findings if f["section"] == "confirmed_accepted" and not f["severity"]]
    if no_severity:
        limitations.append(f"{len(no_severity)} reviewed confirmed finding(s) have no severity yet: "
                           f"{', '.join(no_severity)}.")
    if by_suggested:
        limitations.append(f"{sum(by_suggested.values())} finding(s) carry only the agent's suggested severity, "
                           "which is model-written and unverified until the operator sets a severity.")
    if any(f["cvss"] for f in findings):
        limitations.append("CVSS vectors were entered by the operator and are shown as written; "
                           "DroidReaver does not compute CVSS scores.")
    findings.sort(key=lambda f: ([k for k, _ in FINDING_SECTIONS].index(f["section"]),
                                 SEVERITY_ORDER.get(f["severity"] or "", len(SEVERITY_ORDER))))
    bad_findings = [f["id"] for f in findings if not f["evidence_valid"]]
    if bad_findings:
        limitations.append(f"{len(bad_findings)} finding(s) cite evidence that no longer resolves: "
                           f"{', '.join(bad_findings)}.")

    open_q = [q for q in questions if q["status"] == "open"]
    return {
        "format_version": REPORT_FORMAT_VERSION,
        "generated_at": generated_at or utc_now(),
        # A report is a draft until the operator has reviewed every finding (D14).
        "draft": not findings or bool(unreviewed),
        "session": {
            "id": s.id,
            "status": s.status.value,
            "depth": s.depth.value,
            "created_at": s.created_at,
            "droidreaver_version": s.droidreaver_version,
            "scope": s.scope.to_dict(),
        },
        "target": {"apk": apk, "manifest": _manifest_facts(invocations)},
        "counts": {
            "observations": len(obs_out),
            "confirmed_findings": by_state.get("confirmed", 0),
            "confirmed_reviewed_findings": sum(f["section"] == "confirmed_accepted" for f in findings),
            "findings": len(findings),
            "findings_by_state": dict(sorted(by_state.items())),
            "findings_by_review": dict(sorted(by_review.items())),
            "findings_by_severity": dict(sorted(by_severity.items(), key=lambda kv: SEVERITY_ORDER[kv[0]])),
            # Agent suggestions on findings the operator has not given a severity (model-written).
            "findings_by_suggested_severity": dict(sorted(by_suggested.items(),
                                                          key=lambda kv: SEVERITY_ORDER[kv[0]])),
            "reviewed_findings": len(findings) - len(unreviewed),
            "unreviewed_findings": len(unreviewed),
            "open_questions": len(open_q),
            "resolved_questions": len(questions) - len(open_q),
            "tool_invocations": len(invocations),
            "tool_invocations_by_status": dict(sorted(by_status.items())),
            "agent_runs": len(runs),
            "workers": len(workers),
            "coverage_expected": len(profile_for(s.depth).areas),
            "coverage_by_status": dict(sorted(cov_counts.items())),
        },
        "coverage": coverage,
        "skills_used": skills_used,
        "tools_used": dict(sorted(tools_used.items())),
        "runs": runs,
        "workers": workers,
        "observations": obs_out,
        "findings": findings,
        "questions": questions,
        "usage": usage,
        "limitations": limitations,
    }


def _md_escape(text: Any) -> str:
    return str(text if text is not None else "").replace("|", "\\|").replace("\n", " ")


def render_markdown(report: dict[str, Any]) -> str:
    s = report["session"]
    sc = s["scope"]
    c = report["counts"]
    m = report["target"]["manifest"]
    out: list[str] = []
    w = out.append

    w(f"# Android assessment report — {sc['package_name']}")
    w("")
    w(f"- **Session:** `{s['id']}`  ")
    w(f"- **Status:** {s['status']}  ")
    w(f"- **Depth:** {s['depth']}  ")
    w(f"- **APK SHA-256:** `{sc['apk_sha256']}`  ")
    if m:
        w(f"- **Version:** {m.get('version_name')} ({m.get('version_code')}), "
          f"minSdk {m.get('min_sdk')}, targetSdk {m.get('target_sdk')}  ")
    w(f"- **Generated:** {report['generated_at']} by DroidReaver {s['droidreaver_version']} "
      f"(report format {report['format_version']})")
    w("")
    if not c["findings"]:
        w("> Draft for human review. Not a deliverable until a tester has reviewed every observation.")
    elif c["unreviewed_findings"]:
        w(f"> **Draft:** {c['unreviewed_findings']} of {c['findings']} finding(s) not yet reviewed by a tester. "
          "Not a deliverable until every finding is reviewed.")
    else:
        w(f"> All {c['findings']} finding(s) reviewed by a tester. Observations and open questions remain "
          "unverified and are not findings.")
    w("")

    w("## Summary")
    w("")
    confirmed_unreviewed = sum(f["section"] == "confirmed" for f in report["findings"])
    other = c["findings"] - c["confirmed_reviewed_findings"] - confirmed_unreviewed
    w("| Confirmed, reviewed | Confirmed, unreviewed | Other findings | Observations | Open questions | Tool runs "
      "| Agent runs |")
    w("|---|---|---|---|---|---|---|")
    w(f"| {c['confirmed_reviewed_findings']} | {confirmed_unreviewed} | {other} | {c['observations']} | "
      f"{c['open_questions']} | {c['tool_invocations']} | {c['agent_runs']} |")
    if c["findings_by_severity"]:
        w("")
        w("Severity (operator-assigned): " + ", ".join(f"{k.capitalize()} {v}"
                                                       for k, v in c["findings_by_severity"].items()) + ".")
    if c["findings_by_suggested_severity"]:
        w("")
        w("Suggested by the agent, not yet set by a tester *(model-written, unverified)*: " + ", ".join(
            f"{k.capitalize()} {v}" for k, v in c["findings_by_suggested_severity"].items()) + ".")
    w("")
    if report["runs"] and report["runs"][-1].get("summary"):
        w("Agent summary *(model-written, unverified)*:")
        w("")
        for line in str(report["runs"][-1]["summary"]).splitlines():
            w(f"> {line}")
        w("")

    w("## Scope and authorization")
    w("")
    w(f"- Package: `{sc['package_name']}`" + ("" if not m else
      f" (manifest {'matches' if m.get('package_matches_scope') else 'DOES NOT match'})"))
    w(f"- Authorized by: {sc['authorized_by']}" + (f" — {sc['authorization_note']}" if sc.get("authorization_note") else ""))
    w(f"- Scope confirmed: {sc['confirmed_at']}")
    w(f"- Network: {sc['network']}" + (f" ({', '.join(sc['lab_hosts'])})" if sc.get("lab_hosts") else ""))
    w(f"- Devices: {', '.join(sc['permitted_devices']) or 'none'}")
    w(f"- Exclusions: {', '.join(sc['exclusions']) or 'none'}")
    w("")

    w("## Limitations")
    w("")
    for lim in report["limitations"]:
        w(f"- {lim}")
    w("")

    w("## Methodology")
    w("")
    if report["tools_used"]:
        w("Tools (successful runs): " + ", ".join(f"`{t}` v{v}" for t, v in report["tools_used"].items()) + ".")
    else:
        w("No tool completed successfully.")
    w("")
    if report["skills_used"]:
        w("Skills loaded: " + ", ".join(f"`{k['id']}` v{k['version']}" for k in report["skills_used"]) + ".")
        w("")
    if report["runs"]:
        w("| Agent run started | Model | Steps | Workers used / allowed | Stopped because |")
        w("|---|---|---|---|---|")
        for r in report["runs"]:
            allowed = r.get("workers_allowed") or 0
            workers = (f"{r.get('workers_used', 0)} / {allowed}"
                       + (f" (up to {r['parallel']} in parallel)" if allowed and r.get("parallel", 1) > 1 else "")
                       if allowed else "off")
            w(f"| {r['started_at']} | {_md_escape(r['provider'])}/{_md_escape(r['model'])} | "
              f"{r['steps'] if r['steps'] is not None else '-'} | {workers} | {_md_escape(r['reason'])} |")
        w("")

    if report["workers"]:
        w("## Workers")
        w("")
        w("| Worker | Objective *(model-written)* | Status | Steps | Tokens | Tool runs | Observations | Coverage "
          "| Questions |")
        w("|---|---|---|---|---|---|---|---|---|")
        for wk in report["workers"]:
            w(f"| `{wk['id']}` | {_md_escape(wk['objective'])} | {wk['status']}"
              + (f" ({wk['stop_reason']})" if wk["stop_reason"] and wk["status"] != "completed" else "")
              + f" | {wk['steps']}/{wk['max_steps']} | {wk['tokens']:,} | {wk['tool_runs']} | {wk['observations']} | "
              f"{wk['coverage_records']} | {wk['questions']} |")
        w("")
        ups = [(wk["id"], f) for wk in report["workers"] for f in wk["follow_ups"]]
        if ups:
            w("Suggested follow-ups *(model-written)*:")
            for wid, f in ups:
                w(f"- `{wid}`: {_md_escape(f)}")
            w("")

    w("## Coverage")
    w("")
    exp = [cv for cv in report["coverage"] if cv["expected"]]
    w(f"Areas expected at {s['depth']} depth: {c['coverage_expected']}. "
      + (", ".join(f"{k} {v}" for k, v in c["coverage_by_status"].items()) or "none recorded") + ".")
    w("")
    if report["coverage"]:
        w("| Area | Expected | Status | Note *(model-written)* | Evidence |")
        w("|---|---|---|---|---|")
        for cv in report["coverage"]:
            ev = ", ".join(f"`{e['id']}`" for e in cv["evidence"]) or "-"
            if not cv["evidence_valid"]:
                ev += " (DOES NOT RESOLVE)"
            w(f"| {_md_escape(cv['title'])} (`{cv['area']}`) | {'yes' if cv['expected'] else 'no'} | "
              f"{cv['status'].replace('_', ' ')} | {_md_escape(cv['note']) or '-'} | {ev} |")
        w("")
    if not exp:
        w("No coverage areas are defined for this depth.")
        w("")

    w("## Findings")
    w("")
    if not report["findings"]:
        w("None recorded.")
        w("")
    else:
        w("Claims and validation notes are model-written. Review verdicts, severity and CVSS vectors are entered "
          "by the tester only; an unreviewed finding's state is the agent's proposal.")
        w("")
    n = 0
    for section, heading in FINDING_SECTIONS:
        group = [f for f in report["findings"] if f["section"] == section]
        if not group:
            continue
        w(f"### {heading}")
        w("")
        for f in group:
            n += 1
            w(f"#### F{n}. {_md_escape(f['title'])}")
            w("")
            dup = f" of `{f['duplicate_of']}`" if f["duplicate_of"] else ""
            sev = f"severity {f['severity'].capitalize()}" if f["severity"] else "severity not assessed by a tester"
            w(f"`{f['id']}` · {f['state']}{dup} · {sev} · confidence {f['confidence']} · component: "
              f"{_md_escape(f['component']) or '-'} · proposed by {f['proposed_by']} · revision {f['rev']} by "
              f"{f['actor']}")
            w("")
            if f["reviewed"]:
                w(f"Review: **{f['review']}** by the tester at {f['reviewed_at']}. "
                  f"Reason: {_md_escape(f['review_reason'])}")
            else:
                w("Review: **not yet reviewed**.")
            if f["severity"]:
                w(f"Severity rationale *(tester)*: {_md_escape(f['severity_rationale'])}")
            if f["suggested_severity"]:
                w(f"Suggested severity *(model-written, unverified)*: {f['suggested_severity'].capitalize()} — "
                  f"{_md_escape(f['suggested_severity_rationale'])}")
            if f["cvss"]:
                w(f"CVSS vector *(entered by the tester, not scored by DroidReaver)*: `{f['cvss']}`")
            w("")
            w("*Model-written claim:*")
            w("")
            for line in str(f["claim"]).splitlines():
                w(f"> {line}")
            w("")
            if f["validation"]:
                w(f"How to validate *(model-written)*: {_md_escape(f['validation'])}")
                w("")
            w(f"Observations: {', '.join(f'`{o}`' for o in f['observations'])}")
            for label, refs in (("Supporting evidence", f["supporting"]), ("Refuting evidence", f["refuting"])):
                if refs:
                    w(f"{label}: " + ", ".join(
                        f"`{e['id']}`" + (f" ({e['tool']})" if e["type"] == "invocation" else
                                          f" ({e['kind']}{'' if e['intact'] else ', MODIFIED OR MISSING'})"
                                          if e["type"] == "artifact" else " (does not resolve)")
                        for e in refs))
            if not f["evidence_valid"]:
                w(f"- **Evidence problem:** {f['evidence_problem']}")
            if f["last_agent_change"]:
                w(f"Last agent change *(model-written reason)*: {_md_escape(f['last_agent_change']['reason'])}")
            w("")

    w("## Observations (unverified)")
    w("")
    if not report["observations"]:
        w("None recorded.")
        w("")
    for i, o in enumerate(report["observations"], 1):
        w(f"### O{i}. {_md_escape(o['title'])}")
        w("")
        w(f"`{o['id']}` · component: {_md_escape(o['component']) or '-'} · recorded by {o['actor']} at {o['created_at']}")
        w("")
        w("*Model-written description:*")
        w("")
        for line in str(o["detail"]).splitlines():
            w(f"> {line}")
        w("")
        w("Evidence:")
        for ev in o["evidence"]:
            if ev["type"] == "invocation":
                w(f"- `{ev['id']}` — `{ev['tool']}` v{ev['tool_version']}, {ev['status']}"
                  + (f"; outputs {', '.join(f'`{a}`' for a in ev['artifacts'])}" if ev["artifacts"] else ""))
            elif ev["type"] == "artifact":
                w(f"- `{ev['id']}` — {ev['kind']} `{ev['path']}`, sha256 `{ev['sha256'][:16]}…`, "
                  f"{'intact' if ev['intact'] else 'MODIFIED OR MISSING'}")
            else:
                w(f"- `{ev['id']}` — does not resolve")
        if not o["evidence_valid"]:
            w(f"- **Evidence problem:** {o['evidence_problem']}")
        w("")

    w("## Open questions and outstanding work")
    w("")
    open_q = [q for q in report["questions"] if q["status"] == "open"]
    if not open_q:
        w("None recorded.")
    for q in open_q:
        w(f"- `{q['id']}` {_md_escape(q['text'])}")
    w("")
    done_q = [q for q in report["questions"] if q["status"] == "resolved"]
    if done_q:
        w("Resolved questions:")
        w("")
        for q in done_q:
            ev = q.get("resolution_evidence") or []
            w(f"- `{q['id']}` {_md_escape(q['text'])} — resolved by {q.get('resolved_by') or '?'}: "
              f"{_md_escape(q['resolution'])}" + (f" (evidence {', '.join(f'`{e}`' for e in ev)})" if ev else ""))
        w("")

    u = report["usage"]
    lim = u["limits"]
    w("## Model usage")
    w("")
    w(f"- Calls: {', '.join(f'{k} {v}' for k, v in u['calls_by_status'].items()) or 'none'}")
    w(f"- Tokens charged: {u['settled_tokens']:,} (input {u['input_tokens']:,}, output {u['output_tokens']:,})")
    w(f"- Cost: ${u['settled_cost_usd']}" + (f" of ${lim['max_cost_usd']}" if lim["max_cost_usd"] else ""))
    w("")

    w("## Appendix: tool invocations")
    w("")
    w(f"By status: {', '.join(f'{k} {v}' for k, v in c['tool_invocations_by_status'].items()) or 'none'}.")
    w("")
    return "\n".join(out).rstrip() + "\n"
