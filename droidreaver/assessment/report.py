"""Deterministic session report (Markdown and JSON) from stored records only.

Every number is counted from the database, never taken from model prose. The
report renders for any session status, including paused or interrupted runs,
and says plainly what was not done. Model-written text (the agent's summary and
observation details) is labeled as such.
"""

from __future__ import annotations

from typing import Any

from droidreaver.assessment.budget import Ledger
from droidreaver.assessment.models import SessionStatus, ToolStatus, utc_now
from droidreaver.assessment.store import SessionState

REPORT_FORMAT_VERSION = "1"

BASE_LIMITATIONS = (
    "Static analysis of the APK only: no device, runtime or network testing was performed.",
    "No findings are confirmed. Observations are unverified facts about the package and need human review; "
    "none has been validated as exploitable.",
    "Resource references in the manifest (@0x...) are not resolved against resources.arsc.",
)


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


def _runs(state: SessionState) -> list[dict[str, Any]]:
    runs: list[dict[str, Any]] = []
    for e in state.events():
        if e.action == "agent.started":
            runs.append({"started_at": e.ts, "provider": e.data.get("provider"), "model": e.data.get("model"),
                         "stopped_at": None, "reason": "did not stop cleanly", "steps": None, "summary": ""})
        elif e.action == "agent.stopped" and runs:
            runs[-1].update(stopped_at=e.ts, reason=e.result, steps=e.data.get("steps"),
                            summary=e.data.get("summary", ""), detail=e.data.get("detail", ""))
    return runs


def _manifest_facts(invocations: list[dict[str, Any]]) -> dict[str, Any] | None:
    ok = [r for r in invocations if r["tool"] == "apk.manifest" and r["status"] == ToolStatus.OK.value]
    if not ok:
        return None
    last = ok[-1]
    return {"invocation_id": last["invocation_id"], **last.get("data", {})}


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
    invalid = [o["id"] for o in obs_out if not o["evidence_valid"]]
    if invalid:
        limitations.append(f"{len(invalid)} observation(s) have evidence that no longer resolves: {', '.join(invalid)}.")

    open_q = [q for q in questions if q["status"] == "open"]
    return {
        "format_version": REPORT_FORMAT_VERSION,
        "generated_at": generated_at or utc_now(),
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
            "confirmed_findings": 0,
            "open_questions": len(open_q),
            "resolved_questions": len(questions) - len(open_q),
            "tool_invocations": len(invocations),
            "tool_invocations_by_status": dict(sorted(by_status.items())),
            "agent_runs": len(runs),
        },
        "tools_used": dict(sorted(tools_used.items())),
        "runs": runs,
        "observations": obs_out,
        "findings": [],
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
    w("> Draft for human review. Not a deliverable until a tester has reviewed every observation.")
    w("")

    w("## Summary")
    w("")
    w(f"| Confirmed findings | Observations | Open questions | Tool runs | Agent runs |")
    w("|---|---|---|---|---|")
    w(f"| {c['confirmed_findings']} | {c['observations']} | {c['open_questions']} | "
      f"{c['tool_invocations']} | {c['agent_runs']} |")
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
    if report["runs"]:
        w("| Agent run started | Model | Steps | Stopped because |")
        w("|---|---|---|---|")
        for r in report["runs"]:
            w(f"| {r['started_at']} | {_md_escape(r['provider'])}/{_md_escape(r['model'])} | "
              f"{r['steps'] if r['steps'] is not None else '-'} | {_md_escape(r['reason'])} |")
        w("")

    w("## Findings")
    w("")
    w("None confirmed. Finding validation is not available in this version; see the observations below.")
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
