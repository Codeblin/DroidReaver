"""Deterministic session report (Markdown and JSON) from stored records only.

Every number is counted from the database, never taken from model prose. The
report renders for any session status, including paused or interrupted runs,
and says plainly what was not done. Model-written text (the agent's summary and
observation details) is labeled as such.
"""

from __future__ import annotations

from typing import Any

from droidreaver.assessment.adapters.device_tools import latest_probes
from droidreaver.assessment.budget import Ledger
from droidreaver.assessment.depth import AREAS, profile_for
from droidreaver.assessment.live import steps_text, stop_text
from droidreaver.assessment.report_evidence import excerpts, live_runs
from droidreaver.assessment.models import (
    LIVE_EVIDENCE_TOOLS,
    ExploitState,
    Risk,
    OPERATOR_ACTOR,
    Review,
    SessionStatus,
    Severity,
    ToolStatus,
    utc_now,
)
from droidreaver.assessment.store import SessionState

REPORT_FORMAT_VERSION = "14"

BASE_LIMITATIONS = (
    "Static analysis of the APK only: no device, runtime or network testing was performed.",
    "Observations are unverified facts about the package and need human review; none has been validated "
    "as exploitable.",
)

PICTURE_LIMITATION = ("Picture captions were written by the agent, which cannot see the pictures; a person must check "
                      "that each picture shows what its caption says.")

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


class _Evidence:
    """Resolves evidence references for one report and re-checks file hashes once each."""

    def __init__(self, state: SessionState) -> None:
        self.state = state
        self._intact: dict[str, bool] = {}

    def intact(self, art) -> bool:
        if art.id not in self._intact:
            self._intact[art.id] = self.state.verify_artifact(art)
        return self._intact[art.id]

    def resolve(self, ref: str) -> dict[str, Any]:
        state = self.state
        att = state.attachment(ref)
        if att is not None:
            return {"id": ref, "type": "attachment", "filename": att["filename"], "note": att["note"],
                    "sha256": att["sha256"], "path": att["path"], "intact": att["intact"]}
        inv = state.invocation(ref)
        if inv is not None:
            outputs = [state.artifact(a) for a in inv.get("artifacts", [])]
            return {"id": ref, "type": "invocation", "tool": inv["tool"], "tool_version": inv["tool_version"],
                    "status": inv["status"], "summary": str(inv.get("summary") or "")[:300],
                    "artifacts": inv.get("artifacts", []),
                    # A tool's recorded outputs must still be on disk with their hash.
                    "intact": all(a is not None and self.intact(a) for a in outputs)}
        art = state.artifact(ref)
        if art is not None:
            return {"id": ref, "type": "artifact", "kind": art.kind, "sha256": art.sha256, "path": art.path,
                    "origin": art.origin, "intact": self.intact(art)}
        ex = state.exploit(ref)
        if ex is not None:
            # A finding may cite the exploit that proves it; the exploit stands on its own live evidence.
            return {"id": ref, "type": "exploit", "title": ex["title"], "state": ex["state"],
                    "intact": self.problem(ex["evidence"], state.exploit_evidence_problem(ex)) is None}
        return {"id": ref, "type": "unresolved", "intact": False}

    def problem(self, refs: list[str], base: str | None) -> str | None:
        """``base`` (the store's own check), else the first cited file that no longer matches its hash."""
        if base:
            return base
        for ref in refs:
            if not self.resolve(ref)["intact"]:
                return f"evidence {ref} no longer matches its recorded hash or is missing"
        return None


def _pocs(ev: _Evidence, finding_id: str) -> list[dict[str, Any]]:
    """A finding's PoC records with their results; files and evidence resolved and hash-checked."""
    state = ev.state
    out = []
    for p in state.pocs(finding_id=finding_id):
        problem = state.poc_evidence_problem(p)
        out.append({
            **p,
            "files": [ev.resolve(r) for r in p["files"]],
            "results": [{**r, "evidence": [ev.resolve(e) for e in r["evidence"]]}
                        for r in p["results"]],
            "current": p["superseded_by"] is None,
            "evidence_problem": problem,
            "evidence_valid": problem is None,
        })
    return out


def _exploits(ev: _Evidence) -> list[dict[str, Any]]:
    """The agent's live demonstrations, with their evidence resolved and hash-checked."""
    out = []
    for x in ev.state.exploits():
        problem = ev.problem(x["evidence"], ev.state.exploit_evidence_problem(x))
        out.append({**x, "evidence_ids": x["evidence"], "evidence": [ev.resolve(r) for r in x["evidence"]],
                    "current": x["superseded_by"] is None,
                    "evidence_problem": problem, "evidence_valid": problem is None})
    return out


def _acting_tools(tools_used: dict[str, str]) -> list[str]:
    """Tools of this session that act on a device, the app or a host, as opposed to reading."""
    from droidreaver.assessment.gateway import get_spec

    return sorted(t for t in tools_used if t in LIVE_EVIDENCE_TOOLS or (
        t.startswith(("device.", "console.", "arsenal.console")) and (spec := get_spec(t)) and spec.risk is not Risk.READ_ONLY))


def _pictures(ev: _Evidence, refs: list[str]) -> list[dict[str, Any]]:
    """The device pictures among ``refs`` (a ``device.screenshot`` run or its artifact), without their bytes."""
    out: dict[str, dict[str, Any]] = {}
    for ref in refs:
        cited = ev.state.artifact(ref)
        inv = ev.state.invocation(cited.origin if cited else ref)
        if inv is None or inv["tool"] != "device.screenshot" or inv["status"] != ToolStatus.OK.value:
            continue
        data = inv.get("data") or {}
        for art in filter(None, map(ev.state.artifact, inv.get("artifacts", []))):
            out[art.id] = {"id": art.id, "invocation_id": inv["invocation_id"], "sha256": art.sha256, "path": art.path,
                           "intact": ev.intact(art), "client_ok": False,
                           **{k: data.get(k) for k in ("caption", "mime", "width", "height", "captured_at", "device",
                                                       "activity")}}
    return list(out.values())


def choose_pictures(report: dict[str, Any], *, redacted: bool, wanted: bool | None = None) -> int:
    """Decide whether ``report`` (from :func:`build_report`) shows its pictures; returns how many were left out.

    Text redaction cannot mask pixels, so a redacted report has no pictures unless ``wanted`` is True.
    """
    show = wanted if wanted is not None else not redacted
    ids = {p["id"] for f in report["findings"] for p in f["pictures"]}
    for f in report["findings"]:
        f["pictures"] = [{**p, "client_ok": wanted is True} for p in f["pictures"]] if show else []
    if show or not ids:
        return 0
    report["limitations"] = [x for x in report["limitations"] if x != PICTURE_LIMITATION]
    report["limitations"].append(f"{len(ids)} picture(s) taken as evidence are left out of this report"
                                 + (", because pictures cannot be redacted automatically." if redacted else "."))
    return len(ids)


def load_pictures(state: SessionState, report: dict[str, Any]) -> dict[str, bytes]:
    """The bytes of the pictures ``report`` shows, by artifact ID. Modified or missing files are skipped."""
    out: dict[str, bytes] = {}
    for p in (p for f in report["findings"] for p in f["pictures"]):
        art = state.artifact(p["id"])
        if p["id"] not in out and art is not None and state.verify_artifact(art):
            out[p["id"]] = state.artifact_path(art).read_bytes()
    return out


def _poc_status(pocs: list[dict[str, Any]]) -> str:
    """One word for a finding's demonstration status, from its current (not superseded) PoCs."""
    outcomes = {p["outcome"] for p in pocs if p["current"]}
    for word in ("succeeded", "failed", "inconclusive", "not_run"):
        if word in outcomes:
            return word
    return "none"


def _findings(ev: _Evidence) -> list[dict[str, Any]]:
    state = ev.state
    out = []
    invocations = {r["invocation_id"]: r for r in state.invocations()}
    params = state.invocation_params()
    observations = {o["id"]: o for o in state.observations()}
    package = state.session().scope.package_name
    exploits = _exploits(ev)
    outcomes = state.exploit_outcomes()
    observed = {o["id"]: o["evidence"] for o in state.observations()}
    for f in state.findings():
        pocs = _pocs(ev, f["id"])
        demos = [x for x in exploits if f["id"] in x["finding_ids"]]
        history = state.finding_history(f["id"])
        agent_revs = [h for h in history if h["actor"] != OPERATOR_ACTOR]
        reviewed = f["review"] != Review.UNREVIEWED.value
        # The revision that set the current verdict (a later severity-only change keeps it).
        last_review, previous = None, Review.UNREVIEWED.value
        for h in history:
            if h["review"] != previous:
                last_review, previous = h, h["review"]
        cited = f["supporting"] + f["refuting"] + [r for x in demos for r in x["evidence_ids"]]
        cited += [r for o in f["observations"] if o in observations for r in observations[o]["evidence"]]
        out.append({
            **f,
            # Recorded facts for the report: the cited code and the live commands, copied from the tool runs.
            "excerpts": excerpts(f, invocations, observations),
            "live_runs": live_runs(state, cited, invocations, params, package),
            "supporting": [ev.resolve(r) for r in f["supporting"]],
            "refuting": [ev.resolve(r) for r in f["refuting"]],
            "pictures": _pictures(ev, f["supporting"] + [r for o in f["observations"] for r in observed.get(o, [])]),
            "evidence_problem": ev.problem(f["supporting"] + f["refuting"], state.finding_evidence_problem(f)),
            "reviewed": reviewed,
            "reviewed_at": last_review["created_at"] if reviewed and last_review else None,
            "review_reason": last_review["reason"] if reviewed and last_review else None,
            "last_agent_change": ({k: agent_revs[-1][k] for k in ("rev", "actor", "reason")}
                                  if len(agent_revs) > 1 else None),
            "section": _section(f),
            "pocs": pocs,
            "poc_status": _poc_status(pocs),
            "exploits": demos,
            "exploit_status": outcomes.get(f["id"], {}).get("status", "none"),
            "exploit_blocked_reason": outcomes.get(f["id"], {}).get("reason"),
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
                         "workers_used": 0, "stopped_at": None, "reason": "did not stop cleanly",
                         "started_seq": e.seq, "steps": None, "summary": ""})
        elif e.action == "agent.stopped" and runs:
            runs[-1].update(stopped_at=e.ts, reason=e.result, steps=e.data.get("steps"),
                            workers_used=len(e.data.get("workers") or []) - (e.data.get("continued") or 0),
                            summary=e.data.get("summary", ""), detail=e.data.get("detail", ""))
    for r in runs:
        if r["stopped_at"] is None:
            # The run never recorded a clean stop (the process was killed). If the provider had just
            # refused for lack of credit, name that instead of a generic "did not stop cleanly".
            if _ended_on_provider_quota(state, r["started_seq"]):
                r["reason"] = "provider-quota"  # agent.StopReason.PROVIDER_QUOTA
    return runs


def _ended_on_provider_quota(state: SessionState, started_seq: int | None) -> bool:
    """True when the last model call of this run failed because the provider was out of credit."""
    last_error = None
    for e in state.events():
        if (e.seq or 0) <= (started_seq or -1) or e.action != "model.call":
            continue
        if e.result == "error":
            last_error = e.data.get("error")
        elif e.result == "ok":
            last_error = None
    return last_error == "quota"  # providers.base.ErrorKind.QUOTA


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
        entry = {"id": e.data.get("skill"), "version": e.data.get("version"), "first_loaded": e.ts,
                 "source": e.data.get("source") or "builtin"}
        if e.data.get("sha256"):
            entry["sha256"] = e.data["sha256"]
        seen.setdefault(key, entry)
    return list(seen.values())


def _coverage(ev: _Evidence, depth) -> list[dict[str, Any]]:
    """Every expected area (recorded or not), then any other recorded area."""
    state = ev.state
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
            "evidence": [ev.resolve(r) for r in rec["evidence"]] if rec else [],
            "recorded_at": rec["created_at"] if rec else None,
            "evidence_valid": True,
        }
        if rec and rec["evidence"]:
            row["evidence_valid"] = ev.problem(rec["evidence"], state.check_evidence(rec["evidence"])) is None
        out.append(row)
    return out


def _devices(state: SessionState, serials: tuple[str, ...]) -> list[dict[str, Any]]:
    """Each authorized device with its latest successful capability probe (D11), or None."""
    probes = latest_probes(state)
    out = []
    for serial in serials:
        p = probes.get(serial)
        out.append({"serial": serial, "probe": None if p is None else {
            "invocation_id": p["invocation_id"], "finished_at": p["finished_at"], "summary": p["summary"],
            "warnings": p.get("warnings", []), "data": p.get("data") or {}}})
    return out


def build_report(state: SessionState, *, generated_at: str | None = None) -> dict[str, Any]:
    ev = _Evidence(state)
    with state.snapshot():
        s = state.session()
        invocations = state.invocations()
        observations = state.observations()
        questions = state.questions()
        runs = _runs(state)
        usage = Ledger(state).summary()
        obs_out = []
        for o in observations:
            problem = ev.problem(o["evidence"], state.check_evidence(o["evidence"]))
            obs_out.append({**o, "evidence": [ev.resolve(r) for r in o["evidence"]],
                            "evidence_valid": problem is None, "evidence_problem": problem})
        apk = [a.to_dict() for a in state.artifacts(kind="apk")]
        coverage = _coverage(ev, s.depth)
        skills_used = _skills_used(state)
        workers = _workers(state, observations, usage)
        findings = _findings(ev)
        attachments = state.attachments()
        approvals = state.approvals()
        devices = _devices(state, s.scope.permitted_devices)

    by_status: dict[str, int] = {}
    tools_used: dict[str, str] = {}
    by_tool: dict[str, int] = {}
    for r in invocations:
        by_status[r["status"]] = by_status.get(r["status"], 0) + 1
        if r["status"] == ToolStatus.OK.value:
            tools_used[r["tool"]] = r["tool_version"]
            by_tool[r["tool"]] = by_tool.get(r["tool"], 0) + 1

    limitations = list(BASE_LIMITATIONS)
    all_pocs = [p for f in findings for p in f["pocs"]]
    if any(p["results"] for p in all_pocs):
        limitations[0] = ("DroidReaver performed static analysis of the APK only; the PoC results in this report "
                          "were carried out and recorded by the tester, not by DroidReaver.")
    device_tools = sorted(t for t in tools_used if t.startswith("device."))
    acting = _acting_tools(tools_used)
    exploits = list({x["id"]: x for f in findings for x in f["exploits"]}.values())
    if acting:
        limitations[0] = ("Static analysis of the APK plus live testing by DroidReaver within the authorized scope ("
                          + ", ".join(acting) + "). Only what these runs exercised was tested live.")
        if any(p["results"] for p in all_pocs):
            limitations[0] += " PoC results were carried out and recorded by the tester."
    elif device_tools:
        limitations[0] = ("Static analysis of the APK plus read-only device checks (" + ", ".join(device_tools)
                          + "); nothing on the device was changed, the app was not started by DroidReaver, and "
                          "no network testing was performed.")
        if any(p["results"] for p in all_pocs):
            limitations[0] += " PoC results were carried out and recorded by the tester."
    if any(x["state"] == ExploitState.PROVEN.value for x in exploits):
        limitations[1] = ("Observations are unverified facts about the package and need human review. What the agent "
                          "demonstrated live is listed with the proof-of-concept evidence and is not reviewed yet "
                          "unless the finding is.")
    for d in devices:
        if d["probe"] is None:
            limitations.append(f"Device {d['serial']} is in scope but was never probed successfully; nothing "
                               "about it is known.")
            continue
        app = d["probe"]["data"].get("app") or {}
        if not app.get("installed"):
            limitations.append(f"The target app was not installed on {d['serial']} when it was last probed.")
        elif app.get("matches_scope") is False:
            limitations.append(f"The app installed on {d['serial']} is not the APK in scope (different SHA-256); "
                               "device evidence describes another build.")
        skipped = [m for m in d["probe"]["data"].get("methods", []) if m["status"] != "available"
                   and not (m["id"] == "frida" and "arsenal.run_dynamic" in tools_used)]
        if skipped:
            limitations.append(f"Validation methods not used on {d['serial']}: "
                               + "; ".join(f"{m['id']} ({m['status']}: {m['reason']})" for m in skipped))
    if s.status is not SessionStatus.COMPLETED:
        limitations.insert(0, f"The assessment is not complete: session status is {s.status.value}.")
    if runs and runs[-1]["reason"] not in ("finished",):
        limitations.insert(1, f"The last agent run stopped because: {stop_text(runs[-1]['reason'])}.")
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
    matrix: dict[str, dict[str, int]] = {}
    for f in findings:
        row = matrix.setdefault(f["severity"] or "unrated", {})
        row[f["section"]] = row.get(f["section"], 0) + 1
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
                                 SEVERITY_ORDER.get(f["severity"] or "", len(SEVERITY_ORDER)),
                                 SEVERITY_ORDER.get(f["suggested_severity"] or "", len(SEVERITY_ORDER))))
    bad_findings = [f["id"] for f in findings if not f["evidence_valid"]]
    if bad_findings:
        limitations.append(f"{len(bad_findings)} finding(s) cite evidence that no longer resolves: "
                           f"{', '.join(bad_findings)}.")

    by_exploit: dict[str, int] = {}
    for x in exploits:
        if x["current"]:
            by_exploit[x["state"]] = by_exploit.get(x["state"], 0) + 1
    bad_exploits = [x["id"] for x in exploits if not x["evidence_valid"]]
    if bad_exploits:
        limitations.append(f"{len(bad_exploits)} live demonstration(s) cite evidence that no longer resolves or "
                           f"matches its hash: {', '.join(bad_exploits)}.")
    shown = {p["invocation_id"] for f in findings for p in f["pictures"]}
    uncited = [r["invocation_id"] for r in invocations if r["tool"] == "device.screenshot"
               and r["status"] == ToolStatus.OK.value and r["invocation_id"] not in shown]
    if uncited:
        limitations.append(f"{len(uncited)} picture(s) of the device are not cited by any finding and are not shown: "
                           f"{', '.join(uncited)}.")
    if shown:
        limitations.append(PICTURE_LIMITATION)
    current_pocs = [p for p in all_pocs if p["current"]]
    by_outcome: dict[str, int] = {}
    for p in current_pocs:
        by_outcome[p["outcome"]] = by_outcome.get(p["outcome"], 0) + 1
    if all_pocs:
        limitations.append("PoC records and results were entered by the tester. DroidReaver stores attached files "
                           "and checks their hashes; it does not inspect them or re-run the PoC.")
    not_run = [p["id"] for p in current_pocs if p["outcome"] == "not_run"]
    if not_run:
        limitations.append(f"{len(not_run)} PoC(s) have no recorded result and are proposals only: "
                           f"{', '.join(not_run)}.")
    disagree = [f["id"] for f in findings
                if (f["poc_status"] == "succeeded" and f["section"] in ("rejected", "disputed"))
                or (f["poc_status"] == "failed" and f["section"] in ("confirmed", "confirmed_accepted"))]
    if disagree:
        limitations.append(f"PoC results disagree with the finding's state for {len(disagree)} finding(s): "
                           f"{', '.join(disagree)}. Review them.")
    bad_pocs = [p["id"] for p in all_pocs if not p["evidence_valid"]]
    if bad_pocs:
        limitations.append(f"{len(bad_pocs)} PoC record(s) cite files or evidence that no longer resolve or match "
                           f"their hash: {', '.join(bad_pocs)}.")

    by_approval: dict[str, int] = {}
    for a in approvals:
        by_approval[a["status"]] = by_approval.get(a["status"], 0) + 1
    ran = [a["id"] for a in approvals if a["result"]]
    if ran:
        limitations.append(f"{len(ran)} consequential action(s) were run by the system after operator approval: "
                           f"{', '.join(ran)}. See Approvals for exactly what ran and its result.")
    waiting = [a["id"] for a in approvals if a["status"] in ("pending", "approved")]
    if waiting:
        limitations.append(f"{len(waiting)} requested action(s) have not run yet (awaiting approval or the next "
                           f"resume): {', '.join(waiting)}.")
    not_run_approvals = [a["id"] for a in approvals if a["status"] in ("denied", "expired")
                         or (a["status"] == "consumed" and not a["result"])]
    if not_run_approvals:
        limitations.append(f"{len(not_run_approvals)} requested action(s) did not run (denied, expired, or "
                           f"interrupted after being taken to run): {', '.join(not_run_approvals)}.")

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
            # Operator severity ("unrated" when none) x report section (verification and review status).
            "findings_by_severity_and_status": {
                sev: {k: matrix[sev][k] for k, _ in FINDING_SECTIONS if k in matrix[sev]}
                for sev in [*SEVERITY_ORDER, "unrated"] if sev in matrix},
            "reviewed_findings": len(findings) - len(unreviewed),
            "unreviewed_findings": len(unreviewed),
            "pocs": len(all_pocs),
            # Current (not superseded) PoCs by their latest result; not_run means no result yet.
            "pocs_by_outcome": dict(sorted(by_outcome.items())),
            "findings_with_succeeded_poc": sum(f["poc_status"] == "succeeded" for f in findings),
            # The agent's own live demonstrations (current records), kept apart from the tester's PoCs.
            "exploits": len(exploits),
            "exploits_by_state": dict(sorted(by_exploit.items())),
            "findings_proven_live": sum(f["exploit_status"] == ExploitState.PROVEN.value for f in findings),
            "attachments": len(attachments),
            "approvals": len(approvals),
            "approvals_by_status": dict(sorted(by_approval.items())),
            "open_questions": len(open_q),
            "resolved_questions": len(questions) - len(open_q),
            "tool_invocations": len(invocations),
            "tool_invocations_by_status": dict(sorted(by_status.items())),
            "successful_runs_by_tool": dict(sorted(by_tool.items(), key=lambda kv: (-kv[1], kv[0]))),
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
        "attachments": attachments,
        "approvals": approvals,
        "devices": devices,
        "usage": usage,
        "limitations": limitations,
    }


def _md_escape(text: Any) -> str:
    return str(text if text is not None else "").replace("|", "\\|").replace("\n", " ")


def _md_ref(e: dict[str, Any]) -> str:
    """One evidence reference for the PoC sections."""
    if e["type"] == "attachment":
        return (f"`{e['id']}` ({_md_escape(e['filename'])}, sha256 `{(e['sha256'] or '')[:16]}…`"
                + ("" if e["intact"] else ", MODIFIED OR MISSING") + ")")
    if e["type"] == "invocation":
        return f"`{e['id']}` ({e['tool']}{'' if e['intact'] else ', OUTPUT MODIFIED OR MISSING'})"
    if e["type"] == "artifact":
        return f"`{e['id']}` ({e['kind']}{'' if e['intact'] else ', MODIFIED OR MISSING'})"
    if e["type"] == "exploit":
        return (f"`{e['id']}` (live demonstration, {e['state']}"
                f"{'' if e['intact'] else ', EVIDENCE MODIFIED OR MISSING'})")
    return f"`{e['id']}` (does not resolve)"


_POC_STATUS_TEXT = {
    "succeeded": "demonstrated by the tester",
    "failed": "the tester's PoC failed",
    "inconclusive": "the tester's PoC was inconclusive",
    "not_run": "PoC proposed, not yet run",
}


EXPLOIT_STATUS_TEXT = {
    "proven": "demonstrated live by the agent",
    "attempted": "tried live by the agent, not demonstrated",
    "inconclusive": "tried live by the agent, inconclusive",
    "blocked": "could not be tried live",
    "none": "not tried live",
}


def _render_exploits(w, f: dict[str, Any]) -> None:
    w(f"Live demonstration *(agent)*: {EXPLOIT_STATUS_TEXT[f['exploit_status']]}.")
    if f["exploit_blocked_reason"]:
        w("")
        w(f"What blocked it *(model-written)*: {_md_escape(f['exploit_blocked_reason'])}")
    w("")
    for x in f["exploits"]:
        state = "" if x["current"] else f" — superseded by `{x['superseded_by']}`"
        w(f"- **`{x['id']}`: {_md_escape(x['title'])}** — **{x['state']}** at {x['created_at']}{state}")
        w(f"  - Technique: {_md_escape(x['technique'])}")
        w(f"  - What it shows *(model-written)*: {_md_escape(x['claim'])}")
        if x["parent_ids"]:
            w("  - Builds on: " + ", ".join(f"`{p}`" for p in x["parent_ids"]))
        w("  - Evidence: " + ", ".join(_md_ref(e) for e in x["evidence"]))
        if not x["evidence_valid"]:
            w(f"  - **Evidence problem:** {_md_escape(x['evidence_problem'])}")
    w("")


def _render_pocs(w, f: dict[str, Any]) -> None:
    w(f"PoC *(tester)*: {_POC_STATUS_TEXT[f['poc_status']]}.")
    w("")
    for p in f["pocs"]:
        state = "" if p["current"] else f" — superseded by `{p['superseded_by']}`"
        w(f"- **PoC `{p['id']}`: {_md_escape(p['title'])}** — latest result: "
          f"**{p['outcome'].replace('_', ' ')}**{state}")
        for label, key in (("Purpose", "purpose"), ("Prerequisites", "prerequisites"),
                           ("Environment", "environment"), ("Steps", "steps"), ("Expected result", "expected"),
                           ("Limitations", "limitations")):
            if p[key]:
                w(f"  - {label}: {_md_escape(p[key])}")
        if p["supersedes"]:
            w(f"  - Supersedes `{p['supersedes']}`")
        if p["files"]:
            w("  - Files: " + ", ".join(_md_ref(e) for e in p["files"]))
        for r in p["results"]:
            env = f" in {_md_escape(r['environment'])}" if r["environment"] else ""
            ev = ("; evidence " + ", ".join(_md_ref(e) for e in r["evidence"])) if r["evidence"] else ""
            w(f"  - Result `{r['id']}` *(tester)*: **{r['outcome']}** at {r['created_at']}{env}. "
              f"Observed: {_md_escape(r['observed'])}{ev}")
        if not p["results"]:
            w("  - No result recorded: this PoC has not been run.")
        if not p["evidence_valid"]:
            w(f"  - **Evidence problem:** {_md_escape(p['evidence_problem'])}")
    w("")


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
    if c["exploits"]:
        w("")
        w("Live demonstrations *(agent)*: " + ", ".join(f"{k} {v}" for k, v in c["exploits_by_state"].items())
          + f". Findings demonstrated live: {c['findings_proven_live']}.")
    if c["pocs"]:
        w("")
        w(f"PoC records *(tester)*: {c['pocs']}; current ones by latest result: "
          + ", ".join(f"{k.replace('_', ' ')} {v}" for k, v in c["pocs_by_outcome"].items())
          + f". Findings demonstrated by a PoC: {c['findings_with_succeeded_poc']}.")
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
        w("Skills loaded: " + ", ".join(
            f"`{k['id']}` v{k['version']}" + (" (operator-provided)" if k.get("source") == "operator" else "")
            for k in report["skills_used"]) + ".")
        w("")
    if report["runs"]:
        w("| Agent run started | Model | Steps | Workers used / allowed | Stopped because |")
        w("|---|---|---|---|---|")
        for r in report["runs"]:
            allowed = r.get("workers_allowed") or 0
            workers = (f"{r.get('workers_used', 0)} / {allowed}"
                       + (" (in parallel)" if r.get("parallel", 1) is None else
                          f" (up to {r['parallel']} in parallel)" if r.get("parallel", 1) > 1 else "")
                       if allowed else "off")
            w(f"| {r['started_at']} | {_md_escape(r['provider'])}/{_md_escape(r['model'])} | "
              f"{r['steps'] if r['steps'] is not None else '-'} | {workers} | {_md_escape(stop_text(r['reason']))} |")
        w("")

    if report.get("devices"):
        w("## Devices")
        w("")
        w("Read-only capability probe of each authorized device (D11), run by the system at the start of each "
          "agent run. Device output is reported as the device gave it.")
        w("")
        for d in report["devices"]:
            p = d["probe"]
            if p is None:
                w(f"### `{d['serial']}`")
                w("")
                w("Not probed successfully.")
                w("")
                continue
            data = p["data"]
            ident, root, app = data.get("identity") or {}, data.get("root") or {}, data.get("app") or {}
            w(f"### `{d['serial']}` (probe `{p['invocation_id']}`, {p['finished_at']})")
            w("")
            w(f"- Device: {'emulator' if ident.get('emulator') else 'physical device'} "
              f"({_md_escape(ident.get('emulator_reason'))}); {_md_escape(ident.get('manufacturer'))} "
              f"{_md_escape(ident.get('model'))}, Android {_md_escape(ident.get('android'))} "
              f"(API {_md_escape(ident.get('sdk'))}), build {_md_escape(ident.get('build_type'))}")
            w(f"- Root: {'yes, ' + _md_escape(root.get('how')) if root.get('available') else 'no'} "
              "(detected, not used)")
            if app.get("installed"):
                match = {True: "matches the APK in scope", False: "DIFFERENT from the APK in scope",
                         None: "match with the APK in scope unknown"}[app.get("matches_scope")]
                w(f"- Target app: {_md_escape(app.get('version_name'))} (versionCode "
                  f"{_md_escape(app.get('version_code'))}), debuggable {'yes' if app.get('debuggable') else 'no'}, "
                  f"allowBackup {'yes' if app.get('allow_backup') else 'no'}; {match}")
            else:
                w("- Target app: not installed")
            net = data.get("network") or {}
            w(f"- Network: airplane mode {'on' if net.get('airplane_mode') else 'off'}, default route "
              f"{'yes' if net.get('default_route') else 'no'}, proxy {_md_escape(net.get('http_proxy') or 'none')}")
            for warn in p["warnings"]:
                w(f"- Warning: {_md_escape(warn)}")
            w("")
            w("| Validation method | Status | Reason |")
            w("|---|---|---|")
            for m in data.get("methods", []):
                w(f"| {_md_escape(m['title'])} | {m['status']} | {_md_escape(m['reason'])} |")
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
              + f" | {steps_text(wk['steps'], wk['max_steps'])} | {wk['tokens']:,} | {wk['tool_runs']} | {wk['observations']} | "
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
            if f["impact"]:
                w(f"Impact *(tester)*: {_md_escape(f['impact'])}")
            if f["remediation"]:
                w(f"Remediation *(tester)*: {_md_escape(f['remediation'])}")
            if f["agent_impact"]:
                w(f"Impact *(model-written)*: {_md_escape(f['agent_impact'])}")
            if f["agent_remediation"]:
                w(f"Remediation *(model-written)*: {_md_escape(f['agent_remediation'])}")
            w("")
            w("*Model-written claim:*")
            w("")
            for line in str(f["claim"]).splitlines():
                w(f"> {line}")
            w("")
            if f["validation"]:
                w(f"How to validate *(model-written)*: {_md_escape(f['validation'])}")
                w("")
            if f["reproduction"]:
                w("How to reproduce *(model-written)*:")
                w("")
                for i, step in enumerate(f["reproduction"], 1):
                    w(f"{i}. {_md_escape(step)}")
                w("")
            for x in f["excerpts"]:
                w(f"Code from `{x['file']}`, lines {x['start']}-{x['end']} (`{x['evidence_id']}`)"
                  + (", chosen automatically from the cited code" if x["auto"] else "")
                  + (f". *Model-written:* {_md_escape(x['note'])}" if x["note"] else "") + ":")
                w("")
                for line in x["code"].split("\n"):
                    w("    " + line)
                w("")
            for x in f["live_runs"]:
                w(f"Live run `{x['evidence_id']}` ({x['tool']}, {x['ran_at']}):")
                w("")
                for line in x["command"].split("\n"):
                    w("    " + line)
                w("")
            w(f"Observations: {', '.join(f'`{o}`' for o in f['observations'])}")
            for label, refs in (("Supporting evidence", f["supporting"]), ("Refuting evidence", f["refuting"])):
                if refs:
                    w(f"{label}: " + ", ".join(_md_ref(e) for e in refs))
            if f["pictures"]:
                w("Pictures *(captions written by the agent, which cannot see them)*:")
                w("")
                for p in f["pictures"]:
                    w(f"- `{p['id']}` {_md_escape(p['caption'])} ({p['device']}, {p['captured_at']}"
                      + (f", file `{p['path']}`" if p.get("path") else "")
                      + ("" if p["intact"] else ", MODIFIED OR MISSING") + ")")
                w("")
            if not f["evidence_valid"]:
                w(f"- **Evidence problem:** {f['evidence_problem']}")
            if f["last_agent_change"]:
                w(f"Last agent change *(model-written reason)*: {_md_escape(f['last_agent_change']['reason'])}")
            w("")
            _render_exploits(w, f)
            if f["pocs"]:
                _render_pocs(w, f)

    w("## Observations (unverified)")
    w("")
    if not report.get("observations_included", True):
        w(f"Left out of this client report ({report['counts']['observations']} recorded).")
        w("")
    elif not report["observations"]:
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
                  + (f"; outputs {', '.join(f'`{a}`' for a in ev['artifacts'])}" if ev["artifacts"] else "")
                  + ("" if ev["intact"] else "; OUTPUT MODIFIED OR MISSING"))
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

    if report["approvals"]:
        w("## Approvals")
        w("")
        w("Consequential actions requested in this session. Each approval covered exactly the action shown, ran "
          "at most once, was run by DroidReaver (not by the model), and expired if unused.")
        w("")
        w("| ID | Action | Requested by | Status | Decided | Result |")
        w("|---|---|---|---|---|---|")
        for a in report["approvals"]:
            decided = "; ".join(f"{d['decision']} by {d['actor']} at {d['decided_at']}"
                                + (f" ({_md_escape(d['reason'])})" if d["reason"] else "")
                                for d in a["decisions"]) or "-"
            result = (f"`{a['result']['invocation_id']}` {a['result']['status']}: "
                      f"{_md_escape((a['result']['summary'] or '')[:200])}" if a["result"] else "-")
            status = a["status"] + (" (revoked)" if a["revoked"] else "")
            w(f"| `{a['id']}` | {_md_escape(a['preview'])} | {a['requested_by']} | {status} | {decided} | {result} |")
        w("")

    if report["attachments"]:
        w("## Attachments")
        w("")
        w("Files attached by the tester. Stored in the session and hash-checked; not inspected by DroidReaver "
          "and never sent to the model provider.")
        w("")
        w("| ID | File | Note | SHA-256 | Intact |")
        w("|---|---|---|---|---|")
        for a in report["attachments"]:
            w(f"| `{a['id']}` | {_md_escape(a['filename'])} | {_md_escape(a['note']) or '-'} | "
              f"`{(a['sha256'] or '')[:16]}…` | {'yes' if a['intact'] else 'MODIFIED OR MISSING'} |")
        w("")

    u = report["usage"]
    if u is not None:  # left out of client reports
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
