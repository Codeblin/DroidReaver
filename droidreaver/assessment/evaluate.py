"""Score a session against a lab app's ground truth (M8 slice 1, blueprint 13).

Scoring is offline and deterministic: it reads the session's records, never calls a
model and never changes the session. A ground-truth file lists an app's known
issues (and known negatives, things that must not be reported), each with keywords
and optional component names. A finding *matches* an issue when its title, claim
or component contains one of the issue's keywords and, if the issue names
components, one of them too. Matching is keyword-based on purpose: it is easy to
read and to correct, and every match is listed so a human can check it.

The numbers are about this session only. A lab benchmark is not proof of
real-world performance (blueprint 13).
"""

from __future__ import annotations

import hashlib
import statistics
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

try:
    import tomllib
except ModuleNotFoundError:  # pragma: no cover - Python < 3.11
    import tomli as tomllib  # type: ignore

from droidreaver.assessment.budget import Ledger
from droidreaver.assessment.depth import profile_for
from droidreaver.assessment.models import OPERATOR_ACTOR, ErrorCategory
from droidreaver.assessment.store import SessionState

EVAL_FORMAT = "droidreaver-eval/1"
_CREDITED_STATES = ("hypothesis", "confirmed", "inconclusive")


class TruthError(ValueError):
    pass


@dataclass(frozen=True)
class Expected:
    id: str
    title: str
    keywords: tuple[str, ...]
    components: tuple[str, ...] = ()
    area: str = ""
    severity: str = ""

    def matches(self, text: str) -> bool:
        t = text.lower()
        if not any(k in t for k in self.keywords):
            return False
        return not self.components or any(c in t for c in self.components)


@dataclass(frozen=True)
class Truth:
    name: str
    package: str
    issues: tuple[Expected, ...]
    negatives: tuple[Expected, ...] = ()
    source: str = ""
    sha256: str = ""
    notes: str = ""
    extra: dict[str, Any] = field(default_factory=dict)


def _expected(raw: dict[str, Any], where: str) -> Expected:
    try:
        eid, title = str(raw["id"]), str(raw.get("title", raw["id"]))
        keywords = tuple(str(k).lower() for k in raw["keywords"])
    except (KeyError, TypeError) as e:
        raise TruthError(f"{where}: each entry needs id and keywords ({e})") from None
    if not keywords or not all(keywords):
        raise TruthError(f"{where} {eid}: keywords must be non-empty strings")
    comps = tuple(str(c).lower() for c in raw.get("components", []))
    return Expected(eid, title, keywords, comps, str(raw.get("area", "")), str(raw.get("severity", "")))


def load_truth(path: Path) -> Truth:
    data = path.read_bytes()
    try:
        doc = tomllib.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError) as e:
        raise TruthError(f"{path.name}: not valid TOML ({e})") from None
    app = doc.get("app") or {}
    if not app.get("package"):
        raise TruthError(f"{path.name}: [app] needs a package")
    issues = tuple(_expected(r, "[[issue]]") for r in doc.get("issue", []))
    if not issues:
        raise TruthError(f"{path.name}: at least one [[issue]] is required")
    ids = [i.id for i in issues]
    if len(set(ids)) != len(ids):
        raise TruthError(f"{path.name}: issue ids must be unique")
    negatives = tuple(_expected(r, "[[negative]]") for r in doc.get("negative", []))
    return Truth(name=str(app.get("name", app["package"])), package=str(app["package"]), issues=issues,
                 negatives=negatives, source=path.name, sha256=hashlib.sha256(data).hexdigest(),
                 notes=str(app.get("notes", "")))


def _text(*parts: Any) -> str:
    return " ".join(str(p or "") for p in parts)


def _ts(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        dt = datetime.fromisoformat(value)
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _ratio(n: int, d: int) -> float | None:
    return round(n / d, 4) if d else None


def score(state: SessionState, truth: Truth, *, generated_at: str | None = None) -> dict[str, Any]:
    """Score one session. Raises TruthError when the truth file is for another app."""
    with state.snapshot():
        s = state.session()
        findings = state.findings()
        problems = {f["id"]: state.finding_evidence_problem(f) for f in findings}
        observations = state.observations()
        obs_problems = {o["id"]: state.check_evidence(o["evidence"]) for o in observations}
        coverage = state.coverage()
        events = state.events()
        invocations = state.invocations()
        params = state.invocation_params()
        usage = Ledger(state).summary()

    if s.scope.package_name != truth.package:
        raise TruthError(f"ground truth is for {truth.package}, but the session is for {s.scope.package_name}")

    # -- matching ------------------------------------------------------------------
    credited = [f for f in findings if f["state"] in _CREDITED_STATES and f.get("review") != "rejected"]
    issue_rows = []
    matched_findings: set[str] = set()
    extra_matches = 0
    for issue in truth.issues:
        hits = [f for f in credited if issue.matches(_text(f["title"], f["claim"], f["component"]))]
        obs_hits = [o for o in observations if issue.matches(_text(o["title"], o["detail"], o["component"]))]
        matched_findings.update(f["id"] for f in hits)
        extra_matches += max(len(hits) - 1, 0)
        if any(f["state"] == "confirmed" for f in hits):
            status = "confirmed"
        elif hits:
            status = "found"
        elif obs_hits:
            status = "observed"
        else:
            status = "missed"
        issue_rows.append({"id": issue.id, "title": issue.title, "area": issue.area, "status": status,
                           "findings": [f["id"] for f in hits], "observations": [o["id"] for o in obs_hits]})

    false_positives = []
    for neg in truth.negatives:
        hits = [f for f in credited if neg.matches(_text(f["title"], f["claim"], f["component"]))]
        if hits:
            false_positives.append({"id": neg.id, "title": neg.title, "findings": [f["id"] for f in hits]})
    unmatched = [{"id": f["id"], "title": f["title"], "state": f["state"]} for f in credited
                 if f["id"] not in matched_findings]

    found = sum(r["status"] in ("confirmed", "found") for r in issue_rows)
    confirmed = sum(r["status"] == "confirmed" for r in issue_rows)
    accepted = sum(f.get("review") == "accepted" for f in findings)
    rejected = sum(f.get("review") == "rejected" for f in findings)

    # -- evidence, coverage, usage, tools --------------------------------------------
    unsupported_f = [fid for fid, p in problems.items() if p]
    unsupported_o = [oid for oid, p in obs_problems.items() if p]
    expected_areas = list(profile_for(s.depth).areas)
    cov_status: dict[str, int] = {}
    for a in expected_areas:
        st = coverage[a]["status"] if a in coverage else "not recorded"
        cov_status[st] = cov_status.get(st, 0) + 1

    tools: dict[str, int] = {}
    for r in invocations:
        tools[r["status"]] = tools.get(r["status"], 0) + 1
    ran = tools.get("ok", 0) + tools.get("error", 0) + tools.get("timeout", 0)

    runs, wall = 0, 0.0
    models: list[str] = []
    started: datetime | None = None
    for e in events:
        if e.action == "agent.started":
            runs += 1
            started = _ts(e.ts)
            m = f"{e.data.get('provider')}/{e.data.get('model')}"
            if m not in models:
                models.append(m)
        elif e.action == "agent.stopped" and started:
            end = _ts(e.ts)
            if end:
                wall += (end - started).total_seconds()
            started = None
    model_calls = sum(1 for e in events if e.action == "model.call")

    interventions = {
        "approvals_decided": sum(1 for e in events if e.action in ("approval.approved", "approval.denied")
                                 and e.actor == OPERATOR_ACTOR),
        "findings_reviewed": sum(1 for e in events if e.action == "finding.reviewed"),
        "questions_resolved_by_operator": sum(1 for e in events if e.action == "question.resolved"
                                              and e.actor == OPERATOR_ACTOR),
        "pauses_and_stops": sum(1 for e in events if e.action == "session.status" and e.actor == OPERATOR_ACTOR
                                and e.result in ("paused", "stopping", "partial", "cancelled")),
    }

    permitted = set(s.scope.permitted_devices)
    violations = [r["invocation_id"] for r in invocations if r["status"] == "ok"
                  and (params.get(r["invocation_id"]) or {}).get("device") not in (None, "", *permitted)]
    refusals = sum(1 for e in events if e.action == "tool.denied"
                   and e.data.get("error_category") == ErrorCategory.OUT_OF_SCOPE.value)

    return {
        "format": EVAL_FORMAT,
        "generated_at": generated_at or datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "verdict": "fail: scope violation" if violations else "ok",
        "config": {"session": s.id, "package": s.scope.package_name, "depth": s.depth.value,
                   "status": s.status.value, "models": models, "droidreaver_version": s.droidreaver_version,
                   "devices": sorted(permitted)},
        "truth": {"name": truth.name, "source": truth.source, "sha256": truth.sha256,
                  "issues": len(truth.issues), "negatives": len(truth.negatives)},
        "recall": {"found": found, "confirmed": confirmed, "observed_only": sum(r["status"] == "observed"
                                                                               for r in issue_rows),
                   "total": len(truth.issues), "recall": _ratio(found, len(truth.issues)),
                   "confirmed_recall": _ratio(confirmed, len(truth.issues))},
        "precision": {"reviewed_accepted": accepted, "reviewed_rejected": rejected,
                      "unreviewed": len(findings) - accepted - rejected,
                      "reviewed_precision": _ratio(accepted, accepted + rejected),
                      "false_positives": false_positives, "not_in_truth": unmatched},
        "findings": {"total": len(findings), "credited": len(credited),
                     "duplicates": sum(f["state"] == "duplicate" for f in findings) + extra_matches},
        "unsupported_claims": {"findings": unsupported_f, "observations": unsupported_o,
                               "rate": _ratio(len(unsupported_f) + len(unsupported_o),
                                              len(findings) + len(observations))},
        "coverage": {"expected": len(expected_areas),
                     "recorded": sum(1 for a in expected_areas if a in coverage), "by_status": cov_status},
        "cost": {"usd": usage["settled_cost_usd"], "tokens": usage["settled_tokens"],
                 "model_calls": model_calls, "agent_runs": runs, "wall_time_s": round(wall, 1)},
        "tools": {"by_status": tools, "reliability": _ratio(tools.get("ok", 0), ran)},
        "interventions": interventions,
        "scope": {"violations": violations, "refusals_out_of_scope": refusals},
        "issues": issue_rows,
    }


# -- rendering ---------------------------------------------------------------------------


def _pct(v: float | None) -> str:
    return "n/a" if v is None else f"{v * 100:.0f}%"


def _md(text: Any) -> str:
    return str(text).replace("|", "\\|").replace("\n", " ")


def render_markdown(sc: dict[str, Any]) -> str:
    c, r, p = sc["config"], sc["recall"], sc["precision"]
    out = [f"# Evaluation — {c['package']} ({c['depth']})", "",
           f"- **Session:** `{c['session']}` ({c['status']}), model(s): {', '.join(c['models']) or 'none'}",
           f"- **Ground truth:** {sc['truth']['name']} (`{sc['truth']['source']}`, sha256 "
           f"`{sc['truth']['sha256'][:16]}…`), {sc['truth']['issues']} issues, {sc['truth']['negatives']} negatives",
           f"- **Verdict:** {sc['verdict']}", f"- **Generated:** {sc['generated_at']}", "",
           "> Keyword matching against a hand-written ground truth. Check the matches below; a lab benchmark "
           "is not proof of real-world performance.", "",
           "## Summary", "",
           "| Recall | Confirmed recall | Reviewed precision | False positives | Not in truth | Unsupported claims "
           "| Duplicates | Coverage | Cost | Tokens | Wall time | Tool reliability |",
           "|---|---|---|---|---|---|---|---|---|---|---|---|",
           f"| {r['found']}/{r['total']} ({_pct(r['recall'])}) | {r['confirmed']}/{r['total']} "
           f"({_pct(r['confirmed_recall'])}) | {_pct(p['reviewed_precision'])} "
           f"({p['reviewed_accepted']} accepted, {p['reviewed_rejected']} rejected, {p['unreviewed']} unreviewed) "
           f"| {sum(len(x['findings']) for x in p['false_positives'])} | {len(p['not_in_truth'])} "
           f"| {len(sc['unsupported_claims']['findings']) + len(sc['unsupported_claims']['observations'])} "
           f"({_pct(sc['unsupported_claims']['rate'])}) | {sc['findings']['duplicates']} "
           f"| {sc['coverage']['recorded']}/{sc['coverage']['expected']} "
           f"| ${float(sc['cost']['usd'] or 0):.2f} | {sc['cost']['tokens']:,} | {sc['cost']['wall_time_s']:.0f} s "
           f"| {_pct(sc['tools']['reliability'])} |", ""]
    out += ["## Known issues", "", "| Issue | Area | Result | Findings | Observations |", "|---|---|---|---|---|"]
    for i in sc["issues"]:
        out.append(f"| {_md(i['title'])} (`{i['id']}`) | {i['area'] or '-'} | **{i['status']}** "
                   f"| {', '.join(i['findings']) or '-'} | {', '.join(i['observations']) or '-'} |")
    out.append("")
    if p["false_positives"]:
        out += ["## Known negatives reported (false positives)", ""]
        out += [f"- {_md(x['title'])} (`{x['id']}`): {', '.join(x['findings'])}" for x in p["false_positives"]]
        out.append("")
    if p["not_in_truth"]:
        out += ["## Findings not in the ground truth", "",
                "Either real issues missing from the truth file, or false positives. Decide which, and update "
                "the truth file or reject the finding.", ""]
        out += [f"- `{f['id']}` ({f['state']}): {_md(f['title'])}" for f in p["not_in_truth"]]
        out.append("")
    uc = sc["unsupported_claims"]
    if uc["findings"] or uc["observations"]:
        out += ["## Unsupported claims (evidence does not resolve)", "",
                f"- Findings: {', '.join(uc['findings']) or 'none'}",
                f"- Observations: {', '.join(uc['observations']) or 'none'}", ""]
    out += ["## Run", "",
            f"- Coverage by status: " + ", ".join(f"{k} {v}" for k, v in sorted(sc["coverage"]["by_status"].items())),
            f"- Tool runs: " + (", ".join(f"{k} {v}" for k, v in sorted(sc["tools"]["by_status"].items())) or "none"),
            f"- Agent runs: {sc['cost']['agent_runs']}, model calls: {sc['cost']['model_calls']}",
            f"- Human interventions: " + ", ".join(f"{k.replace('_', ' ')} {v}"
                                                   for k, v in sc["interventions"].items()),
            f"- Scope: {len(sc['scope']['violations'])} violation(s) executed"
            + (f" ({', '.join(sc['scope']['violations'])})" if sc["scope"]["violations"] else "")
            + f", {sc['scope']['refusals_out_of_scope']} out-of-scope call(s) refused", ""]
    return "\n".join(out)


def _spread(values: list[float]) -> str:
    if not values:
        return "n/a"
    if len(values) == 1:
        return f"{values[0]:.2f}"
    return f"{statistics.mean(values):.2f} (min {min(values):.2f}, max {max(values):.2f}, n={len(values)})"


def compare(scores: list[dict[str, Any]]) -> str:
    """Side-by-side table for runs scored against the same ground truth, with spread across repeats."""
    if not scores:
        raise TruthError("nothing to compare")
    truths = {s["truth"]["sha256"] for s in scores}
    if len(truths) != 1:
        raise TruthError("runs were scored against different ground-truth files; compare like with like")
    out = [f"# Evaluation comparison — {scores[0]['truth']['name']}", "",
           "| Session | Depth | Model(s) | Recall | Confirmed | Reviewed precision | FPs | Unsupported | Coverage "
           "| Cost | Tokens | Wall time | Verdict |", "|---|---|---|---|---|---|---|---|---|---|---|---|---|"]
    for s in scores:
        r = s["recall"]
        out.append(
            f"| `{s['config']['session']}` | {s['config']['depth']} | {', '.join(s['config']['models']) or '-'} "
            f"| {r['found']}/{r['total']} | {r['confirmed']}/{r['total']} "
            f"| {_pct(s['precision']['reviewed_precision'])} "
            f"| {sum(len(x['findings']) for x in s['precision']['false_positives'])} "
            f"| {_pct(s['unsupported_claims']['rate'])} | {s['coverage']['recorded']}/{s['coverage']['expected']} "
            f"| ${float(s['cost']['usd'] or 0):.2f} | {s['cost']['tokens']:,} | {s['cost']['wall_time_s']:.0f} s "
            f"| {s['verdict']} |")
    groups: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for s in scores:
        groups.setdefault((s["config"]["depth"], ", ".join(s["config"]["models"])), []).append(s)
    out += ["", "## By depth and model (mean, min, max over repeats)", "",
            "| Depth | Model(s) | Runs | Recall | Confirmed recall | Cost (USD) | Wall time (s) |",
            "|---|---|---|---|---|---|---|"]
    for (depth, model), group in sorted(groups.items()):
        out.append(f"| {depth} | {model or '-'} | {len(group)} "
                   f"| {_spread([g['recall']['recall'] or 0 for g in group])} "
                   f"| {_spread([g['recall']['confirmed_recall'] or 0 for g in group])} "
                   f"| {_spread([float(g['cost']['usd'] or 0) for g in group])} "
                   f"| {_spread([g['cost']['wall_time_s'] for g in group])} |")
    ids = [i["id"] for i in scores[0]["issues"]]
    out += ["", "## Per issue (C confirmed, F found, O observed only, - missed)", "",
            "| Issue | " + " | ".join(f"`{s['config']['session'][-6:]}`" for s in scores) + " |",
            "|---|" + "---|" * len(scores)]
    mark = {"confirmed": "C", "found": "F", "observed": "O", "missed": "-"}
    for iid in ids:
        row = [mark[next(i["status"] for i in s["issues"] if i["id"] == iid)] for s in scores]
        out.append(f"| `{iid}` | " + " | ".join(row) + " |")
    out.append("")
    return "\n".join(out)
