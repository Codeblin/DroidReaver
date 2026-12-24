"""Client-grade report (blueprint 10): one layout, rendered to HTML and DOCX.

``for_audience`` prepares a report from :func:`build_report` for its reader.
The client audience is the delivery stage: it refuses while any finding is
unreviewed, leaves out working material (observations, the agent's summary,
worker notes, model cost) unless asked, redacts secrets and personal data in
every text, and marks every evidence reference as restricted (held in the
assessment record, not in the delivered file).

``build_document`` turns the prepared report into a list of plain blocks in
the doc 10 order. ``render_html`` (layout in ``report_html``) and ``render_docx``
only lay those blocks out, so both formats always say the same thing. Everything
is counted from the records; no model is involved. Standard library only.

Text says who wrote it: the tester, the agent, or general guidance (``guidance``).

Screenshots: a finding may carry ``pictures`` (id, caption, captured_at, device,
activity, sha256, width, height, intact, client_ok). The bytes are not in the report;
the renderers take them as ``pictures={artifact ID: bytes}`` and print one line of
text for a picture they have no bytes for. A client or redacted report keeps only
pictures marked ``client_ok``, because pixels cannot be redacted automatically.
"""

from __future__ import annotations

import copy
import io
import re
import zipfile
from datetime import datetime, timezone
from typing import Any
from xml.sax.saxutils import escape as xml_escape

from droidreaver.assessment.guidance import guidance_for
from droidreaver.assessment.redact import redact
from droidreaver.assessment.report import EXPLOIT_STATUS_TEXT, FINDING_SECTIONS, SEVERITY_ORDER

AUDIENCES = ("internal", "client")
MAX_TOOL_BARS = 12
DEFAULT_CLASSIFICATION = "Confidential"

# Sections shown in detail to a client. Rejected, duplicate and disputed findings
# are not issues; the client report counts them in the summary only.
CLIENT_SECTIONS = ("confirmed_accepted", "hypothesis", "inconclusive", "confirmed")
# The same sections from most to least certain, for the figures.
CLIENT_ORDER = ("confirmed_accepted", "confirmed", "hypothesis", "inconclusive")
COVERAGE_LABELS = {"covered": "Covered", "partial": "Partly covered", "not_applicable": "Not applicable",
                   "gap": "Not examined", "not_recorded": "Not recorded"}
SECTION_LABELS = dict(FINDING_SECTIONS)
SHORT_SECTION = {
    "confirmed_accepted": "Confirmed",
    "confirmed": "Confirmed (unreviewed)",
    "hypothesis": "Unverified",
    "inconclusive": "Inconclusive",
    "rejected": "Rejected",
    "duplicate": "Duplicate",
    "disputed": "Disputed",
}
SEVERITY_LABELS = {**{s: s.capitalize() for s in SEVERITY_ORDER}, "info": "Informational", "unrated": "Not rated"}
_NO_REDACT_KEYS = {"id", "sha256", "apk_sha256", "invocation_id", "correlation_id", "cvss"}


class ReportGateError(Exception):
    """The report cannot be rendered for this audience yet."""


# -- audience -------------------------------------------------------------------------------


def _redact_all(value: Any, counts: dict[str, int], key: str = "") -> Any:
    if isinstance(value, str):
        if key in _NO_REDACT_KEYS or key.endswith("_id") or key.endswith("sha256"):
            return value
        r = redact(value)
        for k, n in r.counts.items():
            counts[k] = counts.get(k, 0) + n
        return r.text
    if isinstance(value, dict):
        return {k: _redact_all(v, counts, k) for k, v in value.items()}
    if isinstance(value, list):
        return [_redact_all(v, counts, key) for v in value]
    return value


def _restrict(value: Any) -> Any:
    """Mark every resolved evidence reference restricted and drop local file paths."""
    if isinstance(value, dict):
        out = {k: _restrict(v) for k, v in value.items() if k != "path"}
        if value.get("type") in ("attachment", "invocation", "artifact"):
            out["restricted"] = True
        return out
    if isinstance(value, list):
        return [_restrict(v) for v in value]
    return value


def _drop_uncleared_pictures(report: dict[str, Any]) -> None:
    for f in report["findings"]:
        if f.get("pictures"):
            kept = [p for p in f["pictures"] if p.get("client_ok") is True]
            f["pictures_left_out"] = len(f["pictures"]) - len(kept)
            f["pictures"] = kept


def for_audience(report: dict[str, Any], audience: str = "internal", *, include_observations: bool = False,
                 classification: str = DEFAULT_CLASSIFICATION, redact_secrets: bool = False) -> dict[str, Any]:
    """A copy of ``report`` prepared for ``audience`` (internal or client).

    Raises :class:`ReportGateError` for the client audience while findings are
    unreviewed (the human review stage before delivery).

    ``redact_secrets`` masks secrets and personal data (only) in an internal
    report, keeping everything else the internal report shows. It is opt-in: an
    internal report is unredacted by default, so it shows exactly what was found.
    The client audience always redacts, so the flag has no effect there.
    """
    if audience not in AUDIENCES:
        raise ValueError(f"audience must be one of {', '.join(AUDIENCES)}")
    out = copy.deepcopy(report)
    out["audience"] = audience
    out["classification"] = (classification or DEFAULT_CLASSIFICATION).strip()[:100]
    out["observations_included"] = audience == "internal" or include_observations
    out["redactions"] = {}
    if audience == "internal":
        if redact_secrets:
            _drop_uncleared_pictures(out)
            counts: dict[str, int] = {}
            out = _redact_all(out, counts)
            out["redactions"] = dict(sorted(counts.items()))
        return out
    pending = [f["id"] for f in out["findings"] if not f["reviewed"]]
    if pending:
        raise ReportGateError(
            f"{len(pending)} finding(s) are not reviewed yet: {', '.join(pending)}. Review each one with "
            "'droidreaver session review' before rendering a client report, or use --audience internal.")
    if out["session"]["status"] in ("running", "stopping"):
        raise ReportGateError(f"the session is {out['session']['status']}; pause or stop it before rendering a "
                              "client report")
    if not include_observations:
        out["observations"] = []
    for r in out["runs"]:
        r["summary"] = ""
        r["detail"] = ""
    for w in out["workers"]:
        w["summary"], w["follow_ups"] = "", []
    for f in out["findings"]:
        f["history"] = []
        f["last_agent_change"] = None
        for x in f["live_runs"]:
            x["output"] = ""  # what the target returned stays in the assessment record
    _drop_uncleared_pictures(out)
    out["usage"] = None
    counts: dict[str, int] = {}
    out = _redact_all(_restrict(out), counts)
    out["redactions"] = dict(sorted(counts.items()))
    return out


# -- document model -------------------------------------------------------------------------
# Blocks, laid out by ``report_html`` (HTML and PDF) and ``render_docx``:
#   ("cover", dict)  ("h1", text[, {"new_page": bool}])  ("h2", text)  ("h3", text[, source])
#   ("p", text)  ("note", text)  ("bullets", [text])  ("steps", [text])  ("kv", [(label, value)])
#   ("table", headers, rows[, {"widths": [percent], "kinds": [kind or None]}])
#   ("finding", dict)      heading of one finding with its severity, status and component
#   ("code", dict)         a code excerpt or a command with its output
#   ("tiles", [dict])  ("bars", dict)  ("split", dict)   figures; each also carries its numbers
#   ("figure", [dict])     device screenshots
# In "p", "bullets", "steps" and table cells, `text` in backticks is code and **text** is bold.

_ID_LIST_RE = re.compile(r"(?:\b[a-z]{1,2}-\d{8}T\d{6}-[0-9a-f]{6}(?:, )?){3,}")
_LIST_RE = re.compile(r"^\s*(?:[-*•]|(\d{1,2})[.)])\s+(.*)$")
_WORKING_TEXT = 300


def _plural(n: int, word: str) -> str:
    return f"{n} {word}{'' if n == 1 else 's'}"


def when(ts: Any) -> str:
    """A stored ISO timestamp as "24 Dec 2026, 21:11 UTC"; anything else unchanged."""
    try:
        t = datetime.fromisoformat(str(ts))
    except ValueError:
        return str(ts if ts is not None else "-")
    if t.tzinfo is None:
        return str(ts)
    t = t.astimezone(timezone.utc)
    return f"{t.day} {t:%b %Y, %H:%M} UTC"


def _clip(text: Any, limit: int = _WORKING_TEXT) -> str:
    s = " ".join(str(text or "").split())
    return s if len(s) <= limit else s[: limit - 1].rstrip() + "…"


def _tidy(text: str) -> str:
    """Long runs of record IDs help nobody on paper; the session record has them."""
    return _ID_LIST_RE.sub("see the session record", text)


def _prose(text: Any) -> list[tuple]:
    """Written text as blocks: paragraphs, lists and fenced code, so Markdown never shows as Markdown."""
    blocks: list[tuple] = []
    para: list[str] = []
    items: list[str] = []
    ordered = False
    code: list[str] | None = None

    def flush() -> None:
        if para:
            blocks.append(("p", "\n".join(para)))
            para.clear()
        if items:
            blocks.append(("steps" if ordered else "bullets", list(items)))
            items.clear()

    for line in str(text or "").strip().splitlines():
        if line.strip().startswith("```"):
            if code is None:
                flush()
                code = []
            else:
                blocks.append(("code", {"kind": "text", "code": "\n".join(code)}))
                code = None
            continue
        if code is not None:
            code.append(line)
            continue
        m = _LIST_RE.match(line)
        if m:
            if para or (items and ordered != bool(m.group(1))):
                flush()
            ordered = bool(m.group(1))
            items.append(m.group(2))
        elif not line.strip():
            flush()
        elif items and line.startswith(" "):
            items[-1] += "\n" + line.strip()
        else:
            if items:
                flush()
            para.append(re.sub(r"^#{1,6}\s+", "", line))
    if code:
        blocks.append(("code", {"kind": "text", "code": "\n".join(code)}))
    flush()
    return blocks


def _sev(f: dict[str, Any]) -> str:
    return SEVERITY_LABELS[f["severity"] or "unrated"]


def _shown_severity(report: dict[str, Any], f: dict[str, Any]) -> tuple[str, bool]:
    """(severity key, is it only the agent's suggestion). A client report never shows a suggestion."""
    if f["severity"]:
        return f["severity"], False
    if f["suggested_severity"] and report["audience"] == "internal":
        return f["suggested_severity"], True
    return "unrated", False


def _severity_text(report: dict[str, Any], f: dict[str, Any]) -> str:
    key, suggested = _shown_severity(report, f)
    return SEVERITY_LABELS[key] + (" (suggested)" if suggested else "")


def _ref_text(e: dict[str, Any]) -> str:
    if e["type"] == "unresolved":
        return f"{e['id']}: does not resolve"
    flags = []
    if not e.get("intact", True):
        flags.append("MODIFIED OR MISSING")
    if e.get("restricted"):
        flags.append("restricted")
    return f"{e['id']}: {_ref_what(e)}" + (f" [{'; '.join(flags)}]" if flags else "")


def _ref_what(e: dict[str, Any]) -> str:
    sha = (e.get("sha256") or "")[:16]
    if e["type"] == "unresolved":
        return "does not resolve"
    if e["type"] == "attachment":
        return f"tester attachment {e['filename']}" + (f", sha256 {sha}…" if sha else "")
    if e["type"] == "invocation":
        return e.get("summary") or f"{e['tool']} v{e['tool_version']} run ({e['status']})"
    if e["type"] == "exploit":
        return f"live demonstration by the agent ({e['state']}), see Proof-of-concept evidence"
    return f"{e['kind']} file" + (f", sha256 {sha}…" if sha else "")


def _ref_rows(refs: list[tuple[str, dict[str, Any]]]) -> list[list[str]]:
    rows = []
    for label, e in refs:
        source = {"invocation": e.get("tool"), "attachment": "attachment", "exploit": "exploit",
                  "artifact": e.get("kind")}.get(e["type"]) or "-"
        what = _clip(_ref_what(e), 220) + ("" if e.get("intact", True) or e["type"] == "unresolved"
                                           else " **MODIFIED OR MISSING**")
        rows.append([label, source, what, e["id"]] if label else [source, what, e["id"]])
    return rows


def _all_refs(report: dict[str, Any]) -> list[dict[str, Any]]:
    seen: dict[str, dict[str, Any]] = {}
    groups = [o["evidence"] for o in report["observations"]] + [c["evidence"] for c in report["coverage"]]
    for f in report["findings"]:
        groups += [f["supporting"], f["refuting"]]
        groups += [x["evidence"] for x in f["exploits"]]
        for p in f["pocs"]:
            groups.append(p["files"])
            groups += [r["evidence"] for r in p["results"]]
    for g in groups:
        for e in g:
            seen.setdefault(e["id"], e)
    return list(seen.values())


def _shown(report: dict[str, Any]) -> list[dict[str, Any]]:
    keep = CLIENT_SECTIONS if report["audience"] == "client" else tuple(k for k, _ in FINDING_SECTIONS)
    return [f for f in report["findings"] if f["section"] in keep]


def _twins(shown: list[dict[str, Any]]) -> dict[str, int]:
    """Finding ID -> number of an earlier finding with the same title and component."""
    first: dict[tuple[str, str], int] = {}
    out = {}
    for i, f in enumerate(shown, 1):
        key = (" ".join(f["title"].lower().split()), (f["component"] or "").strip().lower())
        if key in first:
            out[f["id"]] = first[key]
        else:
            first[key] = i
    return out


# -- figures --------------------------------------------------------------------------------


def _open(report: dict[str, Any]) -> list[dict[str, Any]]:
    """Findings that are still issues: not rejected, duplicate or disputed."""
    return [f for f in report["findings"] if f["section"] in CLIENT_SECTIONS]


def _figures(report: dict[str, Any]) -> list[tuple]:
    open_ = _open(report)
    proven = sum(f["exploit_status"] == "proven" or f["poc_status"] == "succeeded" for f in open_)
    exp = [cv for cv in report["coverage"] if cv["expected"]]
    accepted = sum(f["section"] == "confirmed_accepted" for f in open_)
    by_agent = sum(f["section"] == "confirmed" for f in open_)
    tiles = [
        {"label": "Open findings", "value": str(len(open_)),
         "sub": f"{len(report['findings']) - len(open_)} closed" if len(open_) < len(report["findings"]) else
                "none closed"},
        {"label": "Confirmed", "value": str(accepted + by_agent),
         "sub": f"{accepted} accepted by the reviewer" if accepted or not by_agent else "by the agent, not reviewed yet"},
        {"label": "Proven live", "value": str(proven),
         "sub": "on the authorized target"},
        {"label": "Areas covered", "value": f"{sum(cv['status'] == 'covered' for cv in exp)}/{len(exp)}",
         "sub": f"expected at {report['session']['depth']} depth"},
    ]
    blocks: list[tuple] = [("tiles", tiles)]
    if open_:
        rows = []
        any_suggested = any_set = False
        for key in [*SEVERITY_ORDER, "unrated"]:
            here = [_shown_severity(report, f) for f in open_]
            n_set = sum(k == key and not s for k, s in here)
            n_sug = sum(k == key and s for k, s in here)
            any_suggested, any_set = any_suggested or bool(n_sug), any_set or bool(n_set and key != "unrated")
            if key != "unrated" or n_set:
                rows.append({"key": key, "label": SEVERITY_LABELS[key], "value": n_set, "suggested": n_sug})
        note = ("Severities are the agent's suggestions; the tester has not set any yet." if any_suggested and not any_set
                else "Solid: set by the tester. Hatched: suggested by the agent." if any_suggested
                else "Severity is set by the tester.")
        parts = [{"key": k, "label": SHORT_SECTION[k], "value": sum(f["section"] == k for f in open_)}
                 for k in CLIENT_ORDER]
        blocks.append(("bars", {"title": "Open findings by severity", "rows": rows, "note": note, "half": True}))
        blocks.append(("split", {"title": "How sure we are", "parts": [p for p in parts if p["value"]], "half": True,
                                 "note": "Unverified and inconclusive findings are suspected issues, not confirmed "
                                         "vulnerabilities."}))
    return blocks


def _coverage_figure(report: dict[str, Any]) -> list[tuple]:
    exp = [cv for cv in report["coverage"] if cv["expected"]]
    if not exp:
        return []
    parts = [{"key": "cov-" + k, "label": label, "value": sum(cv["status"] == k for cv in exp)}
             for k, label in COVERAGE_LABELS.items()]
    return [("split", {"title": f"The {len(exp)} areas expected at {report['session']['depth']} depth",
                       "parts": [p for p in parts if p["value"]], "note": ""})]


# -- sections -------------------------------------------------------------------------------


def _executive_summary(report: dict[str, Any]) -> list[tuple]:
    s, c, sc = report["session"], report["counts"], report["session"]["scope"]
    m = report["target"]["manifest"] or {}
    version = f" version {m['version_name']} ({m['version_code']})" if m.get("version_name") else ""
    blocks: list[tuple] = []
    blocks.append(("p", f"This report covers a security assessment of the Android application {sc['package_name']}"
                        f"{version}, carried out at {s['depth']} depth with DroidReaver. The assessment session "
                        f"status is {s['status']}" + ("." if s["status"] == "completed" else
                                                       "; the assessment is not complete.")))
    blocks += _figures(report)
    confirmed = [f for f in report["findings"] if f["section"] == "confirmed_accepted"]
    if confirmed:
        by_sev: dict[str, int] = {}
        for f in confirmed:
            by_sev[_sev(f)] = by_sev.get(_sev(f), 0) + 1
        order = [SEVERITY_LABELS[k] for k in [*SEVERITY_ORDER, "unrated"]]
        parts = [f"{by_sev[k]} {k}" for k in order if k in by_sev]
        lines = [f"{_plural(len(confirmed), 'finding')} confirmed and accepted by the reviewer: "
                 + ", ".join(parts) + "."]
    else:
        lines = ["No finding was confirmed and accepted by the reviewer."]
    waiting = sum(f["section"] == "confirmed" for f in report["findings"])
    if waiting:
        lines.append(f"{_plural(waiting, 'finding')} confirmed by the agent, waiting for review.")
    open_ = [f for f in report["findings"] if f["section"] in ("hypothesis", "inconclusive")]
    if open_:
        lines.append(f"{_plural(len(open_), 'further finding')} could not be verified (unverified or "
                     "inconclusive); they are suspected issues, not confirmed vulnerabilities.")
    if c["findings_proven_live"]:
        lines.append(f"{_plural(c['findings_proven_live'], 'finding')} demonstrated live by the agent on the "
                     "authorized target; see Proof-of-concept evidence.")
    if c["pocs"]:
        lines.append(f"{_plural(c['findings_with_succeeded_poc'], 'finding')} demonstrated by a proof of "
                     "concept carried out and recorded by the tester.")
    exp = [cv for cv in report["coverage"] if cv["expected"]]
    covered = sum(cv["status"] == "covered" for cv in exp)
    gaps = [cv["title"] for cv in exp if cv["status"] in ("gap", "not_recorded")]
    lines.append(f"Coverage: {covered} of {len(exp)} areas expected at this depth were covered"
                 + (f"; not examined: {', '.join(gaps)}." if gaps else "."))
    blocks.append(("bullets", lines))

    shown = _shown(report)
    twins = _twins(shown)
    first = [(i, f) for i, f in enumerate(shown, 1) if f["section"] in CLIENT_SECTIONS and f["id"] not in twins]
    rank = {**SEVERITY_ORDER, "unrated": len(SEVERITY_ORDER)}
    first.sort(key=lambda x: (rank[_shown_severity(report, x[1])[0]], x[0]))
    if first:
        blocks.append(("h3", "What to fix first"))
        blocks.append(("table", ["#", "Finding", "Severity", "First step"],
                       [[f"F{i}", f["title"], _severity_text(report, f), _first_fix(f)] for i, f in first[:5]],
                       {"widths": [7, 37, 17, 39], "kinds": ["ref", None, "severity", None]}))
    blocks.append(("note", "This summary is generated from the assessment records, not written by a model. "
                           "Counts and statuses are exact; see Scope and limitations for what was not tested."))
    runs = report["runs"]
    if report["audience"] == "internal" and runs and runs[-1].get("summary"):
        blocks.append(("h3", "Agent summary", "written by the agent, unverified"))
        blocks += _prose(runs[-1]["summary"])
    return blocks


def _fix(f: dict[str, Any]) -> tuple[list[tuple], str]:
    """(remediation blocks, who wrote them): the tester, else the agent, else general guidance, else none."""
    if f["remediation"]:
        return _prose(f["remediation"]), "written by the tester"
    if f["agent_remediation"]:
        lines = [x for x in f["agent_remediation"].splitlines() if x.strip()]
        if len(lines) > 1 and "```" not in f["agent_remediation"] and not any(_LIST_RE.match(x) for x in lines):
            return [("bullets", [x.strip() for x in lines])], "drafted by the agent"
        return _prose(f["agent_remediation"]), "drafted by the agent"
    g = guidance_for(f["title"])
    if g is None:
        return [], ""
    blocks: list[tuple] = [("bullets", list(g.steps))]
    if g.example:
        blocks.append(("code", {"kind": "code", "title": "Example of the fix", "code": g.example}))
    blocks.append(("note", f"Standard advice for the class \"{g.name}\" ({g.reference}), picked from the title. "
                           "Nobody has checked it against this app yet."))
    return blocks, "general guidance"


def _first_fix(f: dict[str, Any]) -> str:
    for b in _fix(f)[0]:
        if b[0] in ("p", "bullets", "steps"):
            text = b[1] if isinstance(b[1], str) else b[1][0]
            return _clip(re.split(r"(?<=[.!?])\s+(?=[A-Z])", text.strip())[0], 180)
    return "No remediation recorded yet."


def _excerpt_blocks(f: dict[str, Any]) -> list[tuple]:
    out: list[tuple] = []
    for x in f["excerpts"]:
        note = x["note"] or ("Picked automatically from the code this finding cites." if x["auto"] else "")
        out.append(("code", {"kind": "code", "title": f"{x['file']}, lines {x['start']}-{x['end']}", "code": x["code"],
                             "start": x["start"], "end": x["end"], "marked": x["marked"], "note": note}))
    return out


def _reproduction_blocks(f: dict[str, Any], client: bool) -> list[tuple]:
    blocks: list[tuple] = []
    current = [p for p in f["pocs"] if p["current"]]
    prereq = [p["prerequisites"] for p in current if p["prerequisites"]]
    if prereq:
        blocks.append(("p", "**Before you start**"))
        blocks.append(("bullets", prereq))
    poc_steps = [p for p in current if p["steps"]]
    source = ""
    if poc_steps:
        source = "written by the tester"
        for p in poc_steps:
            got = _prose(p["steps"])
            if got and all(b[0] == "p" for b in got):  # plain lines: one step each
                got = [("steps", [x for b in got for x in b[1].splitlines()])]
            blocks += got
            if p["expected"]:
                blocks.append(("p", f"**Expected result:** {p['expected']}"))
    elif f["reproduction"]:
        source = "drafted by the agent"
        blocks.append(("steps", [re.sub(r"^\s*\d{1,2}[.)]\s+", "", x) for x in f["reproduction"]]))
    elif f["validation"]:
        source = "drafted by the agent"
        blocks.append(("p", "No step-by-step instructions were recorded. How to check it:"))
        blocks += _prose(f["validation"])
    else:
        blocks.append(("p", "None recorded."))
    if f["live_runs"]:
        blocks.append(("p", "**What was run on the target**, exactly as recorded:"))
        for x in f["live_runs"]:
            if x["script"]:
                blocks.append(("code", {"kind": "code", "title": "script.js, used by the next command",
                                        "code": x["script"]}))
            blocks.append(("code", {"kind": "command", "title": f"{x['tool']}, {when(x['ran_at'])}",
                                    "code": x["command"], "output": x["output"],
                                    "note": "Output held in the assessment record." if client else ""}))
    return [("h3", "How to reproduce", source), *blocks]


def _finding_blocks(report: dict[str, Any], f: dict[str, Any], n: int, twin: int | None = None,
                    of: dict[str, Any] | None = None) -> list[tuple]:
    client = report["audience"] == "client"
    sev, suggested = _shown_severity(report, f)
    live = EXPLOIT_STATUS_TEXT[f["exploit_status"]]
    blocks: list[tuple] = [("finding", {
        "n": n, "title": f["title"], "id": f["id"], "severity": sev,
        "severity_text": SEVERITY_LABELS[sev] + (" · suggested" if suggested else ""),
        "status": SECTION_LABELS[f["section"]], "section": f["section"], "confidence": f["confidence"],
        "component": f["component"] or "-", "live": live, "proven": f["exploit_status"] == "proven",
        "review": (f"{f['review']} by the tester, {when(f['reviewed_at'])}" if f["reviewed"] else "not yet reviewed"),
        "cvss": f"{f['cvss']} (entered by the tester, not scored by DroidReaver)" if f["cvss"] else "",
    })]
    if twin:
        blocks.append(("note", f"Recorded separately, with the same title and component as F{twin}. Only what differs "
                               "is shown here."))

    def new(key: str) -> bool:
        return not (of and (not f[key] or f[key] == of[key]))

    blocks.append(("h3", "Description", "drafted by the agent" + (", reviewed by the tester" if f["reviewed"] else
                                                                  ", not yet reviewed")))
    blocks += _prose(f["claim"])
    seen = {(x["file"], x["start"], x["end"]) for x in of["excerpts"]} if of else set()
    code = _excerpt_blocks({**f, "excerpts": [x for x in f["excerpts"]
                                              if (x["file"], x["start"], x["end"]) not in seen]})
    if code:
        blocks.append(("h3", "The code"))
        blocks += code
    impact, by = (f["impact"], "written by the tester") if f["impact"] else (f["agent_impact"], "drafted by the agent")
    if impact and (new("impact") or new("agent_impact")):
        blocks.append(("h3", "Impact", by))
        blocks += _prose(impact)
    elif not of:
        blocks.append(("h3", "Impact"))
        blocks.append(("p", "Not described yet."))
    if f["severity"]:
        blocks.append(("h3", f"Why {_sev(f).lower()}", "written by the tester"))
        blocks += _prose(f["severity_rationale"])
    elif suggested:
        blocks.append(("h3", f"Why {SEVERITY_LABELS[sev].lower()}", "suggested by the agent, unverified"))
        blocks += _prose(f["suggested_severity_rationale"])
    elif not of:
        blocks.append(("h3", "Severity"))
        blocks.append(("p", "No severity has been set by the tester."))
    if not of or f["reproduction"] or f["pocs"] or f["live_runs"] or f["validation"] != of["validation"]:
        blocks += _reproduction_blocks(f, client)
    if f["exploit_blocked_reason"]:
        blocks.append(("p", f"**Not tried live** (reported by the agent): {f['exploit_blocked_reason']}"))
    fix, by = _fix(f)
    if fix and (new("remediation") or new("agent_remediation")):
        blocks.append(("h3", "How to fix it", by))
        blocks.append(("panel", fix))
    elif not of:
        blocks.append(("h3", "How to fix it"))
        blocks.append(("p", "No remediation recorded yet."))
    pictures = f.get("pictures") or []
    if pictures:
        blocks.append(("h3", "Screenshots"))
        blocks.append(("figure", pictures))
    if f.get("pictures_left_out"):
        blocks.append(("note", f"{_plural(f['pictures_left_out'], 'screenshot')} left out: text in pictures cannot be "
                               "redacted automatically, and they were not cleared for this report."))
    refs = [("Supports", e) for e in f["supporting"]] + [("Refutes", e) for e in f["refuting"]]
    blocks.append(("h3", "Evidence"))
    if refs:
        blocks.append(("table", ["", "Source", "What was recorded", "ID"], _ref_rows(refs),
                       {"widths": [12, 18, 40, 30], "kinds": [None, "mono", None, "mono"]}))
    else:
        blocks.append(("p", f"Through {_plural(len(f['observations']), 'observation')}"
                            + (f": {', '.join(f['observations'])} (see Appendix A)." if report["observations"] else
                               " held in the assessment record.")))
    if not f["evidence_valid"]:
        blocks.append(("note", f"Evidence problem: {f['evidence_problem']}"))
    return blocks


def _poc_blocks(report: dict[str, Any], shown: list[dict[str, Any]]) -> list[tuple]:
    pocs = [(f, p) for f in shown for p in f["pocs"]]
    demos: dict[str, dict[str, Any]] = {x["id"]: x for f in shown for x in f["exploits"]}
    if not pocs and not demos:
        return [("p", "No proof-of-concept was recorded.")]
    blocks: list[tuple] = []
    if demos:
        titles = {f["id"]: f["title"] for f in shown}
        blocks.append(("note", "The demonstrations below were carried out live by the DroidReaver agent on the "
                               "authorized target. Titles and descriptions are model-written; the cited tool runs "
                               "are the evidence."
                               + (" That evidence is restricted: held in the assessment record, not in this report."
                                  if report["audience"] == "client" else "")))
        for x in demos.values():
            blocks.append(("h3", f"{x['id']}: {x['title']} ({x['state']})"))
            kv = [("Findings", "; ".join(f"{i} {titles[i]}" for i in x["finding_ids"] if i in titles)),
                  ("Result", EXPLOIT_STATUS_TEXT[x["state"]]), ("Technique", x["technique"]),
                  ("What it shows", x["claim"]), ("Recorded", when(x["created_at"]))]
            if x["parent_ids"]:
                kv.append(("Builds on", ", ".join(x["parent_ids"])))
            if not x["current"]:
                kv.append(("Superseded by", x["superseded_by"]))
            blocks.append(("kv", kv))
            blocks.append(("table", ["Source", "What was recorded", "ID"],
                           _ref_rows([("", e) for e in x["evidence"]]),
                           {"widths": [20, 48, 32], "kinds": ["mono", None, "mono"]}))
            if not x["evidence_valid"]:
                blocks.append(("note", f"Evidence problem: {x['evidence_problem']}"))
    if not pocs:
        return blocks
    blocks += [("note", "PoC records and results were entered by the tester. DroidReaver stores and "
                                    "hash-checks attached files; it did not run the PoC. A PoC without a result is "
                                    "a proposed demonstration, not an observed one.")]
    for f, p in pocs:
        kind = "Observed result" if p["results"] else "Proposed demonstration (not run)"
        blocks.append(("h3", f"{p['id']}: {p['title']} ({kind})"))
        kv = [("Finding", f"{f['id']} {f['title']}"), ("Latest outcome", p["outcome"].replace("_", " "))]
        if not p["current"]:
            kv.append(("Superseded by", p["superseded_by"]))
        for label, key in (("Purpose", "purpose"), ("Prerequisites", "prerequisites"), ("Environment", "environment"),
                           ("Steps", "steps"), ("Expected result", "expected"), ("Limitations", "limitations")):
            if p[key]:
                kv.append((label, p[key]))
        blocks.append(("kv", kv))
        rows = [[when(r["created_at"]), r["outcome"], r["observed"], r["environment"] or "-",
                 "; ".join(_ref_text(e) for e in r["evidence"]) or "-"] for r in p["results"]]
        if rows:
            blocks.append(("table", ["Recorded", "Outcome", "Observed", "Environment", "Evidence"], rows))
        if p["files"]:
            blocks.append(("bullets", [f"File {_ref_text(e)}" for e in p["files"]]))
        if not p["evidence_valid"]:
            blocks.append(("note", f"Evidence problem: {p['evidence_problem']}"))
    return blocks


def build_document(report: dict[str, Any]) -> list[tuple]:
    """The report as plain blocks in the blueprint 10 order. ``report`` comes from :func:`for_audience`."""
    if "audience" not in report:
        report = for_audience(report)
    s, c, sc = report["session"], report["counts"], report["session"]["scope"]
    m = report["target"]["manifest"] or {}
    client = report["audience"] == "client"
    shown = _shown(report)
    twins = _twins(shown)
    apk = (report["target"]["apk"] or [{}])[0]
    doc: list[tuple] = []

    banner = ""
    if not client and report["draft"]:
        banner = ("DRAFT: not every finding has been reviewed by a tester. Not for delivery." if c["findings"]
                  else "DRAFT: no finding recorded yet; internal working copy.")
    elif not client:
        banner = "Internal working copy: includes working notes. Render with --audience client for delivery."
    doc.append(("cover", {
        "title": "Android application security assessment",
        "subtitle": sc["package_name"],
        "classification": report["classification"],
        "banner": banner,
        "figures": [("Findings", str(len(_open(report)))), ("Depth", s["depth"].capitalize()),
                    ("Status", s["status"].capitalize())],
        "rows": [
            ("Application", sc["package_name"]),
            ("Version", f"{m['version_name']} (versionCode {m['version_code']})" if m.get("version_name") else
             "unknown (manifest not analysed)"),
            ("APK SHA-256", sc["apk_sha256"]),
            ("APK size", f"{apk['size']:,} bytes" if apk.get("size") else "-"),
            ("Assessment started", when(s["created_at"])),
            ("Report date", when(report["generated_at"])),
            ("Assessment ID", s["id"]),
            ("Status", s["status"]),
            ("Depth", s["depth"]),
            ("Classification", report["classification"]),
            ("Prepared with", f"DroidReaver {s['droidreaver_version']} (report format {report['format_version']})"),
        ],
    }))

    doc.append(("h1", "1. Executive summary", {"new_page": True}))
    doc += _executive_summary(report)

    doc.append(("h1", "2. Scope, assumptions and limitations", {"new_page": True}))
    doc.append(("kv", [
        ("Package", sc["package_name"] + ("" if not m else
                                          (" (manifest matches)" if m.get("package_matches_scope") else
                                           " (manifest DOES NOT match)"))),
        ("Authorized by", sc["authorized_by"] + (f": {sc['authorization_note']}" if sc.get("authorization_note")
                                                 else "")),
        ("Scope confirmed", when(sc["confirmed_at"])),
        ("Network", sc["network"] + (f" ({', '.join(sc['lab_hosts'])})" if sc.get("lab_hosts") else "")),
        ("Devices", ", ".join(sc["permitted_devices"]) or "none"),
        ("Exclusions", ", ".join(sc["exclusions"]) or "none"),
    ]))
    doc.append(("p", "Assumptions: the APK identified by its SHA-256 above is the build in scope, and testing "
                     "stayed within the authorization recorded here. Anything that changes a device or target was "
                     "run only after explicit operator approval."))
    doc.append(("h3", "Limitations"))
    doc.append(("bullets", [_tidy(x) for x in report["limitations"]]))

    doc.append(("h1", "3. Methodology"))
    doc.append(("p", f"Depth profile: {s['depth']}. Tool work was carried out by DroidReaver through its policy "
                     "gateway; an assessment agent chose the next steps and drafted findings from the recorded "
                     "evidence, and a human tester reviewed them. Every count in this report comes from the "
                     "assessment records."))
    if report["tools_used"]:
        runs = list(c["successful_runs_by_tool"].items())
        rows = [{"key": "tool", "label": f"{t} v{report['tools_used'][t]}", "value": n, "suggested": 0}
                for t, n in runs[:MAX_TOOL_BARS]]
        rest = runs[MAX_TOOL_BARS:]
        doc.append(("bars", {"title": "Successful tool runs", "rows": rows, "mono": True,
                             "note": "Also used: " + ", ".join(f"{t} v{report['tools_used'][t]} ({n})" for t, n in rest)
                                     + "." if rest else ""}))
    else:
        doc.append(("p", "No tool completed successfully."))
    if report["skills_used"]:
        doc.append(("p", "Methodology guides (skills) used: " + ", ".join(
            f"{k['id']} v{k['version']}" for k in report["skills_used"]) + "."))
    if report["runs"]:
        doc.append(("table", ["Agent run started", "Model", "Steps", "Stopped because"],
                    [[when(r["started_at"]), f"{r['provider']}/{r['model']}",
                      "-" if r["steps"] is None else str(r["steps"]), r["reason"]] for r in report["runs"]]))
    for d in report.get("devices") or []:
        p = d["probe"]
        if p is None:
            doc.append(("p", f"Device {d['serial']}: in scope, never probed successfully."))
            continue
        ident = p["data"].get("identity") or {}
        doc.append(("p", f"Device {d['serial']}: {'emulator' if ident.get('emulator') else 'physical device'}, "
                         f"{ident.get('manufacturer') or ''} {ident.get('model') or ''}, Android "
                         f"{ident.get('android') or '?'} (API {ident.get('sdk') or '?'}); probed {when(p['finished_at'])}."))

    doc.append(("h1", "4. Application context"))
    if m:
        def yn(v: Any) -> str:
            return "not set" if v is None else ("yes" if v in (True, "true") else "no" if v in (False, "false")
                                                else str(v))
        doc.append(("kv", [
            ("Package", m.get("package") or "-"),
            ("Version", f"{m.get('version_name')} ({m.get('version_code')})"),
            ("SDK", f"minSdk {m.get('min_sdk')}, targetSdk {m.get('target_sdk')}"),
            ("debuggable", yn(m.get("debuggable"))),
            ("allowBackup", yn(m.get("allow_backup"))),
            ("usesCleartextTraffic", yn(m.get("uses_cleartext_traffic"))),
            ("Network security config", str(m.get("network_security_config") or "none")),
            ("Exported without permission", str(len(m.get("exported_without_permission") or []))),
            ("Requested permissions", str(len(m.get("uses_permissions") or []))),
        ]))
        doc.append(("note", f"From the manifest analysis {m['invocation_id']}. Configuration facts, not findings."))
    else:
        doc.append(("p", "The manifest was not analysed in this session."))

    doc.append(("h1", "5. Finding summary"))
    matrix = c["findings_by_severity_and_status"]
    cols = [k for k, _ in FINDING_SECTIONS if any(k in row for row in matrix.values())]
    only_suggested = not client and set(matrix) == {"unrated"} and bool(c["findings_by_suggested_severity"])
    if only_suggested:
        doc.append(("note", "The tester has not set a severity yet, so these are the agent's suggestions. Confirmed means "
                            "confirmed by the agent; Unverified and Inconclusive are suspected issues."))
    elif matrix:
        rows = [[SEVERITY_LABELS[sev]] + [str(matrix[sev].get(k, 0)) for k in cols]
                + [str(sum(matrix[sev].values()))] for sev in matrix]
        rows.append(["Total"] + [str(sum(r.get(k, 0) for r in matrix.values())) for k in cols]
                    + [str(c["findings"])])
        doc.append(("table", ["Severity"] + [SHORT_SECTION[k] for k in cols] + ["Total"], rows))
        doc.append(("note", "Severity is set by the tester. Status: Confirmed means confirmed by the agent and "
                            "accepted by the reviewer; Unverified and Inconclusive are suspected issues, not "
                            "confirmed vulnerabilities."))
    else:
        doc.append(("p", "No findings were recorded."))
    if shown:
        doc.append(("table", ["#", "Finding", "Severity", "Status", "Component"],
                    [[f"F{i}", f["title"] + (f" (same as F{twins[f['id']]})" if f["id"] in twins else ""),
                      _severity_text(report, f), SHORT_SECTION[f["section"]], f["component"] or "-"]
                     for i, f in enumerate(shown, 1)],
                    {"widths": [7, 33, 17, 16, 27], "kinds": ["ref", None, "severity", None, "mono"]}))
    hidden = len(report["findings"]) - len(shown)
    if hidden:
        doc.append(("note", f"{_plural(hidden, 'finding')} closed as rejected, duplicate or disputed by the "
                            "reviewer are counted above but not detailed."))

    doc.append(("h1", "6. Detailed findings", {"new_page": True}))
    if not shown:
        doc.append(("p", "None."))
    for i, f in enumerate(shown, 1):
        twin = twins.get(f["id"])
        doc += _finding_blocks(report, f, i, twin, shown[twin - 1] if twin else None)

    doc.append(("h1", "7. Proof-of-concept evidence"))
    doc += _poc_blocks(report, shown)

    doc.append(("h1", "8. Coverage and outstanding work"))
    doc += _coverage_figure(report)
    doc.append(("table", ["Area", "Status", "Note"],
                [[cv["title"] + ("" if cv["expected"] else " (extra)"),
                  COVERAGE_LABELS.get(cv["status"], cv["status"].replace("_", " ")), cv["note"] or "-"]
                 for cv in report["coverage"]], {"widths": [24, 18, 58], "kinds": [None, "coverage", None]}))
    doc.append(("note", "Coverage notes are drafted by the agent. 'Not recorded' means the area was not "
                        "examined; it is not a clean result. An extra area was not expected at this depth."))
    outstanding = [f"Open question {q['id']}: {q['text']}" for q in report["questions"] if q["status"] == "open"]
    outstanding += [f"Action {a['id']} ({a['status']}): {a['preview']}" for a in report["approvals"]
                    if a["status"] in ("pending", "approved")]
    outstanding += [f"Worker task {w['id']} did not complete ({w['status']}): {_clip(w['objective'])}"
                    for w in report["workers"] if w["status"] != "completed"]
    doc.append(("h3", "Outstanding work"))
    doc.append(("bullets", outstanding or ["None recorded."]))

    doc.append(("h1", "Appendix A. Evidence references", {"new_page": True}))
    refs = _all_refs(report)
    if refs:
        doc.append(("table", ["Source", "What was recorded", "ID"], _ref_rows([("", e) for e in refs]),
                    {"widths": [18, 50, 32], "kinds": ["mono", None, "mono"]}))
        if client:
            doc.append(("note", "All of these are restricted: held in the assessment record, not in this report. "
                                "Restricted references are held in the assessment record (identified by ID and "
                                "SHA-256) and are available on request; they are not included in this file."))
    else:
        doc.append(("p", "None."))
    if report["observations_included"] and report["observations"]:
        doc.append(("h2", "Observations (unverified)"))
        for i, o in enumerate(report["observations"], 1):
            doc.append(("h3", f"O{i}. {o['title']}"))
            doc += _prose(o["detail"])
            doc.append(("note", f"{o['id']}, component {o['component'] or '-'}, recorded by {o['actor']}; "
                                "model-written. Evidence: " + ", ".join(
                                    e["id"] + ("" if e["type"] != "unresolved" else " (does not resolve)")
                                    for e in o["evidence"])))
    doc.append(("h1", "Appendix B. Assessment metadata"))
    meta = [("Tool runs", ", ".join(f"{k} {v}" for k, v in c["tool_invocations_by_status"].items()) or "none"),
            ("Agent runs", str(c["agent_runs"])), ("Delegated worker tasks", str(c["workers"])),
            ("Approvals", ", ".join(f"{k} {v}" for k, v in c["approvals_by_status"].items()) or "none"),
            ("Tester attachments", str(c["attachments"])), ("Audience", report["audience"])]
    if client:
        meta.append(("Redactions", ", ".join(f"{k} {v}" for k, v in report["redactions"].items()) or "none"))
    if report.get("usage"):
        u = report["usage"]
        meta.append(("Model usage", f"{u['settled_tokens']:,} tokens, ${u['settled_cost_usd']}"))
    doc.append(("kv", meta))
    if report["approvals"]:
        doc.append(("h2", "Actions that needed approval"))
        doc.append(("table", ["Action", "Status", "Result", "ID"],
                    [[_clip(a["preview"], 220), a["status"], (a["result"] or {}).get("status") or "-", a["id"]]
                     for a in report["approvals"]],
                    {"widths": [46, 13, 11, 30], "kinds": ["mono", None, None, "mono"]}))
        doc.append(("note", "Each approval covered exactly the action shown and ran at most once."))
    return doc


# -- shared by both layouts -----------------------------------------------------------------

_INLINE_RE = re.compile(r"`([^`\n]+)`|\*\*([^*\n]+)\*\*")


def inline_parts(text: str) -> list[tuple[str, str]]:
    """``text`` split into ("text" | "code" | "bold", part) at `code` and **bold** marks."""
    out, at = [], 0
    for m in _INLINE_RE.finditer(text):
        if m.start() > at:
            out.append(("text", text[at:m.start()]))
        out.append(("code", m.group(1)) if m.group(1) is not None else ("bold", m.group(2)))
        at = m.end()
    if at < len(text) or not out:
        out.append(("text", text[at:]))
    return out


def finding_facts(d: dict[str, Any]) -> list[tuple[str, str]]:
    facts = [("Severity", d["severity_text"]), ("Status", d["status"]), ("Confidence", d["confidence"]),
             ("Live test", d["live"]), ("Component", d["component"]), ("Review", d["review"]), ("Identifier", d["id"])]
    return facts + ([("CVSS vector", d["cvss"])] if d["cvss"] else [])


def image_kind(data: bytes) -> str | None:
    """"png" or "jpeg" by the file's own signature; anything else is not embedded."""
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "png"
    return "jpeg" if data.startswith(b"\xff\xd8\xff") else None


def picture_text(p: dict[str, Any], shown: bool) -> str:
    """The line under a screenshot. The agent cannot see the picture, so its caption is a claim."""
    facts = [x for x in (when(p["captured_at"]) if p.get("captured_at") else "", p.get("device"), p.get("activity"),
                         p["id"], "" if p.get("intact", True) else "MODIFIED OR MISSING") if x]
    return (f"{p.get('caption') or 'Screenshot'} (caption written by the agent, which cannot see the picture). "
            + ("" if shown else "Picture not included here. ") + ", ".join(str(x) for x in facts))


# -- HTML -----------------------------------------------------------------------------------


def render_html(report: dict[str, Any], pictures: dict[str, bytes] | None = None) -> str:
    """One self-contained HTML file: inline CSS, inline SVG figures and pictures, no scripts,
    no external resources. ``pictures`` maps artifact IDs to image bytes."""
    from droidreaver.assessment.report_html import render

    return render(build_document(report), report["session"]["id"], pictures or {})


# -- DOCX -----------------------------------------------------------------------------------
# A minimal WordprocessingML package written with zipfile. Opens in Word, LibreOffice
# and Google Docs; Word's "Save as PDF" gives a PDF.

_W = 'xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"'
_R = 'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"'
_ZIP_TIME = (1980, 1, 1, 0, 0, 0)  # fixed, so the same records give the same file


def _x(text: Any) -> str:
    # Drop characters XML 1.0 cannot carry (APK strings can contain them).
    raw = str(text if text is not None else "")
    clean = "".join(ch for ch in raw if ch in "\t\n\r" or ord(ch) >= 0x20 and ch not in "￾￿")
    return xml_escape(clean)


def _run_plain(text: Any, *, bold: bool = False, italic: bool = False, size: int | None = None,
               color: str | None = None, mono: bool = False) -> str:
    props = ('<w:rFonts w:ascii="Consolas" w:hAnsi="Consolas" w:cs="Consolas"/>' if mono else "") + ("<w:b/>" if bold else "") + ("<w:i/>" if italic else "") + (f'<w:color w:val="{color}"/>' if color
                                                                         else "")
    props += f'<w:sz w:val="{size}"/>' if size else ""
    parts = str(text if text is not None else "").split("\n")
    body = '<w:br/>'.join(f'<w:t xml:space="preserve">{_x(p)}</w:t>' for p in parts)
    return f"<w:r>{f'<w:rPr>{props}</w:rPr>' if props else ''}{body}</w:r>"


def _run(text: Any, **style: Any) -> str:
    """Runs for text with `code` and **bold** marks."""
    out = []
    for kind, part in inline_parts(str(text if text is not None else "")):
        out.append(_run_plain(part, **{**style, **({"mono": True} if kind == "code" else {}),
                                       **({"bold": True} if kind == "bold" else {})}))
    return "".join(out)


def _para(content: str, style: str | None = None, *, page_break: bool = False, keep_next: bool = False) -> str:
    ppr = (f'<w:pStyle w:val="{style}"/>' if style else "") + ("<w:keepNext/>" if keep_next else "")
    ppr += "<w:pageBreakBefore/>" if page_break else ""
    return f"<w:p>{f'<w:pPr>{ppr}</w:pPr>' if ppr else ''}{content}</w:p>"


def _table(headers: list[str] | None, rows: list[list[Any]], *, kv: bool = False,
           percent: list[int] | None = None) -> str:
    ncols = len(headers) if headers else 2
    width = 9000
    widths = [2600, width - 2600] if kv else (
        [width * p // 100 for p in percent] if percent else [width // ncols] * ncols)
    grid = "".join(f'<w:gridCol w:w="{w}"/>' for w in widths)

    def cell(text: Any, w: int, head: bool) -> str:
        shade = '<w:shd w:val="clear" w:color="auto" w:fill="F4F5F7"/>' if head else ""
        return (f'<w:tc><w:tcPr><w:tcW w:w="{w}" w:type="dxa"/>{shade}</w:tcPr>'
                f'{_para(_run(text, bold=head, size=18), "TableText")}</w:tc>')

    out = [f'<w:tbl><w:tblPr><w:tblStyle w:val="ReportTable"/><w:tblW w:w="{width}" w:type="dxa"/>'
           f'<w:tblLayout w:type="fixed"/></w:tblPr><w:tblGrid>{grid}</w:tblGrid>']
    if headers:
        out.append('<w:tr><w:trPr><w:tblHeader/><w:cantSplit/></w:trPr>'
                   + "".join(cell(h, widths[i], True) for i, h in enumerate(headers)) + "</w:tr>")
    for row in rows:
        out.append("<w:tr><w:trPr><w:cantSplit/></w:trPr>"
                   + "".join(cell(v, widths[i], kv and i == 0) for i, v in enumerate(row)) + "</w:tr>")
    out.append("</w:tbl>")
    return "".join(out) + _para("", "Spacer")


def _figure_rows(b: tuple) -> tuple[list[str], list[list[str]]]:
    """A figure's numbers as a table: Word gets the same facts without the drawing."""
    d = b[1]
    if b[0] == "tiles":
        return ["Figure", "Value", "Note"], [[t["label"], t["value"], t["sub"]] for t in d]
    if b[0] == "split":
        return [d["title"], "Count"], [[p["label"], str(p["value"])] for p in d["parts"]]
    if any(r["suggested"] for r in d["rows"]):
        return [d["title"], "Set by the tester", "Suggested by the agent"], [
            [r["label"], str(r["value"]), str(r["suggested"])] for r in d["rows"]]
    return [d["title"], "Count"], [[r["label"], str(r["value"])] for r in d["rows"]]


def _code_paras(d: dict[str, Any]) -> list[str]:
    out = []
    if d.get("title"):
        out.append(_para(_run_plain(d["title"], bold=True, size=17), "CodeTitle", keep_next=True))
    out.append(_para(_run_plain(d["code"], mono=True, size=17), "Code"))
    if d.get("output"):
        out.append(_para(_run_plain("Output", bold=True, size=17), "CodeTitle", keep_next=True))
        out.append(_para(_run_plain(d["output"], mono=True, size=17), "Code"))
    if d.get("note"):
        out.append(_para(_run(d["note"], italic=True, color="5B636E", size=18), "Note"))
    return out


class _Media:
    """Pictures that go into the package, with their relationship IDs."""

    def __init__(self, pictures: dict[str, bytes]) -> None:
        self.pictures = pictures
        self.parts: list[tuple[str, str, bytes]] = []  # (relationship ID, file name, bytes)

    def paragraphs(self, items: list[dict[str, Any]]) -> list[str]:
        out = []
        for p in items:
            data = self.pictures.get(p["id"]) or b""
            kind = image_kind(data)
            if kind:
                n = len(self.parts) + 1
                rid = f"rIdPic{n}"
                self.parts.append((rid, f"picture{n}.{kind}", data))
                out.append(_para(_drawing(rid, n, p.get("width"), p.get("height"), p.get("caption") or ""),
                                 keep_next=True))
            out.append(_para(_run(picture_text(p, bool(kind)), size=18, color="5B636E"), "Note"))
        return out


def _drawing(rid: str, n: int, width: Any, height: Any, alt: str) -> str:
    w, h = (width, height) if type(width) is int and type(height) is int and width > 0 and height > 0 else (9, 16)
    scale = min(2_520_000 / w, 4_320_000 / h)  # at most 7 cm wide and 12 cm high
    cx, cy = int(w * scale), int(h * scale)
    name = _x(" ".join(alt.split())[:200]).replace('"', "&quot;")
    a, pic = "http://schemas.openxmlformats.org/drawingml/2006/main", "http://schemas.openxmlformats.org/drawingml/2006/picture"
    return (
        '<w:r><w:drawing><wp:inline xmlns:wp="http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing">'
        f'<wp:extent cx="{cx}" cy="{cy}"/><wp:docPr id="{n}" name="Picture {n}" descr="{name}"/>'
        f'<a:graphic xmlns:a="{a}"><a:graphicData uri="{pic}"><pic:pic xmlns:pic="{pic}">'
        f'<pic:nvPicPr><pic:cNvPr id="{n}" name="Picture {n}"/><pic:cNvPicPr/></pic:nvPicPr>'
        f'<pic:blipFill><a:blip r:embed="{rid}"/><a:stretch><a:fillRect/></a:stretch></pic:blipFill>'
        f'<pic:spPr><a:xfrm><a:off x="0" y="0"/><a:ext cx="{cx}" cy="{cy}"/></a:xfrm>'
        '<a:prstGeom prst="rect"><a:avLst/></a:prstGeom></pic:spPr></pic:pic></a:graphicData></a:graphic>'
        '</wp:inline></w:drawing></w:r>')


def _docx_body(blocks: list[tuple], media: _Media) -> str:
    out: list[str] = []
    for b in blocks:
        kind = b[0]
        if kind == "cover":
            d = b[1]
            out.append(_para(_run_plain(d["classification"].upper(), bold=True, color="0F6F66"), "Classification"))
            out.append(_para(_run_plain(d["title"]), "Title"))
            out.append(_para(_run_plain(d["subtitle"]), "Subtitle"))
            if d["banner"]:
                out.append(_para(_run_plain(d["banner"], bold=True, color="8A5300"), "Banner"))
            out.append(_table(None, [list(r) for r in d["rows"]], kv=True))
        elif kind == "h1":
            out.append(_para(_run_plain(b[1]), "Heading1", page_break=len(b) > 2 and bool(b[2].get("new_page"))))
        elif kind == "h2":
            out.append(_para(_run_plain(b[1]), "Heading2", keep_next=True))
        elif kind == "h3":
            by = _run_plain(f"  ({b[2]})", size=17, color="5B636E") if len(b) > 2 and b[2] else ""
            out.append(_para(_run_plain(b[1]) + by, "Heading3", keep_next=True))
        elif kind == "finding":
            d = b[1]
            out.append(_para(_run_plain(f"F{d['n']}. {d['title']}"), "Heading2", keep_next=True))
            out.append(_table(None, [[k, v] for k, v in finding_facts(d)], kv=True))
        elif kind == "p":
            out.append(_para(_run(b[1])))
        elif kind == "note":
            out.append(_para(_run(b[1], italic=True, color="5B636E", size=18), "Note"))
        elif kind == "bullets":
            out += [_para(_run(x), "ListBullet") for x in b[1]]
        elif kind == "steps":
            out += [_para(_run(f"{i}.  {x}"), "Step") for i, x in enumerate(b[1], 1)]
        elif kind == "kv":
            out.append(_table(None, [list(r) for r in b[1]], kv=True))
        elif kind == "table":
            out.append(_table(list(b[1]), b[2], percent=b[3]["widths"] if len(b) > 3 else None))
        elif kind == "code":
            out += _code_paras(b[1])
        elif kind == "panel":
            out.append(_docx_body(b[1], media))
        elif kind in ("tiles", "bars", "split"):
            headers, rows = _figure_rows(b)
            out.append(_table(headers, rows))
            if kind != "tiles" and b[1].get("note"):
                out.append(_para(_run(b[1]["note"], italic=True, color="5B636E", size=18), "Note"))
        elif kind == "figure":
            out += media.paragraphs(b[1])
        else:
            raise ValueError(f"unknown report block {kind!r}")
    return "".join(out)


_STYLES = f"""<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:styles {_W}>
<w:docDefaults><w:rPrDefault><w:rPr><w:rFonts w:ascii="Calibri" w:hAnsi="Calibri" w:cs="Calibri"/>
<w:sz w:val="21"/><w:lang w:val="en-GB"/></w:rPr></w:rPrDefault>
<w:pPrDefault><w:pPr><w:spacing w:after="120" w:line="264" w:lineRule="auto"/></w:pPr></w:pPrDefault></w:docDefaults>
<w:style w:type="paragraph" w:default="1" w:styleId="Normal"><w:name w:val="Normal"/></w:style>
<w:style w:type="paragraph" w:styleId="Title"><w:name w:val="Title"/><w:basedOn w:val="Normal"/>
<w:pPr><w:spacing w:before="2400" w:after="120"/></w:pPr><w:rPr><w:b/><w:color w:val="0F6F66"/><w:sz w:val="48"/></w:rPr></w:style>
<w:style w:type="paragraph" w:styleId="Subtitle"><w:name w:val="Subtitle"/><w:basedOn w:val="Normal"/>
<w:pPr><w:spacing w:after="600"/></w:pPr><w:rPr><w:sz w:val="32"/></w:rPr></w:style>
<w:style w:type="paragraph" w:styleId="Classification"><w:name w:val="Classification"/><w:basedOn w:val="Normal"/></w:style>
<w:style w:type="paragraph" w:styleId="Banner"><w:name w:val="Banner"/><w:basedOn w:val="Normal"/>
<w:pPr><w:shd w:val="clear" w:color="auto" w:fill="FFF4E5"/><w:spacing w:before="240" w:after="240"/></w:pPr></w:style>
<w:style w:type="paragraph" w:styleId="Heading1"><w:name w:val="heading 1"/><w:basedOn w:val="Normal"/><w:next w:val="Normal"/>
<w:pPr><w:keepNext/><w:spacing w:before="240" w:after="160"/><w:outlineLvl w:val="0"/>
<w:pBdr><w:bottom w:val="single" w:sz="12" w:space="2" w:color="0F6F66"/></w:pBdr></w:pPr>
<w:rPr><w:b/><w:color w:val="0F6F66"/><w:sz w:val="32"/></w:rPr></w:style>
<w:style w:type="paragraph" w:styleId="Heading2"><w:name w:val="heading 2"/><w:basedOn w:val="Normal"/><w:next w:val="Normal"/>
<w:pPr><w:keepNext/><w:spacing w:before="320" w:after="100"/><w:outlineLvl w:val="1"/></w:pPr>
<w:rPr><w:b/><w:sz w:val="26"/></w:rPr></w:style>
<w:style w:type="paragraph" w:styleId="Heading3"><w:name w:val="heading 3"/><w:basedOn w:val="Normal"/><w:next w:val="Normal"/>
<w:pPr><w:keepNext/><w:spacing w:before="200" w:after="60"/><w:outlineLvl w:val="2"/></w:pPr>
<w:rPr><w:b/><w:sz w:val="22"/></w:rPr></w:style>
<w:style w:type="paragraph" w:styleId="Note"><w:name w:val="Note"/><w:basedOn w:val="Normal"/></w:style>
<w:style w:type="paragraph" w:styleId="Spacer"><w:name w:val="Spacer"/><w:basedOn w:val="Normal"/>
<w:pPr><w:spacing w:after="60"/></w:pPr><w:rPr><w:sz w:val="8"/></w:rPr></w:style>
<w:style w:type="paragraph" w:styleId="TableText"><w:name w:val="Table Text"/><w:basedOn w:val="Normal"/>
<w:pPr><w:spacing w:after="0"/></w:pPr></w:style>
<w:style w:type="paragraph" w:styleId="ListBullet"><w:name w:val="List Bullet"/><w:basedOn w:val="Normal"/>
<w:pPr><w:numPr><w:ilvl w:val="0"/><w:numId w:val="1"/></w:numPr><w:spacing w:after="60"/><w:ind w:left="360" w:hanging="360"/></w:pPr></w:style>
<w:style w:type="paragraph" w:styleId="Step"><w:name w:val="Step"/><w:basedOn w:val="Normal"/>
<w:pPr><w:spacing w:after="80"/><w:ind w:left="440" w:hanging="440"/></w:pPr></w:style>
<w:style w:type="paragraph" w:styleId="CodeTitle"><w:name w:val="Code Title"/><w:basedOn w:val="Normal"/>
<w:pPr><w:shd w:val="clear" w:color="auto" w:fill="E6EAEE"/><w:spacing w:before="120" w:after="0"/></w:pPr></w:style>
<w:style w:type="paragraph" w:styleId="Code"><w:name w:val="Code"/><w:basedOn w:val="Normal"/>
<w:pPr><w:shd w:val="clear" w:color="auto" w:fill="F4F6F8"/><w:spacing w:after="120" w:line="240" w:lineRule="auto"/></w:pPr></w:style>
<w:style w:type="paragraph" w:styleId="Footer"><w:name w:val="footer"/><w:basedOn w:val="Normal"/>
<w:rPr><w:color w:val="5B636E"/><w:sz w:val="16"/></w:rPr></w:style>
<w:style w:type="table" w:styleId="ReportTable"><w:name w:val="Report Table"/>
<w:tblPr><w:tblBorders><w:top w:val="single" w:sz="4" w:color="D0D5DB"/><w:left w:val="single" w:sz="4" w:color="D0D5DB"/>
<w:bottom w:val="single" w:sz="4" w:color="D0D5DB"/><w:right w:val="single" w:sz="4" w:color="D0D5DB"/>
<w:insideH w:val="single" w:sz="4" w:color="D0D5DB"/><w:insideV w:val="single" w:sz="4" w:color="D0D5DB"/></w:tblBorders>
<w:tblCellMar><w:top w:w="40" w:type="dxa"/><w:left w:w="80" w:type="dxa"/><w:bottom w:w="40" w:type="dxa"/>
<w:right w:w="80" w:type="dxa"/></w:tblCellMar></w:tblPr></w:style>
</w:styles>
"""

_NUMBERING = f"""<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:numbering {_W}>
<w:abstractNum w:abstractNumId="0"><w:multiLevelType w:val="singleLevel"/>
<w:lvl w:ilvl="0"><w:start w:val="1"/><w:numFmt w:val="bullet"/><w:lvlText w:val="•"/><w:lvlJc w:val="left"/>
<w:pPr><w:ind w:left="360" w:hanging="360"/></w:pPr></w:lvl></w:abstractNum>
<w:num w:numId="1"><w:abstractNumId w:val="0"/></w:num>
</w:numbering>
"""

_CONTENT_TYPES = """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
<Default Extension="png" ContentType="image/png"/>
<Default Extension="jpeg" ContentType="image/jpeg"/>
<Default Extension="xml" ContentType="application/xml"/>
<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>
<Override PartName="/word/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.styles+xml"/>
<Override PartName="/word/numbering.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.numbering+xml"/>
<Override PartName="/word/footer1.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.footer+xml"/>
<Override PartName="/docProps/core.xml" ContentType="application/vnd.openxmlformats-package.core-properties+xml"/>
</Types>
"""

_ROOT_RELS = """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>
<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/package/2006/relationships/metadata/core-properties" Target="docProps/core.xml"/>
</Relationships>
"""

_DOC_RELS = """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/>
<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/numbering" Target="numbering.xml"/>
<Relationship Id="rId3" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/footer" Target="footer1.xml"/>
</Relationships>
"""


def render_docx(report: dict[str, Any], pictures: dict[str, bytes] | None = None) -> bytes:
    """A Word document (.docx) with the same content as :func:`render_html`; its figures become tables."""
    blocks = build_document(report)
    cover = blocks[0][1]
    media = _Media(pictures or {})
    body = _docx_body(blocks, media)
    rels = _DOC_RELS.replace("</Relationships>", "".join(
        f'<Relationship Id="{rid}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/image" '
        f'Target="media/{name}"/>\n' for rid, name, _ in media.parts) + "</Relationships>")
    sect = ('<w:sectPr><w:footerReference w:type="default" r:id="rId3"/>'
            '<w:pgSz w:w="11906" w:h="16838"/>'
            '<w:pgMar w:top="1020" w:right="1134" w:bottom="1020" w:left="1134" w:header="567" w:footer="567" '
            'w:gutter="0"/><w:titlePg/></w:sectPr>')
    document = (f'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n<w:document {_W} {_R}><w:body>'
                f"{body}{sect}</w:body></w:document>")
    footer_text = f"{cover['classification'].upper()} · {cover['subtitle']} · {report['session']['id']} · page "
    footer = (f'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n<w:ftr {_W} {_R}>'
              f'<w:p><w:pPr><w:pStyle w:val="Footer"/></w:pPr>{_run(footer_text)}'
              '<w:r><w:fldChar w:fldCharType="begin"/></w:r><w:r><w:instrText xml:space="preserve"> PAGE </w:instrText>'
              '</w:r><w:r><w:fldChar w:fldCharType="separate"/></w:r><w:r><w:t>1</w:t></w:r>'
              '<w:r><w:fldChar w:fldCharType="end"/></w:r></w:p></w:ftr>')
    generated = report["generated_at"]
    core = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
            '<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" '
            'xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:dcterms="http://purl.org/dc/terms/" '
            'xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">'
            f"<dc:title>{_x(cover['title'])}: {_x(cover['subtitle'])}</dc:title>"
            f"<dc:subject>{_x(cover['classification'])}</dc:subject><dc:creator>DroidReaver</dc:creator>"
            f'<dcterms:created xsi:type="dcterms:W3CDTF">{_x(generated)}</dcterms:created>'
            "</cp:coreProperties>")
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in (("[Content_Types].xml", _CONTENT_TYPES), ("_rels/.rels", _ROOT_RELS),
                           ("word/_rels/document.xml.rels", rels), ("word/document.xml", document),
                           ("word/styles.xml", _STYLES), ("word/numbering.xml", _NUMBERING),
                           ("word/footer1.xml", footer), ("docProps/core.xml", core),
                           *((f"word/media/{name}", data) for _, name, data in media.parts)):
            info = zipfile.ZipInfo(name, date_time=_ZIP_TIME)
            info.compress_type = zipfile.ZIP_DEFLATED
            z.writestr(info, data if isinstance(data, bytes) else data.encode("utf-8"))
    return buf.getvalue()
