"""Client-grade report (blueprint 10): one layout, rendered to HTML and DOCX.

``for_audience`` prepares a report from :func:`build_report` for its reader.
The client audience is the delivery stage: it refuses while any finding is
unreviewed, leaves out working material (observations, the agent's summary,
worker notes, model cost) unless asked, redacts secrets and personal data in
every text, and marks every evidence reference as restricted (held in the
assessment record, not in the delivered file).

``build_document`` turns the prepared report into a list of plain blocks in
the doc 10 order. ``render_html`` and ``render_docx`` only lay those blocks
out, so both formats always say the same thing. Everything is counted from
the records; no model is involved. Standard library only.
"""

from __future__ import annotations

import copy
import html
import io
import zipfile
from typing import Any
from xml.sax.saxutils import escape as xml_escape

from droidreaver.assessment.redact import redact
from droidreaver.assessment.report import EXPLOIT_STATUS_TEXT, FINDING_SECTIONS, SEVERITY_ORDER

AUDIENCES = ("internal", "client")
DEFAULT_CLASSIFICATION = "Confidential"

# Sections shown in detail to a client. Rejected, duplicate and disputed findings
# are not issues; the client report counts them in the summary only.
CLIENT_SECTIONS = ("confirmed_accepted", "hypothesis", "inconclusive", "confirmed")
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
    out["usage"] = None
    counts: dict[str, int] = {}
    out = _redact_all(_restrict(out), counts)
    out["redactions"] = dict(sorted(counts.items()))
    return out


# -- document model -------------------------------------------------------------------------
# Blocks: ("cover", dict) ("h1", text) ("h2", text) ("h3", text) ("p", text) ("note", text)
# ("bullets", [text]) ("kv", [(label, value)]) ("table", headers, rows)


def _plural(n: int, word: str) -> str:
    return f"{n} {word}{'' if n == 1 else 's'}"


def _sev(f: dict[str, Any]) -> str:
    return SEVERITY_LABELS[f["severity"] or "unrated"]


def _ref_text(e: dict[str, Any]) -> str:
    if e["type"] == "unresolved":
        return f"{e['id']}: does not resolve"
    sha = (e.get("sha256") or "")[:16]
    if e["type"] == "attachment":
        what = f"tester attachment {e['filename']}" + (f", sha256 {sha}…" if sha else "")
    elif e["type"] == "invocation":
        what = f"{e['tool']} v{e['tool_version']} run ({e['status']})"
    elif e["type"] == "exploit":
        what = f"live demonstration by the agent ({e['state']}), see Proof-of-concept evidence"
    else:
        what = f"{e['kind']} file" + (f", sha256 {sha}…" if sha else "")
    flags = []
    if not e.get("intact", True):
        flags.append("MODIFIED OR MISSING")
    if e.get("restricted"):
        flags.append("restricted: held in the assessment record, not in this report")
    return f"{e['id']}: {what}" + (f" [{'; '.join(flags)}]" if flags else "")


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


def _executive_summary(report: dict[str, Any]) -> list[tuple]:
    s, c, sc = report["session"], report["counts"], report["session"]["scope"]
    m = report["target"]["manifest"] or {}
    version = f" version {m['version_name']} ({m['version_code']})" if m.get("version_name") else ""
    blocks: list[tuple] = []
    blocks.append(("p", f"This report covers a security assessment of the Android application {sc['package_name']}"
                        f"{version}, carried out at {s['depth']} depth with DroidReaver. The assessment session "
                        f"status is {s['status']}" + ("." if s["status"] == "completed" else
                                                       "; the assessment is not complete.")))
    confirmed = [f for f in report["findings"] if f["section"] == "confirmed_accepted"]
    if confirmed:
        by_sev: dict[str, int] = {}
        for f in confirmed:
            by_sev[_sev(f)] = by_sev.get(_sev(f), 0) + 1
        order = [SEVERITY_LABELS[k] for k in [*SEVERITY_ORDER, "unrated"]]
        parts = [f"{by_sev[k]} {k}" for k in order if k in by_sev]
        blocks.append(("p", f"{_plural(len(confirmed), 'finding')} confirmed and accepted by the reviewer: "
                            + ", ".join(parts) + "."))
    else:
        blocks.append(("p", "No finding was confirmed and accepted by the reviewer."))
    open_ = [f for f in report["findings"] if f["section"] in ("hypothesis", "inconclusive")]
    if open_:
        blocks.append(("p", f"{_plural(len(open_), 'further finding')} could not be verified (unverified or "
                            "inconclusive); they are suspected issues, not confirmed vulnerabilities."))
    if c["findings_proven_live"]:
        blocks.append(("p", f"{_plural(c['findings_proven_live'], 'finding')} demonstrated live by the agent on the "
                            "authorized target; see Proof-of-concept evidence."))
    if c["pocs"]:
        blocks.append(("p", f"{_plural(c['findings_with_succeeded_poc'], 'finding')} demonstrated by a proof of "
                            "concept carried out and recorded by the tester."))
    exp = [cv for cv in report["coverage"] if cv["expected"]]
    covered = sum(cv["status"] == "covered" for cv in exp)
    gaps = [cv["title"] for cv in exp if cv["status"] in ("gap", "not_recorded")]
    blocks.append(("p", f"Coverage: {covered} of {len(exp)} areas expected at this depth were covered"
                        + (f"; not examined: {', '.join(gaps)}." if gaps else ".")))
    blocks.append(("note", "This summary is generated from the assessment records, not written by a model. "
                           "Counts and statuses are exact; see Scope and limitations for what was not tested."))
    runs = report["runs"]
    if report["audience"] == "internal" and runs and runs[-1].get("summary"):
        blocks.append(("h3", "Agent summary (model-written, unverified)"))
        blocks.append(("p", str(runs[-1]["summary"])))
    return blocks


def _finding_blocks(report: dict[str, Any], f: dict[str, Any], n: int) -> list[tuple]:
    client = report["audience"] == "client"
    blocks: list[tuple] = [("h2", f"F{n}. {f['title']}")]
    kv = [("Identifier", f["id"]), ("Severity", _sev(f)), ("Status", SECTION_LABELS[f["section"]]),
          ("Confidence", f["confidence"]), ("Affected component", f["component"] or "-")]
    if f["cvss"]:
        kv.append(("CVSS vector", f"{f['cvss']} (entered by the tester, not scored by DroidReaver)"))
    live = EXPLOIT_STATUS_TEXT[f["exploit_status"]]
    if f["exploit_blocked_reason"]:
        live += f" (reported by the agent): {f['exploit_blocked_reason']}"
    kv.append(("Live demonstration", live))
    kv.append(("Review", f"{f['review']} by the tester at {f['reviewed_at']}" if f["reviewed"] else
               "not yet reviewed"))
    if not f["severity"] and f["suggested_severity"] and not client:
        kv.append(("Suggested severity", f"{f['suggested_severity'].capitalize()} (model-written, unverified): "
                                         f"{f['suggested_severity_rationale']}"))
    blocks.append(("kv", kv))
    blocks.append(("h3", "Description"))
    blocks.append(("p", str(f["claim"])))
    blocks.append(("note", "Drafted by the assessment agent from the cited evidence"
                           + (" and reviewed by the tester." if f["reviewed"] else "; not yet reviewed.")))
    blocks.append(("h3", "Evidence"))
    refs = [("Supporting", e) for e in f["supporting"]] + [("Refuting", e) for e in f["refuting"]]
    blocks.append(("bullets", [f"{k}: {_ref_text(e)}" for k, e in refs] or
                   [f"Through observations {', '.join(f['observations'])} (see appendix)."]))
    if not f["evidence_valid"]:
        blocks.append(("note", f"Evidence problem: {f['evidence_problem']}"))
    blocks.append(("h3", "Reproduction prerequisites"))
    prereq = [p["prerequisites"] for p in f["pocs"] if p["current"] and p["prerequisites"]]
    if prereq:
        blocks.append(("bullets", prereq))
    if f["validation"]:
        blocks.append(("p", f"How to validate (drafted by the agent): {f['validation']}"))
    if not prereq and not f["validation"]:
        blocks.append(("p", "None recorded."))
    blocks.append(("h3", "Impact"))
    blocks.append(("p", f["impact"] or "Not described by the tester."))
    blocks.append(("h3", "Severity rationale"))
    blocks.append(("p", f["severity_rationale"] or "No severity has been set by the tester."))
    blocks.append(("h3", "Remediation"))
    blocks.append(("p", f["remediation"] or "Not provided by the tester."))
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
                               "are the evidence."))
        for x in demos.values():
            blocks.append(("h3", f"{x['id']}: {x['title']} ({x['state']})"))
            kv = [("Findings", "; ".join(f"{i} {titles[i]}" for i in x["finding_ids"] if i in titles)),
                  ("Result", EXPLOIT_STATUS_TEXT[x["state"]]), ("Technique", x["technique"]),
                  ("What it shows", x["claim"]), ("Recorded", x["created_at"])]
            if x["parent_ids"]:
                kv.append(("Builds on", ", ".join(x["parent_ids"])))
            if not x["current"]:
                kv.append(("Superseded by", x["superseded_by"]))
            blocks.append(("kv", kv))
            blocks.append(("bullets", [f"Evidence {_ref_text(e)}" for e in x["evidence"]]))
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
        rows = [[r["created_at"], r["outcome"], r["observed"], r["environment"] or "-",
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
        "rows": [
            ("Application", sc["package_name"]),
            ("Version", f"{m['version_name']} (versionCode {m['version_code']})" if m.get("version_name") else
             "unknown (manifest not analysed)"),
            ("APK SHA-256", sc["apk_sha256"]),
            ("APK size", f"{apk['size']:,} bytes" if apk.get("size") else "-"),
            ("Assessment started", s["created_at"]),
            ("Report date", report["generated_at"]),
            ("Assessment ID", s["id"]),
            ("Status", s["status"]),
            ("Depth", s["depth"]),
            ("Classification", report["classification"]),
            ("Prepared with", f"DroidReaver {s['droidreaver_version']} (report format {report['format_version']})"),
        ],
    }))

    doc.append(("h1", "1. Executive summary"))
    doc += _executive_summary(report)

    doc.append(("h1", "2. Scope, assumptions and limitations"))
    doc.append(("kv", [
        ("Package", sc["package_name"] + ("" if not m else
                                          (" (manifest matches)" if m.get("package_matches_scope") else
                                           " (manifest DOES NOT match)"))),
        ("Authorized by", sc["authorized_by"] + (f": {sc['authorization_note']}" if sc.get("authorization_note")
                                                 else "")),
        ("Scope confirmed", sc["confirmed_at"]),
        ("Network", sc["network"] + (f" ({', '.join(sc['lab_hosts'])})" if sc.get("lab_hosts") else "")),
        ("Devices", ", ".join(sc["permitted_devices"]) or "none"),
        ("Exclusions", ", ".join(sc["exclusions"]) or "none"),
    ]))
    doc.append(("p", "Assumptions: the APK identified by its SHA-256 above is the build in scope, and testing "
                     "stayed within the authorization recorded here. Anything that changes a device or target was "
                     "run only after explicit operator approval."))
    doc.append(("h3", "Limitations"))
    doc.append(("bullets", list(report["limitations"])))

    doc.append(("h1", "3. Methodology"))
    doc.append(("p", f"Depth profile: {s['depth']}. Tool work was carried out by DroidReaver through its policy "
                     "gateway; an assessment agent chose the next steps and drafted findings from the recorded "
                     "evidence, and a human tester reviewed them. Every count in this report comes from the "
                     "assessment records."))
    if report["tools_used"]:
        doc.append(("table", ["Tool", "Version"], [[t, v] for t, v in report["tools_used"].items()]))
    else:
        doc.append(("p", "No tool completed successfully."))
    if report["skills_used"]:
        doc.append(("p", "Methodology guides (skills) used: " + ", ".join(
            f"{k['id']} v{k['version']}" for k in report["skills_used"]) + "."))
    if report["runs"]:
        doc.append(("table", ["Agent run started", "Model", "Steps", "Stopped because"],
                    [[r["started_at"], f"{r['provider']}/{r['model']}",
                      "-" if r["steps"] is None else str(r["steps"]), r["reason"]] for r in report["runs"]]))
    for d in report.get("devices") or []:
        p = d["probe"]
        if p is None:
            doc.append(("p", f"Device {d['serial']}: in scope, never probed successfully."))
            continue
        ident = p["data"].get("identity") or {}
        doc.append(("p", f"Device {d['serial']}: {'emulator' if ident.get('emulator') else 'physical device'}, "
                         f"{ident.get('manufacturer') or ''} {ident.get('model') or ''}, Android "
                         f"{ident.get('android') or '?'} (API {ident.get('sdk') or '?'}); probed {p['finished_at']}."))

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
    if matrix:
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
                    [[f"F{i}", f["title"], _sev(f), SHORT_SECTION[f["section"]], f["component"] or "-"]
                     for i, f in enumerate(shown, 1)]))
    hidden = len(report["findings"]) - len(shown)
    if hidden:
        doc.append(("note", f"{_plural(hidden, 'finding')} closed as rejected, duplicate or disputed by the "
                            "reviewer are counted above but not detailed."))

    doc.append(("h1", "6. Detailed findings"))
    if not shown:
        doc.append(("p", "None."))
    for i, f in enumerate(shown, 1):
        doc += _finding_blocks(report, f, i)

    doc.append(("h1", "7. Proof-of-concept evidence"))
    doc += _poc_blocks(report, shown)

    doc.append(("h1", "8. Coverage and outstanding work"))
    doc.append(("table", ["Area", "Expected", "Status", "Note"],
                [[cv["title"], "yes" if cv["expected"] else "no", cv["status"].replace("_", " "),
                  cv["note"] or "-"] for cv in report["coverage"]]))
    doc.append(("note", "Coverage notes are drafted by the agent. 'Not recorded' means the area was not "
                        "examined; it is not a clean result."))
    outstanding = [f"Open question {q['id']}: {q['text']}" for q in report["questions"] if q["status"] == "open"]
    outstanding += [f"Action {a['id']} ({a['status']}): {a['preview']}" for a in report["approvals"]
                    if a["status"] in ("pending", "approved")]
    outstanding += [f"Worker task {w['id']} did not complete ({w['status']}): {w['objective']}"
                    for w in report["workers"] if w["status"] != "completed"]
    doc.append(("h3", "Outstanding work"))
    doc.append(("bullets", outstanding or ["None recorded."]))

    doc.append(("h1", "Appendix A. Evidence references"))
    refs = _all_refs(report)
    if refs:
        doc.append(("bullets", [_ref_text(e) for e in refs]))
        if client:
            doc.append(("note", "Restricted references are held in the assessment record (identified by ID and "
                                "SHA-256) and are available on request; they are not included in this file."))
    else:
        doc.append(("p", "None."))
    if report["observations_included"] and report["observations"]:
        doc.append(("h2", "Observations (unverified)"))
        for i, o in enumerate(report["observations"], 1):
            doc.append(("h3", f"O{i}. {o['title']}"))
            doc.append(("p", str(o["detail"])))
            doc.append(("note", f"{o['id']}, component {o['component'] or '-'}, recorded by {o['actor']}; "
                                "model-written. Evidence: " + "; ".join(_ref_text(e) for e in o["evidence"])))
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
    return doc


# -- HTML -----------------------------------------------------------------------------------

_CSS = """
:root { --ink:#1b1f24; --muted:#5b636e; --line:#d0d5db; --accent:#7a1f2b; --soft:#f4f5f7; }
* { box-sizing:border-box; }
body { margin:0; color:var(--ink); background:#fff; font:10.5pt/1.5 "Segoe UI", Calibri, Arial, sans-serif; }
main { max-width:52rem; margin:0 auto; padding:2rem 1.5rem 4rem; }
h1 { font-size:16pt; color:var(--accent); border-bottom:2px solid var(--accent); padding-bottom:.2rem;
     margin:2.2rem 0 .8rem; }
h2 { font-size:13pt; margin:1.6rem 0 .5rem; }
h3 { font-size:11pt; margin:1.1rem 0 .3rem; }
p { margin:.35rem 0 .6rem; white-space:pre-wrap; }
.note { color:var(--muted); font-size:9pt; font-style:italic; }
table { border-collapse:collapse; width:100%; margin:.5rem 0 1rem; font-size:9.5pt; }
th, td { border:1px solid var(--line); padding:.3rem .45rem; text-align:left; vertical-align:top;
         overflow-wrap:anywhere; white-space:pre-wrap; }
th { background:var(--soft); }
table.kv th { width:28%; font-weight:600; }
ul { margin:.3rem 0 .8rem 1.2rem; padding:0; }
li { margin:.15rem 0; overflow-wrap:anywhere; white-space:pre-wrap; }
.cover { min-height:80vh; display:flex; flex-direction:column; justify-content:center; }
.cover .title { font-size:24pt; font-weight:700; color:var(--accent); margin:0; }
.cover .subtitle { font-size:15pt; margin:.4rem 0 2rem; }
.classification { display:inline-block; border:1.5px solid var(--accent); color:var(--accent);
                  padding:.1rem .6rem; font-weight:700; letter-spacing:.06em; text-transform:uppercase; }
.banner { background:#fff4e5; border-left:4px solid #b26a00; padding:.5rem .8rem; margin:1rem 0; }
@page { size:A4; margin:18mm 16mm; }
@media print {
  body { font-size:10pt; }
  main { max-width:none; padding:0; }
  .cover { min-height:auto; height:250mm; page-break-after:always; break-after:page; }
  h1 { break-before:page; page-break-before:always; }
  h1, h2, h3 { break-after:avoid; page-break-after:avoid; }
  tr, li, table.kv { break-inside:avoid; page-break-inside:avoid; }
  thead { display:table-header-group; }
}
"""


def _h(text: Any) -> str:
    return html.escape(str(text if text is not None else ""), quote=True)


def render_html(report: dict[str, Any]) -> str:
    """One self-contained HTML file: inline CSS, no scripts, no external resources."""
    blocks = build_document(report)
    cover = blocks[0][1]
    out: list[str] = [
        "<!DOCTYPE html>", '<html lang="en">', "<head>", '<meta charset="utf-8">',
        '<meta name="viewport" content="width=device-width, initial-scale=1">',
        "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'\">",
        f"<title>{_h(cover['title'])}: {_h(cover['subtitle'])}</title>", f"<style>{_CSS}</style>", "</head>",
        "<body><main>",
    ]
    for b in blocks:
        kind = b[0]
        if kind == "cover":
            d = b[1]
            out.append('<section class="cover">')
            out.append(f'<p><span class="classification">{_h(d["classification"])}</span></p>')
            out.append(f'<p class="title">{_h(d["title"])}</p><p class="subtitle">{_h(d["subtitle"])}</p>')
            if d["banner"]:
                out.append(f'<div class="banner">{_h(d["banner"])}</div>')
            out.append('<table class="kv">' + "".join(f"<tr><th>{_h(k)}</th><td>{_h(v)}</td></tr>"
                                                       for k, v in d["rows"]) + "</table>")
            out.append("</section>")
        elif kind in ("h1", "h2", "h3"):
            out.append(f"<{kind}>{_h(b[1])}</{kind}>")
        elif kind == "p":
            out.append(f"<p>{_h(b[1])}</p>")
        elif kind == "note":
            out.append(f'<p class="note">{_h(b[1])}</p>')
        elif kind == "bullets":
            out.append("<ul>" + "".join(f"<li>{_h(x)}</li>" for x in b[1]) + "</ul>")
        elif kind == "kv":
            out.append('<table class="kv">' + "".join(f"<tr><th>{_h(k)}</th><td>{_h(v)}</td></tr>"
                                                       for k, v in b[1]) + "</table>")
        elif kind == "table":
            out.append("<table><thead><tr>" + "".join(f"<th>{_h(x)}</th>" for x in b[1]) + "</tr></thead><tbody>"
                       + "".join("<tr>" + "".join(f"<td>{_h(x)}</td>" for x in row) + "</tr>" for row in b[2])
                       + "</tbody></table>")
    out.append("</main></body></html>")
    return "\n".join(out) + "\n"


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


def _run(text: Any, *, bold: bool = False, italic: bool = False, size: int | None = None,
         color: str | None = None) -> str:
    props = ("<w:b/>" if bold else "") + ("<w:i/>" if italic else "") + (f'<w:color w:val="{color}"/>' if color
                                                                         else "")
    props += f'<w:sz w:val="{size}"/>' if size else ""
    parts = str(text if text is not None else "").split("\n")
    body = '<w:br/>'.join(f'<w:t xml:space="preserve">{_x(p)}</w:t>' for p in parts)
    return f"<w:r>{f'<w:rPr>{props}</w:rPr>' if props else ''}{body}</w:r>"


def _para(content: str, style: str | None = None, *, page_break: bool = False, keep_next: bool = False) -> str:
    ppr = (f'<w:pStyle w:val="{style}"/>' if style else "") + ("<w:keepNext/>" if keep_next else "")
    ppr += "<w:pageBreakBefore/>" if page_break else ""
    return f"<w:p>{f'<w:pPr>{ppr}</w:pPr>' if ppr else ''}{content}</w:p>"


def _table(headers: list[str] | None, rows: list[list[Any]], *, kv: bool = False) -> str:
    ncols = len(headers) if headers else 2
    width = 9000
    widths = [2600, width - 2600] if kv else [width // ncols] * ncols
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


def _docx_body(blocks: list[tuple]) -> str:
    out: list[str] = []
    for b in blocks:
        kind = b[0]
        if kind == "cover":
            d = b[1]
            out.append(_para(_run(d["classification"].upper(), bold=True, color="7A1F2B"), "Classification"))
            out.append(_para(_run(d["title"]), "Title"))
            out.append(_para(_run(d["subtitle"]), "Subtitle"))
            if d["banner"]:
                out.append(_para(_run(d["banner"], bold=True, color="8A5300"), "Banner"))
            out.append(_table(None, [list(r) for r in d["rows"]], kv=True))
        elif kind == "h1":
            out.append(_para(_run(b[1]), "Heading1", page_break=True))
        elif kind == "h2":
            out.append(_para(_run(b[1]), "Heading2", keep_next=True))
        elif kind == "h3":
            out.append(_para(_run(b[1]), "Heading3", keep_next=True))
        elif kind == "p":
            out.append(_para(_run(b[1])))
        elif kind == "note":
            out.append(_para(_run(b[1], italic=True, color="5B636E", size=18), "Note"))
        elif kind == "bullets":
            out += [_para(_run(x), "ListBullet") for x in b[1]]
        elif kind == "kv":
            out.append(_table(None, [list(r) for r in b[1]], kv=True))
        elif kind == "table":
            out.append(_table(list(b[1]), b[2]))
    return "".join(out)


_STYLES = f"""<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:styles {_W}>
<w:docDefaults><w:rPrDefault><w:rPr><w:rFonts w:ascii="Calibri" w:hAnsi="Calibri" w:cs="Calibri"/>
<w:sz w:val="21"/><w:lang w:val="en-GB"/></w:rPr></w:rPrDefault>
<w:pPrDefault><w:pPr><w:spacing w:after="120" w:line="264" w:lineRule="auto"/></w:pPr></w:pPrDefault></w:docDefaults>
<w:style w:type="paragraph" w:default="1" w:styleId="Normal"><w:name w:val="Normal"/></w:style>
<w:style w:type="paragraph" w:styleId="Title"><w:name w:val="Title"/><w:basedOn w:val="Normal"/>
<w:pPr><w:spacing w:before="2400" w:after="120"/></w:pPr><w:rPr><w:b/><w:color w:val="7A1F2B"/><w:sz w:val="48"/></w:rPr></w:style>
<w:style w:type="paragraph" w:styleId="Subtitle"><w:name w:val="Subtitle"/><w:basedOn w:val="Normal"/>
<w:pPr><w:spacing w:after="600"/></w:pPr><w:rPr><w:sz w:val="32"/></w:rPr></w:style>
<w:style w:type="paragraph" w:styleId="Classification"><w:name w:val="Classification"/><w:basedOn w:val="Normal"/></w:style>
<w:style w:type="paragraph" w:styleId="Banner"><w:name w:val="Banner"/><w:basedOn w:val="Normal"/>
<w:pPr><w:shd w:val="clear" w:color="auto" w:fill="FFF4E5"/><w:spacing w:before="240" w:after="240"/></w:pPr></w:style>
<w:style w:type="paragraph" w:styleId="Heading1"><w:name w:val="heading 1"/><w:basedOn w:val="Normal"/><w:next w:val="Normal"/>
<w:pPr><w:keepNext/><w:spacing w:before="240" w:after="160"/><w:outlineLvl w:val="0"/>
<w:pBdr><w:bottom w:val="single" w:sz="12" w:space="2" w:color="7A1F2B"/></w:pBdr></w:pPr>
<w:rPr><w:b/><w:color w:val="7A1F2B"/><w:sz w:val="32"/></w:rPr></w:style>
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


def render_docx(report: dict[str, Any]) -> bytes:
    """A Word document (.docx) with the same content as :func:`render_html`."""
    blocks = build_document(report)
    cover = blocks[0][1]
    body = _docx_body(blocks)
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
                           ("word/_rels/document.xml.rels", _DOC_RELS), ("word/document.xml", document),
                           ("word/styles.xml", _STYLES), ("word/numbering.xml", _NUMBERING),
                           ("word/footer1.xml", footer), ("docProps/core.xml", core)):
            info = zipfile.ZipInfo(name, date_time=_ZIP_TIME)
            info.compress_type = zipfile.ZIP_DEFLATED
            z.writestr(info, data.encode("utf-8"))
    return buf.getvalue()
