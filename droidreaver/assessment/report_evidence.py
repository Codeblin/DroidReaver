"""What a report can show for a finding, taken from the recorded tool runs.

* **Code excerpts**: numbered lines copied from the ``code.read`` results a finding cites. The agent
  can point at lines (``code_refs``); for findings without them (older sessions) the lines are chosen
  from the line numbers and identifiers in the finding's own text, and marked as chosen automatically.
* **Live runs**: the exact command behind each live tool run a finding cites, with the start of its
  recorded output, so a reader can repeat it.

Nothing here comes from a model at render time and nothing is run.
"""

from __future__ import annotations

import re
from pathlib import PurePosixPath
from typing import Any

from droidreaver.assessment.models import LIVE_EVIDENCE_TOOLS, ToolStatus

MAX_EXCERPTS = 3
MAX_RUNS = 6
EXCERPT_LINES = 24
OUTPUT_CHARS = 1500
SCRIPT_CHARS = 4000
_ROW_RE = re.compile(r"^\s*(\d+)  (.*)$")
_LINES_RE = re.compile(r"\blines?\s+(\d{1,6})(?:\s*(?:-|–|to)\s*(\d{1,6}))?", re.I)
_CODE_WORD_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]{3,}")


def _rows(inv: dict[str, Any]) -> dict[int, str]:
    out: dict[int, str] = {}
    for line in str((inv.get("data") or {}).get("text") or "").splitlines():
        m = _ROW_RE.match(line)
        if m:
            out[int(m.group(1))] = m.group(2)
        elif re.fullmatch(r"\s*\d+\s*", line):
            out[int(line)] = ""
    return out


def _dedent(lines: list[str]) -> list[str]:
    pad = min((len(x) - len(x.lstrip(" ")) for x in lines if x.strip()), default=0)
    return [x[pad:].rstrip() for x in lines]


def _excerpt(inv: dict[str, Any], start: int, end: int, *, first: int, last: int, note: str,
             auto: bool) -> dict[str, Any] | None:
    """Lines ``first..last`` of a read, with ``start..end`` marked."""
    rows = _rows(inv)
    numbers = [n for n in range(first, last + 1) if n in rows]
    if not numbers:
        return None
    return {"evidence_id": inv["invocation_id"], "file": (inv.get("data") or {}).get("path") or "", "start": numbers[0],
            "end": numbers[-1], "marked": [max(start, numbers[0]), min(end, numbers[-1])],
            "code": "\n".join(_dedent([rows[n] for n in numbers])), "note": note, "auto": auto}


def _around(inv: dict[str, Any], start: int, end: int) -> dict[str, Any] | None:
    end = min(end, start + EXCERPT_LINES - 1)
    pad = min(3, max(0, (EXCERPT_LINES - (end - start + 1)) // 2))
    return _excerpt(inv, start, end, first=start - pad, last=end + pad, note="", auto=True)


def _by_line_numbers(text: str, reads: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Excerpts for "line 169" / "lines 208-210" in ``text``, when it is clear which file is meant."""
    named = [r for r in reads if PurePosixPath((r.get("data") or {}).get("path") or "").stem in text]
    out = []
    for m in _LINES_RE.finditer(text):
        start = int(m.group(1))
        end = max(start, int(m.group(2) or start))
        covering = [r for r in named if start in (rows := _rows(r)) and min(end, start + EXCERPT_LINES - 1) in rows]
        if len({(r["data"] or {}).get("path") for r in covering}) != 1:
            continue  # no file, or more than one, fits: do not guess
        x = _around(covering[0], start, end)
        if x:
            out.append(x)
    return out


def _by_identifiers(text: str, reads: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The densest short window that uses the identifiers named in ``text``."""
    words = {w for w in _CODE_WORD_RE.findall(text) if re.search(r"[a-z][A-Z]|_", w)}
    best: tuple[int, dict[str, Any], int, int] | None = None
    for r in reads:
        rows = _rows(r)
        stem = PurePosixPath((r.get("data") or {}).get("path") or "").stem
        hits = {n: found for n, line in rows.items()
                if not line.lstrip().startswith(("import ", "package "))
                and (found := {w for w in words - {stem} if re.search(rf"\b{re.escape(w)}\b", line)})}
        for n in sorted(hits):
            window = [k for k in hits if n <= k < n + 12]
            score = len(set().union(*(hits[k] for k in window)))
            if best is None or score > best[0]:
                best = (score, r, n, max(window))
    if best is None or best[0] < 2:  # one shared word is not enough to call it the relevant code
        return []
    x = _around(best[1], best[2], best[3])
    return [x] if x else []


def _overlaps(a: dict[str, Any], b: dict[str, Any]) -> bool:
    return a["file"] == b["file"] and a["start"] <= b["end"] and b["start"] <= a["end"]


def excerpts(finding: dict[str, Any], invocations: dict[str, dict[str, Any]],
             observations: dict[str, dict[str, Any]]) -> list[dict[str, Any]]:
    """Code excerpts for one finding: the agent's references first, else chosen from its text."""
    out: list[dict[str, Any]] = []
    for ref in finding.get("code_refs") or []:
        inv = invocations.get(ref["evidence"])
        x = _excerpt(inv, ref["start"], ref["end"], first=ref["start"], last=ref["end"], note=ref.get("note") or "",
                     auto=False) if inv else None
        if x:
            x["marked"] = None  # the agent chose exactly these lines: nothing to single out
            out.append(x)
    if out:
        return out

    def reads(refs: list[str]) -> list[dict[str, Any]]:
        got = [invocations[r] for r in refs if r in invocations]
        return [r for r in got if r["tool"] == "code.read" and r["status"] == ToolStatus.OK.value]

    linked = [observations[o] for o in finding["observations"] if o in observations]
    sources = [(finding["claim"], finding["supporting"] + [e for o in linked for e in o["evidence"]])]
    sources += [(f"{o['component']} {o['detail']}", o["evidence"]) for o in linked]
    found: list[dict[str, Any]] = []
    for text, refs in sources:
        found += _by_line_numbers(text, reads(refs))
    if not found:
        found = _by_identifiers(finding["claim"], reads(sources[0][1]))
    for x in found:
        if len(out) < MAX_EXCERPTS and not any(_overlaps(x, y) for y in out):
            out.append(x)
    return out


# -- live runs ------------------------------------------------------------------------------


def _fill(text: str, values: dict[str, str]) -> str:
    for key, value in values.items():
        text = text.replace("{" + key + "}", value)
    return text


def command_line(tool: str, params: dict[str, Any], package: str) -> str | None:
    """The command a tester would type to repeat this tool run, or None when there is none."""
    from droidreaver.assessment.adapters import device_actions as da
    from droidreaver.assessment.gateway import ToolFailure

    device = str(params.get("device") or "")
    adb = f"adb -s {device} "
    try:
        if tool == "device.start_activity":
            return f'{adb}shell "{da._start_argline(package, params)}"'
        if tool == "device.send_broadcast":
            return f'{adb}shell "{da._broadcast_argline(package, params)}"'
        if tool == "device.query_provider":
            return f'{adb}shell "content query --uri {da._sq(str(params["uri"]))}"'
        if tool == "device.run_as":
            path = f"/data/data/{package}" + (f"/{params['path'].strip('/')}" if params.get("path") else "")
            verb = "cat" if params.get("op") == "read" else "ls -la -R"
            return f'{adb}shell "run-as {package} {verb} {da._sq(path)}"'
        if tool == "device.backup":
            return f"{adb}backup -f backup.ab -apk {package}"
        if tool == "net.http":
            method = str(params.get("method") or "GET").upper()
            url = f"{str(params.get('scheme') or 'https').lower()}://{params['host']}{params.get('path') or '/'}"
            how = "-I" if method == "HEAD" else f"-i -X {method}"
            command, files = f'curl {how} "{url}"', ""
            # Kept in files, so no value has to be quoted for the reader's shell.
            for name, flag in (("headers", "-H"), ("body", "--data")):
                if text := str(params.get(name) or "").strip():
                    command += f" {flag} @{name}.txt"
                    files += f"\n\n# {name}.txt\n{text[:SCRIPT_CHARS]}"
            return command + files
        if tool == "arsenal.run_dynamic":
            args = _fill(str(params.get("args") or ""),
                         {"package": package, "device": device, "script": "script.js", "out": "out"})
            return f"{params['tool']} {args}".strip()
        if tool == "arsenal.console":
            return f"# {params['tool']} console, attached to {package}\n{str(params.get('commands') or '').strip()}"
    except (KeyError, AttributeError, ToolFailure):
        return None
    return None


def _output(state: Any, inv: dict[str, Any]) -> str:
    """The start of what the run returned, from its record or its (intact) log artifact."""
    data = inv.get("data") or {}
    text = data.get("excerpt")
    if text is None:
        for ref in inv.get("artifacts") or []:
            art = state.artifact(ref)
            if art is None or art.kind not in ("arsenal-log", "http-response") \
                    or not state.verify_artifact(art):
                continue
            raw = state.artifact_path(art).read_bytes()[:200_000]
            if b"\x00" in raw[:1000]:
                continue
            body = raw.decode("utf-8", errors="replace")
            if art.kind == "arsenal-log":
                body = body.partition("[stdout]\n")[2] or body
                out, _, err = body.partition("\n\n[stderr]\n")
                text = out.strip() or err.strip()
                break
            if art.kind == "http-response":
                head = f"HTTP {data.get('status')} {data.get('reason') or ''}".strip()
                text = f"{head}\nContent-Type: {data.get('content_type') or '-'}\n\n{body.strip()}"
                break
    text = (text if text is not None else inv.get("summary") or "").strip()
    return text if len(text) <= OUTPUT_CHARS else text[:OUTPUT_CHARS].rstrip() + "\n[… cut here; the rest is in the record]"


def _script(state: Any, params: dict[str, Any]) -> str:
    art = state.artifact(str(params.get("script") or ""))
    if art is None or not state.verify_artifact(art):
        return ""
    text = state.artifact_path(art).read_bytes()[: SCRIPT_CHARS + 1].decode("utf-8", errors="replace")
    return text if len(text) <= SCRIPT_CHARS else text[:SCRIPT_CHARS].rstrip() + "\n// [… cut here]"


def live_runs(state: Any, refs: list[str], invocations: dict[str, dict[str, Any]],
              params: dict[str, dict[str, Any]], package: str) -> list[dict[str, Any]]:
    """The successful live tool runs among ``refs``, as repeatable commands with their output."""
    out = []
    for ref in dict.fromkeys(refs):
        inv = invocations.get(ref)
        if inv is None or inv["tool"] not in LIVE_EVIDENCE_TOOLS or inv["status"] != ToolStatus.OK.value:
            continue
        given = params.get(ref) or {}
        command = command_line(inv["tool"], given, package)
        if command is None:
            continue
        out.append({"evidence_id": ref, "tool": inv["tool"], "ran_at": inv["started_at"], "command": command,
                    "script": _script(state, given) if inv["tool"] == "arsenal.run_dynamic" else "",
                    "output": _output(state, inv)})
        if len(out) == MAX_RUNS:
            break
    return out
