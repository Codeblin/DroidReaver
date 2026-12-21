"""Code navigation through JADX: ``code.decompile``, ``code.list``, ``code.search``, ``code.read``.

``code.decompile`` runs the operator's installed JADX (decision D3: never
installed by the agent) on the session's copy of the APK and stores the Java
sources as one ZIP artifact. The other three tools read that artifact only:
list files, search them, and read a bounded range of lines. Nothing executes
the decompiled code, and every result is capped so it fits the model context.

Decompiled code is untrusted target content. It can contain text written to
look like instructions; the agent's rules treat it as data.
"""

from __future__ import annotations

import json
import re
import shutil
import sys
import time
import zipfile
from collections.abc import Callable, Iterable
from pathlib import Path
from typing import Any

from droidreaver.assessment.adapters import _codescan
from droidreaver.assessment.adapters._apkzip import require_apk
from droidreaver.assessment.gateway import (
    OutputFile,
    ParamSpec,
    ToolContext,
    ToolFailure,
    ToolOutcome,
    ToolSpec,
    register,
)
from droidreaver.assessment.models import ArtifactRef, ErrorCategory, Risk
from droidreaver.assessment.proc import run_argv

VERSION = "1"
KIND = "decompiled-sources"
DECOMPILE_TIMEOUT_S = 900.0
MAX_SOURCE_FILES = 200_000
MAX_SOURCES_BYTES = 768 * 1024 * 1024
RESULT_CHARS = 7000
MAX_LINE_SCAN = 2000  # characters of a line considered by search
SEARCH_TIME_S = 30.0  # soft limit, checked between lines
SEARCH_KILL_GRACE_S = 5.0  # a regex search still running this long after the soft limit is killed
PATTERN_MAX = 200
REPEAT_SMALL = 16  # quantifier bound up to which nesting is allowed, e.g. (\d{1,3}\.){3}

_ERRORS_RE = re.compile(r"finished with errors,? count:? *(\d+)", re.IGNORECASE)


def _jadx_argv() -> tuple[list[str], dict[str, str]]:
    from droidreaver.config import default_config_path, load_config
    from droidreaver.registry import get_tool
    from droidreaver.runtime import RunError, build_run_env, resolve_executable

    cfg = load_config(default_config_path())
    try:
        argv = resolve_executable(cfg, get_tool("jadx"), "jadx")
    except RunError as e:
        raise ToolFailure(str(e).splitlines()[0], ErrorCategory.UNAVAILABLE) from None
    return argv, build_run_env(cfg)


def _package_path(package: str) -> str:
    return package.replace(".", "/") + "/"


def _decompile(ctx: ToolContext, params: dict) -> ToolOutcome:
    ref = ctx.artifacts["apk"]
    require_apk(ref)
    apk_path = ctx.state.artifact_path(ref)
    work = ctx.state.dir / "work" / ctx.invocation_id
    out = work / "out"
    work.mkdir(parents=True, exist_ok=True)
    try:
        jadx, env = _jadx_argv()
        argv = [*jadx, "--no-res", "--log-level", "error", "-d", str(out), str(apk_path)]
        proc = run_argv(argv, timeout_s=ctx.timeout_s, cwd=work, env=env)
        if proc.timed_out:
            raise ToolFailure(f"jadx did not finish within {ctx.timeout_s:.0f}s", ErrorCategory.TIMEOUT)

        files = sorted(p for p in out.rglob("*.java") if p.is_file()) if out.is_dir() else []
        if not files:
            tail = (proc.stderr or proc.stdout).strip().splitlines()[-3:]
            raise ToolFailure(f"jadx produced no Java sources (exit {proc.returncode}): {' | '.join(tail)[:500]}")
        if len(files) > MAX_SOURCE_FILES:
            raise ToolFailure(f"jadx produced {len(files)} files (limit {MAX_SOURCE_FILES})")

        zip_path = work / "decompiled-sources.zip"
        total = 0
        packages: dict[str, int] = {}
        app_prefix = _package_path(ctx.session.scope.package_name)
        app_classes: list[str] = []
        with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            for p in files:
                rel = p.relative_to(out).as_posix()
                if rel.startswith("sources/"):
                    rel = rel[len("sources/"):]
                size = p.stat().st_size
                total += size
                if total > MAX_SOURCES_BYTES:
                    raise ToolFailure(f"decompiled sources exceed {MAX_SOURCES_BYTES // (1024 * 1024)} MiB")
                zf.write(p, rel)
                top = "/".join(rel.split("/")[:3]) if rel.count("/") >= 3 else rel.rsplit("/", 1)[0]
                packages[top] = packages.get(top, 0) + 1
                if rel.startswith(app_prefix):
                    app_classes.append(rel)

        output = proc.stdout + "\n" + proc.stderr
        m = _ERRORS_RE.search(output)
        errors = int(m.group(1)) if m else None
        top_packages = sorted(packages.items(), key=lambda kv: (-kv[1], kv[0]))[:25]
        warnings = []
        if errors:
            warnings.append(f"jadx reported {errors} decompilation error(s); some methods may be incomplete")
        if proc.returncode not in (0, None):
            warnings.append(f"jadx exited with status {proc.returncode}")
        if not app_classes:
            warnings.append(f"no sources under {app_prefix}; the app code may be obfuscated or in another package")
        data: dict[str, Any] = {
            "files": len(files),
            "app_package_files": len(app_classes),
            "app_classes": app_classes[:120],
            "top_packages": [f"{k} ({v})" for k, v in top_packages],
            "jadx_errors": errors,
            "duration_s": proc.duration_s,
        }
        if len(app_classes) > 120:
            data["app_classes_truncated"] = f"{len(app_classes) - 120} more; use code_list"
        summary = (
            f"Decompiled {len(files)} Java files ({len(app_classes)} under {app_prefix}) in {proc.duration_s:.0f}s"
            + (f", {errors} jadx error(s)" if errors else "")
            + ". Use code_list, code_search and code_read on the decompiled-sources artifact."
        )
        return ToolOutcome(
            summary=summary,
            data=data,
            files=[OutputFile("decompiled-sources.zip", kind=KIND, path=zip_path)],
            warnings=warnings,
            exit_status=proc.returncode,
            cleanup=[work],
        )
    except BaseException:
        shutil.rmtree(work, ignore_errors=True)
        raise


# -- readers of the decompiled-sources artifact ---------------------------------


def _open_sources(ctx: ToolContext) -> tuple[ArtifactRef, zipfile.ZipFile]:
    ref = ctx.artifacts["artifact"]
    if ref.kind != KIND:
        raise ToolFailure(f"artifact {ref.id} is a {ref.kind}, not {KIND}; run code_decompile first",
                          ErrorCategory.INVALID_PARAMS)
    try:
        return ref, zipfile.ZipFile(ctx.state.artifact_path(ref))
    except zipfile.BadZipFile as e:
        raise ToolFailure(f"decompiled sources are unreadable: {e}") from e


def _norm_prefix(prefix: str) -> str:
    prefix = prefix.strip().lstrip("/")
    if prefix and "/" not in prefix and not prefix.endswith(".java"):
        prefix = prefix.replace(".", "/")
    return prefix


def _list(ctx: ToolContext, params: dict) -> ToolOutcome:
    limit = params.get("limit", 200)
    if not 1 <= limit <= 500:
        raise ToolFailure("limit must be 1..500", ErrorCategory.INVALID_PARAMS)
    prefix = _norm_prefix(params.get("prefix", ""))
    ref, zf = _open_sources(ctx)
    with zf:
        names = [n for n in zf.namelist() if n.startswith(prefix) and n.endswith(".java")]
    shown, used = [], 0
    for n in names[:limit]:
        if used + len(n) > RESULT_CHARS:
            break
        shown.append(n)
        used += len(n) + 4
    return ToolOutcome(
        summary=f"{len(names)} file(s) under '{prefix or '/'}' in {ref.id}; showing {len(shown)}.",
        data={"prefix": prefix, "total": len(names), "files": shown},
    )


# -- regex guard ------------------------------------------------------------------------
#
# Python's ``re`` backtracks and has no per-match timeout, and code.search
# patterns come from the model (and so, indirectly, from target content). Two
# layers keep a bad pattern from hanging a run:
#
# 1. ``check_regex`` rejects, before compiling, the shapes that backtrack
#    exponentially or heavily, with a message the model can act on:
#    backreferences and conditionals, nested quantifiers such as (a+)+,
#    repeated alternations whose branches can start with the same character
#    such as (a|ab)*, and adjacent open-ended (or long, over REPEAT_SMALL)
#    quantifiers over overlapping characters such as \w+\w*.
# 2. Regex searches run in a child process with a hard deadline, because no
#    static check catches every slow pattern (.*foo.*bar is legal and can still
#    take seconds on one adversarial line). Literal searches stay in process.

try:  # Python 3.11+
    from re import _constants as _sre_c  # type: ignore[attr-defined]
    from re import _parser as _sre_p  # type: ignore[attr-defined]
except ImportError:  # Python 3.10
    import sre_constants as _sre_c  # type: ignore[no-redef]
    import sre_parse as _sre_p  # type: ignore[no-redef]

_UNBOUNDED = _sre_c.MAXREPEAT
_REPEATS = {"MAX_REPEAT", "MIN_REPEAT", "POSSESSIVE_REPEAT"}
_ZERO_WIDTH = {"AT", "ASSERT", "ASSERT_NOT"}
# Characters used to decide whether two single-character matchers overlap.
_PROBES = [chr(c) for c in range(128)] + list(" éßЖ٣ 　１")
_CATEGORIES: dict[str, Callable[[str], bool]] = {
    "CATEGORY_DIGIT": str.isdecimal,
    "CATEGORY_NOT_DIGIT": lambda c: not c.isdecimal(),
    "CATEGORY_SPACE": str.isspace,
    "CATEGORY_NOT_SPACE": lambda c: not c.isspace(),
    "CATEGORY_WORD": lambda c: c.isalnum() or c == "_",
    "CATEGORY_NOT_WORD": lambda c: not (c.isalnum() or c == "_"),
}

_Pred = Callable[[str], bool]


class UnsafeRegex(ValueError):
    """The pattern has a shape that can backtrack for a very long time."""


def _name(x: Any) -> str:
    return getattr(x, "name", None) or str(x)


def _any_char(_c: str) -> bool:
    return True


def _set_pred(items: Iterable[tuple[Any, Any]]) -> _Pred:
    tests: list[_Pred] = []
    negate = False
    for op, av in items:
        name = _name(op)
        if name == "NEGATE":
            negate = True
        elif name == "LITERAL":
            tests.append(lambda c, ch=chr(av): c == ch)
        elif name == "RANGE":
            tests.append(lambda c, lo=av[0], hi=av[1]: lo <= ord(c) <= hi)
        elif name == "CATEGORY":
            tests.append(_CATEGORIES.get(_name(av), _any_char))
        else:
            return _any_char  # unknown member: assume it can match anything
    if negate:
        return lambda c: not any(t(c) for t in tests)
    return lambda c: any(t(c) for t in tests)


def _char_pred(seq: Any) -> _Pred | None:
    """Predicate for a sub-pattern that matches exactly one character, else None."""
    items = list(seq)
    if len(items) != 1:
        return None
    op, av = items[0]
    name = _name(op)
    if name == "LITERAL":
        return lambda c, ch=chr(av): c == ch
    if name == "NOT_LITERAL":
        return lambda c, ch=chr(av): c != ch
    if name == "ANY":
        return _any_char
    if name == "IN":
        return _set_pred(av)
    if name == "SUBPATTERN":
        return _char_pred(av[3])
    return None


def _overlap(a: _Pred, b: _Pred, ignore_case: bool) -> bool:
    for c in _PROBES:
        variants = {c, c.lower(), c.upper()} if ignore_case else {c}
        if any(a(v) for v in variants) and any(b(v) for v in variants):
            return True
    return False


def _first_char(seq: Any) -> _Pred | None:
    """Predicate for the first character a branch must consume, if it surely consumes one."""
    for op, av in seq:
        name = _name(op)
        if name in _ZERO_WIDTH:
            continue
        if name in ("LITERAL", "NOT_LITERAL", "ANY", "IN"):
            return _char_pred([(op, av)])
        if name == "SUBPATTERN":
            return _first_char(av[3])
        if name in _REPEATS and av[0] >= 1:
            return _first_char(av[2])
        return None
    return None


def _big(n: int) -> bool:
    return n == _UNBOUNDED or n > REPEAT_SMALL


def _walk(seq: Any, ignore_case: bool, outer_max: int | None) -> None:
    open_runs: list[_Pred] = []  # long single-character runs not yet closed by a mandatory item
    for op, av in seq:
        name = _name(op)
        if name in ("GROUPREF", "GROUPREF_EXISTS"):
            raise UnsafeRegex("backreferences and conditional groups are not supported")
        if name in _REPEATS:
            lo, hi, body = av
            if outer_max is not None and hi > 1 and (_big(hi) or _big(outer_max)):
                raise UnsafeRegex("nested quantifiers such as (a+)+ or (\\w+\\s?)* are not supported; "
                                  "use one character class instead, e.g. [\\w\\s]+")
            if _big(hi):
                pred = _char_pred(body) or _any_char
                if any(_overlap(pred, prev, ignore_case) for prev in open_runs):
                    raise UnsafeRegex("adjacent open-ended or long quantifiers over overlapping characters, such "
                                      "as \\w+\\w* or .*.*, are not supported; merge them into one")
                open_runs.append(pred)
            elif lo > 0:
                open_runs.clear()
            _walk(body, ignore_case, hi if hi > 1 else outer_max)
            continue
        if name == "BRANCH":
            branches = av[1]
            if outer_max is not None:
                firsts = [_first_char(b) for b in branches]
                if any(f is None for f in firsts) or any(
                    _overlap(a, b, ignore_case) for i, a in enumerate(firsts) for b in firsts[i + 1:]  # type: ignore[arg-type]
                ):
                    raise UnsafeRegex("repeated alternatives that can start with the same character, such as "
                                      "(a|ab)*, are not supported; make each alternative start differently")
            for b in branches:
                _walk(b, ignore_case, outer_max)
            open_runs.clear()
        elif name == "SUBPATTERN":
            _walk(av[3], ignore_case, outer_max)
            open_runs.clear()
        elif name in ("ASSERT", "ASSERT_NOT"):
            _walk(av[1], ignore_case, outer_max)
        elif name == "ATOMIC_GROUP":
            _walk(av, ignore_case, outer_max)
            open_runs.clear()
        elif name != "AT":
            open_runs.clear()  # a mandatory character ends the run of adjacent quantifiers


def check_regex(pattern: str, flags: int = 0) -> None:
    """Raise ``UnsafeRegex``, ``re.error`` or ``OverflowError`` for a pattern code.search will not run."""
    if len(pattern) > PATTERN_MAX:
        raise UnsafeRegex(f"pattern longer than {PATTERN_MAX} characters")
    parsed = _sre_p.parse(pattern, flags)
    _walk(parsed, bool(parsed.state.flags & re.IGNORECASE), None)  # includes inline (?i)


# -- code.search -------------------------------------------------------------------------


# Single-text artifacts that code.search can scan as one file (not a zip of .java). The Il2CppDumper
# dump.cs holds all recovered IL2CPP logic; the radare2 native analysis is a text report. Both are
# where an obfuscated Unity/native app's real logic lives, so the agent must be able to grep them.
TEXT_SEARCHABLE = frozenset({"il2cpp-dump", "native-analysis"})


def _run_scan_child(job: dict[str, Any], max_results: int) -> dict[str, Any]:
    proc = run_argv([sys.executable, "-I", _codescan.__file__, json.dumps(job)],
                    timeout_s=SEARCH_TIME_S + SEARCH_KILL_GRACE_S, max_output_chars=8 * RESULT_CHARS + 8000)
    hits: list[str] = []
    done: dict[str, Any] | None = None
    for line in proc.stdout.splitlines():
        try:
            msg = json.loads(line)
        except ValueError:
            continue
        if "hit" in msg:
            hits.append(str(msg["hit"]))
        elif "done" in msg:
            done = msg["done"]
    if done is not None:
        return {**done, "results": hits}
    if proc.timed_out:
        return {"results": hits, "matches": len(hits), "files": len({h.split(":", 1)[0] for h in hits}),
                "stopped": True, "killed": True}
    tail = " | ".join(proc.stderr.strip().splitlines()[-2:])[:300]
    raise ToolFailure(f"regex search failed (exit {proc.returncode}): {tail}")


def _scan_text_in_child(file_path: Path, pattern: str, flags: int, name: str, max_results: int) -> dict[str, Any]:
    job = {
        "file": str(file_path), "name": name, "pattern": pattern, "flags": flags, "max_results": max_results,
        "result_chars": RESULT_CHARS, "max_line_scan": MAX_LINE_SCAN, "soft_s": SEARCH_TIME_S,
    }
    return _run_scan_child(job, max_results)


def _scan_in_child(zip_path: Path, pattern: str, flags: int, prefix: str, max_results: int) -> dict[str, Any]:
    job = {
        "zip": str(zip_path), "pattern": pattern, "flags": flags, "prefix": prefix, "max_results": max_results,
        "result_chars": RESULT_CHARS, "max_line_scan": MAX_LINE_SCAN, "soft_s": SEARCH_TIME_S,
    }
    proc = run_argv([sys.executable, "-I", _codescan.__file__, json.dumps(job)],
                    timeout_s=SEARCH_TIME_S + SEARCH_KILL_GRACE_S, max_output_chars=8 * RESULT_CHARS + 8000)
    hits: list[str] = []
    done: dict[str, Any] | None = None
    for line in proc.stdout.splitlines():
        try:
            msg = json.loads(line)
        except ValueError:
            continue
        if "hit" in msg:
            hits.append(str(msg["hit"]))
        elif "done" in msg:
            done = msg["done"]
    if done is not None:
        return {**done, "results": hits}
    if proc.timed_out:
        return {"results": hits, "matches": len(hits), "files": len({h.split(":", 1)[0] for h in hits}),
                "stopped": True, "killed": True}
    tail = " | ".join(proc.stderr.strip().splitlines()[-2:])[:300]
    raise ToolFailure(f"regex search failed (exit {proc.returncode}): {tail}")


def _search(ctx: ToolContext, params: dict) -> ToolOutcome:
    pattern = params["pattern"]
    if len(pattern) > PATTERN_MAX:
        raise ToolFailure(f"pattern longer than {PATTERN_MAX} characters", ErrorCategory.INVALID_PARAMS)
    max_results = params.get("max_results", 40)
    if not 1 <= max_results <= 200:
        raise ToolFailure("max_results must be 1..200", ErrorCategory.INVALID_PARAMS)
    flags = re.IGNORECASE if params.get("ignore_case", True) else 0
    use_regex = bool(params.get("regex", False))
    try:
        if use_regex:
            check_regex(pattern, flags)
        rx = re.compile(pattern if use_regex else re.escape(pattern), flags)
    except UnsafeRegex as e:
        raise ToolFailure(f"regular expression rejected: {e}", ErrorCategory.INVALID_PARAMS) from None
    except (re.error, OverflowError) as e:  # OverflowError: a{99999999999}
        raise ToolFailure(f"invalid regular expression: {e}", ErrorCategory.INVALID_PARAMS) from None
    prefix = _norm_prefix(params.get("prefix", ""))
    text_ref = ctx.artifacts["artifact"]
    if text_ref.kind in TEXT_SEARCHABLE:
        # A single text artifact (e.g. an IL2CPP dump.cs): scan it as one file; prefix does not apply.
        ref = text_ref
        path = ctx.state.artifact_path(ref)
        name = Path(ref.path).name or ref.kind
        if use_regex:
            res = _scan_text_in_child(path, pattern, flags, name, max_results)
        else:
            res = _codescan.scan_file(str(path), rx, name=name, max_results=max_results, result_chars=RESULT_CHARS,
                                      max_line_scan=MAX_LINE_SCAN, deadline=time.monotonic() + SEARCH_TIME_S)
    else:
        ref, zf = _open_sources(ctx)
        zf.close()  # opened to validate the artifact; the scanner reopens it
        zip_path = ctx.state.artifact_path(ref)
        if use_regex:
            res = _scan_in_child(zip_path, pattern, flags, prefix, max_results)
        else:
            res = _codescan.scan(str(zip_path), rx, prefix=prefix, max_results=max_results, result_chars=RESULT_CHARS,
                                 max_line_scan=MAX_LINE_SCAN, deadline=time.monotonic() + SEARCH_TIME_S)
    hits, total, files_with_hits = res["results"], res["matches"], res["files"]
    warnings = []
    if res.get("killed"):
        warnings.append(f"regex search killed after {SEARCH_TIME_S + SEARCH_KILL_GRACE_S:.0f}s (the pattern "
                        "backtracks heavily); match counts are incomplete. Simplify the pattern or use a literal "
                        "search")
    elif res["stopped"]:
        warnings.append(f"search stopped after {SEARCH_TIME_S:.0f}s; narrow it with prefix")
    data: dict[str, Any] = {"pattern": pattern, "prefix": prefix, "matches": total, "files": files_with_hits,
                            "results": hits}
    if total > len(hits):
        data["more"] = f"{total - len(hits)} more match(es) not shown; narrow the pattern or prefix"
    if res["stopped"]:
        data["incomplete"] = True
    return ToolOutcome(
        summary=f"{total} match(es) in {files_with_hits} file(s) for {pattern!r}"
        + (f" under {prefix}" if prefix else "") + f" in {ref.id}"
        + (" (incomplete, search stopped early)." if res["stopped"] else "."),
        data=data,
        warnings=warnings,
    )


def _read(ctx: ToolContext, params: dict) -> ToolOutcome:
    start = params.get("start", 1)
    count = params.get("lines", 150)
    if start < 1 or not 1 <= count <= 400:
        raise ToolFailure("start must be >= 1 and lines 1..400", ErrorCategory.INVALID_PARAMS)
    path = params["path"].strip().lstrip("/")
    if not path.endswith(".java"):
        path = path.split("$", 1)[0].replace(".", "/") + ".java"  # class name, inner classes live in the outer file
    ref, zf = _open_sources(ctx)
    with zf:
        try:
            raw = zf.read(path)
        except KeyError:
            raise ToolFailure(f"{path} is not in {ref.id}; find it with code_list or code_search",
                              ErrorCategory.INVALID_PARAMS) from None
    lines = raw.decode("utf-8", errors="replace").splitlines()
    out, used = [], 0
    end = start - 1
    for n in range(start, min(len(lines), start + count - 1) + 1):
        row = f"{n:5d}  {lines[n - 1][:400]}"
        if used + len(row) > RESULT_CHARS:
            break
        out.append(row)
        used += len(row) + 1
        end = n
    data: dict[str, Any] = {"path": path, "start": start, "end": end, "total_lines": len(lines),
                            "text": "\n".join(out)}
    if end < len(lines):
        data["next_start"] = end + 1
    return ToolOutcome(summary=f"{path} lines {start}-{end} of {len(lines)} ({ref.id}).", data=data)


_SOURCES = ParamSpec("artifact", description="ID of the decompiled-sources artifact from code_decompile")

register(
    ToolSpec(
        name="code.decompile",
        version=VERSION,
        description=(
            "Decompile the APK's DEX code to Java with the installed JADX and store the sources as a "
            "decompiled-sources artifact. Slow (minutes for large apps); run it once per session."
        ),
        risk=Risk.READ_ONLY,
        handler=_decompile,
        params={"apk": ParamSpec("artifact", description="ID of an apk artifact in this session")},
        requires=("jadx",),
        timeout_s=DECOMPILE_TIMEOUT_S,
    )
)
register(
    ToolSpec(
        name="code.list",
        version=VERSION,
        description="List decompiled Java files under a path or package prefix (e.g. com.example.app).",
        risk=Risk.READ_ONLY,
        handler=_list,
        params={
            "artifact": _SOURCES,
            "prefix": ParamSpec("str", required=False, description="Path or package prefix (default: all)", default=""),
            "limit": ParamSpec("int", required=False, description="Maximum files to list, 1..500 (default 200)", default=200),
        },
        requires=("jadx",),
        timeout_s=30.0,
    )
)
register(
    ToolSpec(
        name="code.search",
        version=VERSION,
        description=(
            "Search a code artifact line by line: a decompiled-sources zip (code.decompile), or a single "
            "recovered-code text artifact — an IL2CPP dump.cs (code.il2cpp) or a native analysis "
            "(code.native). Literal text by default; set regex for a regular expression. Returns "
            "path:line: text for each match. For a dump/analysis artifact, prefix is ignored."
        ),
        risk=Risk.READ_ONLY,
        handler=_search,
        params={
            "artifact": ParamSpec("artifact", description="ID of a decompiled-sources zip, or an il2cpp-dump "
                                  "/ native-analysis text artifact, to search"),
            "pattern": ParamSpec("str", description=f"Text or regex to find, max {PATTERN_MAX} characters"),
            "regex": ParamSpec("bool", required=False, description="Treat pattern as a regular expression (default false)", default=False),
            "ignore_case": ParamSpec("bool", required=False, description="Case-insensitive (default true)", default=True),
            "prefix": ParamSpec("str", required=False, description="Only files under this path or package (default: all)", default=""),
            "max_results": ParamSpec("int", required=False, description="Matches to return, 1..200 (default 40)", default=40),
        },
        requires=("jadx",),
        timeout_s=SEARCH_TIME_S + 15,
    )
)
register(
    ToolSpec(
        name="code.read",
        version=VERSION,
        description="Read numbered lines of one decompiled Java file, by path or fully qualified class name.",
        risk=Risk.READ_ONLY,
        handler=_read,
        params={
            "artifact": _SOURCES,
            "path": ParamSpec("str", description="File path (com/example/A.java) or class name (com.example.A)"),
            "start": ParamSpec("int", required=False, description="First line, from 1 (default 1)", default=1),
            "lines": ParamSpec("int", required=False, description="Number of lines, 1..400 (default 150)", default=150),
        },
        requires=("jadx",),
        timeout_s=15.0,
    )
)
