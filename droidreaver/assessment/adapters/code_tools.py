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

import re
import shutil
import time
import zipfile
from typing import Any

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
SEARCH_TIME_S = 30.0
PATTERN_MAX = 200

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


def _search(ctx: ToolContext, params: dict) -> ToolOutcome:
    pattern = params["pattern"]
    if len(pattern) > PATTERN_MAX:
        raise ToolFailure(f"pattern longer than {PATTERN_MAX} characters", ErrorCategory.INVALID_PARAMS)
    max_results = params.get("max_results", 40)
    if not 1 <= max_results <= 200:
        raise ToolFailure("max_results must be 1..200", ErrorCategory.INVALID_PARAMS)
    flags = re.IGNORECASE if params.get("ignore_case", True) else 0
    try:
        rx = re.compile(pattern if params.get("regex", False) else re.escape(pattern), flags)
    except re.error as e:
        raise ToolFailure(f"invalid regular expression: {e}", ErrorCategory.INVALID_PARAMS) from None
    prefix = _norm_prefix(params.get("prefix", ""))
    ref, zf = _open_sources(ctx)
    hits: list[str] = []
    total = 0
    files_with_hits = 0
    used = 0
    stopped = ""
    deadline = time.monotonic() + SEARCH_TIME_S
    with zf:
        for name in zf.namelist():
            if not name.startswith(prefix) or not name.endswith(".java"):
                continue
            if time.monotonic() > deadline:
                stopped = f"search stopped after {SEARCH_TIME_S:.0f}s; narrow it with prefix"
                break
            text = zf.read(name).decode("utf-8", errors="replace")
            found = False
            for i, line in enumerate(text.splitlines(), 1):
                if rx.search(line[:MAX_LINE_SCAN]):
                    total += 1
                    found = True
                    if len(hits) < max_results:
                        hit = f"{name}:{i}: {line.strip()[:200]}"
                        if used + len(hit) <= RESULT_CHARS:
                            hits.append(hit)
                            used += len(hit) + 4
            files_with_hits += found
    data: dict[str, Any] = {"pattern": pattern, "prefix": prefix, "matches": total, "files": files_with_hits,
                            "results": hits}
    if total > len(hits):
        data["more"] = f"{total - len(hits)} more match(es) not shown; narrow the pattern or prefix"
    return ToolOutcome(
        summary=f"{total} match(es) in {files_with_hits} file(s) for {pattern!r}"
        + (f" under {prefix}" if prefix else "") + f" in {ref.id}.",
        data=data,
        warnings=[stopped] if stopped else [],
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
            "Search decompiled Java sources line by line. Literal text by default; set regex for a regular "
            "expression. Returns path:line: text for each match."
        ),
        risk=Risk.READ_ONLY,
        handler=_search,
        params={
            "artifact": _SOURCES,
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
