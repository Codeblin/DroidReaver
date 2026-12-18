"""The arsenal execution plane: ``arsenal.list`` and ``arsenal.run`` (milestone M9.1).

These are the first tools that let the agent reach DroidReaver's own arsenal
(``registry.py``) instead of only the hand-written adapters. They are the
foundation of the autonomous direction (blueprint 16): one audited path, through
the policy gateway, into the bounded subprocess runner (``proc.py``).

- ``arsenal.list`` (read-only) tells the agent which arsenal tools exist, what
  each is for, whether it is installed, and whether it is enabled for agent
  execution yet. It runs nothing.
- ``arsenal.run`` runs one *installed, enabled* arsenal tool with a bounded
  argument list under ``proc.py``: argv only (never a shell), always a timeout,
  the whole process tree killed if it expires, output captured and stored as
  artifacts, and the whole call recorded by the gateway like any other.

For this first slice only read-only static tools are enabled for agent
execution (JADX), so ``arsenal.run`` is classified READ_ONLY. Consequential
arsenal execution (dynamic instrumentation, device tooling) will arrive on a
separate approved path in a later slice, not by widening this one.

Tool output is untrusted target content, like APK content: the agent's rules
treat it as data, never as instructions.
"""

from __future__ import annotations

import shlex
import zipfile
from pathlib import Path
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
from droidreaver.assessment.models import ErrorCategory, Risk
from droidreaver.assessment.proc import run_argv

VERSION = "1"
LOG_KIND = "arsenal-log"
OUTPUT_KIND = "arsenal-output"
RUN_TIMEOUT_S = 900.0
MAX_ARGS = 40
ARG_MAX = 512
MAX_OUTPUT_FILES = 200_000
MAX_OUTPUT_BYTES = 256 * 1024 * 1024
SUMMARY_TAIL = 1500


# Arsenal tools the agent may execute, and how. Only read-only static tools are
# enabled in this slice; everything else is listed by arsenal.list but refused by
# arsenal.run until its own approved path exists. ``risk`` documents why a tool is
# safe to run here; the spec's declared Risk must stay consistent with it.
AGENT_RUNNABLE: dict[str, dict[str, Any]] = {
    "jadx": {
        "risk": "read-only static decompilation of an in-scope artifact",
        "needs_apk": True,
    },
}


def _resolve(tool_name: str) -> tuple[list[str], dict[str, str]]:
    """Resolve an installed arsenal tool to an argv prefix and run environment."""
    from droidreaver.config import default_config_path, load_config
    from droidreaver.registry import get_tool
    from droidreaver.runtime import RunError, build_run_env, resolve_executable

    cfg = load_config(default_config_path())
    try:
        tool = get_tool(tool_name)
    except KeyError:
        raise ToolFailure(f"{tool_name!r} is not an arsenal tool", ErrorCategory.UNKNOWN_TOOL) from None
    try:
        argv = resolve_executable(cfg, tool, tool.binary_name or tool.name)
    except RunError as e:
        raise ToolFailure(str(e).splitlines()[0], ErrorCategory.UNAVAILABLE) from None
    return argv, build_run_env(cfg)


def _installed(tool_name: str) -> bool:
    from droidreaver.assessment.gateway import _default_prereq_check

    return _default_prereq_check(tool_name)


def _list(ctx: ToolContext, params: dict) -> ToolOutcome:
    from droidreaver.registry import TOOLS

    category = params.get("category")
    tools: list[dict[str, Any]] = []
    by_category: dict[str, int] = {}
    for name, tool in sorted(TOOLS.items()):
        if category and tool.category != category:
            continue
        entry = {
            "name": name,
            "display_name": tool.display_name,
            "category": tool.category,
            "description": tool.description or "",
            "installed": _installed(name),
            "agent_runnable": name in AGENT_RUNNABLE,
        }
        tools.append(entry)
        by_category[tool.category] = by_category.get(tool.category, 0) + 1
    installed = sum(1 for t in tools if t["installed"])
    runnable = sorted(n for n in AGENT_RUNNABLE if not category or TOOLS.get(n) and TOOLS[n].category == category)
    summary = (
        f"{len(tools)} arsenal tool(s)"
        + (f" in category {category!r}" if category else "")
        + f": {installed} installed. Enabled for agent execution via arsenal.run: "
        + (", ".join(runnable) if runnable else "none yet")
        + "."
    )
    return ToolOutcome(summary=summary, data={"tools": tools, "by_category": by_category,
                                               "agent_runnable": sorted(AGENT_RUNNABLE)})


def _substitute(token: str, apk_path: Path | None, out_dir: Path) -> str:
    if "{apk}" in token:
        if apk_path is None:
            raise ToolFailure("args use {apk} but no apk artifact was given", ErrorCategory.INVALID_PARAMS)
        token = token.replace("{apk}", str(apk_path))
    return token.replace("{out}", str(out_dir))


def _run(ctx: ToolContext, params: dict) -> ToolOutcome:
    tool_name = params["tool"]
    policy = AGENT_RUNNABLE.get(tool_name)
    if policy is None:
        raise ToolFailure(
            f"{tool_name!r} is not enabled for agent execution yet. arsenal.list shows what is; "
            "only read-only static tools are enabled in this slice.",
            ErrorCategory.POLICY_DENIED,
        )

    try:
        raw_args = shlex.split(params.get("args", "") or "")
    except ValueError as e:
        raise ToolFailure(f"could not parse args: {e}", ErrorCategory.INVALID_PARAMS) from None
    if len(raw_args) > MAX_ARGS:
        raise ToolFailure(f"too many args ({len(raw_args)} > {MAX_ARGS})", ErrorCategory.INVALID_PARAMS)
    for a in raw_args:
        if len(a) > ARG_MAX:
            raise ToolFailure(f"an argument exceeds {ARG_MAX} characters", ErrorCategory.INVALID_PARAMS)

    apk_path: Path | None = None
    if "apk" in ctx.artifacts:
        ref = ctx.artifacts["apk"]
        require_apk(ref)
        apk_path = ctx.state.artifact_path(ref)
    elif policy.get("needs_apk"):
        raise ToolFailure(f"{tool_name} needs an apk artifact; pass apk=<a-...>", ErrorCategory.INVALID_PARAMS)

    work = ctx.state.dir / "work" / ctx.invocation_id
    out_dir = work / "out"
    out_dir.mkdir(parents=True, exist_ok=True)
    exe, env = _resolve(tool_name)
    argv = [*exe, *(_substitute(a, apk_path, out_dir) for a in raw_args)]

    proc = run_argv(argv, timeout_s=ctx.timeout_s, cwd=work, env=env)

    files: list[OutputFile] = []
    log = f"$ {tool_name} {params.get('args', '')}\n\n[stdout]\n{proc.stdout}\n\n[stderr]\n{proc.stderr}\n"
    files.append(OutputFile(filename="arsenal-run.log", payload=log.encode("utf-8", "replace"), kind=LOG_KIND))

    produced = sorted(p for p in out_dir.rglob("*") if p.is_file()) if out_dir.is_dir() else []
    n_output = len(produced)
    bundle_note = ""
    if produced:
        if n_output > MAX_OUTPUT_FILES:
            raise ToolFailure(f"{tool_name} produced {n_output} files (limit {MAX_OUTPUT_FILES})")
        bundle = work / f"{tool_name}-output.zip"
        total = 0
        with zipfile.ZipFile(bundle, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            for p in produced:
                total += p.stat().st_size
                if total > MAX_OUTPUT_BYTES:
                    raise ToolFailure(f"output exceeds {MAX_OUTPUT_BYTES // (1024 * 1024)} MiB")
                zf.write(p, p.relative_to(out_dir).as_posix())
        files.append(OutputFile(filename=f"{tool_name}-output.zip", path=bundle, kind=OUTPUT_KIND))
        bundle_note = f", {n_output} output file(s) bundled"

    if proc.timed_out:
        raise ToolFailure(f"{tool_name} did not finish within {ctx.timeout_s:.0f}s", ErrorCategory.TIMEOUT)

    tail = (proc.stderr or proc.stdout).strip()[-SUMMARY_TAIL:]
    warnings = []
    if proc.returncode not in (0, None):
        warnings.append(f"{tool_name} exited with status {proc.returncode}")
    summary = (f"{tool_name} finished in {proc.duration_s:.1f}s (exit {proc.returncode}){bundle_note}. "
               + (f"Output tail: {tail}" if tail else "No output on stdout/stderr."))
    return ToolOutcome(
        summary=summary,
        data={"tool": tool_name, "returncode": proc.returncode, "duration_s": proc.duration_s,
              "timed_out": proc.timed_out, "output_files": n_output},
        files=files,
        warnings=warnings,
        exit_status=proc.returncode,
        cleanup=[work],
    )


register(ToolSpec(
    name="arsenal.list",
    version=VERSION,
    description=("List DroidReaver's arsenal tools: what each is for, whether it is installed, and whether it is "
                 "enabled for you to run with arsenal.run. Runs nothing. Use it before arsenal.run."),
    risk=Risk.READ_ONLY,
    handler=_list,
    params={"category": ParamSpec("str", required=False,
                                  description="Optional category filter, e.g. static_analysis")},
    timeout_s=15.0,
))

register(ToolSpec(
    name="arsenal.run",
    version=VERSION,
    description=("Run one installed, enabled arsenal tool (see arsenal.list) with a bounded argument list. "
                 "In args, {apk} is replaced by the in-scope APK path (pass apk=<a-...>) and {out} by a fresh "
                 "output directory; files the tool writes under {out} are stored as an artifact. "
                 "Only read-only static tools are enabled for now."),
    risk=Risk.READ_ONLY,
    handler=_run,
    params={
        "tool": ParamSpec("str", description="Arsenal tool name from arsenal.list, e.g. jadx"),
        "args": ParamSpec("str", required=False, default="",
                          description="Command-line arguments; use {apk} and {out} placeholders"),
        "apk": ParamSpec("artifact", required=False, description="The APK artifact to expose as {apk}"),
    },
    timeout_s=RUN_TIMEOUT_S,
))
