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
# A live Frida/objection hook stays attached until it is stopped; it has no natural exit. So a
# dynamic run is time-boxed to a short window and the window elapsing is the expected end, not a
# failure - the captured -o log is the evidence (see _bundle's time_box_ok path).
DYNAMIC_RUN_TIMEOUT_S = 120.0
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


# Dynamic arsenal tools the agent may execute through the *consequential* path
# (``arsenal.run_dynamic``): they reach the target app on an authorized device, so the
# gateway queues them for operator approval (or lab-auto approves them in a lab session),
# exactly like the device.* actions. The target {package} and {device} come from scope,
# so a dynamic run can never touch anything the operator did not authorize.
AGENT_RUNNABLE_DYNAMIC: dict[str, dict[str, Any]] = {
    "frida": {"risk": "dynamic instrumentation of the in-scope app on an authorized device",
              "needs_device": True},
    "objection": {"risk": "runtime exploration of the in-scope app on an authorized device",
                  "needs_device": True},
    "medusa": {"risk": "Frida-based instrumentation of the in-scope app on an authorized device",
               "needs_device": True},
}


# The interactive-console form of the dynamic tools (``arsenal.console``). Where
# ``arsenal.run_dynamic`` injects one authored script and waits, this drives the tool's own
# interactive REPL: the agent issues a bounded *sequence of console commands*, they are fed to
# the live session over stdin, and the transcript is captured. This is the "Frida in any form -
# scripting + console" capability (priority item 1); the same profile shape extends to every
# dynamic tool, so objection/medusa reuse one audited path.
#
# Each profile says how to launch the tool in REPL mode (``launch`` argv, with {package}/{device}
# bound from scope), an optional ``prelude`` of commands run first (e.g. Frida's %resume after a
# spawn) and an ``exit_cmd`` appended so the session ends cleanly at the end of the batch. Nothing
# here is a shell: ``launch`` is a fixed argv template and the commands go to the tool's own REPL
# on stdin, never to a shell. A live session has no natural exit, so (like run_dynamic) the run is
# time-boxed and the window elapsing is the expected end.
CONSOLE_PROFILES: dict[str, dict[str, Any]] = {
    "frida": {
        "risk": "interactive Frida instrumentation of the in-scope app on an authorized device",
        "needs_device": True,
        "launch": ("-U", "-f", "{package}", "-q"),
        "prelude": ("%resume",),
        "exit_cmd": "exit",
    },
    "objection": {
        "risk": "interactive runtime exploration of the in-scope app on an authorized device",
        "needs_device": True,
        "launch": ("-g", "{package}", "explore"),
        "prelude": (),
        "exit_cmd": "exit",
    },
    "medusa": {
        "risk": "interactive Frida-based instrumentation of the in-scope app on an authorized device",
        "needs_device": True,
        "launch": ("-f", "{package}"),
        "prelude": (),
        "exit_cmd": "exit",
    },
}

MAX_CONSOLE_COMMANDS = 50
CONSOLE_CMD_MAX = 512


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
            "agent_runnable_dynamic": name in AGENT_RUNNABLE_DYNAMIC,
            "agent_console": name in CONSOLE_PROFILES,
        }
        tools.append(entry)
        by_category[tool.category] = by_category.get(tool.category, 0) + 1
    installed = sum(1 for t in tools if t["installed"])

    def _in_cat(n: str) -> bool:
        return not category or (TOOLS.get(n) is not None and TOOLS[n].category == category)

    runnable = sorted(n for n in AGENT_RUNNABLE if _in_cat(n))
    runnable_dynamic = sorted(n for n in AGENT_RUNNABLE_DYNAMIC if _in_cat(n))
    console = sorted(n for n in CONSOLE_PROFILES if _in_cat(n))
    summary = (
        f"{len(tools)} arsenal tool(s)"
        + (f" in category {category!r}" if category else "")
        + f": {installed} installed. Run with arsenal.run (read-only static): "
        + (", ".join(runnable) if runnable else "none")
        + ". Run with arsenal.run_dynamic (consequential, on the in-scope target): "
        + (", ".join(runnable_dynamic) if runnable_dynamic else "none")
        + ". Drive interactively with arsenal.console (consequential): "
        + (", ".join(console) if console else "none")
        + "."
    )
    return ToolOutcome(summary=summary, data={"tools": tools, "by_category": by_category,
                                              "agent_runnable": sorted(AGENT_RUNNABLE),
                                              "agent_runnable_dynamic": sorted(AGENT_RUNNABLE_DYNAMIC),
                                              "agent_console": sorted(CONSOLE_PROFILES)})


def _substitute(token: str, values: dict[str, str | None]) -> str:
    """Replace ``{name}`` placeholders in one argv token from ``values``. A placeholder
    whose value is ``None`` (e.g. ``{apk}`` with no apk, ``{script}`` with no script) is
    refused, so a tool never runs with an unresolved placeholder."""
    for name, value in values.items():
        token_key = "{" + name + "}"
        if token_key in token:
            if value is None:
                raise ToolFailure(
                    f"args use {token_key} but no {name} was given", ErrorCategory.INVALID_PARAMS
                )
            token = token.replace(token_key, value)
    return token


def _parse_args(params: dict) -> list[str]:
    try:
        raw_args = shlex.split(params.get("args", "") or "")
    except ValueError as e:
        raise ToolFailure(f"could not parse args: {e}", ErrorCategory.INVALID_PARAMS) from None
    if len(raw_args) > MAX_ARGS:
        raise ToolFailure(f"too many args ({len(raw_args)} > {MAX_ARGS})", ErrorCategory.INVALID_PARAMS)
    for a in raw_args:
        if len(a) > ARG_MAX:
            raise ToolFailure(f"an argument exceeds {ARG_MAX} characters", ErrorCategory.INVALID_PARAMS)
    return raw_args


def _bundle(ctx: ToolContext, tool_name: str, proc: Any, args_str: str, work: Path,
            out_dir: Path, *, time_box_ok: bool = False) -> ToolOutcome:
    """Turn a finished subprocess into a ToolOutcome: capture its log, bundle any files it
    wrote under {out} as an artifact, enforce output limits, and summarise. Shared by the
    read-only (``arsenal.run``) and consequential (``arsenal.run_dynamic``) paths.

    With ``time_box_ok`` (the dynamic path), a timeout is the expected end of a live hook, not a
    failure: the captured log and any output files are returned with a note instead of raising."""
    files: list[OutputFile] = []
    log = f"$ {tool_name} {args_str}\n\n[stdout]\n{proc.stdout}\n\n[stderr]\n{proc.stderr}\n"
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

    if proc.timed_out and not time_box_ok:
        raise ToolFailure(f"{tool_name} did not finish within {ctx.timeout_s:.0f}s", ErrorCategory.TIMEOUT)

    tail = (proc.stderr or proc.stdout).strip()[-SUMMARY_TAIL:]
    warnings = []
    if proc.timed_out:
        # A live hook ran for the whole time-boxed window and was stopped; this is the normal end.
        warnings.append(f"{tool_name} ran for the full {ctx.timeout_s:.0f}s instrumentation window and was "
                        "stopped; the captured log is the evidence")
        summary = (f"{tool_name} ran for the {ctx.timeout_s:.0f}s instrumentation window, then was stopped"
                   f"{bundle_note}. " + (f"Log tail: {tail}" if tail else "No output captured yet."))
    else:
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


def _apk_value(ctx: ToolContext, *, needed: bool, tool_name: str) -> str | None:
    if "apk" in ctx.artifacts:
        ref = ctx.artifacts["apk"]
        require_apk(ref)
        return str(ctx.state.artifact_path(ref))
    if needed:
        raise ToolFailure(f"{tool_name} needs an apk artifact; pass apk=<a-...>", ErrorCategory.INVALID_PARAMS)
    return None


def _run(ctx: ToolContext, params: dict) -> ToolOutcome:
    tool_name = params["tool"]
    policy = AGENT_RUNNABLE.get(tool_name)
    if policy is None:
        hint = (" Dynamic tools (frida, objection, medusa) run through arsenal.run_dynamic."
                if tool_name in AGENT_RUNNABLE_DYNAMIC else "")
        raise ToolFailure(
            f"{tool_name!r} is not enabled for arsenal.run. arsenal.list shows what is; "
            "arsenal.run executes read-only static tools only." + hint,
            ErrorCategory.POLICY_DENIED,
        )

    raw_args = _parse_args(params)
    apk_path = _apk_value(ctx, needed=bool(policy.get("needs_apk")), tool_name=tool_name)
    work = ctx.state.dir / "work" / ctx.invocation_id
    out_dir = work / "out"
    out_dir.mkdir(parents=True, exist_ok=True)
    exe, env = _resolve(tool_name)
    values = {"apk": apk_path, "out": str(out_dir)}
    argv = [*exe, *(_substitute(a, values) for a in raw_args)]

    proc = run_argv(argv, timeout_s=ctx.timeout_s, cwd=work, env=env)
    return _bundle(ctx, tool_name, proc, params.get("args", ""), work, out_dir)


def _run_dynamic(ctx: ToolContext, params: dict) -> ToolOutcome:
    """Run a dynamic arsenal tool (Frida, objection, medusa) against the in-scope target on an
    authorized device. Consequential: the gateway only reaches this handler after approval (or
    lab-auto). The target ``{package}`` and ``{device}`` come from the session scope, not from
    free-form args, so the agent cannot point the tool at anything outside scope; ``{script}``
    is an agent-authored script artifact."""
    tool_name = params["tool"]
    policy = AGENT_RUNNABLE_DYNAMIC.get(tool_name)
    if policy is None:
        raise ToolFailure(
            f"{tool_name!r} is not enabled for dynamic execution. arsenal.list shows what is; "
            f"arsenal.run_dynamic runs: {', '.join(sorted(AGENT_RUNNABLE_DYNAMIC))}.",
            ErrorCategory.POLICY_DENIED,
        )
    raw_args = _parse_args(params)

    # {device}: validated against scope by the gateway's "device" param type before we run.
    device = str(params.get("device") or "").strip()
    if policy.get("needs_device") and not device:
        raise ToolFailure(f"{tool_name} needs device=<authorized serial>", ErrorCategory.INVALID_PARAMS)
    # {package}: always the in-scope primary target; never taken from free-form args.
    package = ctx.session.scope.package_name
    # {script}: an agent-authored script artifact, when referenced.
    script_path: str | None = None
    if "script" in ctx.artifacts:
        script_path = str(ctx.state.artifact_path(ctx.artifacts["script"]))
    apk_path = _apk_value(ctx, needed=bool(policy.get("needs_apk")), tool_name=tool_name)

    work = ctx.state.dir / "work" / ctx.invocation_id
    out_dir = work / "out"
    out_dir.mkdir(parents=True, exist_ok=True)
    exe, env = _resolve(tool_name)
    values = {"package": package, "device": device or None, "script": script_path,
              "apk": apk_path, "out": str(out_dir)}
    argv = [*exe, *(_substitute(a, values) for a in raw_args)]

    proc = run_argv(argv, timeout_s=ctx.timeout_s, cwd=work, env=env)
    # A live hook never exits on its own, so the time-boxed window elapsing is the normal end.
    return _bundle(ctx, tool_name, proc, params.get("args", ""), work, out_dir, time_box_ok=True)


def _parse_commands(params: dict) -> list[str]:
    """The console commands to feed the live REPL: a newline-separated string, one command per
    line. Blank lines are dropped; the count and each line are bounded."""
    raw = params.get("commands", "") or ""
    commands = [ln.strip() for ln in raw.splitlines() if ln.strip()]
    if not commands:
        raise ToolFailure("console needs commands=<one console command per line>",
                          ErrorCategory.INVALID_PARAMS)
    if len(commands) > MAX_CONSOLE_COMMANDS:
        raise ToolFailure(f"too many console commands ({len(commands)} > {MAX_CONSOLE_COMMANDS})",
                          ErrorCategory.INVALID_PARAMS)
    for c in commands:
        if len(c) > CONSOLE_CMD_MAX:
            raise ToolFailure(f"a console command exceeds {CONSOLE_CMD_MAX} characters",
                              ErrorCategory.INVALID_PARAMS)
    return commands


def _console(ctx: ToolContext, params: dict) -> ToolOutcome:
    """Drive a dynamic tool's interactive REPL with a bounded sequence of agent-issued console
    commands. Consequential: the gateway only reaches this handler after approval (or lab-auto).
    The {package} and {device} come from scope, never from free-form input, and the commands go to
    the tool's own REPL on stdin, never to a shell. Like run_dynamic, a live session has no natural
    exit, so the run is time-boxed and the window elapsing is the expected end."""
    tool_name = params["tool"]
    profile = CONSOLE_PROFILES.get(tool_name)
    if profile is None:
        raise ToolFailure(
            f"{tool_name!r} has no interactive console. arsenal.console drives: "
            f"{', '.join(sorted(CONSOLE_PROFILES))}.",
            ErrorCategory.POLICY_DENIED,
        )
    commands = _parse_commands(params)

    device = str(params.get("device") or "").strip()
    if profile.get("needs_device") and not device:
        raise ToolFailure(f"{tool_name} console needs device=<authorized serial>",
                          ErrorCategory.INVALID_PARAMS)
    package = ctx.session.scope.package_name

    work = ctx.state.dir / "work" / ctx.invocation_id
    out_dir = work / "out"
    out_dir.mkdir(parents=True, exist_ok=True)
    exe, env = _resolve(tool_name)
    values = {"package": package, "device": device or None, "out": str(out_dir)}
    launch = [_substitute(tok, values) for tok in profile["launch"]]
    argv = [*exe, *launch]

    # The REPL reads these lines from stdin and exits at EOF: prelude (e.g. %resume), then the
    # agent's commands, then a clean exit. The whole script is recorded as evidence.
    script_lines = [*profile.get("prelude", ()), *commands, profile["exit_cmd"]]
    stdin_data = "\n".join(script_lines) + "\n"
    args_str = " ".join(launch) + "\n[console input]\n" + "\n".join(script_lines)

    proc = run_argv(argv, timeout_s=ctx.timeout_s, cwd=work, env=env, stdin_data=stdin_data)
    return _bundle(ctx, tool_name, proc, args_str, work, out_dir, time_box_ok=True)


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
                 "Read-only static tools only; dynamic tools run through arsenal.run_dynamic."),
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

register(ToolSpec(
    name="arsenal.run_dynamic",
    version=VERSION,
    description=(
        "Run one installed dynamic arsenal tool (frida, objection, medusa) against the in-scope target app "
        "on an authorized device. CONSEQUENTIAL: calling it does not run it - the call is queued for operator "
        "approval (auto-approved in a lab-auto session). In args, {package} is the in-scope target package, "
        "{device} the authorized serial you pass, {script} an agent-authored script artifact (pass "
        "script=<a-...>, e.g. a Frida hook from script.write), {out} a fresh output directory. {package} and "
        "{device} are bound to the session scope, so you cannot target anything outside it. A live hook has "
        f"no natural exit, so the run is time-boxed to {DYNAMIC_RUN_TIMEOUT_S:.0f}s: write the hook to log to "
        "{out} as events happen, trigger the code path within the window (for example device.start_activity), "
        "and read the captured log afterwards - the window elapsing is the normal end, not an error. "
        "Example args:  -U -f {package} -l {script} -o {out}/frida.log"
    ),
    risk=Risk.CONSEQUENTIAL,
    lab_auto=True,
    handler=_run_dynamic,
    params={
        "tool": ParamSpec("str", description="Dynamic tool name from arsenal.list: frida, objection or medusa"),
        "device": ParamSpec("device", description="Serial of a device authorized in the session scope"),
        "args": ParamSpec("str", required=False, default="",
                          description="Arguments; use {package} {device} {script} {out} placeholders"),
        "script": ParamSpec("artifact", required=False,
                           description="An agent-authored script artifact (from script.write) to expose as {script}"),
        "apk": ParamSpec("artifact", required=False, description="An APK artifact to expose as {apk}"),
    },
    timeout_s=DYNAMIC_RUN_TIMEOUT_S,
))

register(ToolSpec(
    name="arsenal.console",
    version=VERSION,
    description=(
        "Drive a dynamic tool's INTERACTIVE CONSOLE against the in-scope target app on an authorized "
        "device: frida (the Frida REPL - evaluate JS against the live process), objection or medusa. "
        "Where arsenal.run_dynamic injects one authored script and waits, this issues your own console "
        "commands and captures the responses, so you can explore and prove things turn by turn. "
        "CONSEQUENTIAL: calling it does not run it - the call is queued for operator approval "
        "(auto-approved in a lab-auto session). Pass commands=<one console command per line>; they are "
        "fed to the live REPL in order and the transcript is stored as an artifact. The target package "
        "and device are bound to the session scope, so you cannot touch anything outside it. A live "
        f"session has no natural exit, so the run is time-boxed to {DYNAMIC_RUN_TIMEOUT_S:.0f}s; trigger "
        "the code path you want to observe within the window (for example device.start_activity) and read "
        "the captured transcript afterwards. Example (frida): commands=\"Java.perform(function(){ var M = "
        "Java.use('com.target.Flag'); console.log(M.key.value); });\""
    ),
    risk=Risk.CONSEQUENTIAL,
    lab_auto=True,
    handler=_console,
    params={
        "tool": ParamSpec("str", description="Console tool from arsenal.list: frida, objection or medusa"),
        "device": ParamSpec("device", description="Serial of a device authorized in the session scope"),
        "commands": ParamSpec("str",
                              description="Console commands, one per line, fed to the live REPL in order"),
    },
    timeout_s=DYNAMIC_RUN_TIMEOUT_S,
))
