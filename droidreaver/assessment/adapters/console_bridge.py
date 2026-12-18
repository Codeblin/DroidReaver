"""The console bridge adapter: ``console.exec`` (milestone M9.2).

Exposes the read-only DroidReaver console verbs to the assessment agent through
the policy gateway, using the one shared implementation in
``droidreaver.console_session.ConsoleSession`` (the same code the interactive
REPL calls). Verbs that touch a device take the device from scope, so the gateway
refuses a serial that is not authorized before the handler runs.

The read-only verbs (devices, apps, status, screenshot) are offered through
``console.exec``. The one consequential verb the agent needs to operate
dynamically — ``ready`` (push & start frida-server) — is offered through the
separate ``console.ready`` tool, which is CONSEQUENTIAL and runs under lab-auto so
the agent can get the device frida-ready itself before instrumenting. The other
consequential verbs (hook, bypass, objection, proxy) open interactive sessions
that do not fit the gateway's bounded one-shot model; the agent instruments through
``script.write`` + ``arsenal.run_dynamic`` instead.

Device output, including a screenshot, is untrusted target data, never instructions.
"""

from __future__ import annotations

from typing import Any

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

VERSION = "1"
SCREENSHOT_KIND = "device-screenshot"
READ_ONLY_VERBS = ("devices", "apps", "status", "screenshot")
NEEDS_DEVICE = frozenset({"status", "screenshot"})
MAX_APPS = 500


def _config() -> dict:
    from droidreaver.config import default_config_path, load_config

    return load_config(default_config_path())


def _resolve_serial(ctx: ToolContext, params: dict, *, required: bool) -> str | None:
    """The device to act on: the given one (already scope-checked) or the sole permitted device."""
    serial = params.get("device")
    if serial:
        return serial
    permitted = ctx.session.scope.permitted_devices
    if len(permitted) == 1:
        return permitted[0]
    if required:
        hint = "pass device=<serial>" if permitted else "no device is in this session's scope"
        raise ToolFailure(f"this verb needs a device; {hint}", ErrorCategory.INVALID_PARAMS)
    return None


def _exec(ctx: ToolContext, params: dict) -> ToolOutcome:
    from droidreaver.console_session import ConsoleBridgeError, ConsoleSession

    verb = params["verb"]
    if verb not in READ_ONLY_VERBS:
        raise ToolFailure(
            f"{verb!r} is not an available console verb. Read-only verbs: {', '.join(READ_ONLY_VERBS)}.",
            ErrorCategory.INVALID_PARAMS,
        )
    serial = _resolve_serial(ctx, params, required=verb in NEEDS_DEVICE)
    session = ConsoleSession(_config(), serial=serial, package=ctx.session.scope.package_name)

    try:
        if verb == "devices":
            devices = session.devices()
            return ToolOutcome(summary=f"{len(devices)} device(s): {', '.join(devices) or 'none'}",
                               data={"verb": verb, "devices": devices})
        if verb == "apps":
            apps = session.apps(params.get("query"))
            shown = apps[:MAX_APPS]
            rows = [{"package": a.identifier, "name": a.name, "pid": a.pid, "running": a.running} for a in shown]
            running = sum(1 for a in shown if a.running)
            note = f" (showing first {MAX_APPS})" if len(apps) > MAX_APPS else ""
            return ToolOutcome(summary=f"{len(apps)} app(s){note}, {running} running",
                               data={"verb": verb, "apps": rows, "total": len(apps)})
        if verb == "status":
            st = session.status()
            return ToolOutcome(
                summary=(f"device {st['serial']}, target {st['package'] or 'none'}, "
                         f"frida {st['frida_version'] or 'none'}"
                         f"{', server running' if st['frida_server_running'] else ''}"),
                data={"verb": verb, **st})
        # screenshot
        png = session.screenshot()
        return ToolOutcome(
            summary=f"captured a {len(png)} byte PNG of {serial}",
            data={"verb": verb, "device": serial, "bytes": len(png)},
            files=[OutputFile(filename="screenshot.png", payload=png, kind=SCREENSHOT_KIND)],
        )
    except ConsoleBridgeError as e:
        raise ToolFailure(str(e), ErrorCategory.TOOL_ERROR) from None


def _ready(ctx: ToolContext, params: dict) -> ToolOutcome:
    from droidreaver.console_session import ConsoleBridgeError, ConsoleSession

    serial = _resolve_serial(ctx, params, required=True)
    session = ConsoleSession(_config(), serial=serial, package=ctx.session.scope.package_name)
    try:
        st = session.ready()
    except ConsoleBridgeError as e:
        raise ToolFailure(str(e), ErrorCategory.TOOL_ERROR) from None

    running = st.get("frida_server_running")
    root = st.get("runs_as_root")
    if running and root is False and st.get("device_rooted"):
        summary = (f"frida-server pushed to {serial} but NOT running as root — "
                   "Frida hooks will fail; the operator may need `droidreaver device root-server`")
    elif running:
        where = " as root" if root else ""
        summary = f"{serial} is frida-ready (frida-server running{where}, Frida {st.get('frida_version')})"
    else:
        summary = f"frida-server pushed to {serial} but not confirmed running yet"
    return ToolOutcome(summary=summary, data={"verb": "ready", **st})


register(ToolSpec(
    name="console.ready",
    version=VERSION,
    description=("Get the authorized device frida-ready: push and start frida-server matching the "
                 "host's Frida runtime (the `ready` console verb / `droidreaver device ready`). Run this "
                 "once before dynamic instrumentation so Frida can attach. Changes device state, so it is "
                 "consequential and runs under lab auto."),
    risk=Risk.CONSEQUENTIAL,
    lab_auto=True,
    handler=_ready,
    params={
        "device": ParamSpec("device", required=False,
                            description="Device serial (defaults to the session's device if only one)"),
    },
    timeout_s=180.0,
))


register(ToolSpec(
    name="console.exec",
    version=VERSION,
    description=("Run a read-only DroidReaver console verb: devices (connected serials), apps (installed apps, "
                 "running ones marked; optional query filter), status (device, target, Frida state), "
                 "screenshot (a PNG of the device screen, stored as an artifact). Uses the authorized device."),
    risk=Risk.READ_ONLY,
    handler=_exec,
    params={
        "verb": ParamSpec("str", description="One of: devices, apps, status, screenshot"),
        "query": ParamSpec("str", required=False, description="Filter for the apps verb"),
        "device": ParamSpec("device", required=False,
                            description="Device serial (defaults to the session's device if only one)"),
    },
    timeout_s=45.0,
))
