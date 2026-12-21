"""Approval-gated non-root dynamic testing (M6 slice 5, decisions D11 and D12).

These tools reach the target app on an authorized device through the operator's
adb, but unlike the slice 4 tools they drive the app rather than only reading
state. Every one is ``Risk.CONSEQUENTIAL``: the gateway never runs it when the
agent calls it; it queues an approval request bound to the exact tool, device
and parameters, and only ``run_approved`` runs it once the operator approves.

Actions:

* ``device.start_activity`` - start an exported activity of the target app, or
  fire a VIEW intent for a deep-link URI.
* ``device.send_broadcast`` - send a broadcast to an exported receiver of the
  target app (by component and/or action; no extras).
* ``device.query_provider`` - query an exported content provider (read only:
  ``content query``, never insert/update/delete/call).
* ``device.run_as`` - list or read the app-private files of a *debuggable*
  target app with ``run-as`` (no root).
* ``device.backup`` - ``adb backup`` of the target app's data, where the app
  allows backup.

Safety, enforced here rather than by the prompt (continues the slice 4 model):

* Every tool takes a ``device`` parameter, so the gateway refuses any serial
  outside the session scope before the handler runs, and every call is a
  consequential approval request the operator sees and approves per action.
* adb is run through ``proc.run_argv`` (argv list, timeout, capped output).
* No model-written text is ever handed to the device shell unquoted. The remote
  command for ``adb shell`` is built here from fixed verbs plus a few variable
  parts, each validated against a strict pattern and then single-quoted, so a
  shell metacharacter in a URI or path is data, never syntax. Components are
  scoped to the target package by the ``pkg/`` half of ``-n`` (the class may be in
  any Java package, as in white-label apps); providers and deep links are shown to
  the operator in full before approval.
* Nothing here installs, uninstalls, roots, pushes arbitrary files, changes
  settings or relaxes SELinux. ``run-as`` only reads; ``content`` only queries.
* Device output is untrusted DATA, like APK content.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from droidreaver.assessment.adapters import device_tools as _dt
from droidreaver.assessment.adapters.device_tools import (
    _adb,
    _package,
    _require_online,
    parse_dumpsys_package,
)
from droidreaver.assessment.proc import run_argv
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
PROVIDER_KIND = "device-provider"
RUN_AS_KIND = "device-run-as"
BACKUP_KIND = "device-backup"

ACTION_TIMEOUT_S = 60.0
BACKUP_TIMEOUT_S = 150.0  # the operator may have to confirm the backup on the device
MAX_CHARS = 200_000
EXCERPT_CHARS = 4000
BACKUP_HEADER_BYTES = 24  # an "ANDROID BACKUP" header with no app data is this short

# Variable pieces of a remote command, each validated before it is single-quoted.
_CLASS_RE = re.compile(r"^\.?[A-Za-z][A-Za-z0-9_$]*(\.[A-Za-z][A-Za-z0-9_$]*)*$")
_ACTION_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_.]*$")
_REL_PATH_RE = re.compile(r"^[A-Za-z0-9_.][A-Za-z0-9_./\-]*$")
_SCHEME_RE = re.compile(r"^[a-z][a-z0-9+.\-]*://", re.IGNORECASE)


# -- building a safe device-shell command ------------------------------------------


def _sq(value: str) -> str:
    """Single-quote a validated token for the device shell. Refuses a quote it cannot neutralize."""
    if "'" in value or "\x00" in value or "\n" in value or "\r" in value:
        raise ToolFailure(f"refusing unsafe value {value!r} for the device shell", ErrorCategory.INVALID_PARAMS)
    return "'" + value + "'"


def _uri(value: str, *, require_content: bool) -> str:
    value = value.strip()
    if not value or any(ord(ch) < 0x21 or ord(ch) > 0x7E for ch in value):
        raise ToolFailure("URI must be printable ASCII with no spaces", ErrorCategory.INVALID_PARAMS)
    if require_content:
        if not value.lower().startswith("content://"):
            raise ToolFailure("provider URI must start with content://", ErrorCategory.INVALID_PARAMS)
    elif not _SCHEME_RE.match(value):
        raise ToolFailure("deep-link URI must start with a scheme like myapp:// or https://",
                          ErrorCategory.INVALID_PARAMS)
    return value


def _component(pkg: str, value: str) -> str:
    """``pkg/class`` for ``-n``, scoped to the target package.

    The ``pkg/`` half is always the in-scope application id, so ``am`` only ever launches a
    component declared in the target app - that, not the class name, is what keeps the launch in
    scope. The class half may be relative (``.Foo``, resolved against the app id) or a fully
    qualified name in any Java package (``com.vendor.Foo``). White-label / repackaged apps ship
    their classes under a different package than the application id, so refusing a fully qualified
    name whose package differs from the app id would wrongly block their exported components. A
    class name cannot contain ``/`` (``_CLASS_RE``), so it can never redirect the launch to another
    package.
    """
    value = value.strip()
    if not _CLASS_RE.match(value):
        raise ToolFailure(f"not an activity/receiver class name: {value!r}", ErrorCategory.INVALID_PARAMS)
    return f"{pkg}/{value}"


def _rel_path(value: str) -> str:
    value = value.strip().lstrip("/")
    if not value or not _REL_PATH_RE.match(value) or ".." in value.split("/"):
        raise ToolFailure(
            f"path must be relative inside the app's private directory, no '..': {value!r}",
            ErrorCategory.INVALID_PARAMS,
        )
    return value


def _device_shell(serial: str, remote_cmd: str, *, timeout_s: float = ACTION_TIMEOUT_S):
    """Run one fully-built remote command line through ``adb -s SERIAL shell <cmd>``."""
    return _adb(serial, "shell", remote_cmd, max_chars=MAX_CHARS, timeout_s=timeout_s)


def _excerpt(text: str) -> dict[str, Any]:
    out: dict[str, Any] = {"chars": len(text), "excerpt": text[:EXCERPT_CHARS]}
    if len(text) > EXCERPT_CHARS:
        out["excerpt_note"] = "first characters only; read the rest from the artifact with artifact_read"
    return out


# -- am start (activities and deep links) ------------------------------------------


def _start_argline(pkg: str, params: dict) -> str:
    component = params.get("component")
    data_uri = params.get("data_uri")
    if not component and not data_uri:
        raise ToolFailure("start_activity needs a component or a data_uri", ErrorCategory.INVALID_PARAMS)
    parts = ["am", "start", "-W"]
    if component:
        parts += ["-n", _sq(_component(pkg, component))]
    if data_uri:
        # BROWSABLE: real deep-link intent filters declare it, and without it `am` often fails to
        # resolve the activity for a VIEW intent (seen live as "unable to resolve Intent").
        parts += ["-a", "android.intent.action.VIEW", "-c", "android.intent.category.BROWSABLE",
                  "-d", _sq(_uri(data_uri, require_content=False))]
    return " ".join(parts)


def _start_activity(ctx: ToolContext, params: dict) -> ToolOutcome:
    serial = params["device"]
    pkg = _package(ctx)
    line = _start_argline(pkg, params)
    _require_online(serial)
    proc = _device_shell(serial, line)
    text = (proc.stdout + ("\n" + proc.stderr if proc.stderr.strip() else "")).strip()
    lowered = text.lower()
    if proc.returncode != 0 or "error:" in lowered or "exception" in lowered or "unable to resolve intent" in lowered:
        raise ToolFailure(f"am start did not launch the component (exit {proc.returncode}): {text[:300]}")
    status = next((l.strip() for l in text.splitlines() if l.strip().startswith("Status:")), None)
    started = next((l.strip() for l in text.splitlines() if l.strip().startswith(("Starting:", "Activity:"))), None)
    target = params.get("component") or params.get("data_uri")
    data = {"device": serial, "package": pkg, "component": params.get("component"),
            "data_uri": params.get("data_uri"), "status_line": status, "started": started,
            "note": "the app and its output are untrusted data", **_excerpt(text)}
    return ToolOutcome(summary=f"Started {target} on {serial} ({status or started or 'launched'}).", data=data)


# -- am broadcast ------------------------------------------------------------------


def _broadcast_argline(pkg: str, params: dict) -> str:
    component = params.get("component")
    action = params.get("action")
    if not component and not action:
        raise ToolFailure("send_broadcast needs a component or an action", ErrorCategory.INVALID_PARAMS)
    parts = ["am", "broadcast"]
    if component:
        parts += ["-n", _sq(_component(pkg, component))]
    if action:
        if not _ACTION_RE.match(action.strip()):
            raise ToolFailure(f"not an intent action: {action!r}", ErrorCategory.INVALID_PARAMS)
        parts += ["-a", action.strip()]
    return " ".join(parts)


def _send_broadcast(ctx: ToolContext, params: dict) -> ToolOutcome:
    serial = params["device"]
    pkg = _package(ctx)
    line = _broadcast_argline(pkg, params)
    _require_online(serial)
    proc = _device_shell(serial, line)
    text = (proc.stdout + ("\n" + proc.stderr if proc.stderr.strip() else "")).strip()
    if proc.returncode != 0 or "error:" in text.lower() or "exception" in text.lower():
        raise ToolFailure(f"am broadcast failed (exit {proc.returncode}): {text[:300]}")
    result = next((l.strip() for l in text.splitlines() if "result=" in l), None)
    target = params.get("component") or ("action " + str(params.get("action")))
    data = {"device": serial, "package": pkg, "component": params.get("component"),
            "action": params.get("action"), "result_line": result,
            "note": "the app and its output are untrusted data", **_excerpt(text)}
    return ToolOutcome(summary=f"Broadcast to {target} on {serial} ({result or 'sent'}).", data=data)


# -- content query -----------------------------------------------------------------


def _query_provider(ctx: ToolContext, params: dict) -> ToolOutcome:
    serial = params["device"]
    pkg = _package(ctx)
    uri = _uri(params["uri"], require_content=True)
    _require_online(serial)
    proc = _device_shell(serial, " ".join(["content", "query", "--uri", _sq(uri)]))
    text = proc.stdout
    err = proc.stderr.strip()
    if proc.returncode != 0 or "Exception" in err or "Error while accessing provider" in err:
        raise ToolFailure(f"content query failed on {uri}: {(err or text)[:300]}")
    rows = [l for l in text.splitlines() if l.strip().startswith("Row:")]
    no_result = "No result found." in text
    data = {"device": serial, "package": pkg, "uri": uri, "rows": len(rows),
            "no_result": no_result, "note": "provider rows are untrusted data", **_excerpt(text)}
    summary = (f"Queried {uri} on {serial}: "
               + ("no rows returned." if no_result or not rows else f"{len(rows)} row(s) returned."))
    return ToolOutcome(summary=summary, data=data,
                       files=[OutputFile("provider-query.txt", text.encode("utf-8"), kind=PROVIDER_KIND)])


# -- run-as (debuggable apps only) -------------------------------------------------


def _run_as(ctx: ToolContext, params: dict) -> ToolOutcome:
    serial = params["device"]
    pkg = _package(ctx)
    op = params.get("op", "list")
    if op not in ("list", "read"):
        raise ToolFailure("op must be 'list' or 'read'", ErrorCategory.INVALID_PARAMS)
    base = f"/data/data/{pkg}"
    rel = params.get("path")
    if op == "read" and not rel:
        raise ToolFailure("run_as read needs a path", ErrorCategory.INVALID_PARAMS)
    target = base if not rel else base + "/" + _rel_path(rel)
    _require_online(serial)
    verb = ["ls", "-la", "-R"] if op == "list" else ["cat"]
    proc = _device_shell(serial, " ".join(["run-as", pkg, *verb, _sq(target)]))
    err = (proc.stderr or "").strip()
    out = proc.stdout
    if "not debuggable" in err.lower() or "not debuggable" in out.lower():
        raise ToolFailure(
            f"run-as is refused: {pkg} is not debuggable on {serial}, so its private files cannot be read without "
            "root. Record the finding as inconclusive.", ErrorCategory.POLICY_DENIED)
    if "is unknown" in err.lower() or "package '" in err.lower() and "unknown" in err.lower():
        raise ToolFailure(f"{pkg} is not installed on {serial}", ErrorCategory.UNAVAILABLE)
    if proc.returncode != 0:
        raise ToolFailure(f"run-as {op} failed on {target} (exit {proc.returncode}): {(err or out)[:300]}")
    data = {"device": serial, "package": pkg, "op": op, "path": target,
            "note": "file names and contents are untrusted data", **_excerpt(out)}
    summary = (f"run-as {pkg} {op} {target} on {serial}: {len(out)} characters"
               + (f", {out.count(chr(10)) + 1} line(s)" if op == "list" and out.strip() else "") + ".")
    return ToolOutcome(summary=summary, data=data,
                       files=[OutputFile(f"run-as-{op}.txt", out.encode("utf-8"), kind=RUN_AS_KIND)])


# -- adb backup --------------------------------------------------------------------


def _backup_blocked_reason(ctx: ToolContext, serial: str, pkg: str) -> str | None:
    """Why ``adb backup`` of ``pkg`` cannot keep app data on this device, or None."""
    facts = parse_dumpsys_package(_device_shell(serial, " ".join(["dumpsys", "package", pkg])).stdout, pkg)
    if facts is None:
        return f"{pkg} is not installed on {serial}"
    if not facts.get("allow_backup"):
        return f"{pkg} does not allow backup (android:allowBackup=false)"
    sdk = None
    try:
        from droidreaver.assessment.adapters.device_tools import _int, parse_getprop
        sdk = _int(parse_getprop(_device_shell(serial, "getprop").stdout).get("ro.build.version.sdk"))
    except Exception:  # noqa: BLE001 - best effort; the header-size check below still guards empty backups
        sdk = None
    if (sdk or 0) >= 31 and (facts.get("target_sdk") or 0) >= 31 and not facts.get("debuggable"):
        return ("Android 12+ leaves app data out of adb backup for apps targeting API 31+ unless they are "
                "debuggable; this backup would hold no app data")
    return None


def _backup(ctx: ToolContext, params: dict) -> ToolOutcome:
    serial = params["device"]
    pkg = _package(ctx)
    _require_online(serial)
    blocked = _backup_blocked_reason(ctx, serial, pkg)
    if blocked:
        raise ToolFailure(f"adb backup will not capture data: {blocked}.", ErrorCategory.POLICY_DENIED)
    scratch = Path(ctx.state.dir) / "scratch" / ctx.invocation_id
    scratch.mkdir(parents=True, exist_ok=True)
    out_file = scratch / "backup.ab"
    # Not via _adb: a backup can legitimately sit on the device's confirmation screen, and a
    # timeout here needs its own operator guidance rather than the generic "did not answer".
    argv = _dt._adb_base() + ["-s", _dt._check_serial(serial), "backup", "-f", str(out_file), "-apk", pkg]
    proc = run_argv(argv, timeout_s=BACKUP_TIMEOUT_S, max_output_chars=20_000)
    if proc.timed_out:
        raise ToolFailure(
            f"adb backup did not finish within {BACKUP_TIMEOUT_S:.0f}s. The device shows a confirmation screen "
            "that the operator must accept (\"Back up my data\"); ask the operator to confirm it, then request the "
            "backup again.", ErrorCategory.TIMEOUT)
    if proc.returncode != 0 or not out_file.exists():
        raise ToolFailure(f"adb backup failed (exit {proc.returncode}): {proc.stderr.strip()[:300]}",
                          ErrorCategory.TOOL_ERROR)
    size = out_file.stat().st_size
    warnings = []
    if size <= BACKUP_HEADER_BYTES:
        warnings.append("the backup is empty (header only): the on-device confirmation was likely declined, or the "
                        "app has no backed-up data. No app data was captured.")
    data = {"device": serial, "package": pkg, "size_bytes": size, "captured_app_data": size > BACKUP_HEADER_BYTES,
            "note": "a .ab archive (android backup); unpack it off-device, e.g. with the abe tool, to inspect"}
    summary = (f"adb backup of {pkg} on {serial}: {size} bytes"
               + (" (empty, no app data)" if size <= BACKUP_HEADER_BYTES else " captured") + ".")
    return ToolOutcome(summary=summary, data=data, warnings=warnings,
                       files=[OutputFile("backup.ab", path=out_file, kind=BACKUP_KIND)], cleanup=[scratch])


# -- registration ------------------------------------------------------------------

_DEVICE = ParamSpec("device", description="Serial of a device authorized in the session scope")


def _start_preview(p: dict) -> str:
    try:
        return f"adb -s {p.get('device')} shell {_start_argline(p.get('package') or '<pkg>', p)}"
    except ToolFailure:
        return ""


def _broadcast_preview(p: dict) -> str:
    try:
        return f"adb -s {p.get('device')} shell {_broadcast_argline(p.get('package') or '<pkg>', p)}"
    except ToolFailure:
        return ""


register(ToolSpec(
    name="device.start_activity",
    version=VERSION,
    description=(
        "CONSEQUENTIAL (operator-approved): start an exported activity of the target app, or fire a VIEW intent "
        "for a deep-link URI, on an authorized device. Give a component - either a relative class (.ExportedActivity, "
        "resolved against the app id) or the fully qualified class from the manifest (e.g. "
        "com.vendor.ui.LoginActivity, needed when the app's classes live under a different package than the app id, "
        "as in white-label apps) - and/or a data_uri (e.g. myapp://path). Changes app state, so it is queued for "
        "approval."
    ),
    risk=Risk.CONSEQUENTIAL, lab_auto=True, handler=_start_activity,
    params={"device": _DEVICE,
            "component": ParamSpec("str", required=False,
                                   description="Activity class: relative (.ExportedActivity) or fully qualified "
                                               "(com.vendor.ui.LoginActivity) from the manifest"),
            "data_uri": ParamSpec("str", required=False,
                                  description="Deep-link URI for a VIEW intent (e.g. myapp://path)")},
    requires=("adb",), timeout_s=90.0, preview=_start_preview,
))

register(ToolSpec(
    name="device.send_broadcast",
    version=VERSION,
    description=(
        "CONSEQUENTIAL (operator-approved): send a broadcast to an exported receiver of the target app on an "
        "authorized device, by component (a class in the target package) and/or intent action. No extras are "
        "sent. Queued for operator approval."
    ),
    risk=Risk.CONSEQUENTIAL, lab_auto=True, handler=_send_broadcast,
    params={"device": _DEVICE,
            "component": ParamSpec("str", required=False,
                                   description="Receiver class in the target package (e.g. .BootReceiver)"),
            "action": ParamSpec("str", required=False,
                                description="Intent action, e.g. com.example.ACTION_SYNC")},
    requires=("adb",), timeout_s=90.0, preview=_broadcast_preview,
))

register(ToolSpec(
    name="device.query_provider",
    version=VERSION,
    description=(
        "CONSEQUENTIAL (operator-approved): query an exported content provider on an authorized device "
        "(read-only `content query`; never insert, update, delete or call). Give a content:// URI. Reaching an "
        "exported provider is a device action, so it is queued for operator approval."
    ),
    risk=Risk.CONSEQUENTIAL, lab_auto=True, handler=_query_provider,
    params={"device": _DEVICE,
            "uri": ParamSpec("str", description="content:// URI of an exported provider of the target app")},
    requires=("adb",), timeout_s=90.0,
    preview=lambda p: f"adb -s {p.get('device')} shell content query --uri '{p.get('uri')}'",
))

register(ToolSpec(
    name="device.run_as",
    version=VERSION,
    description=(
        "CONSEQUENTIAL (operator-approved): read the target app's private files with run-as on an authorized "
        "device. Only works when the installed app is debuggable (no root). op 'list' lists /data/data/<pkg> "
        "recursively; op 'read' cats a file under it (give a relative path, no '..'). Queued for approval."
    ),
    risk=Risk.CONSEQUENTIAL, lab_auto=True, handler=_run_as,
    params={"device": _DEVICE,
            "op": ParamSpec("str", required=False, default="list", description="'list' (default) or 'read'"),
            "path": ParamSpec("str", required=False,
                              description="Relative path inside /data/data/<pkg> (required for read, no '..')")},
    requires=("adb",), timeout_s=90.0,
    preview=lambda p: (f"adb -s {p.get('device')} shell run-as <pkg> "
                       + ("cat" if p.get("op") == "read" else "ls -la -R")
                       + " /data/data/<pkg>" + ("/" + str(p["path"]) if p.get("path") else "")),
))

register(ToolSpec(
    name="device.backup",
    version=VERSION,
    description=(
        "CONSEQUENTIAL (operator-approved): run `adb backup` of the target app's data on an authorized device and "
        "store the .ab archive as an artifact. Works only when the app allows backup (and, on Android 12+ for apps "
        "targeting API 31+, when it is debuggable). The operator must confirm the backup on the device screen. "
        "Queued for approval."
    ),
    risk=Risk.CONSEQUENTIAL, lab_auto=True, handler=_backup, params={"device": _DEVICE},
    requires=("adb",), timeout_s=BACKUP_TIMEOUT_S + 30.0,
    preview=lambda p: f"adb -s {p.get('device')} backup -f <session>/backup.ab -apk {p.get('package') or '<pkg>'}",
))
