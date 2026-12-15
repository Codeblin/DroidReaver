"""Read-only device tools and the capability probe (M6 slice 4, decisions D11 and D15).

``device.list``, ``device.probe``, ``device.dumpsys``, ``device.logcat`` and
``device.network`` look at an authorized device through the operator's adb.
They never change device or app state: nothing is installed, started, stopped,
pushed or reconfigured, and no root command is run.

Safety properties, enforced here rather than by the prompt:

* Every tool that touches a device takes a ``device`` parameter, so the gateway
  refuses any serial that is not in the session scope before the handler runs.
* adb is run through ``proc.run_argv`` (argv list, timeout, capped output). The
  core's ``device.adb_path`` finds adb, so the operator's configuration is reused.
* ``adb shell`` joins its arguments into one command line for the device's
  shell, so no model-written text is ever passed to it. Every device command is
  a fixed argv built here; the only variable parts are the scope's package name
  (validated against the application-ID pattern), integers, values from fixed
  allowlists, and device paths that match a strict pattern.
* Device output (properties, dumpsys, logcat) is untrusted data, like APK content.

The probe records what the device allows (emulator or physical, root, whether
the installed app is debuggable or allows backup, whether it is the APK in
scope) and, for each validation method of D11, whether it can be used and why
not. Methods that later slices build are listed as not built yet, so the agent
and the report are honest about what was not reached.
"""

from __future__ import annotations

import json
import re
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
from droidreaver.assessment.models import PACKAGE_RE, ErrorCategory, Risk
from droidreaver.assessment.proc import run_argv

VERSION = "1"
PROBE_KIND = "device-probe"
DUMPSYS_KIND = "device-dumpsys"
LOGCAT_KIND = "device-logcat"
CMD_TIMEOUT_S = 20.0
BIG_OUTPUT = 400_000  # getprop and dumpsys can be long; the tool result itself stays small
LOGCAT_DEFAULT = 500
LOGCAT_MAX = 2000
LOGCAT_TAIL = 60
LINE_CHARS = 240
EXCERPT_CHARS = 4000

# Fixed dumpsys sections, each filtered to the target package.
DUMPSYS_SECTIONS: dict[str, tuple[str, ...]] = {
    "package": ("dumpsys", "package"),
    "services": ("dumpsys", "activity", "services"),
    "providers": ("dumpsys", "activity", "providers"),
}

_SERIAL_RE = re.compile(r"^[A-Za-z0-9._:\-\[\]]{1,128}$")
_DEVICE_APK_RE = re.compile(r"^/[A-Za-z0-9._/=+~\-]{1,400}\.apk$")
_PROP_RE = re.compile(r"^\[([^\]]+)\]: \[(.*)\]$")


# -- adb ---------------------------------------------------------------------------


def _adb_base() -> list[str]:
    """argv prefix for adb, found the way the core finds it (``adb_path`` in droidreaver.toml, PATH, managed)."""
    from droidreaver.config import default_config_path, load_config
    from droidreaver.device import DeviceError, adb_path

    try:
        return [adb_path(load_config(default_config_path()))]
    except DeviceError as e:
        raise ToolFailure(str(e), ErrorCategory.UNAVAILABLE) from None


def _check_serial(serial: str) -> str:
    if not _SERIAL_RE.match(serial or ""):
        raise ToolFailure(f"not a device serial: {serial!r}", ErrorCategory.INVALID_PARAMS)
    return serial


def _adb(serial: str | None, *args: str, max_chars: int = BIG_OUTPUT, timeout_s: float = CMD_TIMEOUT_S):
    argv = _adb_base()
    if serial is not None:
        argv += ["-s", _check_serial(serial)]
    argv += list(args)
    proc = run_argv(argv, timeout_s=timeout_s, max_output_chars=max_chars)
    if proc.timed_out:
        raise ToolFailure(f"adb {' '.join(args[:3])} did not answer within {timeout_s:.0f}s", ErrorCategory.TIMEOUT)
    return proc


def _shell(serial: str, *args: str, **kw):
    for a in args:  # defence in depth: nothing that a device shell would interpret
        if not re.fullmatch(r"[A-Za-z0-9._/=:+~,\-\[\]]+", a):
            raise ToolFailure(f"refusing unsafe device argument {a!r}", ErrorCategory.INTERNAL)
    return _adb(serial, "shell", *args, **kw)


def _require_online(serial: str) -> None:
    proc = _adb(serial, "get-state", max_chars=2000)
    state = proc.stdout.strip()
    if proc.returncode != 0 or state != "device":
        why = state or (proc.stderr.strip().splitlines() or ["not found"])[-1]
        raise ToolFailure(f"device {serial} is not available ({why[:200]}). Connect it and check `adb devices`.",
                          ErrorCategory.UNAVAILABLE)


def _package(ctx: ToolContext) -> str:
    pkg = ctx.session.scope.package_name
    if not PACKAGE_RE.match(pkg):  # validated at scope creation; checked again before it reaches a shell
        raise ToolFailure("scope package name is not a valid application ID", ErrorCategory.INTERNAL)
    return pkg


def _clip_line(line: str) -> str:
    line = line.rstrip()
    return line if len(line) <= LINE_CHARS else line[: LINE_CHARS - 1] + "…"


# -- parsing -----------------------------------------------------------------------


def parse_getprop(text: str) -> dict[str, str]:
    props: dict[str, str] = {}
    for line in text.splitlines():
        m = _PROP_RE.match(line.strip())
        if m:
            props[m.group(1)] = m.group(2)
    return props


def _int(value: Any) -> int | None:
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return None


def detect_emulator(props: dict[str, str]) -> tuple[bool, str]:
    for key in ("ro.kernel.qemu", "ro.boot.qemu"):
        if props.get(key) == "1":
            return True, f"{key}=1"
    hw = props.get("ro.hardware", "") or props.get("ro.boot.hardware", "")
    if hw in ("goldfish", "ranchu", "vbox86", "cutf_cvm"):
        return True, f"ro.hardware={hw}"
    model = props.get("ro.product.model", "")
    for marker in ("sdk_gphone", "Android SDK built for", "Emulator", "Genymotion"):
        if marker.lower() in model.lower():
            return True, f"ro.product.model={model}"
    return False, "no emulator properties (ro.kernel.qemu, ro.boot.qemu, ro.hardware)"


def parse_dumpsys_package(text: str, package: str) -> dict[str, Any] | None:
    """Facts about ``package`` from ``dumpsys package <pkg>``, or None when it is not installed."""
    lines = text.splitlines()
    start = next((i for i, l in enumerate(lines) if l.strip().startswith(f"Package [{package}]")), None)
    if start is None:
        return None
    indent = len(lines[start]) - len(lines[start].lstrip())
    block: list[str] = []
    for line in lines[start + 1:]:
        if line.strip() and len(line) - len(line.lstrip()) <= indent:
            break
        block.append(line)
    out: dict[str, Any] = {"flags": [], "private_flags": []}
    for raw in block:
        line = raw.strip()
        for key, name in (("versionCode=", "version_code"), ("minSdk=", "min_sdk"), ("targetSdk=", "target_sdk")):
            m = re.search(re.escape(key) + r"(\d+)", line)
            if m and name not in out:
                out[name] = int(m.group(1))
        if line.startswith("versionName="):
            out["version_name"] = line.split("=", 1)[1]
        elif line.startswith("flags=["):
            out["flags"] = line[len("flags=["):].rstrip("]").split()
        elif line.startswith("privateFlags=["):
            out["private_flags"] = line[len("privateFlags=["):].rstrip("]").split()
        elif line.startswith(("userId=", "appId=")) and out.get("uid") is None:
            # Older Android prints userId=, newer prints appId=.
            out["uid"] = _int(line.split("=", 1)[1].split()[0])
        elif line.startswith("firstInstallTime="):
            out["first_install"] = line.split("=", 1)[1]
        elif line.startswith("lastUpdateTime="):
            out["last_update"] = line.split("=", 1)[1]
        elif line.startswith("installerPackageName="):
            value = line.split("=", 1)[1].strip()
            out["installer"] = None if value in ("", "null") else value
    granted = []
    for raw in block:
        m = re.match(r"\s*([A-Za-z0-9_.]+): granted=true", raw)
        if m and m.group(1) not in granted:
            granted.append(m.group(1))
    out["granted_permissions"] = granted
    out["debuggable"] = "DEBUGGABLE" in out["flags"]
    out["allow_backup"] = "ALLOW_BACKUP" in out["flags"]
    return out


def _apk_paths(text: str) -> list[str]:
    paths = []
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("package:"):
            p = line[len("package:"):].strip()
            if _DEVICE_APK_RE.match(p) and ".." not in p:
                paths.append(p)
    return paths


# -- probe -------------------------------------------------------------------------


def _network_state(serial: str) -> dict[str, Any]:
    def setting(name: str) -> str | None:
        proc = _shell(serial, "settings", "get", "global", name, max_chars=2000)
        value = proc.stdout.strip()
        return value if proc.returncode == 0 and value and value != "null" else None

    airplane = setting("airplane_mode_on")
    route = _shell(serial, "ip", "route", "get", "1.1.1.1", max_chars=2000)
    route_text = (route.stdout + route.stderr).strip()
    has_route = route.returncode == 0 and " dev " in f" {route_text} " and "unreachable" not in route_text
    m = re.search(r"\bdev (\S+)", route_text)
    return {
        "airplane_mode": airplane == "1" if airplane is not None else None,
        "default_route": has_route,
        "route_interface": m.group(1) if (m and has_route) else None,
        "http_proxy": setting("http_proxy"),
        "private_dns_mode": setting("private_dns_mode"),
        "note": "route lookup only; nothing was sent over the network",
    }


def _method(mid: str, title: str, possible: bool, reason: str, built: bool) -> dict[str, Any]:
    if not possible:
        status = "unavailable"
    elif built:
        status = "available"
    else:
        status = "not-built"
        reason = f"{reason} Not built yet in DroidReaver (later M6 slice)."
    return {"id": mid, "title": title, "status": status, "possible_on_device": possible, "built": built,
            "reason": reason}


def validation_methods(probe: dict[str, Any]) -> list[dict[str, Any]]:
    """D11: each validation method, whether this device allows it, and why not."""
    app = probe.get("app") or {}
    installed = bool(app.get("installed"))
    root = probe.get("root") or {}
    rooted = bool(root.get("available"))
    sdk = (probe.get("identity") or {}).get("sdk")
    not_installed = ("the target app is not installed on the device (the operator installs it; the agent "
                     "never installs apps)")
    out = [_method("device-read", "Read-only device checks: probe, package state, app logcat, network state",
                   True, "The device is connected and authorized in scope.", True)]
    out.append(_method(
        "app-actions", "Approved actions: start an exported activity or deep link, send a broadcast, query an "
        "exported provider (target only, each approved by the operator)",
        installed, "The target app is installed." if installed else not_installed, False))
    if not installed:
        out.append(_method("run-as", "run-as <package>: read app-private files of a debuggable app",
                           False, not_installed, False))
    elif app.get("debuggable"):
        out.append(_method("run-as", "run-as <package>: read app-private files of a debuggable app",
                           True, "The installed app is debuggable.", False))
    else:
        out.append(_method("run-as", "run-as <package>: read app-private files of a debuggable app",
                           False, "the installed app is not debuggable, so run-as is refused", False))
    backup_title = "adb backup of app data (allowBackup)"
    if not installed:
        out.append(_method("adb-backup", backup_title, False, not_installed, False))
    elif not app.get("allow_backup"):
        out.append(_method("adb-backup", backup_title, False, "the installed app does not allow backup", False))
    elif (sdk or 0) >= 31 and (app.get("target_sdk") or 0) >= 31 and not app.get("debuggable"):
        out.append(_method("adb-backup", backup_title, False,
                           "Android 12+ leaves app data out of adb backup for apps targeting API 31+ unless they "
                           "are debuggable", False))
    else:
        out.append(_method("adb-backup", backup_title, True, "The installed app allows backup.", False))
    no_root = "no root: adbd does not run as root and no su binary was found"
    out.append(_method("root-storage", "Read app-private storage as root", installed and rooted,
                       (not_installed if not installed else
                        f"Root looks available ({root.get('how')}); not tested." if rooted else no_root), False))
    if not rooted:
        out.append(_method("frida", "Frida hooks (SSL pinning and root-detection bypass via the core scripts)",
                           False, no_root, False))
    elif not probe.get("frida_server_running"):
        out.append(_method("frida", "Frida hooks (SSL pinning and root-detection bypass via the core scripts)",
                           False, "frida-server is not running on the device", False))
    else:
        out.append(_method("frida", "Frida hooks (SSL pinning and root-detection bypass via the core scripts)",
                           installed, "frida-server is running." if installed else not_installed, False))
    return out


def _probe(ctx: ToolContext, params: dict) -> ToolOutcome:
    serial = params["device"]
    pkg = _package(ctx)
    _require_online(serial)
    warnings: list[str] = []

    props = parse_getprop(_shell(serial, "getprop").stdout)
    emulator, emulator_why = detect_emulator(props)
    identity = {
        "serial": serial,
        "manufacturer": props.get("ro.product.manufacturer"),
        "model": props.get("ro.product.model"),
        "android": props.get("ro.build.version.release"),
        "sdk": _int(props.get("ro.build.version.sdk")),
        "build_type": props.get("ro.build.type"),
        "abi": props.get("ro.product.cpu.abi"),
        "ro_debuggable": props.get("ro.debuggable") == "1",
        "security_patch": props.get("ro.build.version.security_patch"),
        "emulator": emulator,
        "emulator_reason": emulator_why,
    }

    uid = _shell(serial, "id", max_chars=2000).stdout
    adbd_root = "uid=0(" in uid or uid.strip().startswith("uid=0 ")
    su = _shell(serial, "which", "su", max_chars=2000)
    su_path = su.stdout.strip().splitlines()[0] if su.returncode == 0 and su.stdout.strip() else None
    how = "adbd runs as root" if adbd_root else (f"su binary at {su_path}" if su_path else None)
    root = {"available": bool(how), "adbd_root": adbd_root, "su_path": su_path, "how": how,
            "note": "detected from `id` and `which su` only; no root command was run"}

    paths = _apk_paths(_shell(serial, "pm", "path", pkg, max_chars=20_000).stdout)
    app: dict[str, Any] = {"package": pkg, "installed": bool(paths)}
    if paths:
        app["apk_files"] = len(paths)
        facts = parse_dumpsys_package(_shell(serial, "dumpsys", "package", pkg).stdout, pkg) or {}
        app.update({k: facts.get(k) for k in ("version_code", "version_name", "min_sdk", "target_sdk", "debuggable",
                                              "allow_backup", "first_install", "last_update", "installer", "uid")})
        base = next((p for p in paths if p.endswith("/base.apk")), paths[0])
        digest = _shell(serial, "sha256sum", base, max_chars=4000)
        sha = digest.stdout.strip().split()[0].lower() if digest.returncode == 0 and digest.stdout.strip() else ""
        app["base_apk_sha256"] = sha if re.fullmatch(r"[0-9a-f]{64}", sha) else None
        scope_sha = ctx.session.scope.apk_sha256
        if app["base_apk_sha256"] is None:
            app["matches_scope"] = None
            warnings.append("could not hash the installed APK; it is not known whether it is the APK in scope")
        else:
            app["matches_scope"] = app["base_apk_sha256"] == scope_sha
            if not app["matches_scope"]:
                why = (" (the app is installed as split APKs; base.apk differs from a single-file APK)"
                       if len(paths) > 1 else "")
                warnings.append("the installed app is NOT the APK in scope" + why + "; device evidence describes "
                                "another build")
    else:
        warnings.append(f"{pkg} is not installed on {serial}; app checks on the device are not possible")

    frida = _shell(serial, "pidof", "frida-server", max_chars=2000)
    network = _network_state(serial)
    if ctx.session.scope.network.value == "none" and network["default_route"] and not network["airplane_mode"]:
        warnings.append("the device has a network route while the scope's network policy is none; read-only tools "
                        "send nothing, but an app started on it could reach its real backend")

    probe = {"device": serial, "identity": identity, "root": root, "app": app,
             "frida_server_running": frida.returncode == 0 and bool(frida.stdout.strip()), "network": network}
    probe["methods"] = validation_methods(probe)
    usable = [m["id"] for m in probe["methods"] if m["status"] == "available"]
    later = [m["id"] for m in probe["methods"] if m["status"] == "not-built"]
    blocked = [m["id"] for m in probe["methods"] if m["status"] == "unavailable"]
    kind = "emulator" if emulator else "physical device"
    summary = (f"{serial}: {kind}, Android {identity['android'] or '?'} (API {identity['sdk'] or '?'}), "
               f"root {'yes (' + how + ')' if how else 'no'}; "
               + (f"{pkg} {app.get('version_name') or ''} installed"
                  + (", debuggable" if app.get("debuggable") else "")
                  + (", allowBackup" if app.get("allow_backup") else "")
                  + {True: ", matches the APK in scope", False: ", DIFFERENT from the APK in scope",
                     None: ", match with scope unknown"}[app.get("matches_scope")]
                  if paths else f"{pkg} not installed")
               + f". Methods available: {', '.join(usable) or 'none'}; possible but not built: "
               f"{', '.join(later) or 'none'}; unavailable: {', '.join(blocked) or 'none'}.")
    return ToolOutcome(
        summary=summary,
        data=probe,
        warnings=warnings,
        files=[OutputFile("device-probe.json", json.dumps(probe, indent=2).encode(), kind=PROBE_KIND)],
    )


def latest_probes(state: Any) -> dict[str, dict[str, Any]]:
    """The latest successful ``device.probe`` invocation per serial."""
    out: dict[str, dict[str, Any]] = {}
    for r in state.invocations():
        if r["tool"] == "device.probe" and r["status"] == "ok":
            serial = (r.get("data") or {}).get("device")
            if serial:
                out[serial] = r
    return out


# -- other tools -------------------------------------------------------------------


def _list(ctx: ToolContext, params: dict) -> ToolOutcome:
    proc = _adb(None, "devices", max_chars=20_000)
    if proc.returncode != 0:
        raise ToolFailure(f"adb devices failed: {proc.stderr.strip()[:300]}")
    seen: dict[str, str] = {}
    for line in proc.stdout.splitlines()[1:]:
        parts = line.split()
        if len(parts) >= 2 and _SERIAL_RE.match(parts[0]):
            seen[parts[0]] = parts[1]
    permitted = ctx.session.scope.permitted_devices
    devices = [{"serial": s, "state": seen.get(s, "not connected")} for s in permitted]
    others = len([s for s in seen if s not in permitted])
    summary = ("Authorized devices: " + (", ".join(f"{d['serial']} ({d['state']})" for d in devices) or "none")
               + (f". {others} other connected device(s) are not in scope and are not shown." if others else "."))
    return ToolOutcome(summary=summary, data={"devices": devices, "other_devices_not_in_scope": others})


def _dumpsys(ctx: ToolContext, params: dict) -> ToolOutcome:
    serial = params["device"]
    section = params.get("section", "package")
    if section not in DUMPSYS_SECTIONS:
        raise ToolFailure(f"section must be one of: {', '.join(DUMPSYS_SECTIONS)}", ErrorCategory.INVALID_PARAMS)
    pkg = _package(ctx)
    _require_online(serial)
    proc = _shell(serial, *DUMPSYS_SECTIONS[section], pkg)
    if proc.returncode != 0:
        raise ToolFailure(f"dumpsys {section} failed (exit {proc.returncode}): {proc.stderr.strip()[:300]}")
    text = proc.stdout
    data: dict[str, Any] = {"device": serial, "section": section, "chars": len(text)}
    warnings = []
    if section == "package":
        facts = parse_dumpsys_package(text, pkg)
        if facts is None:
            warnings.append(f"{pkg} is not installed on {serial}")
        data["package"] = facts
    data["excerpt"] = text[:EXCERPT_CHARS]
    if len(text) > EXCERPT_CHARS:
        data["excerpt_note"] = "first characters only; read the rest from the artifact with artifact_read"
    summary = f"dumpsys {section} for {pkg} on {serial}: {len(text)} characters stored." + (
        f" {warnings[0]}." if warnings else "")
    return ToolOutcome(summary=summary, data=data, warnings=warnings,
                       files=[OutputFile(f"dumpsys-{section}.txt", text.encode("utf-8"), kind=DUMPSYS_KIND)])


def _logcat(ctx: ToolContext, params: dict) -> ToolOutcome:
    serial = params["device"]
    lines = params.get("lines", LOGCAT_DEFAULT)
    if not 1 <= lines <= LOGCAT_MAX:
        raise ToolFailure(f"lines must be 1..{LOGCAT_MAX}", ErrorCategory.INVALID_PARAMS)
    pkg = _package(ctx)
    _require_online(serial)
    pids = _shell(serial, "pidof", pkg, max_chars=2000)
    pid = _int((pids.stdout.split() or [""])[0]) if pids.returncode == 0 else None
    if pid is None:
        raise ToolFailure(
            f"{pkg} is not running on {serial}. Starting the app changes device state and is not available to "
            "the agent yet; ask the operator to start it, then read the log again.", ErrorCategory.UNAVAILABLE)
    proc = _adb(serial, "logcat", "-d", "-v", "threadtime", f"--pid={pid}", "-t", str(lines),
                max_chars=LOGCAT_MAX * 1024)
    if proc.returncode != 0:
        raise ToolFailure(f"logcat failed (exit {proc.returncode}): {proc.stderr.strip()[:300]}")
    text = proc.stdout
    log_lines = [l for l in text.splitlines() if l.strip() and not l.startswith("--------- beginning of")]
    levels: dict[str, int] = {}
    for l in log_lines:
        parts = l.split()
        if len(parts) > 4 and len(parts[4]) == 1:
            levels[parts[4]] = levels.get(parts[4], 0) + 1
    tail = [_clip_line(l) for l in log_lines[-LOGCAT_TAIL:]]
    data = {"device": serial, "pid": pid, "lines": len(log_lines), "by_level": dict(sorted(levels.items())),
            "last_lines": tail, "note": "log text comes from the app and the device: untrusted data"}
    summary = (f"logcat for {pkg} (pid {pid}) on {serial}: {len(log_lines)} line(s)"
               + (", " + ", ".join(f"{k} {v}" for k, v in sorted(levels.items())) if levels else "")
               + f". Last {len(tail)} shown; the full log is stored.")
    return ToolOutcome(summary=summary, data=data,
                       files=[OutputFile("logcat.txt", text.encode("utf-8"), kind=LOGCAT_KIND)])


def _network(ctx: ToolContext, params: dict) -> ToolOutcome:
    serial = params["device"]
    _require_online(serial)
    net = _network_state(serial)
    warnings = []
    if ctx.session.scope.network.value == "none" and net["default_route"] and not net["airplane_mode"]:
        warnings.append("the device has a network route while the scope's network policy is none")
    summary = (f"{serial}: airplane mode {'on' if net['airplane_mode'] else 'off' if net['airplane_mode'] is False else '?'}, "
               f"default route {'yes via ' + str(net['route_interface']) if net['default_route'] else 'no'}, "
               f"global proxy {net['http_proxy'] or 'none'}, private DNS {net['private_dns_mode'] or 'default'}.")
    return ToolOutcome(summary=summary, data={"device": serial, **net}, warnings=warnings)


_DEVICE = ParamSpec("device", description="Serial of a device authorized in the session scope")

register(ToolSpec(
    name="device.list",
    version=VERSION,
    description="List the devices authorized in the session scope and whether adb sees them connected.",
    risk=Risk.READ_ONLY, handler=_list, requires=("adb",), timeout_s=30.0,
))

register(ToolSpec(
    name="device.probe",
    version=VERSION,
    description=(
        "Capability probe of an authorized device (read-only): emulator or physical, Android version, root, "
        "whether the target app is installed, debuggable, allows backup and matches the APK in scope, network "
        "state, and which validation methods the device allows, with the reason for each one it does not."
    ),
    risk=Risk.READ_ONLY, handler=_probe, params={"device": _DEVICE}, requires=("adb",), timeout_s=180.0,
))

register(ToolSpec(
    name="device.dumpsys",
    version=VERSION,
    description=(
        "dumpsys output for the target app on an authorized device, stored as an artifact: package (version, "
        "flags, permissions and their grants, components), services or providers."
    ),
    risk=Risk.READ_ONLY, handler=_dumpsys,
    params={"device": _DEVICE,
            "section": ParamSpec("str", required=False, default="package",
                                 description="One of: " + ", ".join(DUMPSYS_SECTIONS) + " (default package)")},
    requires=("adb",), timeout_s=60.0,
))

register(ToolSpec(
    name="device.logcat",
    version=VERSION,
    description=(
        "Recent log lines of the running target app only (filtered by its process ID) from an authorized device. "
        "Fails if the app is not running; the agent cannot start it."
    ),
    risk=Risk.READ_ONLY, handler=_logcat,
    params={"device": _DEVICE,
            "lines": ParamSpec("int", required=False, default=LOGCAT_DEFAULT,
                               description=f"Most recent lines to read, 1..{LOGCAT_MAX} (default {LOGCAT_DEFAULT})")},
    requires=("adb",), timeout_s=60.0,
))

register(ToolSpec(
    name="device.network",
    version=VERSION,
    description="Network state of an authorized device: airplane mode, default route, global proxy, private DNS. "
                "Sends nothing over the network.",
    risk=Risk.READ_ONLY, handler=_network, params={"device": _DEVICE}, requires=("adb",), timeout_s=60.0,
))
