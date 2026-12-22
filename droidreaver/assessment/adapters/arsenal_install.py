"""``arsenal.install`` — operator-approved install of a registry-vetted tool.

The agent never installs arbitrary software and never chooses a source. This tool lets it
*request* the installation of a tool that is already defined in ``droidreaver/registry.py``, by
name only. The source, version pin and checksum are whatever the registry declares; the install
runs through the same ``installer.install_tool`` an operator uses by hand (TLS, SHA-256 where
available, path-traversal-safe extraction).

Three gates, enforced before the operator is ever asked (see ``installable_problem``):

1. The session must opt in (``scope.allow_tool_install``). This is a separate allowance from
   target-backend egress: install egress is governed by this flag alone, so installs are refused
   when it is off even if a lab host is in scope.
2. The name must be a real registry tool, and not a ``manual``/GUI install.
3. The tool must be in the curated, non-device-mutating subset (analysis and decoder tooling);
   device drivers and dynamic-instrumentation tooling are excluded.

It is CONSEQUENTIAL, so every install is queued for per-install operator approval (never
lab-auto-approved).
"""

from __future__ import annotations

import json
from typing import Any

from droidreaver.assessment.gateway import (
    ParamSpec,
    ToolContext,
    ToolFailure,
    ToolOutcome,
    ToolSpec,
    register,
)
from droidreaver.assessment.models import ErrorCategory, Risk

VERSION = "1"
# Generous: a cold install may download a large release archive (Ghidra) and run pip.
TIMEOUT_S = 1800.0

# The curated, installable subset: analysis and decoder tooling that reads files and never drives
# or mutates a device. Device drivers (``device_adb``), dynamic instrumentation
# (``dynamic_analysis``), network recon (``network``) and traffic interception
# (``traffic_interception``) are deliberately excluded.
INSTALLABLE_CATEGORIES = frozenset(
    {"static_analysis", "apk_manipulation", "data_storage", "automated_scanners"}
)


def _source(tool: Any) -> str:
    """A short, legible description of where the install comes from (for the approval preview)."""
    method = tool.install_method
    if method == "github_release" or tool.github_repo:
        return f"GitHub release {tool.github_repo}"
    if method == "pip" and tool.pip_package:
        return f"PyPI {tool.pip_package}"
    if method == "npm" and tool.npm_package:
        return f"npm {tool.npm_package}"
    if method in ("apt", "brew"):
        pkg = tool.apt_package or tool.brew_package or tool.name
        return f"system package {pkg}"
    if method == "direct" and tool.download_url_template:
        return "direct vendor download"
    if method == "git" and tool.github_repo:
        return f"git clone {tool.github_repo}"
    return method


def installable_problem(name: str, scope: Any) -> str | None:
    """Why ``name`` may NOT be installed by the agent in this session, or None when it may.

    Enforced by the gateway's ``tool`` param type *before* the operator is asked, so a disallowed
    install is refused rather than queued.
    """
    from droidreaver.registry import get_tool

    if not getattr(scope, "allow_tool_install", False):
        return (
            "agent-triggered tool install is not enabled for this session "
            "(start it with --allow-tool-install to allow installing registry-vetted tools)"
        )
    try:
        tool = get_tool(name)
    except KeyError:
        return f"{name!r} is not a DroidReaver registry tool"
    if tool.install_method == "manual":
        return f"{name} is a manual/GUI install and cannot be installed automatically"
    if tool.category not in INSTALLABLE_CATEGORIES:
        return (
            f"{name} ({tool.category}) is outside the installable subset: only analysis and "
            "decoder tooling may be installed, never device-mutating tooling"
        )
    return None


def _runnable_diagnostic(tool: Any, cfg: dict) -> str:
    """Describe what the install produced vs what detection looks for.

    Called only when an install ran without error yet the tool is not runnable. It inventories the
    tool's install dir so the operator can see immediately whether the archive's executable is named
    differently from ``binary_name`` (the usual cause of an install that "succeeds" but never links a
    runnable wrapper), instead of a silent not-installed.
    """
    from droidreaver.config import install_dir
    from droidreaver.runtime import detect_platform

    name = tool.name
    binary = tool.binary_name or name
    if detect_platform() == "windows":
        wanted = ", ".join(f"{binary}{s}" for s in ("", ".exe", ".bat", ".cmd"))
    else:
        wanted = binary
    tool_dir = install_dir(cfg) / name
    bin_dir = tool_dir / "bin"
    extracted = tool_dir / "extracted"

    def _top(d) -> str:
        try:
            names = sorted(p.name + ("/" if p.is_dir() else "") for p in d.iterdir())
        except OSError:
            return "(absent)"
        if not names:
            return "(empty)"
        return ", ".join(names[:20]) + (f", … (+{len(names) - 20} more)" if len(names) > 20 else "")

    return (
        f"no runnable {binary!r} was linked into {bin_dir}. "
        f"bin dir holds: {_top(bin_dir)}. extracted archive at {extracted} holds: {_top(extracted)}. "
        f"detection looks for one of [{wanted}] in the bin dir — if the archive's executable has a "
        f"different name, update the registry entry's binary_name/cli_aliases to match."
    )


def _handler(ctx: ToolContext, params: dict) -> ToolOutcome:
    from droidreaver.assessment.gateway import _default_prereq_check
    from droidreaver.config import default_config_path, load_config
    from droidreaver.installer import InstallError, get_tool_version, install_tool
    from droidreaver.registry import get_tool

    name = str(params["tool"])
    # Defense in depth: the gateway already enforced this via the ``tool`` param type.
    problem = installable_problem(name, ctx.session.scope)
    if problem:
        raise ToolFailure(problem, ErrorCategory.OUT_OF_SCOPE)

    tool = get_tool(name)
    cfg = load_config(default_config_path())
    try:
        install_tool(name, cfg)
    except InstallError as e:
        raise ToolFailure(f"install of {name} failed: {str(e).splitlines()[0]}",
                          ErrorCategory.UNAVAILABLE) from e

    # Success means the tool is actually runnable through the arsenal, verified with the *same*
    # check arsenal.list and the gateway use (``_default_prereq_check``). An install that downloads
    # and extracts but links no runnable wrapper must report a precise error, never a silent success
    # that later shows up as "not installed" in arsenal.list.
    if not _default_prereq_check(name):
        raise ToolFailure(f"install of {name} ran but the tool is not runnable: "
                          + _runnable_diagnostic(tool, cfg), ErrorCategory.UNAVAILABLE)

    version = get_tool_version(tool, cfg)
    source = _source(tool)
    data = {
        "tool": name,
        "install_method": tool.install_method,
        "source": source,
        "version": version or "",
        "satisfied": True,
    }
    meta = json.dumps(data, indent=2).encode("utf-8")
    ver = f" (version {version})" if version else ""
    summary = f"Installed {name}{ver} via {source}. It is now runnable through the arsenal."
    if name == "ghidra":
        # Installed is not enough: without its JDK every native.investigate call would fail.
        from droidreaver.ghidra import missing_jdk

        problem = missing_jdk(cfg)
        if problem:
            summary += f" Not usable yet, the operator must act: {problem}"
    from droidreaver.assessment.gateway import OutputFile

    return ToolOutcome(
        summary=summary,
        data=data,
        files=[OutputFile("install.json", meta, kind="install-record")],
    )


SPEC = register(
    ToolSpec(
        name="arsenal.install",
        version=VERSION,
        description="Install a DroidReaver registry-vetted tool by name (e.g. a decoder radare2 "
                    "needs). Consequential and operator-approved; only analysis/decoder tools, never "
                    "device-mutating tooling; the source and checksum are fixed by the registry.",
        risk=Risk.CONSEQUENTIAL,
        handler=_handler,
        params={
            "tool": ParamSpec("tool", description="Name of a registry tool to install, e.g. ilspy"),
        },
        preview=lambda p: f"install {p['tool']} (registry-vetted, source fixed by DroidReaver)",
        timeout_s=TIMEOUT_S,
    )
)
