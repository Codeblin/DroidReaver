"""Locate Ghidra and a JDK that can run it.

DroidReaver installs Ghidra (``droidreaver install ghidra``) but not Java. Which JDK Ghidra needs
changes between releases (21 for 12.1, 25 for 12.2), so the requirement is read from the installed
copy's ``application.properties`` rather than hard-coded.
"""

from __future__ import annotations

import os
import re
from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from droidreaver.config import get_setting, install_dir
from droidreaver.utils import PROBE_CMD_TIMEOUT, detect_platform, run_cmd, which

ENV_INSTALL_DIR = "GHIDRA_INSTALL_DIR"
_PROPERTIES = Path("Ghidra") / "application.properties"
_32BIT_ARCHES = frozenset({"x86", "i386", "i586", "i686", "arm", "arm32"})


@dataclass(frozen=True)
class JavaRequirement:
    minimum: int
    maximum: int | None = None

    def accepts(self, major: int) -> bool:
        return major >= self.minimum and (self.maximum is None or major <= self.maximum)


def managed_install_dir(config: dict[str, Any]) -> Path | None:
    """The Ghidra folder that ``droidreaver install ghidra`` unpacked, if there is one."""
    extracted = install_dir(config) / "ghidra" / "extracted"
    try:
        for child in sorted(extracted.iterdir()):
            if (child / _PROPERTIES).is_file() and (child / "support").is_dir():
                return child.resolve()
    except OSError:
        pass
    return None


def resolve_install_dir(config: dict[str, Any], env: Mapping[str, str]) -> Path | None:
    """``GHIDRA_INSTALL_DIR`` when the operator set it, otherwise the managed install."""
    explicit = env.get(ENV_INSTALL_DIR, "").strip()
    return Path(explicit) if explicit else managed_install_dir(config)


def _major(version: str) -> int | None:
    match = re.match(r"(?:1\.)?(\d+)", version.strip())
    return int(match.group(1)) if match else None


def java_requirement(ghidra_dir: Path) -> JavaRequirement | None:
    """The JDK range this Ghidra declares, or None when it cannot be read."""
    try:
        text = (ghidra_dir / _PROPERTIES).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    props = dict(line.split("=", 1) for line in text.splitlines() if "=" in line)
    minimum = _major(props.get("application.java.min", ""))
    if minimum is None:
        return None
    return JavaRequirement(minimum, _major(props.get("application.java.max", "")))


def _jdk_major(home: Path) -> int | None:
    """Major version of a 64-bit JDK at ``home``; None for a JRE, 32-bit Java or anything else."""
    suffix = ".exe" if detect_platform() == "windows" else ""
    if not all((home / "bin" / f"{name}{suffix}").is_file() for name in ("java", "javac")):
        return None
    try:
        text = (home / "release").read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    release = {k.strip(): v.strip().strip('"')
               for k, v in (line.split("=", 1) for line in text.splitlines() if "=" in line)}
    if release.get("OS_ARCH", "").lower() in _32BIT_ARCHES:
        return None
    return _major(release.get("JAVA_VERSION", ""))


def _home_of(java: str) -> Path | None:
    """Ask a java launcher for its home: on Windows the one on PATH is often a shim."""
    exe = which(java)
    if not exe:
        return None
    result = run_cmd([exe, "-XshowSettings:properties", "-version"], timeout=PROBE_CMD_TIMEOUT)
    match = re.search(r"^\s*java\.home = (.+?)\s*$", (result.stderr or "") + (result.stdout or ""), re.M)
    return Path(match.group(1)) if match else None


def _standard_jdk_homes(env: Mapping[str, str]) -> Iterator[Path]:
    """JDKs in the usual install locations (an older Java is often first on PATH)."""
    plat = detect_platform()
    if plat == "windows":
        roots = [Path(base) / vendor
                 for base in (env.get("ProgramFiles"), env.get("ProgramW6432")) if base
                 for vendor in ("Eclipse Adoptium", "Microsoft", "Java", "Amazon Corretto", "Zulu")]
        inner = Path()
    elif plat == "macos":
        roots = [Path("/Library/Java/JavaVirtualMachines"),
                 Path.home() / "Library/Java/JavaVirtualMachines"]
        inner = Path("Contents/Home")
    else:
        roots = [Path("/usr/lib/jvm")]
        inner = Path()
    roots.append(Path.home() / ".jdks")  # where JetBrains IDEs and Gradle setups keep theirs
    for root in roots:
        try:
            children = sorted(root.iterdir())
        except OSError:
            continue
        for child in children:
            yield child / inner


def find_jdk(
    requirement: JavaRequirement, config: dict[str, Any], env: Mapping[str, str],
) -> Path | None:
    """Home of a JDK Ghidra accepts: JAVA_HOME, then PATH, java_path, and the usual folders."""
    def accepted(home: Path | None) -> bool:
        major = _jdk_major(home) if home else None
        return major is not None and requirement.accepts(major)

    java_home = env.get("JAVA_HOME", "").strip()
    if java_home and accepted(Path(java_home)):
        return Path(java_home)
    for java in dict.fromkeys(("java", str(get_setting(config, "java_path", "java") or "java"))):
        home = _home_of(java)
        if home and accepted(home):
            return home
    found = [(_jdk_major(home) or 0, home) for home in _standard_jdk_homes(env) if accepted(home)]
    return min(found)[1] if found else None


def missing_jdk(config: dict[str, Any]) -> str | None:
    """What to do when the Ghidra in use has no suitable JDK, or None when it has one."""
    ghidra_dir = resolve_install_dir(config, os.environ)
    requirement = java_requirement(ghidra_dir) if ghidra_dir else None
    if requirement is None or find_jdk(requirement, config, os.environ):
        return None
    return missing_jdk_message(requirement)


def missing_jdk_message(requirement: JavaRequirement) -> str:
    need = requirement.minimum
    install = {
        "windows": f"run: winget install EclipseAdoptium.Temurin.{need}.JDK",
        "macos": f"run: brew install --cask temurin@{need}",
    }.get(detect_platform(), f"use your distribution's JDK {need} package")
    upto = f" to {requirement.maximum}" if requirement.maximum else " or newer"
    return (
        f"Ghidra needs a 64-bit JDK {need}{upto} and none was found (a JRE is not enough). "
        f"To install one, {install}, or download it from "
        f"https://adoptium.net/temurin/releases/?version={need}, then open a new terminal. "
        "If it is already installed, set JAVA_HOME to its folder."
    )
