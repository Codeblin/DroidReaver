"""``code.native`` — read-only static analysis of one native library with radare2 (B3b / M9).

Extracts a single ``.so`` from the in-scope APK and runs a fixed, read-only radare2 command
set over it (file info, imports, exports/symbols, strings). This is the agent's path into
native code - JNI bridges, license/root/anti-cheat checks, and the native side of Unity, Flutter
and NDK apps - without the operator driving Ghidra by hand. It reads only: the command set never
writes, and the library is analyzed, never executed.
"""

from __future__ import annotations

import json
import tempfile
import zipfile
from pathlib import Path, PurePosixPath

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
MAX_LIB_BYTES = 200 * 1024 * 1024
TIMEOUT_S = 180.0
# A read-only radare2 batch: no analysis that writes, no 'w' commands. Header/info, imports,
# exported symbols (JNI entry points live here), and strings.
_R2_COMMANDS = "iI; ii; iE; iz"


def _extract_lib(apk_path: Path, lib: str, dest_dir: Path) -> Path:
    p = PurePosixPath(lib)
    if p.parts[:1] != ("lib",) or p.suffix != ".so" or ".." in p.parts or lib.startswith("/"):
        raise ToolFailure(f"lib must be a lib/<abi>/<name>.so path inside the APK, got {lib!r}",
                          ErrorCategory.INVALID_PARAMS)
    try:
        zf = zipfile.ZipFile(apk_path)
    except zipfile.BadZipFile as e:
        raise ToolFailure(f"not a valid APK/ZIP archive: {e}") from e
    with zf:
        try:
            info = zf.getinfo(lib)
        except KeyError:
            raise ToolFailure(f"{lib!r} is not in the APK (run apk.inventory to list native libs)",
                              ErrorCategory.INVALID_PARAMS) from None
        if info.file_size > MAX_LIB_BYTES:
            raise ToolFailure(f"{lib} is {info.file_size} bytes (limit {MAX_LIB_BYTES})")
        out = dest_dir / p.name
        with zf.open(info) as src, open(out, "wb") as dst:
            dst.write(src.read(MAX_LIB_BYTES + 1))
    return out


def _handler(ctx: ToolContext, params: dict) -> ToolOutcome:
    from droidreaver.assessment.adapters.arsenal import _resolve

    ref = ctx.artifacts["apk"]
    if ref.kind != "apk":
        raise ToolFailure(f"artifact {ref.id} is a {ref.kind}, not an apk", ErrorCategory.INVALID_PARAMS)
    lib = str(params["lib"])
    argv_prefix, env = _resolve("radare2")

    with tempfile.TemporaryDirectory(prefix="dr-native-") as tmp:
        lib_path = _extract_lib(ctx.state.artifact_path(ref), lib, Path(tmp))
        argv = argv_prefix + ["-q", "-e", "scr.color=0", "-c", _R2_COMMANDS, str(lib_path)]
        proc = run_argv(argv, timeout_s=TIMEOUT_S, cwd=Path(tmp), env=env)

    if proc.timed_out:
        raise ToolFailure(f"radare2 did not finish within {TIMEOUT_S:.0f}s on {lib}", ErrorCategory.TIMEOUT)
    if not proc.ok:
        raise ToolFailure(f"radare2 failed on {lib} (exit {proc.returncode}): "
                          f"{(proc.stderr or proc.stdout or '').splitlines()[:1]}", ErrorCategory.UNAVAILABLE)

    out = proc.stdout or ""
    payload = out.encode("utf-8", "replace")
    meta = json.dumps({"lib": lib, "commands": _R2_COMMANDS, "source": {"artifact": ref.id}},
                      indent=2).encode("utf-8")
    summary = (f"radare2 read {lib}: {len(out.splitlines())} lines of info/imports/exports/strings into the "
               "native-analysis artifact (symbols and strings are the JNI entry points and constants to pivot "
               "from). Search it with code_search (pass the native-analysis artifact id) or read it with "
               "artifact_read.")
    return ToolOutcome(
        summary=summary,
        data={"lib": lib, "lines": len(out.splitlines())},
        files=[OutputFile("native-analysis.txt", payload, kind="native-analysis"),
               OutputFile("native-analysis.json", meta, kind="native-meta")],
    )


SPEC = register(
    ToolSpec(
        name="code.native",
        version=VERSION,
        description="Read-only radare2 analysis of one native .so from the APK: file info, imports, "
                    "exported symbols (JNI entry points) and strings. Nothing is executed or written.",
        risk=Risk.READ_ONLY,
        handler=_handler,
        params={
            "apk": ParamSpec("artifact", description="ID of an apk artifact in this session"),
            "lib": ParamSpec("str", description="A lib/<abi>/<name>.so path inside the APK"),
        },
        requires=("radare2",),
        timeout_s=TIMEOUT_S + 10.0,
    )
)
