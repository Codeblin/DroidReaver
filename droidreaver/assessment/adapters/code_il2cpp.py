"""``code.il2cpp`` — recover a Unity IL2CPP app's types/methods with Il2CppDumper (read-only).

Unity IL2CPP games compile all C# game logic to native code in ``libil2cpp.so``, with the type and
method layout in ``global-metadata.dat``. Il2CppDumper reads the two together and reconstructs a
C#-like ``dump.cs`` (namespaces, classes, methods with their RVAs) plus string literals — the map
the agent needs to find crypto, storage, endpoints and secrets in an otherwise opaque binary.

This is the read-only extract-and-run pattern of ``code.native``: it extracts the two inputs from
the in-scope APK, runs the operator-approved Il2CppDumper over a copy, and stores the dump as an
artifact. Nothing is executed from the app and nothing is written back to it.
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
MAX_LIB_BYTES = 300 * 1024 * 1024
MAX_META_BYTES = 200 * 1024 * 1024
MAX_DUMP_BYTES = 48 * 1024 * 1024  # dump.cs can be large for big games; cap what we store/read
TIMEOUT_S = 300.0
_METADATA_NAME = "global-metadata.dat"


def _extract_lib(zf: zipfile.ZipFile, lib: str, dest_dir: Path) -> Path:
    p = PurePosixPath(lib)
    if p.parts[:1] != ("lib",) or p.suffix != ".so" or ".." in p.parts or lib.startswith("/"):
        raise ToolFailure(f"lib must be a lib/<abi>/<name>.so path inside the APK, got {lib!r}",
                          ErrorCategory.INVALID_PARAMS)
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


def _find_metadata(zf: zipfile.ZipFile, override: str) -> str:
    """Locate global-metadata.dat in the APK (standard Unity path, else any match)."""
    if override:
        return override
    names = zf.namelist()
    standard = "assets/bin/Data/Managed/Metadata/global-metadata.dat"
    if standard in names:
        return standard
    matches = [n for n in names if n.endswith("/" + _METADATA_NAME) or n == _METADATA_NAME]
    if not matches:
        raise ToolFailure(
            f"{_METADATA_NAME} not found in the APK; this may not be a Unity IL2CPP build, or the "
            "metadata is packed elsewhere (run apk.inventory / apk.runtime first)",
            ErrorCategory.INVALID_PARAMS,
        )
    return matches[0]


def _extract_metadata(zf: zipfile.ZipFile, member: str, dest_dir: Path) -> Path:
    try:
        info = zf.getinfo(member)
    except KeyError:
        raise ToolFailure(f"{member!r} is not in the APK", ErrorCategory.INVALID_PARAMS) from None
    if info.file_size > MAX_META_BYTES:
        raise ToolFailure(f"{member} is {info.file_size} bytes (limit {MAX_META_BYTES})")
    out = dest_dir / _METADATA_NAME
    with zf.open(info) as src, open(out, "wb") as dst:
        dst.write(src.read(MAX_META_BYTES + 1))
    return out


def _summarize(dump: str) -> dict:
    """Light counts for the summary line; the agent reads the dump itself for detail."""
    methods = dump.count("// RVA:")
    classes = dump.count("class ") + dump.count("struct ")
    return {"methods": methods, "classes": classes, "lines": dump.count("\n") + 1}


def _handler(ctx: ToolContext, params: dict) -> ToolOutcome:
    from droidreaver.assessment.adapters.arsenal import _resolve

    ref = ctx.artifacts["apk"]
    if ref.kind != "apk":
        raise ToolFailure(f"artifact {ref.id} is a {ref.kind}, not an apk", ErrorCategory.INVALID_PARAMS)
    lib = str(params["lib"])
    metadata_override = str(params.get("metadata", ""))
    argv_prefix, env = _resolve("il2cppdumper")

    apk_path = ctx.state.artifact_path(ref)
    try:
        zf = zipfile.ZipFile(apk_path)
    except zipfile.BadZipFile as e:
        raise ToolFailure(f"not a valid APK/ZIP archive: {e}") from e

    with zf, tempfile.TemporaryDirectory(prefix="dr-il2cpp-") as tmp:
        tmp_path = Path(tmp)
        lib_path = _extract_lib(zf, lib, tmp_path)
        meta_member = _find_metadata(zf, metadata_override)
        meta_path = _extract_metadata(zf, meta_member, tmp_path)
        out_dir = tmp_path / "out"
        out_dir.mkdir()
        argv = argv_prefix + [str(lib_path), str(meta_path), str(out_dir)]
        proc = run_argv(argv, timeout_s=TIMEOUT_S, cwd=tmp_path, env=env)

        dump_file = out_dir / "dump.cs"
        if proc.timed_out:
            raise ToolFailure(f"Il2CppDumper did not finish within {TIMEOUT_S:.0f}s on {lib}",
                              ErrorCategory.TIMEOUT)
        # Il2CppDumper may exit non-zero on a final interactive key read even after writing dump.cs;
        # treat the presence of dump.cs as success, and only fail when it produced no dump.
        if not dump_file.is_file():
            detail = (proc.stderr or proc.stdout or "no output").strip().splitlines()[:3]
            raise ToolFailure(f"Il2CppDumper produced no dump.cs for {lib} (exit {proc.returncode}): {detail}",
                              ErrorCategory.UNAVAILABLE)

        raw = dump_file.read_bytes()[: MAX_DUMP_BYTES + 1]
        truncated = len(raw) > MAX_DUMP_BYTES
        raw = raw[:MAX_DUMP_BYTES]
        dump_text = raw.decode("utf-8", "replace")
        files = [OutputFile("dump.cs", raw, kind="il2cpp-dump")]
        script = out_dir / "script.json"
        if script.is_file():
            files.append(OutputFile("script.json", script.read_bytes()[:MAX_DUMP_BYTES], kind="il2cpp-meta"))
        meta = json.dumps({"lib": lib, "metadata": meta_member, "source": {"artifact": ref.id}},
                          indent=2).encode("utf-8")
        files.append(OutputFile("il2cpp.json", meta, kind="il2cpp-meta"))

    counts = _summarize(dump_text)
    warnings = ["dump.cs truncated to {} bytes".format(MAX_DUMP_BYTES)] if truncated else []
    summary = (f"Il2CppDumper recovered {counts['classes']} classes / {counts['methods']} methods from {lib} "
               f"into the dump.cs artifact ({counts['lines']} lines). Search it with code_search (pass the "
               "il2cpp-dump artifact id) for crypto, endpoints, keys and storage, and read a slice around a "
               "hit with artifact_read. RVAs map each method back into the native binary for code_native.")
    return ToolOutcome(summary=summary, data={"lib": lib, "metadata": meta_member, **counts},
                       files=files, warnings=warnings)


SPEC = register(
    ToolSpec(
        name="code.il2cpp",
        version=VERSION,
        description="Recover a Unity IL2CPP app's C# types and methods: run Il2CppDumper over libil2cpp.so "
                    "+ global-metadata.dat from the APK and store the dump.cs map. Read-only; nothing is "
                    "executed from the app.",
        risk=Risk.READ_ONLY,
        handler=_handler,
        params={
            "apk": ParamSpec("artifact", description="ID of an apk artifact in this session"),
            "lib": ParamSpec("str", description="The lib/<abi>/libil2cpp.so path inside the APK"),
            "metadata": ParamSpec("str", required=False, default="",
                                  description="Optional global-metadata.dat path inside the APK (auto-found if omitted)"),
        },
        requires=("il2cppdumper",),
        timeout_s=TIMEOUT_S + 15.0,
    )
)
