"""``apk.inventory`` — read-only structural inventory of an APK artifact.

Uses only the standard library (zipfile). It does not extract files and does
not parse the binary manifest (decision D2 is deferred). It answers: what is
inside this package, which ABIs ship native code, how is it signed, and which
cross-platform frameworks does the layout suggest.

Framework detection is a *hint* from file layout, not evidence of behavior.
"""

from __future__ import annotations

import json
import struct
import zipfile
from collections import defaultdict
from pathlib import PurePosixPath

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
MAX_ENTRIES = 200_000
APK_SIG_BLOCK_MAGIC = b"APK Sig Block 42"
_EOCD_SIG = b"PK\x05\x06"
_V1_SIG_SUFFIXES = (".RSA", ".DSA", ".EC", ".SF")
_NESTED_SUFFIXES = (".apk", ".jar", ".zip", ".dex", ".aab")

# (hint name, predicate over the set of entry names)
_FRAMEWORK_HINTS: tuple[tuple[str, str], ...] = (
    ("flutter", "libflutter.so"),
    ("react-native", "assets/index.android.bundle"),
    ("react-native-hermes", "libhermes.so"),
    ("xamarin/.NET", "libmonodroid.so"),
    ("unity", "libunity.so"),
    ("cordova/capacitor", "assets/www/"),
    ("capacitor", "assets/capacitor.config.json"),
    ("kotlin", "kotlin/"),
)


def has_v2plus_signing_block(path) -> bool:
    """True when the APK Signing Block (schemes v2/v3/v4) precedes the central directory."""
    with open(path, "rb") as fh:
        fh.seek(0, 2)
        size = fh.tell()
        tail_len = min(size, 0xFFFF + 22)
        fh.seek(size - tail_len)
        tail = fh.read(tail_len)
        idx = tail.rfind(_EOCD_SIG)
        if idx < 0 or idx + 22 > len(tail):
            return False
        cd_offset = struct.unpack_from("<I", tail, idx + 16)[0]
        if cd_offset < 16 or cd_offset > size:
            return False
        fh.seek(cd_offset - 16)
        return fh.read(16) == APK_SIG_BLOCK_MAGIC


def inventory(path) -> tuple[dict, list[str]]:
    warnings: list[str] = []
    try:
        zf = zipfile.ZipFile(path)
    except zipfile.BadZipFile as e:
        raise ToolFailure(f"not a valid APK/ZIP archive: {e}") from e

    with zf:
        infos = zf.infolist()
        if len(infos) > MAX_ENTRIES:
            raise ToolFailure(f"archive has {len(infos)} entries (limit {MAX_ENTRIES})")

        names = [i.filename for i in infos]
        name_set = set(names)
        dex: list[dict] = []
        native: dict[str, list[str]] = defaultdict(list)
        v1_sig: list[str] = []
        nested: list[str] = []
        assets = 0
        encrypted = 0
        suspicious_paths: list[str] = []
        total_uncompressed = 0

        for info in infos:
            name = info.filename
            total_uncompressed += info.file_size
            if info.flag_bits & 0x1:
                encrypted += 1
            p = PurePosixPath(name)
            if name.startswith("/") or ".." in p.parts:
                suspicious_paths.append(name)
            if len(p.parts) == 1 and p.suffix == ".dex" and p.name.startswith("classes"):
                dex.append({"name": name, "size": info.file_size})
            elif p.parts[0] == "lib" and len(p.parts) == 3 and p.suffix == ".so":
                native[p.parts[1]].append(p.name)
            elif p.parts[0] == "META-INF" and name.upper().endswith(_V1_SIG_SUFFIXES):
                v1_sig.append(name)
            if p.parts[0] == "assets" and not name.endswith("/"):
                assets += 1
            if name.lower().endswith(_NESTED_SUFFIXES) and len(p.parts) > 1:
                nested.append(name)

        duplicates = len(names) - len(name_set)
        if duplicates:
            warnings.append(f"{duplicates} duplicate entry name(s) in the archive")
        if encrypted:
            warnings.append(f"{encrypted} entr(ies) have the encryption flag set")
        if suspicious_paths:
            warnings.append(f"{len(suspicious_paths)} entr(ies) with absolute or '..' paths")
        if "AndroidManifest.xml" not in name_set:
            warnings.append("AndroidManifest.xml is missing (split APK or not an APK?)")

    so_names = {so for libs in native.values() for so in libs}
    frameworks = sorted(
        {
            hint
            for hint, marker in _FRAMEWORK_HINTS
            if marker in so_names
            or marker in name_set
            or (marker.endswith("/") and any(n.startswith(marker) for n in names))
        }
    )

    v2plus = has_v2plus_signing_block(path)
    if not v1_sig and not v2plus:
        warnings.append("no APK signature found (v1 files or v2+ signing block)")

    record = {
        "entries": len(infos),
        "uncompressed_bytes": total_uncompressed,
        "has_manifest": "AndroidManifest.xml" in name_set,
        "has_resources_arsc": "resources.arsc" in name_set,
        "dex": sorted(dex, key=lambda d: d["name"]),
        "native_libs": {abi: sorted(libs) for abi, libs in sorted(native.items())},
        "signing": {"v1_files": sorted(v1_sig), "v2plus_block": v2plus},
        "assets": assets,
        "nested_archives": sorted(nested)[:500],
        "nested_archives_total": len(nested),
        "framework_hints": frameworks,
        "suspicious_paths": suspicious_paths[:100],
    }
    return record, warnings


def _summary(rec: dict, sha256: str) -> str:
    abis = ", ".join(f"{abi} ({len(libs)})" for abi, libs in rec["native_libs"].items()) or "none"
    sig = []
    if rec["signing"]["v1_files"]:
        sig.append("v1")
    if rec["signing"]["v2plus_block"]:
        sig.append("v2+")
    return (
        f"APK {sha256[:12]}…: {rec['entries']} entries, {len(rec['dex'])} DEX file(s), "
        f"native ABIs: {abis}; signing: {'/'.join(sig) or 'none found'}; "
        f"{rec['assets']} asset file(s), {rec['nested_archives_total']} nested archive(s); "
        f"framework hints: {', '.join(rec['framework_hints']) or 'none'}."
    )


def _handler(ctx: ToolContext, params: dict) -> ToolOutcome:
    ref = ctx.artifacts["apk"]
    if ref.kind != "apk":
        raise ToolFailure(f"artifact {ref.id} is a {ref.kind}, not an apk", ErrorCategory.INVALID_PARAMS)
    rec, warnings = inventory(ctx.state.artifact_path(ref))
    rec["source"] = {"artifact": ref.id, "sha256": ref.sha256}
    payload = json.dumps(rec, indent=2, sort_keys=True).encode("utf-8")
    data = {
        "entries": rec["entries"],
        "dex_count": len(rec["dex"]),
        "abis": sorted(rec["native_libs"]),
        "signing": [
            s
            for s, present in (
                ("v1", bool(rec["signing"]["v1_files"])),
                ("v2+", rec["signing"]["v2plus_block"]),
            )
            if present
        ],
        "framework_hints": rec["framework_hints"],
    }
    return ToolOutcome(
        summary=_summary(rec, ref.sha256),
        data=data,
        files=[OutputFile("apk-inventory.json", payload, kind="apk-inventory")],
        warnings=warnings,
    )


SPEC = register(
    ToolSpec(
        name="apk.inventory",
        version=VERSION,
        description="Structural inventory of an APK: DEX files, native ABIs, signing, assets, framework hints.",
        risk=Risk.READ_ONLY,
        handler=_handler,
        params={"apk": ParamSpec("artifact", description="ID of an apk artifact in this session")},
        timeout_s=60.0,
    )
)
