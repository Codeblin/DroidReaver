"""``apk.runtime`` — fingerprint the app's runtime so the agent plans the right path.

Different build runtimes hide the app's logic differently: classic Java/Kotlin in DEX,
React Native in a JS/Hermes bundle, Flutter in a Dart ``libapp.so``, .NET (Xamarin/MAUI)
in managed assemblies, Unity in IL2CPP native code. Knowing which one it is decides whether
the agent reads DEX, decompiles managed code, or reverse-engineers a native library - and
which decoder it needs. This is a read-only layout fingerprint, a hint for planning, not
proof of behaviour.
"""

from __future__ import annotations

import json
import zipfile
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

# Decoders DroidReaver's arsenal already ships (so the path is usable today).
_SUPPORTED = {"jadx", "apktool", "ghidra", "radare2"}


def _read_names(path) -> tuple[set[str], set[str]]:
    """(all entry names, native .so basenames). Raises ToolFailure on a bad archive."""
    try:
        zf = zipfile.ZipFile(path)
    except zipfile.BadZipFile as e:
        raise ToolFailure(f"not a valid APK/ZIP archive: {e}") from e
    with zf:
        infos = zf.infolist()
        if len(infos) > MAX_ENTRIES:
            raise ToolFailure(f"archive has {len(infos)} entries (limit {MAX_ENTRIES})")
        names = {i.filename for i in infos}
    so = set()
    for n in names:
        p = PurePosixPath(n)
        if p.parts and p.parts[0] == "lib" and p.suffix == ".so":
            so.add(p.name)
    return names, so


def _detect(names: set[str], so: set[str]) -> list[dict]:
    """Every runtime whose markers are present, most specific first."""
    def startswith(prefix: str) -> bool:
        return any(n.startswith(prefix) for n in names)

    hermes = "libhermes.so" in so
    rn = ("assets/index.android.bundle" in names or "libreactnativejni.so" in so
          or startswith("assets/index.android.bundle"))
    found: list[dict] = []

    if "libmonodroid.so" in so or "libxamarin-app.so" in so or startswith("assemblies/"):
        found.append({
            "runtime": "dotnet", "label": ".NET (Xamarin / MAUI)",
            "evidence": _present(names, so, ("libmonodroid.so", "libxamarin-app.so", "assemblies/")),
            "recovery": "Decompile the managed assemblies (assemblies/*.dll, often LZ4-compressed) to IL/C#.",
            "needs": "ilspy", "supported_now": False,
        })
    if "libil2cpp.so" in so:
        found.append({
            "runtime": "unity-il2cpp", "label": "Unity (IL2CPP)",
            "evidence": _present(names, so, ("libil2cpp.so", "assets/bin/Data/Managed/Metadata/global-metadata.dat")),
            "recovery": "Dump IL2CPP metadata (global-metadata.dat + libil2cpp.so) to symbols, then read in Ghidra/IDA.",
            "needs": "il2cppdumper", "supported_now": False,
        })
    elif "libunity.so" in so:
        found.append({
            "runtime": "unity-mono", "label": "Unity (Mono)",
            "evidence": _present(names, so, ("libunity.so",)),
            "recovery": "Decompile the managed Assembly-CSharp.dll to IL/C#.",
            "needs": "ilspy", "supported_now": False,
        })
    if "libflutter.so" in so or startswith("assets/flutter_assets/"):
        found.append({
            "runtime": "flutter", "label": "Flutter (Dart)",
            "evidence": _present(names, so, ("libflutter.so", "libapp.so", "assets/flutter_assets/")),
            "recovery": "Recover Dart from libapp.so (reFlutter), or disassemble it in Ghidra. Native-code path.",
            "needs": "reflutter", "supported_now": False,
        })
    if rn:
        found.append({
            "runtime": "react-native", "label": "React Native" + (" (Hermes bytecode)" if hermes else " (JS bundle)"),
            "evidence": _present(names, so, ("assets/index.android.bundle", "libhermes.so", "libreactnativejni.so")),
            "recovery": ("Decompile the Hermes bytecode bundle (hermes-dec)." if hermes
                         else "Read the JS bundle directly (assets/index.android.bundle) with artifact.read."),
            "needs": "hermes-dec" if hermes else "", "supported_now": not hermes,
        })
    if startswith("assets/www/"):
        found.append({
            "runtime": "cordova", "label": "Cordova / Capacitor / Ionic (WebView)",
            "evidence": _present(names, so, ("assets/www/", "assets/capacitor.config.json")),
            "recovery": "Read the web app directly under assets/www/ with artifact.read; look for JS bridges.",
            "needs": "", "supported_now": True,
        })

    # Classic Android code, always worth noting when DEX is present.
    if any(n.endswith(".dex") and "/" not in n for n in names):
        found.append({
            "runtime": "java-kotlin", "label": "Java / Kotlin (DEX)",
            "evidence": _present(names, so, ("classes.dex",)) or ["classes*.dex"],
            "recovery": "Decompile the DEX with JADX and read it with the code tools.",
            "needs": "jadx", "supported_now": True,
        })
    # Generic native code (NDK libraries) present alongside any of the above.
    if so and not any(f["runtime"] in ("unity-il2cpp", "unity-mono", "flutter") for f in found):
        found.append({
            "runtime": "native-ndk", "label": "Native NDK libraries",
            "evidence": sorted(so)[:20],
            "recovery": "Disassemble the .so libraries (Ghidra / radare2); inspect JNI exports and strings.",
            "needs": "ghidra", "supported_now": True,
        })
    return found


def _present(names: set[str], so: set[str], markers: tuple[str, ...]) -> list[str]:
    hit = []
    for m in markers:
        if m in names or m in so or (m.endswith("/") and any(n.startswith(m) for n in names)):
            hit.append(m)
    return hit


def _summary(primary: dict | None, found: list[dict]) -> str:
    if not found:
        return "Runtime fingerprint: no clear markers; treat as classic Android (DEX) or inspect the layout."
    labels = ", ".join(f["label"] for f in found)
    head = f"Runtime: primary {primary['label']}" if primary else "Runtime"
    tail = "" if primary and primary.get("supported_now") else " (no built-in decoder yet; see 'needs')"
    return f"{head}. Detected: {labels}.{tail}"


def _handler(ctx: ToolContext, params: dict) -> ToolOutcome:
    ref = ctx.artifacts["apk"]
    if ref.kind != "apk":
        raise ToolFailure(f"artifact {ref.id} is a {ref.kind}, not an apk", ErrorCategory.INVALID_PARAMS)
    names, so = _read_names(ctx.state.artifact_path(ref))
    found = _detect(names, so)
    # The primary runtime is the most specific one found (first in _detect order), excluding the
    # generic native/DEX fallbacks unless they are all there is.
    specific = [f for f in found if f["runtime"] not in ("native-ndk", "java-kotlin")]
    primary = specific[0] if specific else (found[0] if found else None)
    warnings: list[str] = []
    if primary and not primary["supported_now"]:
        warnings.append(
            f"Reading {primary['label']} needs the '{primary['needs']}' decoder from the arsenal - "
            "run arsenal.list to check it is installed (the agent never installs it without approval). "
            "Until it is available, the code side is a gap; record a precise question.")
    rec = {
        "primary": primary["runtime"] if primary else None,
        "detected": found,
        "source": {"artifact": ref.id, "sha256": ref.sha256},
    }
    payload = json.dumps(rec, indent=2, sort_keys=True).encode("utf-8")
    data = {
        "primary": primary["runtime"] if primary else None,
        "runtimes": [f["runtime"] for f in found],
        "needs": sorted({f["needs"] for f in found if f["needs"] and not f["supported_now"]}),
        "supported_now": bool(primary and primary["supported_now"]),
    }
    return ToolOutcome(
        summary=_summary(primary, found),
        data=data,
        files=[OutputFile("apk-runtime.json", payload, kind="apk-runtime")],
        warnings=warnings,
    )


SPEC = register(
    ToolSpec(
        name="apk.runtime",
        version=VERSION,
        description="Fingerprint the app's build runtime (Java/Kotlin, React Native, Flutter, .NET, Unity, "
                    "Cordova, native NDK) and the recovery path each needs, so analysis targets the right code.",
        risk=Risk.READ_ONLY,
        handler=_handler,
        params={"apk": ParamSpec("artifact", description="ID of an apk artifact in this session")},
        timeout_s=60.0,
    )
)
