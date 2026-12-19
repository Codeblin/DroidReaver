"""B2: apk.runtime fingerprints the build runtime so the agent plans the right path."""

from __future__ import annotations

import io
import zipfile
from pathlib import Path

from droidreaver.assessment.adapters import apk_runtime as R
from droidreaver.assessment.agent import DEFAULT_TOOLS


def _names(*entries: str) -> tuple[set[str], set[str]]:
    names = set(entries)
    so = {p.rsplit("/", 1)[-1] for p in names
          if p.startswith("lib/") and p.endswith(".so") and p.count("/") == 2}
    return names, so


def _primary(found: list[dict]) -> str | None:
    specific = [f for f in found if f["runtime"] not in ("native-ndk", "java-kotlin")]
    return (specific[0] if specific else (found[0] if found else {})).get("runtime")


def test_classic_java_app_is_java_kotlin() -> None:
    found = R._detect(*_names("classes.dex", "AndroidManifest.xml", "resources.arsc"))
    runtimes = [f["runtime"] for f in found]
    assert "java-kotlin" in runtimes
    assert _primary(found) == "java-kotlin"
    jk = next(f for f in found if f["runtime"] == "java-kotlin")
    assert jk["supported_now"] is True and jk["needs"] == "jadx"


def test_react_native_hermes_is_detected_and_needs_a_decoder() -> None:
    found = R._detect(*_names("classes.dex", "assets/index.android.bundle", "lib/arm64-v8a/libhermes.so"))
    rn = next(f for f in found if f["runtime"] == "react-native")
    assert "Hermes" in rn["label"]
    assert rn["supported_now"] is False and rn["needs"] == "hermes-dec"
    assert _primary(found) == "react-native"


def test_react_native_plain_bundle_is_readable_now() -> None:
    found = R._detect(*_names("classes.dex", "assets/index.android.bundle", "lib/arm64-v8a/libreactnativejni.so"))
    rn = next(f for f in found if f["runtime"] == "react-native")
    assert rn["supported_now"] is True and rn["needs"] == ""


def test_dotnet_xamarin_is_detected_and_needs_ilspy() -> None:
    found = R._detect(*_names("classes.dex", "lib/arm64-v8a/libmonodroid.so", "assemblies/App.dll"))
    dn = next(f for f in found if f["runtime"] == "dotnet")
    assert dn["needs"] == "ilspy" and dn["supported_now"] is False
    assert _primary(found) == "dotnet"


def test_unity_il2cpp_is_detected_and_needs_a_dumper() -> None:
    found = R._detect(*_names(
        "classes.dex", "lib/arm64-v8a/libil2cpp.so",
        "assets/bin/Data/Managed/Metadata/global-metadata.dat"))
    u = next(f for f in found if f["runtime"] == "unity-il2cpp")
    assert u["needs"] == "il2cppdumper" and u["supported_now"] is False
    # Native fallback must not double-report a unity app as generic NDK.
    assert "native-ndk" not in [f["runtime"] for f in found]


def test_flutter_is_detected_as_native_dart_path() -> None:
    found = R._detect(*_names("classes.dex", "lib/arm64-v8a/libflutter.so", "lib/arm64-v8a/libapp.so"))
    fl = next(f for f in found if f["runtime"] == "flutter")
    assert fl["needs"] == "reflutter" and _primary(found) == "flutter"


def test_cordova_webview_is_readable_now() -> None:
    found = R._detect(*_names("classes.dex", "assets/www/index.html"))
    c = next(f for f in found if f["runtime"] == "cordova")
    assert c["supported_now"] is True


def test_plain_native_library_reports_ndk() -> None:
    found = R._detect(*_names("classes.dex", "lib/arm64-v8a/libnative-lib.so"))
    assert "native-ndk" in [f["runtime"] for f in found]


def test_read_names_rejects_a_non_zip(tmp_path: Path) -> None:
    bad = tmp_path / "x.apk"
    bad.write_bytes(b"not a zip")
    try:
        R._read_names(bad)
        assert False, "expected ToolFailure"
    except R.ToolFailure:
        pass


def test_read_names_on_a_real_zip(tmp_path: Path) -> None:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("classes.dex", b"x")
        zf.writestr("lib/arm64-v8a/libflutter.so", b"x")
    apk = tmp_path / "app.apk"
    apk.write_bytes(buf.getvalue())
    names, so = R._read_names(apk)
    assert "classes.dex" in names and "libflutter.so" in so


def test_apk_runtime_is_a_default_tool() -> None:
    assert "apk.runtime" in DEFAULT_TOOLS


# --- B3: the cross-platform decoders are registered and routable --------------

def test_decoders_are_registered_with_matching_names() -> None:
    from droidreaver.registry import TOOLS
    # apk.runtime's `needs` names must be real arsenal tools so the agent can run them.
    for name in ("ilspy", "hermes-dec", "reflutter", "il2cppdumper"):
        assert name in TOOLS, f"{name} missing from the arsenal registry"
    assert TOOLS["ilspy"].binary_name == "ilspycmd"
    assert TOOLS["hermes-dec"].install_method == "pip"
    assert TOOLS["reflutter"].install_method == "pip"
    assert TOOLS["il2cppdumper"].github_repo == "Perfare/Il2CppDumper"


def test_runtime_needs_point_at_real_arsenal_tools() -> None:
    from droidreaver.registry import TOOLS
    for markers in (
        ("classes.dex", "assets/index.android.bundle", "lib/arm64-v8a/libhermes.so"),  # hermes-dec
        ("classes.dex", "lib/arm64-v8a/libmonodroid.so", "assemblies/App.dll"),         # ilspy
        ("classes.dex", "lib/arm64-v8a/libil2cpp.so"),                                   # il2cppdumper
        ("classes.dex", "lib/arm64-v8a/libflutter.so"),                                  # reflutter
    ):
        for f in R._detect(*_names(*markers)):
            if f["needs"]:
                assert f["needs"] in TOOLS, f"{f['runtime']} needs '{f['needs']}' which is not in the arsenal"


def test_decoding_skill_is_available() -> None:
    from droidreaver.assessment.skills import builtin_library
    skill = next((s for s in builtin_library().list() if s.id == "cross-platform-decoding"), None)
    assert skill is not None
