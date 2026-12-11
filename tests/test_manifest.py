"""M3: binary manifest decoding, apk.manifest, artifact.read and redaction."""

from __future__ import annotations

import json
import struct
from pathlib import Path

import pytest

from droidreaver.assessment.adapters.apk_manifest import analyze
from droidreaver.assessment.axml import AxmlError, parse, to_xml
from droidreaver.assessment.gateway import ToolGateway
from droidreaver.assessment.models import Depth, ErrorCategory, Scope, ToolStatus
from droidreaver.assessment.redact import redact
from droidreaver.assessment.store import SessionStore, sha256_file
from tests.axml_builder import API_KEY, Ref, encode, fixture_apk, fixture_manifest

PKG = "com.example.app"


def _session(tmp_path: Path, apk_bytes: bytes, package: str = PKG):
    apk = tmp_path / "app.apk"
    apk.write_bytes(apk_bytes)
    store = SessionStore(tmp_path / "sessions")
    s = store.create(apk, Scope(sha256_file(apk), package, "lab", confirmed_at="t"),
                     depth=Depth.BASIC, droidreaver_version="t")
    state = store.open(s.id)
    return state, state.artifacts(kind="apk")[0].id


# -- AXML decoder -------------------------------------------------------------


@pytest.mark.parametrize("utf8", [False, True])
def test_decodes_both_string_pool_encodings(utf8: bool) -> None:
    doc = parse(encode(fixture_manifest(), utf8=utf8))
    assert doc.warnings == []
    root = doc.root
    assert root.name == "manifest" and root.attrs["package"] == PKG
    assert root.attrs["android:versionCode"] == 7
    app = root.find_all("application")[0]
    assert app.attrs["android:debuggable"] is True
    assert app.attrs["android:networkSecurityConfig"] == "@0x7f120000"
    assert [c.name for c in app.children][:3] == ["meta-data", "activity", "activity"]


def test_resource_id_wins_over_a_tampered_name_string() -> None:
    # Obfuscators rename attribute strings; Android reads the resource ID.
    doc = parse(encode(fixture_manifest(), rename={"exported": "xported", "debuggable": "harmless"}))
    app = doc.root.find_all("application")[0]
    assert app.attrs["android:debuggable"] is True
    assert app.find_all("provider")[0].attrs["android:exported"] is True
    assert any("'harmless'" in w and "android:debuggable" in w for w in doc.warnings)


def test_to_xml_is_readable_and_escaped() -> None:
    el = ("manifest", {"package": PKG}, [("meta-data", {"android:name": "x", "android:value": 'a<"b">&'}, [])])
    text = to_xml(parse(encode(el)).root)
    assert 'xmlns:android="http://schemas.android.com/apk/res/android"' in text
    assert "&lt;" in text and "&amp;" in text


@pytest.mark.parametrize(
    "data, message",
    [
        (b"", "too short"),
        (b"<?xml version='1.0'?><manifest/>", "text XML"),
        (b"\x02\x00\x08\x00\x08\x00\x00\x00", "not binary XML"),
        (struct.pack("<HHI", 3, 8, 8), "no elements"),
        (struct.pack("<HHI", 3, 8, 24) + struct.pack("<HHI", 0x102, 8, 4000) + b"\x00" * 8, "malformed chunk"),
    ],
)
def test_malformed_input_is_rejected(data: bytes, message: str) -> None:
    with pytest.raises(AxmlError, match=message):
        parse(data)


def test_truncated_and_hostile_inputs_never_crash() -> None:
    good = encode(fixture_manifest())
    for cut in range(8, len(good), 37):
        try:
            parse(good[:cut])
        except AxmlError:
            pass
    # A string offset pointing far outside the pool.
    bad = bytearray(good)
    pool_off = 8
    strings_start = struct.unpack_from("<I", bad, pool_off + 20)[0]
    struct.pack_into("<I", bad, pool_off + 28, 0x7FFFFFF0)
    assert strings_start > 0
    with pytest.raises(AxmlError):
        parse(bytes(bad))


# -- manifest analysis ----------------------------------------------------------


def test_exposure_defaults_and_flags() -> None:
    rec, warnings = analyze(parse(encode(fixture_manifest())).root)
    assert warnings == []
    assert rec["target_sdk"] == 33 and rec["min_sdk"] == 24
    app = rec["application"]
    assert app["debuggable"] == {"value": True, "source": "explicit"}
    assert app["allowBackup"] == {"value": True, "source": "default"}
    assert app["usesCleartextTraffic"]["value"] is False
    assert rec["declared_permissions"] == [{"name": f"{PKG}.PRIV", "protection_level": "signature"}]
    comps = {c["name"].rsplit(".", 1)[-1]: c for c in rec["components"]}
    assert comps["DeepLinkActivity"]["exported"] is True
    assert "Android 12+" in comps["DeepLinkActivity"]["exported_reason"]
    assert comps["SyncService"]["exported"] is False
    assert rec["exported_without_permission"] == [
        f"{PKG}.MainActivity", f"{PKG}.DeepLinkActivity", f"{PKG}.DataProvider"
    ]


def test_old_target_sdk_defaults() -> None:
    el = ("manifest", {"package": PKG}, [
        ("uses-sdk", {"android:minSdkVersion": 14, "android:targetSdkVersion": 16}, []),
        ("application", {}, [("provider", {"android:name": "P", "android:authorities": "a"}, []),
                             ("receiver", {"android:name": ".R"}, [])]),
    ])
    rec, _ = analyze(parse(encode(el)).root)
    assert rec["application"]["usesCleartextTraffic"]["value"] is True
    by_name = {c["name"]: c for c in rec["components"]}
    assert by_name[f"{PKG}.P"]["exported"] is True
    assert by_name[f"{PKG}.R"]["exported"] is False


def test_non_manifest_root_is_refused() -> None:
    from droidreaver.assessment.gateway import ToolFailure

    with pytest.raises(ToolFailure):
        analyze(parse(encode(("resources", {}, []))).root)


# -- adapters through the gateway ---------------------------------------------------


def test_apk_manifest_tool(tmp_path: Path) -> None:
    state, apk_id = _session(tmp_path, fixture_apk())
    with state:
        r = ToolGateway(state).invoke("apk.manifest", {"apk": apk_id})
        assert r.status is ToolStatus.OK, r.summary
        assert "matches scope" in r.summary and "DataProvider" in r.summary
        assert r.data["debuggable"] is True and r.data["package_matches_scope"] is True
        kinds = sorted(state.artifact(a).kind for a in r.artifacts)
        assert kinds == ["apk-manifest", "manifest-xml"]
        for a in r.artifacts:
            assert state.artifact(a).origin == r.invocation_id
            assert state.verify_artifact(state.artifact(a))


def test_package_mismatch_is_flagged(tmp_path: Path) -> None:
    state, apk_id = _session(tmp_path, fixture_apk(), package="com.other.app")
    with state:
        r = ToolGateway(state).invoke("apk.manifest", {"apk": apk_id})
        assert r.ok and r.data["package_matches_scope"] is False
        assert "DIFFERS" in r.summary
        assert any("differs from the authorized package" in w for w in r.warnings)


@pytest.mark.parametrize(
    "apk_bytes, message",
    [
        (fixture_apk(manifest=b"<manifest/>"), "text XML"),
        (b"PK\x05\x06" + b"\x00" * 18, "not found"),
        (b"not a zip", "not a valid APK"),
    ],
)
def test_apk_manifest_failures_are_errors_not_crashes(tmp_path: Path, apk_bytes: bytes, message: str) -> None:
    state, apk_id = _session(tmp_path, apk_bytes)
    with state:
        r = ToolGateway(state).invoke("apk.manifest", {"apk": apk_id})
        assert r.status is ToolStatus.ERROR and message in r.summary
        assert r.error_category is ErrorCategory.TOOL_ERROR


def test_artifact_read(tmp_path: Path) -> None:
    state, apk_id = _session(tmp_path, fixture_apk())
    with state:
        gw = ToolGateway(state)
        m = gw.invoke("apk.manifest", {"apk": apk_id})
        xml_id = next(a for a in m.artifacts if state.artifact(a).kind == "manifest-xml")
        r = gw.invoke("artifact.read", {"artifact": xml_id, "length": 50})
        assert r.ok and r.data["text"].startswith("<manifest") and len(r.data["text"]) == 50
        assert "more available" in r.summary
        tail = gw.invoke("artifact.read", {"artifact": xml_id, "offset": r.data["total"] - 10})
        assert tail.data["end"] == tail.data["total"] and "(end)" in tail.summary

        denied = gw.invoke("artifact.read", {"artifact": apk_id})
        assert denied.status is ToolStatus.ERROR and denied.error_category is ErrorCategory.POLICY_DENIED
        bad = gw.invoke("artifact.read", {"artifact": xml_id, "length": 100_000})
        assert bad.error_category is ErrorCategory.INVALID_PARAMS


# -- redaction (fake secret values are assembled at runtime so scanners ignore them)
# -------------------------------------------------------------------


@pytest.mark.parametrize(
    "secret, kind",
    [
        (API_KEY, "google-api-key"),
        ("AK" + "IA" + "FAKE" * 4, "aws-access-key"),
        ("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U", "jwt"),
        ("ghp_" + "a" * 36, "github-token"),
        ("sk_live_" + "b" * 24, "stripe-key"),
        ("-----BEGIN RSA " + "PRIVATE KEY-----\nFAKE\n-----END RSA " + "PRIVATE KEY-----", "private-key"),
        ("tester@example.org", "email"),
    ],
)
def test_redacts_known_secret_shapes(secret: str, kind: str) -> None:
    r = redact(f"value: {secret} end")
    assert secret not in r.text and f"[REDACTED:{kind}]" in r.text
    assert r.counts.get(kind) == 1


def test_redacts_assigned_secrets_and_url_credentials_keeping_context() -> None:
    r = redact('client_secret = "s3cr3tValue99" and https://admin:hunter22@lab.local/x')
    assert "s3cr3tValue99" not in r.text and "hunter22" not in r.text
    assert 'client_secret = "[REDACTED:assigned-secret]' in r.text
    assert "https://[REDACTED:url-credentials]@lab.local/x" in r.text


def test_plain_manifest_text_is_not_redacted() -> None:
    text = "android.permission.INTERNET com.example.app.MainActivity exported=true targetSdk 33"
    r = redact(text)
    assert r.text == text and r.total == 0


def test_manifest_artifact_on_disk_keeps_the_original_value(tmp_path: Path) -> None:
    # Evidence is never rewritten; redaction applies only to what is sent out.
    state, apk_id = _session(tmp_path, fixture_apk())
    with state:
        m = ToolGateway(state).invoke("apk.manifest", {"apk": apk_id})
        rec = next(a for a in m.artifacts if state.artifact(a).kind == "apk-manifest")
        data = json.loads(state.artifact_path(state.artifact(rec)).read_text())
        assert data["application"]["meta_data"][0]["value"] == API_KEY


def test_ref_values_are_rendered_as_ids() -> None:
    el = ("manifest", {"package": PKG}, [("application", {"android:networkSecurityConfig": Ref(0x7F0F0001)}, [])])
    rec, _ = analyze(parse(encode(el)).root)
    assert rec["application"]["networkSecurityConfig"] == "@0x7f0f0001"


def test_queries_are_reported() -> None:
    el = ("manifest", {"package": PKG}, [
        ("queries", {}, [("package", {"android:name": "com.topjohnwu.magisk"}, []),
                         ("intent", {}, [("action", {"android:name": "android.intent.action.SEND"}, [])])]),
        ("application", {}, []),
    ])
    rec, _ = analyze(parse(encode(el)).root)
    assert rec["queries"] == {"packages": ["com.topjohnwu.magisk"],
                              "intent_actions": ["android.intent.action.SEND"], "providers": []}


def test_component_lines_respect_their_budget() -> None:
    from droidreaver.assessment.adapters.apk_manifest import compact_components

    comps = [{"type": "activity", "name": f"{PKG}.A{i}", "exported": i % 2 == 0, "permission": None,
              "intent_filters": []} for i in range(100)]
    lines, omitted = compact_components(comps, budget=500)
    assert sum(len(l) for l in lines) <= 500 and omitted == 100 - len(lines)
    assert all(" exported " in l for l in lines)  # exported components come first
