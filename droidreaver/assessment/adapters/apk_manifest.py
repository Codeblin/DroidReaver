"""``apk.manifest`` — decode AndroidManifest.xml and summarize its security-relevant facts.

Read-only. Reports what the manifest *declares* (package identity, SDK levels,
application flags, permissions, components and their exposure). These are
observations, not findings: an exported component or ``allowBackup`` is only a
weakness in context.

Platform defaults are applied transparently: every derived value says whether
it was explicit or defaulted, and why.
"""

from __future__ import annotations

import json
import zipfile
from typing import Any

from droidreaver.assessment.adapters._apkzip import describe_ref, load_resources
from droidreaver.assessment.axml import AxmlError, Element, parse, to_xml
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

VERSION = "2"
MANIFEST = "AndroidManifest.xml"
MAX_MANIFEST_BYTES = 4 * 1024 * 1024
COMPONENT_TAGS = ("activity", "activity-alias", "service", "receiver", "provider")
_PROTECTION = {0: "normal", 1: "dangerous", 2: "signature", 3: "signatureOrSystem"}
# Budget for the component list in the tool result the model sees; the full
# record is always in the JSON artifact.
COMPONENTS_DATA_CHARS = 3500


def _bool(v: Any) -> bool | None:
    if isinstance(v, bool):
        return v
    if isinstance(v, str) and v.lower() in ("true", "false"):
        return v.lower() == "true"
    return None


def _int(v: Any) -> int | None:
    if isinstance(v, bool):
        return None
    if isinstance(v, int):
        return v
    if isinstance(v, str) and v.strip().isdigit():
        return int(v.strip())
    return None


def _class_name(name: Any, package: str) -> str:
    n = str(name or "")
    if n.startswith("."):
        return package + n
    if n and "." not in n:
        return f"{package}.{n}"
    return n


def _intent_filters(el: Element) -> list[dict[str, Any]]:
    out = []
    for f in el.find_all("intent-filter"):
        data = []
        for d in f.find_all("data"):
            data.append({k.split(":", 1)[-1]: v for k, v in d.attrs.items()})
        out.append(
            {
                "actions": [str(a.attrs.get("android:name", "")) for a in f.find_all("action")],
                "categories": [str(c.attrs.get("android:name", "")) for c in f.find_all("category")],
                "data": data,
            }
        )
    return out


def _exposure(tag: str, explicit: bool | None, filters: list, target_sdk: int | None) -> tuple[bool, str]:
    if explicit is not None:
        return explicit, "explicit android:exported"
    if tag == "provider":
        if target_sdk is not None and target_sdk <= 16:
            return True, "default for providers when targetSdkVersion <= 16"
        return False, "default for providers when targetSdkVersion >= 17"
    if filters:
        note = "default when an intent-filter is present"
        if target_sdk is not None and target_sdk >= 31:
            note += " (Android 12+ requires an explicit value; installation would fail)"
        return True, note
    return False, "default without intent-filters"


def analyze(root: Element) -> tuple[dict[str, Any], list[str]]:
    warnings: list[str] = []
    if root.name != "manifest":
        raise ToolFailure(f"root element is <{root.name}>, not <manifest>")
    package = str(root.attrs.get("package") or "")
    if not package:
        warnings.append("manifest has no package attribute")

    sdk = root.find_all("uses-sdk")
    min_sdk = _int(sdk[0].attrs.get("android:minSdkVersion")) if sdk else None
    target_sdk = _int(sdk[0].attrs.get("android:targetSdkVersion")) if sdk else None
    if target_sdk is None:
        target_sdk_effective = min_sdk  # platform default: targetSdk = minSdk
    else:
        target_sdk_effective = target_sdk

    uses_permissions = sorted(
        {
            str(p.attrs.get("android:name", ""))
            for tag in ("uses-permission", "uses-permission-sdk-23")
            for p in root.find_all(tag)
            if p.attrs.get("android:name")
        }
    )
    declared = []
    for p in root.find_all("permission"):
        level = _int(p.attrs.get("android:protectionLevel"))
        declared.append(
            {
                "name": str(p.attrs.get("android:name", "")),
                "protection_level": _PROTECTION.get(level & 0xF, f"0x{level:x}") if level is not None else "normal (default)",
            }
        )

    apps = root.find_all("application")
    if len(apps) > 1:
        warnings.append(f"{len(apps)} <application> elements; only the first is analyzed")
    app = apps[0] if apps else Element("application")
    if not apps:
        warnings.append("manifest has no <application> element")

    def flag(attr: str, default: bool | None, default_note: str) -> dict[str, Any]:
        explicit = _bool(app.attrs.get(f"android:{attr}"))
        if explicit is not None:
            return {"value": explicit, "source": "explicit"}
        raw = app.attrs.get(f"android:{attr}")
        if raw is not None:
            return {"value": None, "source": f"unresolved ({raw})"}
        return {"value": default, "source": default_note}

    cleartext_default = target_sdk_effective is None or target_sdk_effective < 28
    application = {
        "name": _class_name(app.attrs.get("android:name"), package) or None,
        "debuggable": flag("debuggable", False, "default"),
        "allowBackup": flag("allowBackup", True, "default"),
        "usesCleartextTraffic": flag(
            "usesCleartextTraffic",
            cleartext_default,
            "default for targetSdkVersion " + ("< 28" if cleartext_default else ">= 28"),
        ),
        "networkSecurityConfig": app.attrs.get("android:networkSecurityConfig"),
        "meta_data": [
            {
                "name": str(m.attrs.get("android:name", "")),
                "value": m.attrs.get("android:value", m.attrs.get("android:resource")),
            }
            for m in app.find_all("meta-data")
        ][:200],
    }

    components: list[dict[str, Any]] = []
    for tag in COMPONENT_TAGS:
        for c in app.find_all(tag):
            filters = _intent_filters(c)
            explicit = _bool(c.attrs.get("android:exported"))
            exported, why = _exposure(tag, explicit, filters, target_sdk_effective)
            comp = {
                "type": tag,
                "name": _class_name(c.attrs.get("android:name"), package),
                "exported": exported,
                "exported_reason": why,
                "permission": c.attrs.get("android:permission"),
                "intent_filters": filters,
            }
            if tag == "activity-alias":
                comp["target"] = _class_name(c.attrs.get("android:targetActivity"), package)
            if tag == "provider":
                comp["authorities"] = c.attrs.get("android:authorities")
                comp["read_permission"] = c.attrs.get("android:readPermission")
                comp["write_permission"] = c.attrs.get("android:writePermission")
                comp["grant_uri_permissions"] = _bool(c.attrs.get("android:grantUriPermissions"))
            components.append(comp)

    queries: dict[str, list[str]] = {"packages": [], "intent_actions": [], "providers": []}
    for q in root.find_all("queries"):
        queries["packages"] += [str(p.attrs.get("android:name", "")) for p in q.find_all("package")]
        for i in q.find_all("intent"):
            queries["intent_actions"] += [str(a.attrs.get("android:name", "")) for a in i.find_all("action")]
        queries["providers"] += [str(p.attrs.get("android:authorities", "")) for p in q.find_all("provider")]

    exposed = [
        c["name"]
        for c in components
        if c["exported"]
        and not c["permission"]
        and not (c.get("read_permission") and c.get("write_permission"))
    ]
    record = {
        "package": package,
        "version_code": _int(root.attrs.get("android:versionCode")),
        "version_name": root.attrs.get("android:versionName"),
        "min_sdk": min_sdk,
        "target_sdk": target_sdk,
        "target_sdk_effective": target_sdk_effective,
        "uses_permissions": uses_permissions,
        "declared_permissions": declared,
        "application": application,
        "components": components,
        "exported_without_permission": exposed,
        "queries": {k: sorted(set(v))[:200] for k, v in queries.items()},
    }
    return record, warnings


def _component_line(c: dict[str, Any]) -> str:
    parts = [c["type"], c["name"], "exported" if c["exported"] else "not exported"]
    perms = [p for p in (c.get("permission"), c.get("read_permission"), c.get("write_permission")) if p]
    parts.append(f"perm={'/'.join(perms)}" if perms else "no permission")
    if c.get("authorities"):
        parts.append(f"authorities={c['authorities']}")
    if c.get("grant_uri_permissions"):
        parts.append("grantUriPermissions")
    if c.get("target"):
        parts.append(f"target={c['target']}")
    for f in c["intent_filters"]:
        data = ",".join(
            f"{d.get('scheme', '')}://{d.get('host', '')}{d.get('path', d.get('pathPrefix', d.get('pathPattern', '')))}"
            if d.get("scheme") else ",".join(f"{k}={v}" for k, v in d.items())
            for d in f["data"]
        )
        parts.append(f"filter[{' '.join(a.rsplit('.', 1)[-1] for a in f['actions'])}"
                     + (f" | {data}" if data else "") + "]")
    return " ".join(parts)


def compact_components(components: list[dict[str, Any]], budget: int = COMPONENTS_DATA_CHARS) -> tuple[list[str], int]:
    """One line per component, exported ones first, within ``budget`` characters.

    Returns the lines and how many components were left out.
    """
    ordered = sorted(components, key=lambda c: (not c["exported"], c["type"], c["name"]))
    lines: list[str] = []
    used = 0
    for c in ordered:
        line = _component_line(c)
        if used + len(line) > budget:
            break
        lines.append(line)
        used += len(line)
    return lines, len(components) - len(lines)


def _nsc_text(rec: dict[str, Any]) -> str:
    raw = rec["application"]["networkSecurityConfig"]
    hit = rec.get("resolved_references", {}).get(raw) if isinstance(raw, str) else None
    return f"{hit['ref']} ({hit['value']})" if hit and hit.get("ref") else str(raw)


def _summary(rec: dict[str, Any], scope_pkg: str) -> str:
    app = rec["application"]
    counts: dict[str, int] = {}
    for c in rec["components"]:
        counts[c["type"]] = counts.get(c["type"], 0) + 1
    comp = ", ".join(f"{n} {t}" for t, n in counts.items()) or "no components"
    flags = ", ".join(
        f"{k}={app[k]['value']} ({app[k]['source']})" for k in ("debuggable", "allowBackup", "usesCleartextTraffic")
    )
    match = "matches scope" if rec["package"] == scope_pkg else f"DIFFERS from scope package {scope_pkg}"
    exposed = rec["exported_without_permission"]
    shown = ", ".join(exposed[:8]) + (f" (+{len(exposed) - 8} more)" if len(exposed) > 8 else "")
    return (
        f"Package {rec['package'] or '?'} ({match}), version {rec['version_name']} ({rec['version_code']}), "
        f"minSdk {rec['min_sdk']}, targetSdk {rec['target_sdk']}. Flags: {flags}; "
        f"networkSecurityConfig={_nsc_text(rec)}. {len(rec['uses_permissions'])} permission(s) "
        f"requested, {len(rec['declared_permissions'])} declared. Components: {comp}. "
        f"Exported without a permission: {shown or 'none'}."
    )


def _handler(ctx: ToolContext, params: dict) -> ToolOutcome:
    ref = ctx.artifacts["apk"]
    if ref.kind != "apk":
        raise ToolFailure(f"artifact {ref.id} is a {ref.kind}, not an apk", ErrorCategory.INVALID_PARAMS)
    try:
        with zipfile.ZipFile(ctx.state.artifact_path(ref)) as zf:
            try:
                info = zf.getinfo(MANIFEST)
            except KeyError:
                raise ToolFailure(f"{MANIFEST} not found in the APK") from None
            if info.file_size > MAX_MANIFEST_BYTES:
                raise ToolFailure(f"{MANIFEST} is {info.file_size} bytes (limit {MAX_MANIFEST_BYTES})")
            raw = zf.read(info)[: MAX_MANIFEST_BYTES + 1]
            table, res_warnings = load_resources(zf)
    except zipfile.BadZipFile as e:
        raise ToolFailure(f"not a valid APK/ZIP archive: {e}") from e
    try:
        doc = parse(raw)
    except AxmlError as e:
        raise ToolFailure(f"could not decode {MANIFEST}: {e}") from e

    rec, warnings = analyze(doc.root)
    warnings = doc.warnings + warnings + res_warnings
    refs: dict[str, dict] = {}
    for el in doc.root.iter():
        for v in el.attrs.values():
            if isinstance(v, str) and v.startswith("@0x") and v not in refs and len(refs) < 500:
                refs[v] = describe_ref(table, v)
    rec["resources_decoded"] = table is not None
    rec["resolved_references"] = refs
    nsc = describe_ref(table, rec["application"]["networkSecurityConfig"])
    scope_pkg = ctx.session.scope.package_name
    rec["package_matches_scope"] = rec["package"] == scope_pkg
    if not rec["package_matches_scope"]:
        warnings.append(
            f"manifest package {rec['package']!r} differs from the authorized package {scope_pkg!r}; "
            "confirm the scope with the operator before continuing"
        )
    rec["source"] = {"artifact": ref.id, "sha256": ref.sha256, "entry": MANIFEST}
    rec["warnings"] = warnings
    data = {
        "package": rec["package"],
        "package_matches_scope": rec["package_matches_scope"],
        "version_name": rec["version_name"],
        "version_code": rec["version_code"],
        "min_sdk": rec["min_sdk"],
        "target_sdk": rec["target_sdk"],
        "debuggable": rec["application"]["debuggable"]["value"],
        "allow_backup": rec["application"]["allowBackup"]["value"],
        "uses_cleartext_traffic": rec["application"]["usesCleartextTraffic"]["value"],
        "network_security_config": (
            f"{nsc['ref']} ({nsc['value']})" if nsc and nsc["ref"] else rec["application"]["networkSecurityConfig"]
        ),
        "exported_without_permission": rec["exported_without_permission"][:50],
        "uses_permissions": rec["uses_permissions"][:60],
        "declared_permissions": [f"{p['name']} ({p['protection_level']})" for p in rec["declared_permissions"]][:30],
        "meta_data_names": [m["name"] for m in rec["application"]["meta_data"]][:40],
        "queries": {k: v[:30] for k, v in rec["queries"].items() if v},
    }
    lines, omitted = compact_components(rec["components"])
    data["components"] = lines
    if omitted:
        data["components_omitted"] = f"{omitted} more (non-exported first to be cut); full list in apk-manifest.json"
    return ToolOutcome(
        summary=_summary(rec, scope_pkg),
        data=data,
        files=[
            OutputFile("apk-manifest.json", json.dumps(rec, indent=2, sort_keys=True).encode(), kind="apk-manifest"),
            OutputFile("AndroidManifest.decoded.xml", to_xml(doc.root).encode(), kind="manifest-xml"),
        ],
        warnings=warnings,
    )


SPEC = register(
    ToolSpec(
        name="apk.manifest",
        version=VERSION,
        description=(
            "Decode AndroidManifest.xml: package identity, SDK levels, debuggable/backup/cleartext flags, "
            "permissions and component exposure. Writes JSON and decoded XML artifacts."
        ),
        risk=Risk.READ_ONLY,
        handler=_handler,
        params={"apk": ParamSpec("artifact", description="ID of an apk artifact in this session")},
        timeout_s=60.0,
    )
)
