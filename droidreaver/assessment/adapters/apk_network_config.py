"""``apk.network_config`` — decode and summarize the network security configuration.

Read-only. Follows ``android:networkSecurityConfig`` through ``resources.arsc``
to the compiled XML file, decodes it and reports, per scope (base, each
domain-config, debug-overrides): whether cleartext is permitted, which trust
anchors apply (system, user-installed, bundled certificates), pin sets with
their expiry, and ``overridePins``. Every value says whether it was explicit,
inherited or a platform default.

When no config is set, the platform defaults for the app's target SDK are
reported instead. These are facts about configuration, not findings: whether
cleartext to a domain matters depends on what is sent there.
"""

from __future__ import annotations

import json
from typing import Any

from droidreaver.assessment.adapters._apkzip import describe_ref, load_resources, open_apk, read_entry
from droidreaver.assessment.adapters.apk_manifest import MANIFEST, MAX_MANIFEST_BYTES, analyze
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
from droidreaver.assessment.models import Risk

VERSION = "1"
MAX_CONFIG_BYTES = 1024 * 1024
MAX_DOMAIN_CONFIGS = 200


def _bool(v: Any) -> bool | None:
    if isinstance(v, bool):
        return v
    if isinstance(v, str) and v.lower() in ("true", "false"):
        return v.lower() == "true"
    return None


def _platform_defaults(target_sdk: int | None) -> dict[str, Any]:
    t = target_sdk if target_sdk is not None else 1
    return {
        "cleartext": {"value": t < 28, "source": f"platform default for targetSdk {target_sdk}"},
        "trust_anchors": {
            "value": [{"src": "system"}] + ([{"src": "user"}] if t < 24 else []),
            "source": f"platform default for targetSdk {target_sdk}",
        },
    }


def _anchors(el: Element, table) -> list[dict[str, Any]] | None:
    ta = el.find_all("trust-anchors")
    if not ta:
        return None
    out = []
    for c in ta[0].find_all("certificates"):
        src = c.attrs.get("src")
        entry: dict[str, Any] = {"src": src}
        ref = describe_ref(table, src)
        if ref:
            entry["src"] = ref["ref"] or src
            entry["file"] = ref["value"]
        override = _bool(c.attrs.get("overridePins"))
        if override:
            entry["overridePins"] = True
        out.append(entry)
    return out


def _pins(el: Element) -> dict[str, Any] | None:
    ps = el.find_all("pin-set")
    if not ps:
        return None
    pins = ps[0].find_all("pin")
    return {
        "count": len(pins),
        "digests": sorted({str(p.attrs.get("digest", "")) for p in pins}),
        "expiration": ps[0].attrs.get("expiration"),
    }


def analyze_config(root: Element, *, target_sdk: int | None, debuggable: bool, table=None) -> dict[str, Any]:
    if root.name != "network-security-config":
        raise ToolFailure(f"root element is <{root.name}>, not <network-security-config>")
    defaults = _platform_defaults(target_sdk)

    base_el = (root.find_all("base-config") or [None])[0]
    base_ct = _bool(base_el.attrs.get("cleartextTrafficPermitted")) if base_el else None
    base_anchors = _anchors(base_el, table) if base_el else None
    base = {
        "cleartext": {"value": base_ct, "source": "explicit"} if base_ct is not None else defaults["cleartext"],
        "trust_anchors": {"value": base_anchors, "source": "explicit"} if base_anchors is not None
        else defaults["trust_anchors"],
    }

    domains: list[dict[str, Any]] = []

    def walk(el: Element, parent: dict[str, Any], depth: int) -> None:
        for dc in el.find_all("domain-config"):
            if len(domains) >= MAX_DOMAIN_CONFIGS or depth > 8:
                return
            ct = _bool(dc.attrs.get("cleartextTrafficPermitted"))
            anchors = _anchors(dc, table)
            names = [
                (d.text.strip() + (" (+subdomains)" if _bool(d.attrs.get("includeSubdomains")) else ""))
                for d in dc.find_all("domain")
            ]
            entry = {
                "domains": names,
                "cleartext": {"value": ct, "source": "explicit"} if ct is not None
                else {"value": parent["cleartext"]["value"], "source": "inherited"},
                "trust_anchors": {"value": anchors, "source": "explicit"} if anchors is not None
                else {"value": parent["trust_anchors"]["value"], "source": "inherited"},
                "pin_set": _pins(dc),
            }
            domains.append(entry)
            walk(dc, entry, depth + 1)

    walk(root, base, 0)

    debug_el = (root.find_all("debug-overrides") or [None])[0]
    debug = None
    if debug_el is not None:
        debug = {"trust_anchors": _anchors(debug_el, table) or [], "active": debuggable,
                 "note": "applies only while android:debuggable is true"}

    def has_user(anchors: list[dict[str, Any]] | None) -> bool:
        return any(a.get("src") == "user" for a in anchors or [])

    cleartext_domains = [n for d in domains if d["cleartext"]["value"] for n in d["domains"]]
    return {
        "base": base,
        "domain_configs": domains,
        "debug_overrides": debug,
        "highlights": {
            "base_cleartext": base["cleartext"]["value"],
            "cleartext_domains": cleartext_domains,
            "user_cas_trusted": has_user(base["trust_anchors"]["value"])
            or any(has_user(d["trust_anchors"]["value"]) for d in domains)
            or bool(debug and debug["active"] and has_user(debug["trust_anchors"])),
            "pinned_domains": [n for d in domains if d["pin_set"] for n in d["domains"]],
            "pins_override_allowed": any(
                a.get("overridePins") for scope in [base] + domains for a in (scope["trust_anchors"]["value"] or [])
            ),
        },
    }


def _summary(cfg: dict[str, Any], file: str | None) -> str:
    h = cfg["highlights"]
    parts = [f"Network security config {file}." if file else "No network security config; platform defaults apply."]
    parts.append(f"Base cleartext: {h['base_cleartext']} ({cfg['base']['cleartext']['source']}).")
    if cfg["domain_configs"]:
        parts.append(f"{len(cfg['domain_configs'])} domain-config(s).")
    if h["cleartext_domains"]:
        shown = ", ".join(h["cleartext_domains"][:8])
        parts.append(f"Cleartext permitted for: {shown}" + (" ..." if len(h["cleartext_domains"]) > 8 else "") + ".")
    parts.append(f"User-installed CAs trusted: {'yes' if h['user_cas_trusted'] else 'no'}.")
    if h["pinned_domains"]:
        parts.append(f"Pin sets for: {', '.join(h['pinned_domains'][:8])}.")
    if h["pins_override_allowed"]:
        parts.append("Some trust anchors set overridePins.")
    if cfg.get("debug_overrides"):
        parts.append(f"debug-overrides present ({'active' if cfg['debug_overrides']['active'] else 'inactive'}).")
    return " ".join(parts)


def _handler(ctx: ToolContext, params: dict) -> ToolOutcome:
    ref = ctx.artifacts["apk"]
    warnings: list[str] = []
    with open_apk(ctx, ref) as zf:
        try:
            manifest = parse(read_entry(zf, MANIFEST, MAX_MANIFEST_BYTES))
        except AxmlError as e:
            raise ToolFailure(f"could not decode {MANIFEST}: {e}") from e
        rec, _w = analyze(manifest.root)
        app = rec["application"]
        target_sdk = rec["target_sdk_effective"]
        debuggable = bool(app["debuggable"]["value"])
        raw_ref = app["networkSecurityConfig"]
        table, res_warnings = load_resources(zf)
        warnings += res_warnings

        if not raw_ref:
            d = _platform_defaults(target_sdk)
            uct = app["usesCleartextTraffic"]
            cfg = {
                "base": {"cleartext": {"value": uct["value"], "source": f"usesCleartextTraffic ({uct['source']})"},
                         "trust_anchors": d["trust_anchors"]},
                "domain_configs": [],
                "debug_overrides": None,
            }
            cfg["highlights"] = {
                "base_cleartext": uct["value"],
                "cleartext_domains": [],
                "user_cas_trusted": any(a["src"] == "user" for a in d["trust_anchors"]["value"]),
                "pinned_domains": [],
                "pins_override_allowed": False,
            }
            result = {"configured": False, "target_sdk": target_sdk, "config": cfg}
            files = [OutputFile("network-config.json", json.dumps(result, indent=2, sort_keys=True).encode(),
                                kind="network-config")]
            return ToolOutcome(summary=_summary(cfg, None), data=result, files=files, warnings=warnings)

        resolved = describe_ref(table, raw_ref)
        path = resolved["value"] if resolved and resolved.get("ref") else None
        if not isinstance(path, str) or not path.endswith(".xml"):
            raise ToolFailure(
                f"networkSecurityConfig {raw_ref} could not be resolved to an XML file"
                + (f" ({warnings[0]})" if warnings else "")
            )
        try:
            doc = parse(read_entry(zf, path, MAX_CONFIG_BYTES))
        except AxmlError as e:
            raise ToolFailure(f"could not decode {path}: {e}") from e

    cfg = analyze_config(doc.root, target_sdk=target_sdk, debuggable=debuggable, table=table)
    warnings += doc.warnings
    if app["usesCleartextTraffic"]["source"] == "explicit":
        warnings.append("android:usesCleartextTraffic is set but ignored on API 24+ because a network security "
                        "config is present")
    result = {"configured": True, "file": path, "resource": resolved["ref"], "target_sdk": target_sdk,
              "debuggable": debuggable, "config": cfg}
    return ToolOutcome(
        summary=_summary(cfg, path),
        data=result,
        files=[
            OutputFile("network-config.json", json.dumps(result, indent=2, sort_keys=True).encode(),
                       kind="network-config"),
            OutputFile("network_security_config.decoded.xml", to_xml(doc.root).encode(), kind="network-config-xml"),
        ],
        warnings=warnings,
    )


SPEC = register(
    ToolSpec(
        name="apk.network_config",
        version=VERSION,
        description=(
            "Decode the network security config (resolved through resources.arsc): cleartext rules, trust "
            "anchors (system/user/bundled CAs), pin sets and debug-overrides per domain, or the platform "
            "defaults when none is set."
        ),
        risk=Risk.READ_ONLY,
        handler=_handler,
        params={"apk": ParamSpec("artifact", description="ID of an apk artifact in this session")},
        timeout_s=60.0,
    )
)
