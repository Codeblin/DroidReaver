"""Test helper: encode a small element tree as Android binary XML (AXML).

Mirrors the layout aapt2 produces closely enough for the decoder: android:
attribute names come first in the string pool, matched by a resource map.
"""

from __future__ import annotations

import io
import struct
import zipfile
from typing import Any

from droidreaver.assessment.axml import ANDROID_ATTR_IDS, ANDROID_NS

NO = 0xFFFFFFFF
_IDS = {name: rid for rid, name in ANDROID_ATTR_IDS.items()}

Element = tuple[str, dict[str, Any], list]


class Ref(int):
    """A resource reference value (@0x...)."""


def _pool(strings: list[str], utf8: bool) -> bytes:
    data = bytearray()
    offsets = []
    for s in strings:
        offsets.append(len(data))
        if utf8:
            raw = s.encode("utf-8")
            assert len(s) < 0x80 and len(raw) < 0x80
            data += bytes([len(s), len(raw)]) + raw + b"\x00"
        else:
            data += struct.pack("<H", len(s)) + s.encode("utf-16-le") + b"\x00\x00"
    while len(data) % 4:
        data += b"\x00"
    header = 28
    strings_start = header + 4 * len(strings)
    size = strings_start + len(data)
    out = struct.pack("<HHIIIIII", 0x0001, header, size, len(strings), 0, 0x100 if utf8 else 0, strings_start, 0)
    return out + struct.pack(f"<{len(strings)}I", *offsets) + bytes(data)


def encode(root: Element, *, utf8: bool = False, rename: dict[str, str] | None = None) -> bytes:
    rename = rename or {}
    mapped: list[str] = []

    def collect(el: Element) -> None:
        if isinstance(el, str):
            return
        for k in el[1]:
            if k.startswith("android:") and k[8:] in _IDS and k[8:] not in mapped:
                mapped.append(k[8:])
        for c in el[2]:
            collect(c)

    collect(root)
    strings = [rename.get(n, n) for n in mapped]

    def intern(s: str) -> int:
        for i in range(len(mapped), len(strings)):
            if strings[i] == s:
                return i
        strings.append(s)
        return len(strings) - 1

    android_prefix, android_uri = intern("android"), intern(ANDROID_NS)
    body = bytearray()
    body += struct.pack("<HHIIIII", 0x0100, 16, 24, 1, NO, android_prefix, android_uri)

    def attr(key: str, value: Any) -> bytes:
        if key.startswith("android:"):
            ns, local = android_uri, key[8:]
            name = mapped.index(local) if local in mapped else intern(local)
        else:
            ns, name = NO, intern(key)
        if isinstance(value, bool):
            raw, vtype, data = NO, 0x12, (NO if value else 0)
        elif isinstance(value, Ref):
            raw, vtype, data = NO, 0x01, int(value)
        elif isinstance(value, int):
            raw, vtype, data = NO, 0x10, value & 0xFFFFFFFF
        else:
            idx = intern(str(value))
            raw, vtype, data = idx, 0x03, idx
        return struct.pack("<IIIHBBI", ns, name, raw, 8, 0, vtype, data)

    def element(el: Element) -> None:
        name, attrs, children = el
        n = intern(name)
        payload = b"".join(attr(k, v) for k, v in attrs.items())
        size = 16 + 20 + len(payload)
        body.extend(struct.pack("<HHIII", 0x0102, 16, size, 1, NO))
        body.extend(struct.pack("<IIHHHHHH", NO, n, 20, 20, len(attrs), 0, 0, 0))
        body.extend(payload)
        for c in children:
            if isinstance(c, str):  # text content -> CDATA chunk
                t = intern(c)
                body.extend(struct.pack("<HHIII", 0x0104, 16, 28, 1, NO))
                body.extend(struct.pack("<IHBBI", t, 8, 0, 0x03, t))
            else:
                element(c)
        body.extend(struct.pack("<HHIIIII", 0x0103, 16, 24, 1, NO, NO, n))

    element(root)
    body += struct.pack("<HHIIIII", 0x0101, 16, 24, 1, NO, android_prefix, android_uri)

    resmap = struct.pack("<HHI", 0x0180, 8, 8 + 4 * len(mapped)) + struct.pack(
        f"<{len(mapped)}I", *(_IDS[n] for n in mapped)
    )
    chunks = _pool(strings, utf8) + resmap + bytes(body)
    return struct.pack("<HHI", 0x0003, 8, 8 + len(chunks)) + chunks


# A fake value shaped like a Google API key ("AIza" + 35 characters), for the
# redaction tests. Assembled at runtime so the literal never appears in the
# source and secret scanners do not report it.
API_KEY = "AI" + "za" + "FAKE" + "0" * 31


def fixture_manifest(package: str = "com.example.app") -> Element:
    return (
        "manifest",
        {"android:versionCode": 7, "android:versionName": "1.2.0", "package": package},
        [
            ("uses-sdk", {"android:minSdkVersion": 24, "android:targetSdkVersion": 33}, []),
            ("uses-permission", {"android:name": "android.permission.INTERNET"}, []),
            ("uses-permission", {"android:name": "android.permission.CAMERA"}, []),
            ("permission", {"android:name": f"{package}.PRIV", "android:protectionLevel": 2}, []),
            (
                "application",
                {
                    "android:name": ".App",
                    "android:debuggable": True,
                    "android:networkSecurityConfig": Ref(0x7F120000),
                },
                [
                    ("meta-data", {"android:name": "com.google.android.geo.API_KEY", "android:value": API_KEY}, []),
                    (
                        "activity",
                        {"android:name": ".MainActivity", "android:exported": True},
                        [
                            (
                                "intent-filter",
                                {},
                                [
                                    ("action", {"android:name": "android.intent.action.MAIN"}, []),
                                    ("category", {"android:name": "android.intent.category.LAUNCHER"}, []),
                                ],
                            )
                        ],
                    ),
                    (
                        "activity",
                        {"android:name": ".DeepLinkActivity"},
                        [
                            (
                                "intent-filter",
                                {},
                                [
                                    ("action", {"android:name": "android.intent.action.VIEW"}, []),
                                    ("data", {"android:scheme": "example", "android:host": "open"}, []),
                                ],
                            )
                        ],
                    ),
                    ("service", {"android:name": ".SyncService", "android:exported": False}, []),
                    (
                        "receiver",
                        {
                            "android:name": ".BootReceiver",
                            "android:exported": True,
                            "android:permission": "android.permission.RECEIVE_BOOT_COMPLETED",
                        },
                        [],
                    ),
                    (
                        "provider",
                        {
                            "android:name": ".DataProvider",
                            "android:authorities": f"{package}.data",
                            "android:exported": True,
                        },
                        [],
                    ),
                ],
            ),
        ],
    )


NSC_PATH = "res/xml/network_security_config.xml"
NSC_ID = 0x7F120000
CA_ID = 0x7F040000


def fixture_network_config() -> Element:
    """A config with something in every section the analyzer reads."""
    return (
        "network-security-config",
        {},
        [
            ("base-config", {"cleartextTrafficPermitted": False}, [
                ("trust-anchors", {}, [("certificates", {"src": "system"}, [])]),
            ]),
            ("domain-config", {"cleartextTrafficPermitted": True}, [
                ("domain", {"includeSubdomains": True}, ["legacy.example.com"]),
                ("domain", {}, ["10.0.2.2"]),
            ]),
            ("domain-config", {}, [
                ("domain", {"includeSubdomains": True}, ["api.example.com"]),
                ("pin-set", {"expiration": "2027-01-01"}, [
                    ("pin", {"digest": "SHA-256"}, ["7HIpactkIAq2Y49orFOOQKurWxmmSFZhBCoQYcRhJ3Y="]),
                    ("pin", {"digest": "SHA-256"}, ["fwza0LRMXouZHRC8Ei+4PyuldPDcf3UKgO/04cDM1oE="]),
                ]),
                ("trust-anchors", {}, [("certificates", {"src": Ref(CA_ID)}, [])]),
            ]),
            ("debug-overrides", {}, [
                ("trust-anchors", {}, [("certificates", {"src": "user"}, [])]),
            ]),
        ],
    )


def fixture_arsc() -> bytes:
    from tests.arsc_builder import build_arsc

    return build_arsc({
        NSC_ID: ("network_security_config", NSC_PATH),
        CA_ID: ("my_ca", "res/raw/my_ca.pem"),
        0x7F050000: ("app_name", "Example"),
    })


def fixture_apk(manifest: bytes | None = None, extra: dict[str, bytes] | None = None) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("AndroidManifest.xml", manifest if manifest is not None else encode(fixture_manifest()))
        z.writestr("resources.arsc", fixture_arsc())
        z.writestr(NSC_PATH, encode(fixture_network_config()))
        z.writestr("classes.dex", b"dex\n035")
        z.writestr("META-INF/CERT.RSA", b"cert")
        z.writestr("META-INF/CERT.SF", b"sf")
        for name, data in (extra or {}).items():
            z.writestr(name, data)
    return buf.getvalue()
