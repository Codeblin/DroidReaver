"""Minimal reader for Android binary XML (AXML), standard library only.

Decision D8 (resolves D2): the manifest is decoded in-process instead of
depending on apktool/aapt2 being installed. Only what is needed to read
``AndroidManifest.xml`` and resource XML such as the network security config is
supported: string pool (UTF-8 and UTF-16), resource map, namespaces, elements,
text content and typed attribute values. Resource references (``@0x7f...``)
are reported as IDs; ``arsc.py`` resolves them against ``resources.arsc``.

Target files are untrusted. Every offset is bounds-checked, sizes are capped
and malformed input raises :class:`AxmlError` rather than crashing or looping.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import Any
from xml.sax.saxutils import escape, quoteattr

ANDROID_NS = "http://schemas.android.com/apk/res/android"

RES_STRING_POOL = 0x0001
RES_XML = 0x0003
RES_XML_START_NAMESPACE = 0x0100
RES_XML_END_NAMESPACE = 0x0101
RES_XML_START_ELEMENT = 0x0102
RES_XML_END_ELEMENT = 0x0103
RES_XML_CDATA = 0x0104
RES_XML_RESOURCE_MAP = 0x0180

UTF8_FLAG = 1 << 8
NO_INDEX = 0xFFFFFFFF

MAX_INPUT = 8 * 1024 * 1024
MAX_STRINGS = 500_000
MAX_NODES = 200_000
MAX_DEPTH = 64
MAX_TEXT = 4096

# Framework attribute IDs (frameworks/base/core/res/res/values/public.xml).
# Android resolves android: attributes by these IDs, not by the name string,
# so a manifest whose name strings were altered still means what the IDs say.
ANDROID_ATTR_IDS: dict[int, str] = {
    0x01010003: "name",
    0x01010006: "permission",
    0x01010007: "readPermission",
    0x01010008: "writePermission",
    0x01010009: "protectionLevel",
    0x0101000F: "debuggable",
    0x01010010: "exported",
    0x01010018: "authorities",
    0x0101001B: "grantUriPermissions",
    0x0101020C: "minSdkVersion",
    0x0101021B: "versionCode",
    0x0101021C: "versionName",
    0x01010270: "targetSdkVersion",
    0x01010280: "allowBackup",
    0x010104EC: "usesCleartextTraffic",
    0x01010527: "networkSecurityConfig",
}


class AxmlError(ValueError):
    """The input is not well-formed binary XML."""


@dataclass
class Element:
    name: str
    attrs: dict[str, Any] = field(default_factory=dict)
    children: list[Element] = field(default_factory=list)
    text: str = ""

    def iter(self, name: str | None = None):
        if name is None or self.name == name:
            yield self
        for c in self.children:
            yield from c.iter(name)

    def find_all(self, name: str) -> list[Element]:
        return [c for c in self.children if c.name == name]


@dataclass
class Document:
    root: Element
    warnings: list[str] = field(default_factory=list)


def _u16(data: bytes, off: int) -> int:
    return struct.unpack_from("<H", data, off)[0]


def _string_pool(data: bytes, off: int, end: int) -> list[str]:
    if off + 28 > end:
        raise AxmlError("truncated string pool header")
    _t, hsize, _size, count, _styles, flags, strings_start, _styles_start = struct.unpack_from(
        "<HHIIIIII", data, off
    )
    if count > MAX_STRINGS:
        raise AxmlError(f"string pool has {count} strings (limit {MAX_STRINGS})")
    if off + hsize + 4 * count > end:
        raise AxmlError("string offsets run past the string pool")
    offsets = struct.unpack_from(f"<{count}I", data, off + hsize)
    base = off + strings_start
    utf8 = bool(flags & UTF8_FLAG)
    out: list[str] = []
    for rel in offsets:
        p = base + rel
        try:
            if utf8:
                # UTF-16 length (skipped), then UTF-8 byte length; each 1 or 2 bytes.
                for _ in range(2):
                    b = data[p]
                    if b & 0x80:
                        n = ((b & 0x7F) << 8) | data[p + 1]
                        p += 2
                    else:
                        n = b
                        p += 1
                if p + n > end:
                    raise AxmlError("string runs past the string pool")
                out.append(data[p : p + n].decode("utf-8", errors="replace"))
            else:
                n = _u16(data, p)
                p += 2
                if n & 0x8000:
                    n = ((n & 0x7FFF) << 16) | _u16(data, p)
                    p += 2
                if p + 2 * n > end:
                    raise AxmlError("string runs past the string pool")
                out.append(data[p : p + 2 * n].decode("utf-16-le", errors="replace"))
        except (IndexError, struct.error) as e:
            raise AxmlError(f"truncated string at offset {p}") from e
    return out


def _typed_value(vtype: int, vdata: int, raw: str | None, strings: list[str]) -> Any:
    if vtype == 0x03:  # TYPE_STRING
        if 0 <= vdata < len(strings):
            return strings[vdata]
        return raw
    if raw is not None:
        return raw
    if vtype == 0x00:
        return None
    if vtype == 0x01:
        return f"@0x{vdata:08x}"
    if vtype == 0x02:
        return f"?0x{vdata:08x}"
    if vtype == 0x04:
        return struct.unpack("<f", struct.pack("<I", vdata))[0]
    if vtype == 0x10:
        return struct.unpack("<i", struct.pack("<I", vdata))[0]
    if vtype == 0x11:
        return vdata
    if vtype == 0x12:
        return vdata != 0
    if 0x1C <= vtype <= 0x1F:
        return f"#{vdata:08x}"
    return f"0x{vdata:08x}"


def parse(data: bytes) -> Document:
    """Decode binary XML into an element tree."""
    if len(data) > MAX_INPUT:
        raise AxmlError(f"input is {len(data)} bytes (limit {MAX_INPUT})")
    if len(data) < 8:
        raise AxmlError("input too short for binary XML")
    typ, hsize, size = struct.unpack_from("<HHI", data, 0)
    if typ != RES_XML:
        if data.lstrip()[:1] == b"<":
            raise AxmlError("this is text XML, not compiled binary XML")
        raise AxmlError(f"not binary XML (chunk type 0x{typ:04x})")
    end = min(size, len(data))
    warnings: list[str] = []
    if size > len(data):
        warnings.append(f"declared size {size} exceeds actual size {len(data)}")

    strings: list[str] = []
    resmap: list[int] = []
    ns_prefix: dict[str, str] = {}
    root: Element | None = None
    stack: list[Element] = []
    nodes = 0
    renamed: set[tuple[str, str]] = set()

    def s(idx: int) -> str | None:
        return strings[idx] if 0 <= idx < len(strings) else None

    off = hsize
    while off + 8 <= end:
        ctype, chsize, csize = struct.unpack_from("<HHI", data, off)
        if csize < 8 or chsize < 8 or chsize > csize or off + csize > end:
            raise AxmlError(f"malformed chunk at offset {off}")
        nodes += 1
        if nodes > MAX_NODES:
            raise AxmlError(f"more than {MAX_NODES} chunks")

        if ctype == RES_STRING_POOL:
            strings = _string_pool(data, off, off + csize)
        elif ctype == RES_XML_RESOURCE_MAP:
            n = (csize - chsize) // 4
            resmap = list(struct.unpack_from(f"<{n}I", data, off + chsize))
        elif ctype == RES_XML_START_NAMESPACE:
            if off + 24 > off + csize:
                raise AxmlError("truncated namespace chunk")
            prefix_i, uri_i = struct.unpack_from("<II", data, off + 16)
            uri, prefix = s(uri_i), s(prefix_i)
            if uri is not None and prefix is not None:
                ns_prefix[uri] = prefix
        elif ctype == RES_XML_START_ELEMENT:
            ext = off + chsize
            if ext + 20 > off + csize:
                raise AxmlError("truncated element chunk")
            _ns_i, name_i, attr_start, attr_size, attr_count = struct.unpack_from("<IIHHH", data, ext)
            if attr_size < 20:
                raise AxmlError(f"attribute size {attr_size} is too small")
            el = Element(name=s(name_i) or f"element_{name_i}")
            for k in range(attr_count):
                a = ext + attr_start + k * attr_size
                if a + 20 > off + csize:
                    raise AxmlError("attribute runs past its element")
                ans, aname, araw, _vsize, _res0, vtype, vdata = struct.unpack_from("<IIIHBBI", data, a)
                uri = s(ans) if ans != NO_INDEX else None
                text_name = s(aname) or ""
                attr_name = text_name
                if uri == ANDROID_NS and aname < len(resmap) and resmap[aname] in ANDROID_ATTR_IDS:
                    attr_name = ANDROID_ATTR_IDS[resmap[aname]]
                    if text_name and text_name != attr_name and (text_name, attr_name) not in renamed:
                        renamed.add((text_name, attr_name))
                        warnings.append(
                            f"attribute name string {text_name!r} disagrees with its resource ID; "
                            f"Android reads it as android:{attr_name}"
                        )
                if not attr_name:
                    attr_name = f"attr_{aname}"
                if uri == ANDROID_NS:
                    key = f"android:{attr_name}"
                elif uri:
                    key = f"{ns_prefix.get(uri, uri)}:{attr_name}"
                else:
                    key = attr_name
                raw = s(araw) if araw != NO_INDEX else None
                el.attrs[key] = _typed_value(vtype, vdata, raw, strings)
            if stack:
                stack[-1].children.append(el)
            elif root is None:
                root = el
            else:
                warnings.append(f"ignored second root element <{el.name}>")
            stack.append(el)
            if len(stack) > MAX_DEPTH:
                raise AxmlError(f"elements nested deeper than {MAX_DEPTH}")
        elif ctype == RES_XML_CDATA:
            ext = off + chsize
            if ext + 4 > off + csize:
                raise AxmlError("truncated text chunk")
            (text_i,) = struct.unpack_from("<I", data, ext)
            text = s(text_i)
            if stack and text and len(stack[-1].text) < MAX_TEXT:
                stack[-1].text = (stack[-1].text + text)[:MAX_TEXT]
        elif ctype == RES_XML_END_ELEMENT:
            if stack:
                stack.pop()
        off += csize

    if root is None:
        raise AxmlError("no elements found")
    return Document(root=root, warnings=warnings)


def to_xml(el: Element, indent: int = 0) -> str:
    """Readable text rendering of a decoded tree (for evidence and review)."""
    pad = "  " * indent
    attrs = "".join(f" {k}={quoteattr(_attr_text(v))}" for k, v in el.attrs.items())
    if indent == 0 and any(k.startswith("android:") for e in el.iter() for k in e.attrs):
        attrs = f' xmlns:android="{ANDROID_NS}"' + attrs
    if el.text.strip() and not el.children:
        return f"{pad}<{escape(el.name)}{attrs}>{escape(el.text.strip())}</{escape(el.name)}>\n"
    if not el.children:
        return f"{pad}<{escape(el.name)}{attrs}/>\n"
    inner = "".join(to_xml(c, indent + 1) for c in el.children)
    return f"{pad}<{escape(el.name)}{attrs}>\n{inner}{pad}</{escape(el.name)}>\n"


def _attr_text(v: Any) -> str:
    if isinstance(v, bool):
        return "true" if v else "false"
    return "" if v is None else str(v)
