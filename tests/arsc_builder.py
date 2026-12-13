"""Test helper: encode a small resources.arsc (one package, default config).

Supports the three entry-table layouts (dense 32-bit, 16-bit offsets, sparse)
and compact entries, so the decoder's branches can be exercised.
"""

from __future__ import annotations

import struct

from tests.axml_builder import _pool

TYPE_STRING = 0x03
TYPE_REF = 0x01
TYPE_INT = 0x10
TYPE_BOOL = 0x12


def _value(v) -> tuple[int, int, str | None]:
    """(dataType, data, string-or-None)."""
    if isinstance(v, tuple):  # ("ref", 0x7f...)
        return TYPE_REF, v[1], None
    if isinstance(v, bool):
        return TYPE_BOOL, 0xFFFFFFFF if v else 0, None
    if isinstance(v, int):
        return TYPE_INT, v & 0xFFFFFFFF, None
    return TYPE_STRING, 0, v


def build_arsc(
    resources: dict[int, tuple[str, object]],
    *,
    package: str = "com.example.app",
    layout: str = "dense",
    compact: bool = False,
    extra_config: dict[int, object] | None = None,
) -> bytes:
    """``resources``: {res_id: (name, value)}; value is str, int, bool or ("ref", id).

    ``extra_config`` adds a non-default (e.g. night) config chunk with these values,
    written BEFORE the default chunk so the decoder must prefer the default.
    """
    pkg_id = next(iter(resources)) >> 24
    values: list[str] = []
    keys: list[str] = []
    by_type: dict[int, dict[int, tuple[int, int, int]]] = {}  # type -> idx -> (key, vtype, vdata)

    def encode_val(v) -> tuple[int, int]:
        vt, vd, sv = _value(v)
        if sv is not None:
            if sv not in values:
                values.append(sv)
            vd = values.index(sv)
        return vt, vd

    for rid, (name, v) in resources.items():
        t, idx = (rid >> 16) & 0xFF, rid & 0xFFFF
        if name not in keys:
            keys.append(name)
        vt, vd = encode_val(v)
        by_type.setdefault(t, {})[idx] = (keys.index(name), vt, vd)
    night: dict[int, dict[int, tuple[int, int, int]]] = {}
    for rid, v in (extra_config or {}).items():
        t, idx = (rid >> 16) & 0xFF, rid & 0xFFFF
        key = by_type[t][idx][0]
        vt, vd = encode_val(v)
        night.setdefault(t, {})[idx] = (key, vt, vd)

    max_type = max(by_type)
    type_names = [f"t{i}" for i in range(1, max_type + 1)]
    for rid, (name, _v) in resources.items():
        pass
    names = {0x01: "attr", 0x02: "drawable", 0x03: "layout", 0x04: "raw", 0x05: "string", 0x06: "bool",
             0x07: "integer", 0x12: "xml"}
    for t, n in names.items():
        if t <= max_type:
            type_names[t - 1] = n

    def type_chunk(t: int, entries: dict[int, tuple[int, int, int]], default: bool) -> bytes:
        count = max(entries) + 1
        blobs = bytearray()
        offsets: dict[int, int] = {}
        for idx in sorted(entries):
            key, vt, vd = entries[idx]
            offsets[idx] = len(blobs)
            if compact:
                blobs += struct.pack("<HHI", key, 0x0008 | (vt << 8), vd)
            else:
                blobs += struct.pack("<HHI", 8, 0, key) + struct.pack("<HBBI", 8, 0, vt, vd)
        config = struct.pack("<I", 64) + (bytes(60) if default else b"\x00" * 24 + b"\x20" + bytes(35))
        flags = 0
        if layout == "dense":
            table = b"".join(struct.pack("<I", offsets.get(i, 0xFFFFFFFF)) for i in range(count))
        elif layout == "offset16":
            flags = 0x02
            table = b"".join(struct.pack("<H", offsets[i] // 4 if i in offsets else 0xFFFF) for i in range(count))
        else:
            flags = 0x01
            table = b"".join(struct.pack("<HH", i, offsets[i] // 4) for i in sorted(offsets))
            count = len(offsets)
        hsize = 20 + len(config)
        entries_start = hsize + len(table)
        size = entries_start + len(blobs)
        head = struct.pack("<HHI", 0x0201, hsize, size) + struct.pack("<BBHII", t, flags, 0, count, entries_start)
        return head + config + table + bytes(blobs)

    body = bytearray()
    for t in sorted(by_type):
        if t in night:
            body += type_chunk(t, night[t], False)
        body += type_chunk(t, by_type[t], True)

    type_pool = _pool(type_names, False)
    key_pool = _pool(keys, False)
    hsize = 288
    name16 = package.encode("utf-16-le")[:254].ljust(256, b"\x00")
    size = hsize + len(type_pool) + len(key_pool) + len(body)
    pkg = (struct.pack("<HHII", 0x0200, hsize, size, pkg_id) + name16
           + struct.pack("<IIIII", hsize, len(type_names), hsize + len(type_pool), len(keys), 0)
           + type_pool + key_pool + bytes(body))
    assert len(pkg) == size
    value_pool = _pool(values, False)
    total = 12 + len(value_pool) + len(pkg)
    return struct.pack("<HHII", 0x0002, 12, total, 1) + value_pool + pkg
