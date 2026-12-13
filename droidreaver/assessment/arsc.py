"""Minimal reader for Android compiled resources (``resources.arsc``), stdlib only.

Resolves resource IDs (``@0x7f120000``) to their type, name and value, which is
what the manifest and network security config need: ``@xml/network_security_config``
and the file it points to, ``@raw/my_ca``, ``@string/...``. Only one value is
kept per resource: the default configuration when there is one, otherwise the
first configuration seen (the result says which).

Supported: string pools (UTF-8/UTF-16), packages, type specs, dense, sparse and
16-bit-offset type chunks, full and compact entries. Bags (styles, arrays,
plurals) are reported as ``<bag>`` without their members.

Target files are untrusted. Every offset is bounds-checked, sizes are capped
and malformed input raises :class:`ArscError`.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import Any

from droidreaver.assessment.axml import AxmlError, _string_pool, _typed_value

RES_STRING_POOL = 0x0001
RES_TABLE = 0x0002
RES_TABLE_PACKAGE = 0x0200
RES_TABLE_TYPE = 0x0201
RES_TABLE_TYPE_SPEC = 0x0202

FLAG_SPARSE = 0x01
FLAG_OFFSET16 = 0x02
ENTRY_FLAG_COMPLEX = 0x0001
ENTRY_FLAG_COMPACT = 0x0008
NO_ENTRY32 = 0xFFFFFFFF
NO_ENTRY16 = 0xFFFF

MAX_INPUT = 64 * 1024 * 1024
MAX_CHUNKS = 200_000
MAX_ENTRIES = 2_000_000


class ArscError(ValueError):
    """The input is not a well-formed resource table."""


@dataclass(frozen=True)
class Resource:
    id: int
    type: str
    name: str
    value: Any  # str, int, bool, float, "@0x..." reference, "<bag>" or None
    default_config: bool

    @property
    def ref(self) -> str:
        return f"@{self.type}/{self.name}"

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": f"0x{self.id:08x}",
            "ref": self.ref,
            "value": self.value,
            "default_config": self.default_config,
        }


@dataclass
class ResourceTable:
    packages: dict[int, str] = field(default_factory=dict)
    resources: dict[int, Resource] = field(default_factory=dict)
    warnings: list[str] = field(default_factory=list)

    def get(self, res_id: int) -> Resource | None:
        return self.resources.get(res_id)

    def lookup(self, ref: Any) -> Resource | None:
        """Resolve ``"@0x7f120000"`` (as decoded by axml) or an int ID."""
        if isinstance(ref, bool):
            return None
        if isinstance(ref, int):
            return self.resources.get(ref)
        if isinstance(ref, str) and ref.startswith("@0x"):
            try:
                return self.resources.get(int(ref[3:], 16))
            except ValueError:
                return None
        return None

    def resolve_chain(self, ref: Any, limit: int = 8) -> Resource | None:
        """Follow reference-to-reference aliases (``@xml/a`` -> ``@xml/b``) up to ``limit`` hops."""
        seen: set[int] = set()
        res = self.lookup(ref)
        while res is not None and isinstance(res.value, str) and res.value.startswith("@0x"):
            if res.id in seen or len(seen) >= limit:
                break
            seen.add(res.id)
            nxt = self.lookup(res.value)
            if nxt is None:
                break
            res = nxt
        return res


def _hdr(data: bytes, off: int, end: int) -> tuple[int, int, int]:
    if off + 8 > end:
        raise ArscError(f"truncated chunk header at offset {off}")
    ctype, hsize, size = struct.unpack_from("<HHI", data, off)
    if size < 8 or hsize < 8 or hsize > size or off + size > end:
        raise ArscError(f"malformed chunk 0x{ctype:04x} at offset {off}")
    return ctype, hsize, size


def _pool(data: bytes, off: int, end: int) -> list[str]:
    try:
        return _string_pool(data, off, end)
    except AxmlError as e:
        raise ArscError(str(e)) from e


def _config_is_default(data: bytes, off: int, hend: int) -> bool:
    # ResTable_config starts with its own size; the default config is all zeros after it.
    if off + 4 > hend:
        return True
    size = struct.unpack_from("<I", data, off)[0]
    body = data[off + 4 : min(off + max(size, 4), hend)]
    return not any(body)


def _entry_offsets(data: bytes, off: int, hsize: int, flags: int, count: int, cend: int) -> list[tuple[int, int]]:
    """(entry index, byte offset from entriesStart) for present entries."""
    base = off + hsize
    out: list[tuple[int, int]] = []
    if flags & FLAG_SPARSE:
        if base + 4 * count > cend:
            raise ArscError("sparse entry table runs past its chunk")
        for i in range(count):
            idx, rel = struct.unpack_from("<HH", data, base + 4 * i)
            out.append((idx, rel * 4))
    elif flags & FLAG_OFFSET16:
        if base + 2 * count > cend:
            raise ArscError("entry table runs past its chunk")
        for i, rel in enumerate(struct.unpack_from(f"<{count}H", data, base)):
            if rel != NO_ENTRY16:
                out.append((i, rel * 4))
    else:
        if base + 4 * count > cend:
            raise ArscError("entry table runs past its chunk")
        for i, rel in enumerate(struct.unpack_from(f"<{count}I", data, base)):
            if rel != NO_ENTRY32:
                out.append((i, rel))
    return out


def _parse_package(data: bytes, off: int, size: int, table: ResourceTable, values: list[str]) -> None:
    pend = off + size
    if off + 284 > pend:
        raise ArscError("truncated package header")
    _t, hsize, _s, pkg_id = struct.unpack_from("<HHII", data, off)
    raw_name = data[off + 12 : off + 12 + 256]
    name = raw_name.decode("utf-16-le", errors="replace").split("\x00", 1)[0]
    type_strings_off, _last_type, key_strings_off = struct.unpack_from("<III", data, off + 268)
    table.packages[pkg_id] = name

    type_names: list[str] = []
    key_names: list[str] = []
    for rel, target in ((type_strings_off, "types"), (key_strings_off, "keys")):
        if not rel:
            continue
        p = off + rel
        ctype, _h, psize = _hdr(data, p, pend)
        if ctype != RES_STRING_POOL:
            raise ArscError(f"package {target} pool is not a string pool")
        pool = _pool(data, p, p + psize)
        if target == "types":
            type_names = pool
        else:
            key_names = pool

    p = off + hsize
    chunks = 0
    while p + 8 <= pend:
        ctype, chsize, csize = _hdr(data, p, pend)
        chunks += 1
        if chunks > MAX_CHUNKS:
            raise ArscError(f"more than {MAX_CHUNKS} chunks in package")
        if ctype == RES_TABLE_TYPE:
            _parse_type(data, p, chsize, csize, pkg_id, type_names, key_names, values, table)
        p += csize


def _parse_type(
    data: bytes,
    off: int,
    hsize: int,
    size: int,
    pkg_id: int,
    type_names: list[str],
    key_names: list[str],
    values: list[str],
    table: ResourceTable,
) -> None:
    cend = off + size
    if off + 20 > cend:
        raise ArscError("truncated type chunk")
    type_id, flags, _res, count, entries_start = struct.unpack_from("<BBHII", data, off + 8)
    if count > 0x10000:
        raise ArscError(f"type chunk declares {count} entries")
    type_name = type_names[type_id - 1] if 0 < type_id <= len(type_names) else f"type{type_id}"
    is_default = _config_is_default(data, off + 20, off + hsize)
    for idx, rel in _entry_offsets(data, off, hsize, flags, count, cend):
        e = off + entries_start + rel
        if e + 8 > cend:
            table.warnings.append(f"entry {type_name}#{idx} points outside its chunk")
            continue
        first, eflags, third = struct.unpack_from("<HHI", data, e)
        if eflags & ENTRY_FLAG_COMPACT:
            key_i, vtype, vdata = first, (eflags >> 8) & 0xFF, third
            value = _typed_value(vtype, vdata, None, values)
        else:
            key_i = third
            if eflags & ENTRY_FLAG_COMPLEX:
                value = "<bag>"
            else:
                v = e + first
                if v + 8 > cend:
                    table.warnings.append(f"value of {type_name}#{idx} runs past its chunk")
                    continue
                _vsize, _r0, vtype, vdata = struct.unpack_from("<HBBI", data, v)
                value = _typed_value(vtype, vdata, None, values)
        res_id = (pkg_id << 24) | (type_id << 16) | idx
        existing = table.resources.get(res_id)
        if existing is not None and (existing.default_config or not is_default):
            continue  # keep the default config, or the first one seen
        if existing is None and len(table.resources) >= MAX_ENTRIES:
            raise ArscError(f"more than {MAX_ENTRIES} resources")
        key = key_names[key_i] if 0 <= key_i < len(key_names) else f"entry{idx}"
        table.resources[res_id] = Resource(res_id, type_name, key, value, is_default)


def parse(data: bytes) -> ResourceTable:
    """Decode a ``resources.arsc`` table."""
    if len(data) > MAX_INPUT:
        raise ArscError(f"input is {len(data)} bytes (limit {MAX_INPUT})")
    if len(data) < 12:
        raise ArscError("input too short for a resource table")
    ctype, hsize, size = struct.unpack_from("<HHI", data, 0)
    if ctype != RES_TABLE:
        raise ArscError(f"not a resource table (chunk type 0x{ctype:04x})")
    table = ResourceTable()
    end = min(size, len(data))
    if size > len(data):
        table.warnings.append(f"declared size {size} exceeds actual size {len(data)}")
    values: list[str] = []
    off = hsize
    try:
        while off + 8 <= end:
            ctype, _h, csize = _hdr(data, off, end)
            if ctype == RES_STRING_POOL:
                values = _pool(data, off, off + csize)
            elif ctype == RES_TABLE_PACKAGE:
                _parse_package(data, off, csize, table, values)
            off += csize
    except struct.error as e:
        raise ArscError(f"truncated data: {e}") from e
    if not table.packages:
        raise ArscError("no packages in resource table")
    return table
