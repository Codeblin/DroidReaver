"""Shared helpers for adapters that read entries from an APK artifact."""

from __future__ import annotations

import zipfile
from contextlib import contextmanager
from typing import Any, Iterator

from droidreaver.assessment.arsc import ArscError, ResourceTable
from droidreaver.assessment.arsc import parse as parse_arsc
from droidreaver.assessment.gateway import ToolContext, ToolFailure
from droidreaver.assessment.models import ArtifactRef, ErrorCategory

RESOURCES = "resources.arsc"
MAX_RESOURCES_BYTES = 64 * 1024 * 1024


def require_apk(ref: ArtifactRef) -> None:
    if ref.kind != "apk":
        raise ToolFailure(f"artifact {ref.id} is a {ref.kind}, not an apk", ErrorCategory.INVALID_PARAMS)


@contextmanager
def open_apk(ctx: ToolContext, ref: ArtifactRef) -> Iterator[zipfile.ZipFile]:
    require_apk(ref)
    try:
        with zipfile.ZipFile(ctx.state.artifact_path(ref)) as zf:
            yield zf
    except zipfile.BadZipFile as e:
        raise ToolFailure(f"not a valid APK/ZIP archive: {e}") from e


def read_entry(zf: zipfile.ZipFile, name: str, limit: int) -> bytes:
    try:
        info = zf.getinfo(name)
    except KeyError:
        raise ToolFailure(f"{name} not found in the APK") from None
    if info.file_size > limit:
        raise ToolFailure(f"{name} is {info.file_size} bytes (limit {limit})")
    with zf.open(info) as fh:
        return fh.read(limit + 1)[:limit]


def load_resources(zf: zipfile.ZipFile) -> tuple[ResourceTable | None, list[str]]:
    """The decoded resource table, or None with a warning saying why not."""
    try:
        info = zf.getinfo(RESOURCES)
    except KeyError:
        return None, [f"{RESOURCES} not present; resource references stay unresolved"]
    if info.file_size > MAX_RESOURCES_BYTES:
        return None, [f"{RESOURCES} is {info.file_size} bytes (limit {MAX_RESOURCES_BYTES}); references stay unresolved"]
    try:
        table = parse_arsc(zf.read(info))
    except ArscError as e:
        return None, [f"could not decode {RESOURCES}: {e}; resource references stay unresolved"]
    return table, [f"{RESOURCES}: {w}" for w in table.warnings[:20]]


def describe_ref(table: ResourceTable | None, raw: Any) -> dict[str, Any] | None:
    """``{"raw", "ref", "value"}`` for a ``@0x...`` value, or None if it is not a reference."""
    if not (isinstance(raw, str) and raw.startswith("@0x")):
        return None
    res = table.resolve_chain(raw) if table else None
    if res is None:
        framework = raw.startswith("@0x01")
        return {"raw": raw, "ref": None, "value": None,
                "note": "framework resource" if framework else "not found in resources.arsc"}
    return {"raw": raw, "ref": res.ref, "value": res.value}
