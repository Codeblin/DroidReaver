"""``artifact.read`` — read a bounded slice of a text artifact produced by a tool.

Lets an agent look at details that did not fit in a tool's summary without
putting whole files into its context. Only derived text outputs are readable;
the original APK and model transcripts are not.
"""

from __future__ import annotations

from droidreaver.assessment.gateway import (
    ParamSpec,
    ToolContext,
    ToolFailure,
    ToolOutcome,
    ToolSpec,
    register,
)
from droidreaver.assessment.models import ErrorCategory, Risk

VERSION = "1"
READABLE_KINDS = frozenset(
    {"apk-inventory", "apk-manifest", "manifest-xml", "network-config", "network-config-xml", "tool-output",
     "device-probe", "device-dumpsys", "device-logcat", "device-provider", "device-run-as",
     # Native and IL2CPP recovery outputs: the radare2 analysis and the Il2CppDumper dump/metadata are
     # derived text, and reading a bounded slice is exactly how the agent inspects them. The il2cpp dump
     # is large, so code.search is the way to find things in it; artifact.read reads a slice around a hit.
     "native-analysis", "native-meta", "il2cpp-dump", "il2cpp-meta"}
)
MAX_CHARS = 6000
DEFAULT_CHARS = 4000


def _handler(ctx: ToolContext, params: dict) -> ToolOutcome:
    ref = ctx.artifacts["artifact"]
    if ref.kind not in READABLE_KINDS:
        raise ToolFailure(
            f"artifact {ref.id} is a {ref.kind}; readable kinds: {', '.join(sorted(READABLE_KINDS))}",
            ErrorCategory.POLICY_DENIED,
        )
    offset = params.get("offset", 0)
    length = params.get("length", DEFAULT_CHARS)  # keep in step with the ParamSpec defaults
    if offset < 0 or not 1 <= length <= MAX_CHARS:
        raise ToolFailure(f"offset must be >= 0 and length 1..{MAX_CHARS}", ErrorCategory.INVALID_PARAMS)
    text = ctx.state.artifact_path(ref).read_bytes().decode("utf-8", errors="replace")
    chunk = text[offset : offset + length]
    end = offset + len(chunk)
    return ToolOutcome(
        summary=f"{ref.kind} {ref.id}: characters {offset}-{end} of {len(text)}"
        + (" (more available)" if end < len(text) else " (end)"),
        data={"artifact": ref.id, "offset": offset, "end": end, "total": len(text), "text": chunk},
    )


SPEC = register(
    ToolSpec(
        name="artifact.read",
        version=VERSION,
        description=f"Read up to {MAX_CHARS} characters of a text artifact produced by a tool (JSON/XML outputs).",
        risk=Risk.READ_ONLY,
        handler=_handler,
        params={
            "artifact": ParamSpec("artifact", description="ID of a tool-output artifact in this session"),
            "offset": ParamSpec("int", required=False, description="Character offset to start at (default 0)", default=0),
            "length": ParamSpec("int", required=False, description=f"Characters to read (default {DEFAULT_CHARS})", default=DEFAULT_CHARS),
        },
        timeout_s=10.0,
    )
)
