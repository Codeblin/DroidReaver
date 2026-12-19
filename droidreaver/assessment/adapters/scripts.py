"""Agent-authored scripts (milestone M9.3).

The autonomous direction (blueprint 16) lets the agent write its own instrumentation
and tooling scripts - Frida hooks, objection/medusa command files, shell snippets -
instead of only calling fixed adapters. ``script.write`` is the safe half of that:
it stores a script the agent wrote as an audited session artifact and runs nothing.
The script is then executed, when the agent chooses, through the consequential
``arsenal.run_dynamic`` path (gateway-approved, scope-bound), never from here.

Why this is read-only and safe:

- It only writes the agent's own text into the session artifact store; it touches no
  device, no network and no process. Running a script is a separate, consequential,
  approval-gated step.
- The content is the model's own output (not target data), stored verbatim as an
  artifact so the operator can read exactly what will run. It is bounded in size.
- The filename is a bare name validated here (no path separators, no traversal); the
  gateway assigns the artifact ID.
"""

from __future__ import annotations

import re
from typing import Any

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

VERSION = "1"
SCRIPT_KIND = "agent-script"
MAX_SCRIPT_BYTES = 64 * 1024
NAME_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")

# Script languages the agent may author, and the default extension for each. This is
# a label for the operator and a hint for how arsenal.run_dynamic will use the file;
# it grants no execution by itself.
LANGUAGES: dict[str, str] = {
    "frida-js": ".js",   # a Frida instrumentation script (JavaScript)
    "js": ".js",
    "python": ".py",
    "shell": ".sh",
    "medusa": ".txt",    # a medusa module/command file
    "objection": ".txt",  # an objection command file
    "text": ".txt",
}


def _write(ctx: ToolContext, params: dict) -> ToolOutcome:
    name = str(params.get("name") or "").strip()
    language = str(params.get("language") or "text").strip().lower()
    content = params.get("content")

    if language not in LANGUAGES:
        raise ToolFailure(
            f"unknown language {language!r}; use one of: {', '.join(sorted(LANGUAGES))}",
            ErrorCategory.INVALID_PARAMS,
        )
    if not isinstance(content, str) or content == "":
        raise ToolFailure("content must be a non-empty string", ErrorCategory.INVALID_PARAMS)
    payload = content.encode("utf-8", "surrogatepass")
    if len(payload) > MAX_SCRIPT_BYTES:
        raise ToolFailure(
            f"script is {len(payload)} bytes (limit {MAX_SCRIPT_BYTES})", ErrorCategory.INVALID_PARAMS
        )
    # a bare, safe filename (the gateway assigns the artifact ID); add the language's
    # extension when the agent gave none.
    if not name:
        name = f"script{LANGUAGES[language]}"
    if "." not in name:
        name = name + LANGUAGES[language]
    if not NAME_RE.match(name):
        raise ToolFailure(
            "name must be a bare filename of letters, digits, '.', '_' or '-' (no path separators)",
            ErrorCategory.INVALID_PARAMS,
        )

    lines = content.count("\n") + 1
    summary = (
        f"wrote {language} script {name!r} ({len(payload)} bytes, {lines} line(s)) as an artifact. "
        "Run it with arsenal.run_dynamic (pass script=<the a-... ID below>)."
    )
    return ToolOutcome(
        summary=summary,
        data={"name": name, "language": language, "bytes": len(payload), "lines": lines},
        files=[OutputFile(filename=name, payload=payload, kind=SCRIPT_KIND)],
    )


register(ToolSpec(
    name="script.write",
    version=VERSION,
    description=(
        "Write a script you authored (a Frida hook, objection/medusa command file, shell or python "
        "snippet) into the session as an artifact. This runs nothing; it stores your script so you can "
        "run it with arsenal.run_dynamic (which references it by its a-... artifact ID). The operator "
        "can read exactly what will run."
    ),
    risk=Risk.READ_ONLY,
    handler=_write,
    params={
        "name": ParamSpec("str", required=False, default="",
                          description="A bare filename, e.g. hook.js (no path separators)"),
        "language": ParamSpec("str", required=False, default="text",
                             description="One of: " + ", ".join(sorted(LANGUAGES))),
        "content": ParamSpec("text", description="The full script text"),
    },
    timeout_s=10.0,
))


def _registered() -> list[str]:
    return ["script.write"]
