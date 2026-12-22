"""``net.http`` — one bounded HTTP request to an in-scope backend host.

The agent's only network-egress tool. It exists for bug-bounty backend testing: validating a
discovered secret (an open Firebase DB, a listable bucket, a live API key) and probing the app's
API (IDOR, auth) within the authorized program scope. It is deliberately narrow and safe:

- The ``host`` is checked against the session's program scope (B5). Under the strict LAB_ONLY policy
  an out-of-scope host is refused at the gateway before this handler runs; under DISCRETIONARY a host
  the agent discovered is routed through per-call operator approval and recorded into the scope once
  approved; NetworkPolicy.NONE allows no host at all (the tool is not even offered).
- It is CONSEQUENTIAL, so every call is approval-gated (or runs under the operator's lab policy).
- Redirects are never followed (a 3xx could jump off-scope); the Location is reported instead.
- The response body is capped and stored as an artifact; a generic User-Agent is sent and no
  operator- or session-identifying header is ever added.
"""

from __future__ import annotations

import json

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
MAX_BODY_BYTES = 256 * 1024
TIMEOUT_S = 30.0
_METHODS = ("GET", "HEAD", "POST")
_SCHEMES = ("https", "http")
_USER_AGENT = "DroidReaver"  # generic; never leak operator/session identity


def _do_request(method: str, url: str, body: str) -> dict:
    """Perform the request with requests, bounded and without following redirects."""
    import requests  # already a dependency (providers use it)

    try:
        resp = requests.request(
            method, url, data=(body.encode("utf-8") if body else None),
            headers={"User-Agent": _USER_AGENT}, timeout=TIMEOUT_S,
            allow_redirects=False, stream=True,
        )
    except requests.Timeout as e:
        raise ToolFailure(f"request timed out after {TIMEOUT_S:.0f}s", ErrorCategory.TIMEOUT) from e
    except requests.RequestException as e:
        raise ToolFailure(f"request failed: {e}", ErrorCategory.UNAVAILABLE) from e

    with resp:
        raw = resp.raw.read(MAX_BODY_BYTES + 1, decode_content=True) or b""
    truncated = len(raw) > MAX_BODY_BYTES
    raw = raw[:MAX_BODY_BYTES]
    return {
        "status": resp.status_code,
        "reason": resp.reason,
        "content_type": resp.headers.get("Content-Type", ""),
        "location": resp.headers.get("Location", ""),
        "bytes": len(raw),
        "truncated": truncated,
        "body": raw,
    }


def _handler(ctx: ToolContext, params: dict) -> ToolOutcome:
    method = str(params.get("method", "GET")).upper()
    if method not in _METHODS:
        raise ToolFailure(f"method must be one of {', '.join(_METHODS)}", ErrorCategory.INVALID_PARAMS)
    scheme = str(params.get("scheme", "https")).lower()
    if scheme not in _SCHEMES:
        raise ToolFailure(f"scheme must be one of {', '.join(_SCHEMES)}", ErrorCategory.INVALID_PARAMS)
    host = str(params["host"])  # already scope-checked by the gateway (host param type)
    path = str(params.get("path", "/")) or "/"
    if not path.startswith("/"):
        raise ToolFailure("path must start with '/'", ErrorCategory.INVALID_PARAMS)
    body = str(params.get("body", ""))
    reason = str(params.get("reason", ""))

    url = f"{scheme}://{host}{path}"
    r = _do_request(method, url, body)

    warnings: list[str] = []
    if r["location"]:
        warnings.append(f"redirect to {r['location']} was NOT followed (it could leave the program scope)")
    if r["truncated"]:
        warnings.append(f"response body truncated to {MAX_BODY_BYTES} bytes")

    data = {k: r[k] for k in ("status", "reason", "content_type", "location", "bytes", "truncated")}
    data["url"] = url
    request_meta = {"method": method, "url": url}
    if reason:
        request_meta["reason"] = reason
    meta = json.dumps({"request": request_meta, "response": data}, indent=2).encode("utf-8")
    files = [
        OutputFile("http-response.json", meta, kind="http-meta"),
        OutputFile("http-body.bin", r["body"], kind="http-response"),
    ]
    summary = (f"{method} {url} -> {r['status']} {r['reason']} "
               f"({r['content_type'] or 'no content-type'}, {r['bytes']} bytes"
               + (", truncated" if r["truncated"] else "") + ")")
    return ToolOutcome(summary=summary, data=data, files=files, warnings=warnings)


SPEC = register(
    ToolSpec(
        name="net.http",
        version=VERSION,
        description="One bounded HTTP request to an in-scope backend host (validate a secret, probe an "
                    "API). Consequential and host-scoped; redirects are not followed; the body is capped.",
        risk=Risk.CONSEQUENTIAL,
        handler=_handler,
        params={
            "host": ParamSpec("host", description="In-scope backend host, e.g. api.example.com"),
            "path": ParamSpec("str", required=False, default="/", description="Request path, starting with /"),
            "method": ParamSpec("str", required=False, default="GET", description="GET, HEAD or POST"),
            "scheme": ParamSpec("str", required=False, default="https", description="https (default) or http"),
            "body": ParamSpec("text", required=False, default="", description="Request body for POST"),
            "reason": ParamSpec("str", required=False, default="",
                                description="Why you want to test this host, shown to the operator on the "
                                            "approval prompt. Always give one for a host you discovered yourself."),
        },
        preview=lambda p: f"{str(p.get('method', 'GET')).upper()} "
                          f"{str(p.get('scheme', 'https')).lower()}://{p['host']}{p.get('path', '/')}"
                          + (f"  — {p['reason']}" if str(p.get('reason', '')).strip() else ""),
        timeout_s=TIMEOUT_S + 5.0,
    )
)
