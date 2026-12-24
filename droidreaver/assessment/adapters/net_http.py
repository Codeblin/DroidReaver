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
- The agent may set request headers (an API key from the app, an auth token). They are part of the
  approval, so the operator sees them. Headers that decide where or how the request is sent are
  refused: a different Host could reach a site outside the scope through a shared server.
"""

from __future__ import annotations

import json
import re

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
MAX_BODY_BYTES = 256 * 1024
TIMEOUT_S = 30.0
_METHODS = ("GET", "HEAD", "POST")
_SCHEMES = ("https", "http")
_USER_AGENT = "DroidReaver"  # generic; never leak operator/session identity


MAX_HEADERS = 30
_HEADER_NAME = re.compile(r"^[!#$%&'*+.^_`|~0-9A-Za-z-]{1,100}$")
# Routing and framing belong to the client; overriding them could leave the authorized host.
_REFUSED_HEADERS = frozenset({"host", "content-length", "transfer-encoding", "connection", "upgrade", "te", "trailer",
                              "expect", "keep-alive"})


def parse_headers(text: str) -> dict[str, str]:
    """``Name: value`` lines as a mapping. Raises ToolFailure on anything unsafe or malformed."""
    out: dict[str, str] = {}
    for line in re.split(r"\r?\n", text):
        if not line.strip():
            continue
        name, sep, value = line.partition(":")
        name, value = name.strip(), value.strip()
        if not sep or not _HEADER_NAME.match(name):
            raise ToolFailure(f"not a 'Name: value' header line: {line[:80]!r}", ErrorCategory.INVALID_PARAMS)
        if any((ord(c) < 32 and c != "\t") or ord(c) == 127 for c in value):
            raise ToolFailure(f"header {name} has a control character in its value", ErrorCategory.INVALID_PARAMS)
        if name.lower() in _REFUSED_HEADERS or name.lower().startswith("proxy-"):
            raise ToolFailure(f"header {name} cannot be set", ErrorCategory.INVALID_PARAMS)
        if name.lower() in {n.lower() for n in out}:
            raise ToolFailure(f"header {name} is given twice", ErrorCategory.INVALID_PARAMS)
        out[name] = value
    if len(out) > MAX_HEADERS:
        raise ToolFailure(f"at most {MAX_HEADERS} headers", ErrorCategory.INVALID_PARAMS)
    return out


def _headers_preview(text: str) -> str:
    lines = [" ".join(line.split()) for line in text.splitlines() if line.strip()]
    return "  with " + "; ".join(lines) if lines else ""


def _do_request(method: str, url: str, body: str, headers: dict[str, str] | None = None) -> dict:
    """Perform the request with requests, bounded and without following redirects."""
    import requests  # already a dependency (providers use it)

    sent = {n: v.encode("utf-8") for n, v in (headers or {}).items()}
    if not any(n.lower() == "user-agent" for n in sent):
        sent["User-Agent"] = _USER_AGENT.encode()
    try:
        resp = requests.request(
            method, url, data=(body.encode("utf-8") if body else None),
            headers=sent, timeout=TIMEOUT_S,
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
    headers = parse_headers(str(params.get("headers", "")))

    url = f"{scheme}://{host}{path}"
    r = _do_request(method, url, body, headers)

    warnings: list[str] = []
    if r["location"]:
        warnings.append(f"redirect to {r['location']} was NOT followed (it could leave the program scope)")
    if r["truncated"]:
        warnings.append(f"response body truncated to {MAX_BODY_BYTES} bytes")

    data = {k: r[k] for k in ("status", "reason", "content_type", "location", "bytes", "truncated")}
    data["url"] = url
    request_meta = {"method": method, "url": url}
    if headers:
        request_meta["headers"] = headers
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
            "headers": ParamSpec("text", required=False, default="",
                                 description="Request headers, one 'Name: value' per line, e.g. an API key found in "
                                             "the app or an Authorization token. Shown to the operator. Host cannot "
                                             "be set"),
            "reason": ParamSpec("str", required=False, default="",
                                description="Why you want to test this host, shown to the operator on the "
                                            "approval prompt. Always give one for a host you discovered yourself."),
        },
        preview=lambda p: f"{str(p.get('method', 'GET')).upper()} "
                          f"{str(p.get('scheme', 'https')).lower()}://{p['host']}{p.get('path', '/')}"
                          + _headers_preview(str(p.get("headers", "")))
                          + (f"  — {p['reason']}" if str(p.get('reason', '')).strip() else ""),
        timeout_s=TIMEOUT_S + 5.0,
    )
)
