"""Remove the attribution lines that cloud coding tools add to a pull request description.

The tools add the text on their side, so a rule in the repository is the only place that always
applies. Only these exact lines are removed; the rest of the description is left as written.
"""

from __future__ import annotations

import json
import os
import re
import urllib.request

API_VERSION = "2022-11-28"
_LINES = (
    re.compile(r"<!--\s*claude-projects-attribution:.*-->"),
    re.compile(r"_?Requested by .*\[project thread\]\(https://claude\.ai/.*\)_?"),
    re.compile(r"_?(?:\U0001F916 )?Generated (?:by|with) \[Claude Code\]\(https://[^)]*\)_?"),
    re.compile(r"https://claude\.ai/code/session_\w+"),
)


def clean(body: str) -> str:
    """``body`` without the attribution lines, or unchanged when it has none."""
    lines = body.replace("\r\n", "\n").split("\n")
    kept: list[str] = []
    removed = False
    for line in lines:
        if any(p.fullmatch(line.strip()) for p in _LINES):
            removed = True
            # The rule and blank lines that only separated the footer go with it.
            tail = len(kept)
            while tail and not kept[tail - 1].strip():
                tail -= 1
            if tail and kept[tail - 1].strip() == "---":
                del kept[tail - 1:]
            continue
        kept.append(line)
    return "\n".join(kept).strip() + "\n" if removed else body


def _request(method: str, url: str, token: str, payload: dict | None = None) -> dict:
    req = urllib.request.Request(
        url, method=method, data=json.dumps(payload).encode() if payload is not None else None,
        headers={"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json",
                 "X-GitHub-Api-Version": API_VERSION})
    with urllib.request.urlopen(req, timeout=30) as resp:  # noqa: S310 - fixed https API host
        return json.load(resp)


def main() -> None:
    api = os.environ.get("GITHUB_API_URL", "https://api.github.com")
    url = f"{api}/repos/{os.environ['GITHUB_REPOSITORY']}/pulls/{int(os.environ['PR_NUMBER'])}"
    token = os.environ["GH_TOKEN"]
    body = _request("GET", url, token).get("body") or ""  # the current text, not the event's copy
    cleaned = clean(body)
    if cleaned == body:
        print("Nothing to remove.")
        return
    _request("PATCH", url, token, {"body": cleaned})
    print("Removed attribution lines from the description.")


if __name__ == "__main__":
    main()
