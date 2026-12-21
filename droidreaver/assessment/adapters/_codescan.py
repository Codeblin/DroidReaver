"""Line scanner behind ``code.search``. Standard library only, on purpose.

``code_tools`` runs literal searches in process through :func:`scan`. Regex
searches run this file as a child process (``python -I _codescan.py JOB``) so
the parent can kill it: Python's ``re`` has no per-match timeout, and one line
can backtrack for minutes. The child checks its soft deadline between lines
and prints one JSON object per line on stdout, flushing each result so the
parent keeps what was found even when it has to kill the child.

This module must not import anything from ``droidreaver``: the child runs in
isolated mode and only needs the standard library.
"""

from __future__ import annotations

import json
import re
import sys
import time
import zipfile
from collections.abc import Callable
from typing import Any


def scan(
    zip_path: str,
    rx: re.Pattern[str],
    *,
    prefix: str,
    max_results: int,
    result_chars: int,
    max_line_scan: int,
    deadline: float,
    on_hit: Callable[[str], None] | None = None,
) -> dict[str, Any]:
    """Search every ``.java`` file under ``prefix``; stop at ``deadline`` (``time.monotonic``).

    The deadline check is ``>=``, not ``>``: Windows' ``time.monotonic`` has a
    coarse (~16 ms) resolution, so a zero-length budget (deadline == start) can
    read the same value twice and ``>`` would never fire.
    """
    hits: list[str] = []
    total = 0
    files_with_hits = 0
    used = 0
    stopped = False
    with zipfile.ZipFile(zip_path) as zf:
        for name in zf.namelist():
            if not name.startswith(prefix) or not name.endswith(".java"):
                continue
            if time.monotonic() >= deadline:
                stopped = True
                break
            text = zf.read(name).decode("utf-8", errors="replace")
            found = False
            for i, line in enumerate(text.splitlines(), 1):
                if time.monotonic() >= deadline:
                    stopped = True
                    break
                if rx.search(line[:max_line_scan]):
                    total += 1
                    found = True
                    if len(hits) < max_results:
                        hit = f"{name}:{i}: {line.strip()[:200]}"
                        if used + len(hit) <= result_chars:
                            hits.append(hit)
                            used += len(hit) + 4
                            if on_hit is not None:
                                on_hit(hit)
            files_with_hits += found
            if stopped:
                break
    return {"results": hits, "matches": total, "files": files_with_hits, "stopped": stopped}


def scan_file(
    file_path: str,
    rx: re.Pattern[str],
    *,
    name: str,
    max_results: int,
    result_chars: int,
    max_line_scan: int,
    deadline: float,
    on_hit: Callable[[str], None] | None = None,
) -> dict[str, Any]:
    """Search one text file (e.g. an Il2CppDumper ``dump.cs`` or a radare2 analysis).

    Same deadline/result semantics as :func:`scan`, but over a single file instead of the ``.java``
    members of a zip. Read line by line so a 500k-line dump never loads whole into memory.
    """
    hits: list[str] = []
    total = 0
    used = 0
    stopped = False
    with open(file_path, encoding="utf-8", errors="replace") as fh:
        for i, raw in enumerate(fh, 1):
            if time.monotonic() >= deadline:
                stopped = True
                break
            line = raw.rstrip("\n")
            if rx.search(line[:max_line_scan]):
                total += 1
                if len(hits) < max_results:
                    hit = f"{name}:{i}: {line.strip()[:200]}"
                    if used + len(hit) <= result_chars:
                        hits.append(hit)
                        used += len(hit) + 4
                        if on_hit is not None:
                            on_hit(hit)
    return {"results": hits, "matches": total, "files": 1 if total else 0, "stopped": stopped}


def _emit(obj: dict[str, Any]) -> None:
    sys.stdout.write(json.dumps(obj) + "\n")
    sys.stdout.flush()


def main(argv: list[str]) -> int:
    job = json.loads(argv[0])
    rx = re.compile(job["pattern"], job["flags"])
    common = dict(
        max_results=job["max_results"],
        result_chars=job["result_chars"],
        max_line_scan=job["max_line_scan"],
        deadline=time.monotonic() + job["soft_s"],
        on_hit=lambda hit: _emit({"hit": hit}),
    )
    if "file" in job:
        done = scan_file(job["file"], rx, name=job["name"], **common)
    else:
        done = scan(job["zip"], rx, prefix=job["prefix"], **common)
    del done["results"]  # already streamed
    _emit({"done": done})
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
