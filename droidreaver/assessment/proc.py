"""Bounded subprocess runner for tool adapters.

Adapters that call external programs (JADX and later ones) go through here, not
``utils.run_cmd``: arguments are always an argv list (never a shell string),
there is always a timeout, the whole process tree is killed when it expires
(JADX's launcher script starts a separate Java process), and captured output is
capped so a noisy tool cannot flood memory or the model context.
"""

from __future__ import annotations

import os
import signal
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path

MAX_OUTPUT_CHARS = 20_000


@dataclass(frozen=True)
class ProcResult:
    returncode: int | None
    stdout: str
    stderr: str
    timed_out: bool
    duration_s: float

    @property
    def ok(self) -> bool:
        return not self.timed_out and self.returncode == 0


def _tail(text: str | bytes | None, limit: int) -> str:
    if text is None:
        return ""
    if isinstance(text, bytes):
        text = text.decode("utf-8", errors="replace")
    return text if len(text) <= limit else "[...truncated...]\n" + text[-limit:]


def _kill_tree(proc: subprocess.Popen) -> None:
    try:
        if sys.platform == "win32":
            subprocess.run(["taskkill", "/T", "/F", "/PID", str(proc.pid)], capture_output=True, timeout=30)
        else:
            os.killpg(proc.pid, signal.SIGKILL)
    except (OSError, subprocess.SubprocessError):
        pass
    try:
        proc.kill()
    except OSError:
        pass


def run_argv(
    argv: list[str],
    *,
    timeout_s: float,
    cwd: Path | None = None,
    env: dict[str, str] | None = None,
    max_output_chars: int = MAX_OUTPUT_CHARS,
    stdin_data: str | None = None,
) -> ProcResult:
    """Run ``argv`` under a timeout, output captured and capped, the whole tree killed on expiry.

    ``stdin_data``: when given, the string is written to the process's stdin (and the pipe
    closed), so an interactive REPL-style tool driven line by line (e.g. a Frida/objection
    console fed a bounded sequence of commands) reads it and exits at EOF. When ``None`` the
    child gets no stdin (``DEVNULL``), the original one-shot behaviour.
    """
    if not isinstance(argv, list) or not argv or not all(isinstance(a, str) for a in argv):
        raise TypeError("argv must be a non-empty list of strings")
    if timeout_s <= 0:
        raise ValueError("timeout_s must be positive")
    kwargs: dict = {}
    if sys.platform == "win32":
        kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP  # type: ignore[attr-defined]
    else:
        kwargs["start_new_session"] = True  # own process group, so the whole tree can be killed
    start = time.monotonic()
    proc = subprocess.Popen(
        argv,
        stdin=subprocess.PIPE if stdin_data is not None else subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        cwd=str(cwd) if cwd else None,
        env=env,
        shell=False,
        **kwargs,
    )
    feed = stdin_data.encode("utf-8", "replace") if stdin_data is not None else None
    try:
        out, err = proc.communicate(input=feed, timeout=timeout_s)
        timed_out = False
    except subprocess.TimeoutExpired:
        _kill_tree(proc)
        try:
            out, err = proc.communicate(timeout=10)
        except subprocess.TimeoutExpired:
            out, err = b"", b""
        timed_out = True
    return ProcResult(
        returncode=proc.returncode,
        stdout=_tail(out, max_output_chars),
        stderr=_tail(err, max_output_chars),
        timed_out=timed_out,
        duration_s=round(time.monotonic() - start, 3),
    )
