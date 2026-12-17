"""Single-key input for the live view, stdlib only (M7 slice 2).

``KeyReader`` puts the terminal in cbreak mode on POSIX (no echo, no line
buffering; Ctrl+C still raises SIGINT) and uses ``msvcrt`` on Windows. When
stdin is not a terminal it reads nothing, so pipes and CI are unaffected.
Keys come back as short names: a printable character, or ``up``, ``down``,
``esc``, ``enter``.
"""

from __future__ import annotations

import os
import sys
import time

_POSIX_SEQ = {"\x1b[A": "up", "\x1b[B": "down", "\x1bOA": "up", "\x1bOB": "down", "\x1b": "esc"}
_WIN_EXT = {"H": "up", "P": "down"}


def _name(ch: str) -> str | None:
    if ch in ("\r", "\n"):
        return "enter"
    if ch in ("\x7f", "\x08"):
        return "esc"  # backspace goes back, like Esc
    if ch == "\x1b":
        return "esc"
    if ch.isprintable() and len(ch) == 1:
        return ch.lower()
    return None


class KeyReader:
    def __init__(self, stream=None) -> None:
        self.stream = stream or sys.stdin
        self.enabled = False
        self._saved = None
        self._fd: int | None = None

    def __enter__(self) -> KeyReader:
        try:
            if not self.stream.isatty():
                return self
        except (AttributeError, ValueError):
            return self
        if sys.platform == "win32":
            self.enabled = True
            return self
        try:
            import termios
            import tty

            self._fd = self.stream.fileno()
            self._saved = termios.tcgetattr(self._fd)
            tty.setcbreak(self._fd)
            self.enabled = True
        except (ImportError, OSError, ValueError):
            self.enabled = False
        return self

    def __exit__(self, *_exc) -> None:
        if self._saved is not None and self._fd is not None:
            import termios

            termios.tcsetattr(self._fd, termios.TCSADRAIN, self._saved)
            self._saved = None
        self.enabled = False

    def read(self, timeout: float) -> str | None:
        """One key, or None when nothing was pressed within ``timeout`` seconds."""
        if not self.enabled:
            time.sleep(timeout)
            return None
        if sys.platform == "win32":
            return self._read_windows(timeout)
        return self._read_posix(timeout)

    def _read_posix(self, timeout: float) -> str | None:
        import select

        ready, _, _ = select.select([self._fd], [], [], timeout)
        if not ready:
            return None
        raw = os.read(self._fd, 8).decode("utf-8", "replace")
        if raw.startswith("\x1b"):
            return _POSIX_SEQ.get(raw, "esc" if raw == "\x1b" else None)
        return _name(raw[0]) if raw else None

    def _read_windows(self, timeout: float) -> str | None:  # pragma: no cover - Windows only
        import msvcrt

        end = time.monotonic() + timeout
        while time.monotonic() < end:
            if msvcrt.kbhit():
                ch = msvcrt.getwch()
                if ch in ("\x00", "\xe0"):
                    return _WIN_EXT.get(msvcrt.getwch())
                return _name(ch)
            time.sleep(0.03)
        return None
