"""Operator instructions for a run: free text and Markdown files (rules of engagement, leads).

They are the operator's own words, so the agent follows them, but they grant
nothing: scope, approvals and budget are enforced by the runtime whatever a file
says. Every accepted character reaches the root agent and each worker. Text that
does not fit is refused with an error, never shortened silently.
"""

from __future__ import annotations

import codecs
import hashlib
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any

from droidreaver.assessment.models import OPERATOR_ACTOR, Event

if TYPE_CHECKING:
    from droidreaver.assessment.store import SessionState

OPERATOR_INSTRUCTION = "operator.instruction"
ALL_AGENTS = "all"

# Instructions are part of every model call of every agent, so their size is a running cost
# (about 5,000 tokens per call at this limit).
MAX_INSTRUCTION_CHARS = 20_000
_MAX_FILE_BYTES = 4 * MAX_INSTRUCTION_CHARS + 4  # the largest encoding of that many characters


class InstructionError(ValueError):
    """An instruction file cannot be used as given."""


@dataclass(frozen=True)
class Instruction:
    text: str
    name: str = ""  # file name; empty for text typed on the command line
    path: str = ""  # resolved path: a changed file replaces its earlier version in the session

    @property
    def label(self) -> str:
        return f"{self.name or 'text'} ({len(self.text):,} characters)"

    def event_data(self) -> dict[str, Any]:
        data: dict[str, Any] = {"text": self.text}
        if self.path:
            data.update(file=self.name, path=self.path, sha256=hashlib.sha256(self.text.encode("utf-8")).hexdigest())
        return data


def _read(path: Path) -> str:
    try:
        with path.open("rb") as fh:
            raw = fh.read(_MAX_FILE_BYTES + 1)
    except OSError as e:
        raise InstructionError(f"cannot read {path}: {e.strerror or e}") from None
    if len(raw) > _MAX_FILE_BYTES:
        raise InstructionError(f"{path.name} is too large; instructions are limited to "
                               f"{MAX_INSTRUCTION_CHARS:,} characters in total")
    # Windows editors and PowerShell redirection write UTF-16 or a UTF-8 byte order mark.
    encoding = "utf-16" if raw.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)) else "utf-8-sig"
    try:
        text = raw.decode(encoding)
    except UnicodeDecodeError:
        raise InstructionError(f"{path.name} is not a UTF-8 text file; save it as UTF-8") from None
    if "\x00" in text:
        raise InstructionError(f"{path.name} is not a text file")
    text = text.replace("\r\n", "\n").strip()
    if not text:
        raise InstructionError(f"{path.name} is empty")
    return text


def _check_total(items: Iterable[str]) -> None:
    total = sum(len(t) for t in items)
    if total > MAX_INSTRUCTION_CHARS:
        raise InstructionError(
            f"instructions total {total:,} characters; the limit is {MAX_INSTRUCTION_CHARS:,}, because they are "
            "sent with every model call. Shorten them")


def load_instructions(text: str | None, files: Iterable[Path] = ()) -> list[Instruction]:
    """Read and check the instructions of one command: files first, then the typed text."""
    by_path: dict[str, Instruction] = {}
    for f in files:
        resolved = str(f.resolve())
        if resolved not in by_path:
            by_path[resolved] = Instruction(_read(f), name=f.name, path=resolved)
    out = list(by_path.values())
    if text and text.strip():
        out.append(Instruction(text.strip()))
    _check_total(i.text for i in out)
    return out


def active_notes(state: SessionState) -> list[Event]:
    """Operator notes in effect, oldest first: of each file, only the version given last."""
    events = [e for e in state.events(action=OPERATOR_INSTRUCTION) if (e.data or {}).get("text", "").strip()]
    latest = {e.data["path"]: e.seq for e in events if e.data.get("path")}
    return [e for e in events if not e.data.get("path") or latest[e.data["path"]] == e.seq]


def store_instructions(state: SessionState, items: list[Instruction]) -> list[Instruction]:
    """Record instructions for every agent of the session; returns the ones that were new.

    A file given again unchanged is not stored twice, and a changed one replaces its
    earlier version (both stay in the event log).
    """
    current = [e for e in active_notes(state) if e.result == ALL_AGENTS]
    known = {(e.data.get("path", ""), e.data["text"]) for e in current}
    new = [i for i in items if (i.path, i.text) not in known]
    if not new:
        return []
    replaced = {i.path for i in new if i.path}
    kept = [e.data["text"] for e in current if e.data.get("path", "") not in replaced]
    _check_total([*kept, *(i.text for i in new)])
    sid = state.session().id
    for i in new:
        state.add_event(Event(session_id=sid, actor=OPERATOR_ACTOR, action=OPERATOR_INSTRUCTION,
                              result=ALL_AGENTS, data=i.event_data()))
    return new
