"""Skill library (milestone M4, blueprint 04).

A skill is versioned reference material: when it is relevant, which coverage
areas and tools it concerns, what evidence to expect, its limitations and
safety notes, and short methodological guidance. Skills are data. They are
loaded on demand into the conversation as a tool result, never into the system
message, and they cannot grant tools, permissions or budget: the agent's tool
allowlist and the gateway policy are fixed before a skill is read.

Built-in skills ship as TOML files in ``assessment/skills/``. TOML is parsed
with the standard library (``tomllib``, or ``tomli`` on Python 3.10), so no new
dependency is needed.
"""

from __future__ import annotations

import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

if sys.version_info >= (3, 11):
    import tomllib
else:  # pragma: no cover - exercised on 3.10 only
    import tomli as tomllib  # type: ignore

from droidreaver.assessment.depth import AREAS

BUILTIN_DIR = Path(__file__).with_name("skills")

SKILL_ID_RE = re.compile(r"^[a-z][a-z0-9]*(-[a-z0-9]+)*$")
VERSION_RE = re.compile(r"^\d+\.\d+\.\d+$")
TOOL_NAME_RE = re.compile(r"^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+$")

ID_MAX = 64
TITLE_MAX = 120
SUMMARY_MAX = 240
WHEN_MAX = 400
ITEM_MAX = 300
LIST_MAX = 12
GUIDANCE_MAX = 6000
FILE_MAX_BYTES = 32_000

_REQUIRED = ("id", "version", "title", "summary", "when", "guidance")
_LISTS = ("areas", "tools", "references", "evidence", "limitations", "safety")
_KNOWN = frozenset(_REQUIRED + _LISTS)


class SkillError(ValueError):
    """A skill file is malformed. The library refuses to load it."""


@dataclass(frozen=True)
class Skill:
    id: str
    version: str
    title: str
    summary: str
    when: str
    guidance: str
    areas: tuple[str, ...] = ()
    tools: tuple[str, ...] = ()
    references: tuple[str, ...] = ()
    evidence: tuple[str, ...] = ()
    limitations: tuple[str, ...] = ()
    safety: tuple[str, ...] = ()

    @property
    def ref(self) -> str:
        return f"{self.id}@{self.version}"

    def index_entry(self) -> dict[str, Any]:
        """The short form shown to the agent for selection."""
        return {"id": self.id, "version": self.version, "summary": self.summary, "areas": list(self.areas)}

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "version": self.version,
            "title": self.title,
            "summary": self.summary,
            "when": self.when,
            "areas": list(self.areas),
            "tools": list(self.tools),
            "references": list(self.references),
            "evidence": list(self.evidence),
            "limitations": list(self.limitations),
            "safety": list(self.safety),
            "guidance": self.guidance,
        }


def _text(data: dict[str, Any], key: str, limit: int, where: str) -> str:
    value = data.get(key)
    if not isinstance(value, str) or not value.strip():
        raise SkillError(f"{where}: {key!r} must be a non-empty string")
    value = value.strip()
    if len(value) > limit:
        raise SkillError(f"{where}: {key!r} is longer than {limit} characters")
    return value


def _list(data: dict[str, Any], key: str, where: str) -> tuple[str, ...]:
    value = data.get(key, [])
    if not isinstance(value, list) or not all(isinstance(v, str) and v.strip() for v in value):
        raise SkillError(f"{where}: {key!r} must be a list of non-empty strings")
    if len(value) > LIST_MAX:
        raise SkillError(f"{where}: {key!r} has more than {LIST_MAX} entries")
    out = tuple(v.strip() for v in value)
    if any(len(v) > ITEM_MAX for v in out):
        raise SkillError(f"{where}: an entry of {key!r} is longer than {ITEM_MAX} characters")
    return out


def parse_skill(data: dict[str, Any], *, where: str = "skill") -> Skill:
    unknown = sorted(set(data) - _KNOWN)
    if unknown:
        raise SkillError(f"{where}: unknown keys {', '.join(unknown)}")
    skill_id = _text(data, "id", ID_MAX, where)
    if not SKILL_ID_RE.match(skill_id):
        raise SkillError(f"{where}: id {skill_id!r} must be lowercase words joined by '-'")
    version = _text(data, "version", 20, where)
    if not VERSION_RE.match(version):
        raise SkillError(f"{where}: version {version!r} must look like 1.0.0")
    areas = _list(data, "areas", where)
    bad = [a for a in areas if a not in AREAS]
    if bad:
        raise SkillError(f"{where}: unknown coverage areas {', '.join(bad)}")
    tools = _list(data, "tools", where)
    bad = [t for t in tools if not TOOL_NAME_RE.match(t)]
    if bad:
        raise SkillError(f"{where}: invalid tool names {', '.join(bad)}")
    return Skill(
        id=skill_id,
        version=version,
        title=_text(data, "title", TITLE_MAX, where),
        summary=_text(data, "summary", SUMMARY_MAX, where),
        when=_text(data, "when", WHEN_MAX, where),
        guidance=_text(data, "guidance", GUIDANCE_MAX, where),
        areas=areas,
        tools=tools,
        references=_list(data, "references", where),
        evidence=_list(data, "evidence", where),
        limitations=_list(data, "limitations", where),
        safety=_list(data, "safety", where),
    )


def load_skill_file(path: Path) -> Skill:
    raw = path.read_bytes()
    if len(raw) > FILE_MAX_BYTES:
        raise SkillError(f"{path.name}: larger than {FILE_MAX_BYTES} bytes")
    try:
        data = tomllib.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError) as e:
        raise SkillError(f"{path.name}: {e}") from e
    skill = parse_skill(data, where=path.name)
    if path.stem != skill.id:
        raise SkillError(f"{path.name}: file name must match id {skill.id!r}")
    return skill


class SkillLibrary:
    """An immutable set of skills, keyed by ID."""

    def __init__(self, skills: list[Skill] | tuple[Skill, ...] = ()) -> None:
        by_id: dict[str, Skill] = {}
        for s in skills:
            if s.id in by_id:
                raise SkillError(f"duplicate skill id {s.id!r}")
            by_id[s.id] = s
        self._skills = dict(sorted(by_id.items()))

    @classmethod
    def from_dir(cls, directory: Path) -> SkillLibrary:
        if not directory.is_dir():
            return cls()
        return cls([load_skill_file(p) for p in sorted(directory.glob("*.toml"))])

    def get(self, skill_id: str) -> Skill | None:
        return self._skills.get(skill_id) if isinstance(skill_id, str) else None

    def list(self) -> list[Skill]:
        return list(self._skills.values())

    def __len__(self) -> int:
        return len(self._skills)


_BUILTIN: SkillLibrary | None = None


def builtin_library() -> SkillLibrary:
    """The skills shipped with DroidReaver (loaded once, validated)."""
    global _BUILTIN
    if _BUILTIN is None:
        _BUILTIN = SkillLibrary.from_dir(BUILTIN_DIR)
    return _BUILTIN
