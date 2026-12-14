"""Typed records for assessment state (blueprints 02, 06, 08).

Plain dataclasses + explicit validation (decision D1: no new dependencies).
Every record round-trips through ``to_dict`` / ``from_dict`` so it can be stored
as JSON in SQLite and exported later without a separate schema layer.
"""

from __future__ import annotations

import re
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any

SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
# Android application IDs: at least two dot-separated segments, each starting
# with a letter (https://developer.android.com/build/configure-app-module).
PACKAGE_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+$")
SUMMARY_LIMIT = 2000


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def new_id(prefix: str) -> str:
    """Sortable, collision-resistant identifier, e.g. ``s-20261210T130501-3f9a1c``."""
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S")
    return f"{prefix}-{stamp}-{uuid.uuid4().hex[:6]}"


class ScopeError(ValueError):
    """Scope is missing, ambiguous or invalid. Blocks the session; never inferred."""


class SessionStatus(str, Enum):
    INITIALIZING = "initializing"
    RUNNING = "running"
    PAUSED = "paused"
    STOPPING = "stopping"
    COMPLETED = "completed"
    PARTIAL = "partial"
    FAILED = "failed"
    CANCELLED = "cancelled"


TERMINAL_STATUSES = frozenset(
    {
        SessionStatus.COMPLETED,
        SessionStatus.PARTIAL,
        SessionStatus.FAILED,
        SessionStatus.CANCELLED,
    }
)

# Allowed lifecycle transitions (blueprint 06). Terminal states are final.
STATUS_TRANSITIONS: dict[SessionStatus, frozenset[SessionStatus]] = {
    SessionStatus.INITIALIZING: frozenset(
        {SessionStatus.RUNNING, SessionStatus.FAILED, SessionStatus.CANCELLED}
    ),
    SessionStatus.RUNNING: frozenset(
        {
            SessionStatus.PAUSED,
            SessionStatus.STOPPING,
            SessionStatus.COMPLETED,
            SessionStatus.PARTIAL,
            SessionStatus.FAILED,
        }
    ),
    SessionStatus.PAUSED: frozenset(
        {SessionStatus.RUNNING, SessionStatus.STOPPING, SessionStatus.CANCELLED}
    ),
    SessionStatus.STOPPING: frozenset(
        {SessionStatus.PARTIAL, SessionStatus.CANCELLED, SessionStatus.FAILED}
    ),
}


class WorkerStatus(str, Enum):
    """Lifecycle of a delegated worker task (blueprint 03, M5)."""

    QUEUED = "queued"
    RUNNING = "running"
    COMPLETED = "completed"
    INCOMPLETE = "incomplete"  # step or no-progress limit reached before finish
    FAILED = "failed"
    CANCELLED = "cancelled"
    BUDGET_EXHAUSTED = "budget-exhausted"


WORKER_ACTIVE = frozenset({WorkerStatus.QUEUED, WorkerStatus.RUNNING})


class FindingState(str, Enum):
    """Lifecycle of a finding (blueprint 07, decision D14).

    A finding links observations into a claim. ``hypothesis`` is open; the other
    states are closed. A closed finding can only be reopened to ``hypothesis``
    with new evidence. Operator review (M6 slice 2) is a separate flag, not a state.
    """

    HYPOTHESIS = "hypothesis"
    CONFIRMED = "confirmed"
    INCONCLUSIVE = "inconclusive"
    REJECTED = "rejected"
    DUPLICATE = "duplicate"


FINDING_CLOSED = frozenset(
    {FindingState.CONFIRMED, FindingState.INCONCLUSIVE, FindingState.REJECTED, FindingState.DUPLICATE}
)

# Allowed state changes. A revision may also keep the state (e.g. to add evidence).
FINDING_TRANSITIONS: dict[FindingState, frozenset[FindingState]] = {
    FindingState.HYPOTHESIS: frozenset(FindingState),
    **{s: frozenset({s, FindingState.HYPOTHESIS}) for s in FINDING_CLOSED},
}


class Confidence(str, Enum):
    """How strongly the cited evidence supports the claim. Separate from severity (doc 06)."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class Depth(str, Enum):
    """Thoroughness intent (blueprint 05). Never changes authorization.

    Deliberately not called "profile": ``droidreaver profile`` already means
    tool bundles.
    """

    BASIC = "basic"
    EXTENDED = "extended"
    DEEP = "deep"


DEFAULT_DEPTH = Depth.EXTENDED


class NetworkPolicy(str, Enum):
    """What external interaction the operator authorized (blueprint 08)."""

    NONE = "none"  # default: no interaction with services the app references
    LAB_ONLY = "lab-only"  # only the explicitly listed lab hosts


class Risk(str, Enum):
    """Risk classification of a tool capability."""

    READ_ONLY = "read-only"  # inspects session artifacts / reads device state
    CONSEQUENTIAL = "consequential"  # changes device, environment or target state


class ToolStatus(str, Enum):
    OK = "ok"
    ERROR = "error"
    DENIED = "denied"
    TIMEOUT = "timeout"


class ErrorCategory(str, Enum):
    INVALID_PARAMS = "invalid-params"
    UNKNOWN_TOOL = "unknown-tool"
    OUT_OF_SCOPE = "out-of-scope"
    POLICY_DENIED = "policy-denied"
    UNAVAILABLE = "unavailable"
    INTEGRITY = "integrity"
    TIMEOUT = "timeout"
    TOOL_ERROR = "tool-error"
    INTERNAL = "internal"


@dataclass(frozen=True)
class Scope:
    """Operator-declared authorization boundary for one session."""

    apk_sha256: str
    package_name: str
    authorized_by: str
    authorization_note: str = ""
    permitted_devices: tuple[str, ...] = ()
    lab_hosts: tuple[str, ...] = ()
    network: NetworkPolicy = NetworkPolicy.NONE
    exclusions: tuple[str, ...] = ()
    confirmed_at: str = ""

    def validate(self) -> None:
        """Raise ScopeError when the scope cannot be trusted as written."""
        if not SHA256_RE.match(self.apk_sha256 or ""):
            raise ScopeError("apk_sha256 must be a lowercase 64-char hex SHA-256 digest")
        if not PACKAGE_RE.match(self.package_name or ""):
            raise ScopeError(
                f"package_name {self.package_name!r} is not a valid Android application ID"
            )
        if not (self.authorized_by or "").strip():
            raise ScopeError("authorized_by is required: who authorized this test?")
        if not self.confirmed_at:
            raise ScopeError("scope has not been confirmed by the operator")
        if not isinstance(self.network, NetworkPolicy):
            raise ScopeError(f"unknown network policy: {self.network!r}")
        if self.network is NetworkPolicy.NONE and self.lab_hosts:
            raise ScopeError("lab_hosts given but network policy is 'none'")
        if self.network is NetworkPolicy.LAB_ONLY and not self.lab_hosts:
            raise ScopeError("network policy 'lab-only' requires at least one lab host")
        for serial in self.permitted_devices:
            if not serial.strip():
                raise ScopeError("permitted device serials must be non-empty")

    def permits_device(self, serial: str) -> bool:
        return serial in self.permitted_devices

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["network"] = self.network.value
        d["permitted_devices"] = list(self.permitted_devices)
        d["lab_hosts"] = list(self.lab_hosts)
        d["exclusions"] = list(self.exclusions)
        return d

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Scope:
        return cls(
            apk_sha256=data["apk_sha256"],
            package_name=data["package_name"],
            authorized_by=data["authorized_by"],
            authorization_note=data.get("authorization_note", ""),
            permitted_devices=tuple(data.get("permitted_devices", ())),
            lab_hosts=tuple(data.get("lab_hosts", ())),
            network=NetworkPolicy(data.get("network", NetworkPolicy.NONE.value)),
            exclusions=tuple(data.get("exclusions", ())),
            confirmed_at=data.get("confirmed_at", ""),
        )


@dataclass
class Session:
    id: str
    scope: Scope
    depth: Depth = DEFAULT_DEPTH
    status: SessionStatus = SessionStatus.INITIALIZING
    created_at: str = field(default_factory=utc_now)
    updated_at: str = field(default_factory=utc_now)
    droidreaver_version: str = ""
    # Snapshot of the config the session was created with (no secrets).
    config_snapshot: dict[str, Any] = field(default_factory=dict)

    @property
    def is_terminal(self) -> bool:
        return self.status in TERMINAL_STATUSES


@dataclass(frozen=True)
class ArtifactRef:
    """A file stored in the session workspace, addressed by ID, verified by hash."""

    id: str
    sha256: str
    kind: str  # e.g. "apk", "tool-output"
    origin: str  # "operator" or a tool invocation ID
    path: str  # relative to the session directory
    size: int
    created_at: str = field(default_factory=utc_now)
    sensitivity: str = "restricted"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class Event:
    """Append-only audit record."""

    session_id: str
    actor: str  # "operator", "system", later "root" / worker IDs
    action: str  # e.g. "session.created", "tool.invoked", "tool.denied"
    result: str
    correlation_id: str = ""
    data: dict[str, Any] = field(default_factory=dict)
    ts: str = field(default_factory=utc_now)
    seq: int | None = None


@dataclass
class ToolResult:
    """Normalized outcome of a tool invocation (blueprint 04).

    ``summary`` is bounded so it can go into model context; anything large is
    stored as an artifact and referenced by ID.
    """

    invocation_id: str
    tool: str
    tool_version: str
    status: ToolStatus
    started_at: str
    finished_at: str = ""
    summary: str = ""
    data: dict[str, Any] = field(default_factory=dict)
    artifacts: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    error_category: ErrorCategory | None = None
    exit_status: int | None = None

    def __post_init__(self) -> None:
        if len(self.summary) > SUMMARY_LIMIT:
            self.summary = self.summary[: SUMMARY_LIMIT - 15] + " …[truncated]"

    @property
    def ok(self) -> bool:
        return self.status is ToolStatus.OK

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["status"] = self.status.value
        d["error_category"] = self.error_category.value if self.error_category else None
        return d
