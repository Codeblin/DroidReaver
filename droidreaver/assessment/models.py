"""Typed records for assessment state (blueprints 02, 06, 08).

Plain dataclasses + explicit validation (decision D1: no new dependencies).
Every record round-trips through ``to_dict`` / ``from_dict`` so it can be stored
as JSON in SQLite and exported later without a separate schema layer.
"""

from __future__ import annotations

import hashlib
import json
import re
import threading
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


def _normalize_host(host: str) -> str:
    """Lowercased bare hostname: drop any scheme, userinfo, port, path and trailing dot."""
    h = (host or "").strip().lower()
    if "://" in h:
        h = h.split("://", 1)[1]
    h = h.split("/", 1)[0].split("@")[-1]
    if h.startswith("[") and "]" in h:  # IPv6 literal, keep inside brackets
        return h[1:h.index("]")]
    h = h.split(":", 1)[0]
    return h.rstrip(".")


def _host_matches(host: str, pattern: str) -> bool:
    """Exact host match, or ``*.example.com`` covering example.com and its subdomains."""
    pat = _normalize_host(pattern.replace("*.", "", 1)) if pattern.strip().startswith("*.") else _normalize_host(pattern)
    if not pat:
        return False
    if pattern.strip().startswith("*."):
        return host == pat or host.endswith("." + pat)
    return host == pat


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


_id_lock = threading.Lock()
_ids_this_second: tuple[str, set[str]] = ("", set())


def new_id(prefix: str) -> str:
    """Sortable identifier, unique within this process, e.g. ``s-20261210T130501-3f9a1c``.

    Six hex digits repeat by chance when parallel workers create many records in one second, so the
    suffixes already used in the current second are drawn again.
    """
    global _ids_this_second
    with _id_lock:
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S")
        if _ids_this_second[0] != stamp:
            _ids_this_second = (stamp, set())
        used = _ids_this_second[1]
        while (suffix := uuid.uuid4().hex[:6]) in used:
            pass
        used.add(suffix)
    return f"{prefix}-{stamp}-{suffix}"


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

# Allowed lifecycle transitions (blueprint 06). Terminal states are final, except that a
# completed session can be run again.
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
    SessionStatus.COMPLETED: frozenset({SessionStatus.RUNNING}),  # the operator asks for more work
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
    with new evidence. Operator review (``Review``) is a separate field, not a state.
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


class Review(str, Enum):
    """The operator's verdict on a finding's current state (decision D14).

    ``accepted``: the operator agrees with the state the agent reached.
    ``rejected``: the operator disagrees; the agent's state is kept for the record
    but the report lists the finding as disputed. Any later agent revision puts
    the finding back to ``unreviewed``, because the reviewed snapshot changed.
    """

    UNREVIEWED = "unreviewed"
    ACCEPTED = "accepted"
    REJECTED = "rejected"


class Severity(str, Enum):
    """Qualitative severity, set by the operator only (decision D13)."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class PocOutcome(str, Enum):
    """What happened when a PoC was carried out (doc 07, M6 slice 2b).

    A PoC record (what to do and what to expect) is kept apart from its results
    (what was observed when it was carried out). ``succeeded`` needs evidence;
    a PoC without results has not been run.
    """

    SUCCEEDED = "succeeded"
    FAILED = "failed"
    INCONCLUSIVE = "inconclusive"


class ExploitState(str, Enum):
    """Outcome of demonstrating a finding against the running target (exploit taxonomy).

    An exploit is the agent's own, live-proven record: a finding (or a chain of
    findings/exploits) tested against whatever method it requires. It exists only when
    something was actually run against the live target, so every state cites live
    evidence (see ``LIVE_EVIDENCE_TOOLS``). This is distinct from the operator PoC
    record (``PocOutcome``), which is a person's manual write-up and stays untouched.

    ``proven`` demonstrated the claim; ``attempted`` ran live without demonstrating it
    (kept so the agent and the finish gate can see it was tried); ``inconclusive`` ran
    live but neither proves nor refutes.
    """

    PROVEN = "proven"
    ATTEMPTED = "attempted"
    INCONCLUSIVE = "inconclusive"


# Tools whose successful invocation is a *live* demonstration against the running target,
# and so the only evidence that can back an exploit (exploit taxonomy; proof is live-only).
# These are the consequential, operator-approved device actions, dynamic instrumentation and
# network egress - not read-only device reads, and not Frida *preparation* (console.ready /
# console.setup_frida), which readies the device without demonstrating anything. A consistency
# test pins this set to registered consequential tools so it cannot drift.
# HTTP status codes that mean the server refused the request. Reaching one is a precondition
# (an authentication or permission gate), not a demonstration, so such a response cannot by
# itself prove an exploit; it can still back an ``attempted`` record.
HTTP_REFUSED = frozenset({401, 402, 403, 405, 407, 409, 423, 429, 451, 511})


LIVE_EVIDENCE_TOOLS = frozenset({
    "device.start_activity",
    "device.send_broadcast",
    "device.query_provider",
    "device.run_as",
    "device.backup",
    "arsenal.run_dynamic",
    "net.http",
})


# Files the operator attaches to a session (screenshots, scripts, captures). They
# are the operator's evidence for PoC records, never tool input or agent evidence.
ATTACHMENT_KIND = "attachment"

# Only a person may review a finding or set its severity and CVSS vector (D13, D14).
OPERATOR_ACTOR = "operator"

# CVSS vector grammar (FIRST specifications 3.1 and 4.0). Base metrics are
# mandatory and come first, in this order; the others are optional. Vectors are
# syntax-checked and stored as written: DroidReaver does not compute scores.
_CVSS31_BASE = (("AV", "NALP"), ("AC", "LH"), ("PR", "NLH"), ("UI", "NR"), ("S", "UC"),
                ("C", "HLN"), ("I", "HLN"), ("A", "HLN"))
_CVSS31_OPTIONAL = {
    "E": "XUPFH", "RL": "XOTWU", "RC": "XURC", "CR": "XLMH", "IR": "XLMH", "AR": "XLMH",
    "MAV": "XNALP", "MAC": "XLH", "MPR": "XNLH", "MUI": "XNR", "MS": "XUC",
    "MC": "XNLH", "MI": "XNLH", "MA": "XNLH",
}
_CVSS40_BASE = (("AV", "NALP"), ("AC", "LH"), ("AT", "NP"), ("PR", "NLH"), ("UI", "NPA"),
                ("VC", "HLN"), ("VI", "HLN"), ("VA", "HLN"), ("SC", "HLN"), ("SI", "HLN"), ("SA", "HLN"))
_CVSS40_OPTIONAL: dict[str, tuple[str, ...] | str] = {
    "E": "XAPU", "CR": "XHML", "IR": "XHML", "AR": "XHML",
    "MAV": "XNALP", "MAC": "XLH", "MAT": "XNP", "MPR": "XNLH", "MUI": "XNPA",
    "MVC": "XHLN", "MVI": "XHLN", "MVA": "XHLN", "MSC": "XHLN", "MSI": "XSHLN", "MSA": "XSHLN",
    "S": "XNP", "AU": "XNY", "R": "XAUI", "V": "XDC", "RE": "XLMH",
    "U": ("X", "Clear", "Green", "Amber", "Red"),
}
CVSS_MAX_LEN = 200


def cvss_problem(vector: str) -> str | None:
    """Why ``vector`` is not a well-formed CVSS 3.1 or 4.0 vector, or None."""
    if not isinstance(vector, str) or not vector or len(vector) > CVSS_MAX_LEN:
        return "a CVSS vector is a non-empty string such as CVSS:3.1/AV:N/AC:L/..."
    prefix, _, rest = vector.partition("/")
    if prefix == "CVSS:3.1":
        base, optional = _CVSS31_BASE, _CVSS31_OPTIONAL
    elif prefix == "CVSS:4.0":
        base, optional = _CVSS40_BASE, _CVSS40_OPTIONAL
    else:
        return "the vector must start with CVSS:3.1/ or CVSS:4.0/"
    parts = rest.split("/") if rest else []
    seen: set[str] = set()
    for i, part in enumerate(parts):
        key, sep, value = part.partition(":")
        if not sep or not key or not value:
            return f"{part[:20]!r} is not a METRIC:VALUE pair"
        if key in seen:
            return f"metric {key} appears twice"
        seen.add(key)
        if i < len(base):
            want, allowed = base[i]
            if key != want:
                return f"base metric {want} expected at position {i + 1}, found {key}"
        elif key in optional:
            allowed = optional[key]
        else:
            return f"unknown or misplaced metric {key} for {prefix}"
        if value not in (allowed if isinstance(allowed, tuple) else tuple(allowed)):
            shown = "/".join(allowed) if isinstance(allowed, tuple) else ", ".join(allowed)
            return f"{key}:{value} is not allowed; {key} takes {shown}"
    if len(parts) < len(base):
        missing = ", ".join(k for k, _ in base[len(parts):])
        return f"missing base metrics: {missing}"
    return None


class ApprovalStatus(str, Enum):
    """Where a request to run a consequential action stands (decision D12).

    Derived from the request's decisions and consumption, never stored as a
    mutable field: ``pending`` until the operator decides; ``approved`` until it
    runs or expires; ``consumed`` once the system took it to run (single use);
    ``denied`` when refused or revoked; ``expired`` when an approval was not used
    within its validity window.
    """

    PENDING = "pending"
    APPROVED = "approved"
    DENIED = "denied"
    EXPIRED = "expired"
    CONSUMED = "consumed"


# An approval is valid for this long after the operator grants it (D12).
APPROVAL_TTL_MINUTES = 60


def params_hash(params: dict[str, Any]) -> str:
    """SHA-256 of the canonical JSON of a tool call's parameters (approvals bind to it)."""
    text = json.dumps(params, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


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

    NONE = "none"  # no interaction with services the app references; net.http is not offered
    LAB_ONLY = "lab-only"  # strict allow-list: only the explicitly listed lab hosts (each still approved)
    # The agent may propose any backend host it discovers (manifest, network-security-config,
    # decompiled code); every net.http call is queued for the operator's per-call approval before
    # any request is sent, and an approved call records the host into the scope. No host is
    # pre-authorized unless also listed in lab_hosts. This is the engage default (item 3, 2026-12-22).
    DISCRETIONARY = "discretionary"


class Risk(str, Enum):
    """Risk classification of a tool capability."""

    READ_ONLY = "read-only"  # inspects session artifacts / reads device state
    CONSEQUENTIAL = "consequential"  # changes device, environment or target state


class ToolStatus(str, Enum):
    OK = "ok"
    ERROR = "error"
    DENIED = "denied"
    TIMEOUT = "timeout"
    # A consequential call queued for operator approval (D12). It did not run and is not evidence.
    PENDING = "pending"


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
    # Additional application IDs the operator authorized beyond the primary target
    # (Scope v2, M9). The agent may act on these packages too; any package not listed
    # here and not the primary is out of scope. Empty means single-package (the default,
    # and what every pre-M9 session migrates to).
    permitted_packages: tuple[str, ...] = ()
    permitted_devices: tuple[str, ...] = ()
    lab_hosts: tuple[str, ...] = ()
    network: NetworkPolicy = NetworkPolicy.NONE
    exclusions: tuple[str, ...] = ()
    confirmed_at: str = ""
    # Lab auto mode (maintainer decision 2026-12-16, revises D12 for opted-in sessions): the operator
    # pre-approves, when confirming the scope, every lab-auto device action against the devices listed
    # here. Each call is still recorded as an approval request, an operator decision and a consumption.
    lab_auto: bool = False
    # Agent-triggered install allowance (sst, 2026-12-20). Off by default. When set, the agent
    # may request installation of a registry-vetted, non-device-mutating tool through the
    # approval-gated arsenal.install action. This is a separate switch from network (target)
    # egress: install egress (PyPI/GitHub/apt) is governed by this flag alone, so installs are
    # refused when it is off even if a lab host is in scope.
    allow_tool_install: bool = False
    # Pictures of the device screen as report evidence (sst, 2026-12-24). Off by default: a screen
    # can show personal data, and pixels cannot be redacted like text.
    screenshots: bool = False

    def validate(self) -> None:
        """Raise ScopeError when the scope cannot be trusted as written."""
        if not SHA256_RE.match(self.apk_sha256 or ""):
            raise ScopeError("apk_sha256 must be a lowercase 64-char hex SHA-256 digest")
        if not PACKAGE_RE.match(self.package_name or ""):
            raise ScopeError(
                f"package_name {self.package_name!r} is not a valid Android application ID"
            )
        for pkg in self.permitted_packages:
            if not PACKAGE_RE.match(pkg or ""):
                raise ScopeError(
                    f"permitted package {pkg!r} is not a valid Android application ID"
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
        if self.lab_auto and not self.permitted_devices:
            raise ScopeError("lab auto mode needs at least one permitted device")
        if self.screenshots and not self.permitted_devices:
            raise ScopeError("screenshots need at least one permitted device")

    def permits_device(self, serial: str) -> bool:
        return serial in self.permitted_devices

    def permits_package(self, package_name: str) -> bool:
        """True for the primary target or any additionally authorized package (Scope v2)."""
        return package_name == self.package_name or package_name in self.permitted_packages

    def permits_host(self, host: str) -> bool:
        """True when ``host`` is already an authorized in-scope host (bug-bounty program scope, B5).

        A backend host is pre-authorized only when the network policy allows interaction, the host
        matches an authorized host pattern (``lab_hosts``), and it matches no exclusion. An
        exclusion always wins, so an out-of-scope subdomain is refused even under a wildcard.
        Patterns are exact, or ``*.example.com`` to cover subdomains. Matching is host-only:
        pass a bare hostname, not a URL. Under NetworkPolicy.NONE nothing is in scope.

        Under NetworkPolicy.DISCRETIONARY this returns False for a host not yet in ``lab_hosts``;
        such a host is not refused outright but routed through per-call operator approval at the
        gateway, and an approved call records it here (so later probes to it then return True).
        """
        h = _normalize_host(host)
        if not h or self.network is NetworkPolicy.NONE:
            return False
        if any(_host_matches(h, pat) for pat in self.exclusions):
            return False
        return any(_host_matches(h, pat) for pat in self.lab_hosts)

    @property
    def packages(self) -> tuple[str, ...]:
        """Every in-scope application ID, primary first, without duplicates."""
        out = [self.package_name]
        out.extend(p for p in self.permitted_packages if p != self.package_name)
        return tuple(out)

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["network"] = self.network.value
        d["permitted_packages"] = list(self.permitted_packages)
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
            permitted_packages=tuple(data.get("permitted_packages", ())),
            permitted_devices=tuple(data.get("permitted_devices", ())),
            lab_hosts=tuple(data.get("lab_hosts", ())),
            network=NetworkPolicy(data.get("network", NetworkPolicy.NONE.value)),
            exclusions=tuple(data.get("exclusions", ())),
            confirmed_at=data.get("confirmed_at", ""),
            lab_auto=bool(data.get("lab_auto", False)),
            allow_tool_install=bool(data.get("allow_tool_install", False)),
            screenshots=bool(data.get("screenshots", False)),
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
