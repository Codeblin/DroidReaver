"""Durable session state: one SQLite database plus an artifact folder per session.

Layout (under the workspace's sessions root)::

    <session-id>/
        state.db          sessions, events, artifacts, tool invocations, observations,
                          findings and their revisions, questions, coverage, workers,
                          operator attachments, PoC records and their results
        artifacts/        original inputs, tool outputs and operator attachments,
                          addressed by artifact ID

Design notes (blueprint 06):
- The session, not a chat transcript, is the source of truth.
- Events are append-only; the database refuses UPDATE/DELETE on them.
- Status changes are compare-and-set so concurrent writers cannot skip states.
- Artifacts are verified by SHA-256 before use; raw evidence is never rewritten.
- Findings (M6) are an immutable header plus append-only revisions; the latest
  revision is the current state, and every revision cites resolvable evidence.
- PoC records (M6 slice 2b) are kept apart from their results; a success needs
  evidence. Both are the operator's and never reach the agent.
- Approvals (M6 slice 3, D12): a request to run a consequential action is an
  immutable record bound to the exact tool, version, parameter hash, device and
  risk. Operator decisions are appended; a consumption row (one per request,
  enforced by the primary key) is written before the action runs, so an
  approval is used at most once and a crash never replays it.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import sqlite3
from contextlib import contextmanager
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterator, Sequence

from droidreaver.assessment.depth import AREAS, EVIDENCE_REQUIRED, CoverageStatus
from droidreaver.assessment.models import (
    APPROVAL_TTL_MINUTES,
    ATTACHMENT_KIND,
    TERMINAL_STATUSES,
    FINDING_TRANSITIONS,
    OPERATOR_ACTOR,
    STATUS_TRANSITIONS,
    WORKER_ACTIVE,
    ApprovalStatus,
    ArtifactRef,
    Confidence,
    Depth,
    Event,
    ExploitState,
    FindingState,
    HTTP_REFUSED,
    LIVE_EVIDENCE_TOOLS,
    NetworkPolicy,
    _normalize_host,
    PocOutcome,
    Review,
    Scope,
    ScopeError,
    Session,
    SessionStatus,
    Severity,
    ToolResult,
    ToolStatus,
    WorkerStatus,
    cvss_problem,
    new_id,
    utc_now,
)
from droidreaver.config import config_root, is_project_config

SESSION_ID_RE = re.compile(r"^s-\d{8}T\d{6}-[0-9a-f]{6}$")
ARTIFACT_ID_RE = re.compile(r"^a-\d{8}T\d{6}-[0-9a-f]{6}$")
DB_NAME = "state.db"
ARTIFACTS_DIR = "artifacts"
SCHEMA_VERSION = 13
OBSERVATION_ID_RE = re.compile(r"^o-\d{8}T\d{6}-[0-9a-f]{6}$")
FINDING_ID_RE = re.compile(r"^f-\d{8}T\d{6}-[0-9a-f]{6}$")
QUESTION_ID_RE = re.compile(r"^q-\d{8}T\d{6}-[0-9a-f]{6}$")
MAX_FINDING_OBSERVATIONS = 20
INVOCATION_ID_RE = re.compile(r"^i-\d{8}T\d{6}-[0-9a-f]{6}$")
POC_ID_RE = re.compile(r"^p-\d{8}T\d{6}-[0-9a-f]{6}$")
POC_RESULT_ID_RE = re.compile(r"^r-\d{8}T\d{6}-[0-9a-f]{6}$")
EXPLOIT_ID_RE = re.compile(r"^e-\d{8}T\d{6}-[0-9a-f]{6}$")
APPROVAL_ID_RE = re.compile(r"^ap-\d{8}T\d{6}-[0-9a-f]{6}$")
MAX_APPROVAL_REASON = 1000
MAX_APPROVAL_PREVIEW = 2000
MAX_ATTACHMENT_BYTES = 256 * 1024 * 1024
MAX_POC_TEXT = 4000
MAX_POC_TITLE = 200
MAX_POC_FILES = 20
MAX_EXPLOIT_TEXT = 4000
MAX_EXPLOIT_TITLE = 200
MAX_EXPLOIT_FINDINGS = 20
MAX_EXPLOIT_PARENTS = 20
MAX_EVIDENCE_REFS = 20
# How long a connection waits for another writer before "database is locked".
BUSY_TIMEOUT_S = 30

_SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions (
    id TEXT PRIMARY KEY,
    status TEXT NOT NULL,
    depth TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    droidreaver_version TEXT NOT NULL,
    scope_json TEXT NOT NULL,
    config_json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS events (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id TEXT NOT NULL,
    ts TEXT NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    result TEXT NOT NULL,
    correlation_id TEXT NOT NULL,
    data_json TEXT NOT NULL
);
CREATE TRIGGER IF NOT EXISTS events_no_update BEFORE UPDATE ON events
BEGIN SELECT RAISE(ABORT, 'events are append-only'); END;
CREATE TRIGGER IF NOT EXISTS events_no_delete BEFORE DELETE ON events
BEGIN SELECT RAISE(ABORT, 'events are append-only'); END;
CREATE TABLE IF NOT EXISTS artifacts (
    id TEXT PRIMARY KEY,
    session_id TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    kind TEXT NOT NULL,
    origin TEXT NOT NULL,
    path TEXT NOT NULL,
    size INTEGER NOT NULL,
    created_at TEXT NOT NULL,
    sensitivity TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS budget_limits (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    max_cost_micros INTEGER,
    max_tokens INTEGER,
    closing_reserve_pct INTEGER NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS usage_ledger (
    id TEXT PRIMARY KEY,
    session_id TEXT NOT NULL,
    actor TEXT NOT NULL,
    purpose TEXT NOT NULL,
    provider TEXT NOT NULL,
    model TEXT NOT NULL,
    status TEXT NOT NULL,
    reserved_at TEXT NOT NULL,
    settled_at TEXT,
    reserved_cost_micros INTEGER,
    reserved_tokens INTEGER NOT NULL,
    input_tokens INTEGER,
    output_tokens INTEGER,
    cached_input_tokens INTEGER,
    reasoning_tokens INTEGER,
    usage_source TEXT,
    cost_micros INTEGER,
    charged_tokens INTEGER,
    pricing_json TEXT,
    error TEXT
);
CREATE TABLE IF NOT EXISTS tool_invocations (
    id TEXT PRIMARY KEY,
    session_id TEXT NOT NULL,
    tool TEXT NOT NULL,
    tool_version TEXT NOT NULL,
    status TEXT NOT NULL,
    started_at TEXT NOT NULL,
    finished_at TEXT NOT NULL,
    params_json TEXT NOT NULL,
    result_json TEXT NOT NULL,
    actor TEXT NOT NULL DEFAULT 'system'
);
CREATE TABLE IF NOT EXISTS observations (
    id TEXT PRIMARY KEY,
    session_id TEXT NOT NULL,
    actor TEXT NOT NULL,
    title TEXT NOT NULL,
    detail TEXT NOT NULL,
    component TEXT NOT NULL,
    evidence_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TRIGGER IF NOT EXISTS observations_no_update BEFORE UPDATE ON observations
BEGIN SELECT RAISE(ABORT, 'observations are immutable'); END;
CREATE TRIGGER IF NOT EXISTS observations_no_delete BEFORE DELETE ON observations
BEGIN SELECT RAISE(ABORT, 'observations are immutable'); END;
CREATE TABLE IF NOT EXISTS questions (
    id TEXT PRIMARY KEY,
    session_id TEXT NOT NULL,
    actor TEXT NOT NULL,
    text TEXT NOT NULL,
    status TEXT NOT NULL,
    created_at TEXT NOT NULL,
    resolved_at TEXT,
    resolution TEXT
);
CREATE TABLE IF NOT EXISTS coverage (
    id TEXT PRIMARY KEY,
    session_id TEXT NOT NULL,
    actor TEXT NOT NULL,
    area TEXT NOT NULL,
    status TEXT NOT NULL,
    note TEXT NOT NULL,
    evidence_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TRIGGER IF NOT EXISTS coverage_no_update BEFORE UPDATE ON coverage
BEGIN SELECT RAISE(ABORT, 'coverage records are append-only'); END;
CREATE TRIGGER IF NOT EXISTS coverage_no_delete BEFORE DELETE ON coverage
BEGIN SELECT RAISE(ABORT, 'coverage records are append-only'); END;
CREATE TABLE IF NOT EXISTS workers (
    id TEXT PRIMARY KEY,
    session_id TEXT NOT NULL,
    objective TEXT NOT NULL,
    areas_json TEXT NOT NULL,
    skills_json TEXT NOT NULL,
    context_json TEXT NOT NULL,
    status TEXT NOT NULL,
    max_steps INTEGER NOT NULL,
    alloc_cost_micros INTEGER,
    alloc_tokens INTEGER,
    created_at TEXT NOT NULL,
    started_at TEXT,
    ended_at TEXT,
    steps INTEGER NOT NULL DEFAULT 0,
    stop_reason TEXT,
    summary TEXT,
    result_json TEXT
);
CREATE TRIGGER IF NOT EXISTS workers_no_delete BEFORE DELETE ON workers
BEGIN SELECT RAISE(ABORT, 'worker records are kept'); END;
CREATE TABLE IF NOT EXISTS findings (
    id TEXT PRIMARY KEY,
    session_id TEXT NOT NULL,
    actor TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TRIGGER IF NOT EXISTS findings_no_update BEFORE UPDATE ON findings
BEGIN SELECT RAISE(ABORT, 'findings are immutable; add a revision'); END;
CREATE TRIGGER IF NOT EXISTS findings_no_delete BEFORE DELETE ON findings
BEGIN SELECT RAISE(ABORT, 'findings are immutable; add a revision'); END;
CREATE TABLE IF NOT EXISTS finding_revisions (
    finding_id TEXT NOT NULL REFERENCES findings(id),
    rev INTEGER NOT NULL,
    actor TEXT NOT NULL,
    state TEXT NOT NULL,
    title TEXT NOT NULL,
    claim TEXT NOT NULL,
    component TEXT NOT NULL,
    confidence TEXT NOT NULL,
    validation TEXT NOT NULL,
    observations_json TEXT NOT NULL,
    supporting_json TEXT NOT NULL,
    refuting_json TEXT NOT NULL,
    duplicate_of TEXT,
    reason TEXT NOT NULL,
    created_at TEXT NOT NULL,
    review TEXT NOT NULL DEFAULT 'unreviewed',
    severity TEXT,
    severity_rationale TEXT NOT NULL DEFAULT '',
    cvss TEXT,
    suggested_severity TEXT,
    suggested_severity_rationale TEXT NOT NULL DEFAULT '',
    impact TEXT NOT NULL DEFAULT '',
    remediation TEXT NOT NULL DEFAULT '',
    agent_impact TEXT NOT NULL DEFAULT '',
    agent_remediation TEXT NOT NULL DEFAULT '',
    reproduction_json TEXT NOT NULL DEFAULT '[]',
    code_refs_json TEXT NOT NULL DEFAULT '[]',
    PRIMARY KEY (finding_id, rev)
);
CREATE TRIGGER IF NOT EXISTS finding_revisions_no_update BEFORE UPDATE ON finding_revisions
BEGIN SELECT RAISE(ABORT, 'finding revisions are append-only'); END;
CREATE TRIGGER IF NOT EXISTS finding_revisions_no_delete BEFORE DELETE ON finding_revisions
BEGIN SELECT RAISE(ABORT, 'finding revisions are append-only'); END;
CREATE TABLE IF NOT EXISTS attachments (
    artifact_id TEXT PRIMARY KEY REFERENCES artifacts(id),
    session_id TEXT NOT NULL,
    actor TEXT NOT NULL,
    filename TEXT NOT NULL,
    note TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TRIGGER IF NOT EXISTS attachments_no_update BEFORE UPDATE ON attachments
BEGIN SELECT RAISE(ABORT, 'attachments are immutable'); END;
CREATE TRIGGER IF NOT EXISTS attachments_no_delete BEFORE DELETE ON attachments
BEGIN SELECT RAISE(ABORT, 'attachments are immutable'); END;
CREATE TABLE IF NOT EXISTS pocs (
    id TEXT PRIMARY KEY,
    session_id TEXT NOT NULL,
    finding_id TEXT NOT NULL REFERENCES findings(id),
    actor TEXT NOT NULL,
    title TEXT NOT NULL,
    purpose TEXT NOT NULL,
    prerequisites TEXT NOT NULL,
    steps TEXT NOT NULL,
    environment TEXT NOT NULL,
    expected TEXT NOT NULL,
    limitations TEXT NOT NULL,
    files_json TEXT NOT NULL,
    supersedes TEXT,
    created_at TEXT NOT NULL
);
CREATE TRIGGER IF NOT EXISTS pocs_no_update BEFORE UPDATE ON pocs
BEGIN SELECT RAISE(ABORT, 'PoC records are immutable; record a new PoC that supersedes it'); END;
CREATE TRIGGER IF NOT EXISTS pocs_no_delete BEFORE DELETE ON pocs
BEGIN SELECT RAISE(ABORT, 'PoC records are immutable; record a new PoC that supersedes it'); END;
CREATE TABLE IF NOT EXISTS poc_results (
    id TEXT PRIMARY KEY,
    poc_id TEXT NOT NULL REFERENCES pocs(id),
    session_id TEXT NOT NULL,
    actor TEXT NOT NULL,
    outcome TEXT NOT NULL,
    observed TEXT NOT NULL,
    environment TEXT NOT NULL,
    evidence_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TRIGGER IF NOT EXISTS poc_results_no_update BEFORE UPDATE ON poc_results
BEGIN SELECT RAISE(ABORT, 'PoC results are append-only'); END;
CREATE TRIGGER IF NOT EXISTS poc_results_no_delete BEFORE DELETE ON poc_results
BEGIN SELECT RAISE(ABORT, 'PoC results are append-only'); END;
-- Exploits (exploit taxonomy): the agent's own live-proven record. Links one or more
-- findings, optionally chains earlier exploits (parent_ids), and every one cites live
-- evidence. Immutable like PoCs: a corrected exploit is a new record that supersedes it.
CREATE TABLE IF NOT EXISTS exploits (
    id TEXT PRIMARY KEY,
    session_id TEXT NOT NULL,
    actor TEXT NOT NULL,
    title TEXT NOT NULL,
    technique TEXT NOT NULL,
    claim TEXT NOT NULL,
    state TEXT NOT NULL,
    finding_ids_json TEXT NOT NULL,
    parent_ids_json TEXT NOT NULL,
    evidence_json TEXT NOT NULL,
    supersedes TEXT,
    created_at TEXT NOT NULL
);
CREATE TRIGGER IF NOT EXISTS exploits_no_update BEFORE UPDATE ON exploits
BEGIN SELECT RAISE(ABORT, 'exploit records are immutable; record a new exploit that supersedes it'); END;
CREATE TRIGGER IF NOT EXISTS exploits_no_delete BEFORE DELETE ON exploits
BEGIN SELECT RAISE(ABORT, 'exploit records are immutable; record a new exploit that supersedes it'); END;
CREATE TABLE IF NOT EXISTS approvals (
    id TEXT PRIMARY KEY,
    session_id TEXT NOT NULL,
    tool TEXT NOT NULL,
    tool_version TEXT NOT NULL,
    risk TEXT NOT NULL,
    params_json TEXT NOT NULL,
    params_hash TEXT NOT NULL,
    device TEXT,
    preview TEXT NOT NULL,
    requested_by TEXT NOT NULL,
    request_invocation TEXT NOT NULL,
    requested_at TEXT NOT NULL
);
CREATE TRIGGER IF NOT EXISTS approvals_no_update BEFORE UPDATE ON approvals
BEGIN SELECT RAISE(ABORT, 'approval requests are immutable'); END;
CREATE TRIGGER IF NOT EXISTS approvals_no_delete BEFORE DELETE ON approvals
BEGIN SELECT RAISE(ABORT, 'approval requests are immutable'); END;
CREATE TABLE IF NOT EXISTS approval_decisions (
    approval_id TEXT NOT NULL REFERENCES approvals(id),
    seq INTEGER NOT NULL,
    decision TEXT NOT NULL,
    actor TEXT NOT NULL,
    reason TEXT NOT NULL,
    decided_at TEXT NOT NULL,
    expires_at TEXT,
    PRIMARY KEY (approval_id, seq)
);
CREATE TRIGGER IF NOT EXISTS approval_decisions_no_update BEFORE UPDATE ON approval_decisions
BEGIN SELECT RAISE(ABORT, 'approval decisions are append-only'); END;
CREATE TRIGGER IF NOT EXISTS approval_decisions_no_delete BEFORE DELETE ON approval_decisions
BEGIN SELECT RAISE(ABORT, 'approval decisions are append-only'); END;
CREATE TABLE IF NOT EXISTS approval_consumptions (
    approval_id TEXT PRIMARY KEY REFERENCES approvals(id),
    session_id TEXT NOT NULL,
    actor TEXT NOT NULL,
    invocation_id TEXT NOT NULL,
    consumed_at TEXT NOT NULL
);
CREATE TRIGGER IF NOT EXISTS approval_consumptions_no_update BEFORE UPDATE ON approval_consumptions
BEGIN SELECT RAISE(ABORT, 'an approval is consumed once'); END;
CREATE TRIGGER IF NOT EXISTS approval_consumptions_no_delete BEFORE DELETE ON approval_consumptions
BEGIN SELECT RAISE(ABORT, 'an approval is consumed once'); END;
"""


_V8_REVISION_COLUMNS = (
    ("review", "TEXT NOT NULL DEFAULT 'unreviewed'"),
    ("severity", "TEXT"),
    ("severity_rationale", "TEXT NOT NULL DEFAULT ''"),
    ("cvss", "TEXT"),
    ("suggested_severity", "TEXT"),
    ("suggested_severity_rationale", "TEXT NOT NULL DEFAULT ''"),
    # v11: the tester's impact and remediation text for the client report (M7).
    ("impact", "TEXT NOT NULL DEFAULT ''"),
    ("remediation", "TEXT NOT NULL DEFAULT ''"),
    # v13: the agent's own write-up of a finding, kept apart from the tester's text.
    ("agent_impact", "TEXT NOT NULL DEFAULT ''"),
    ("agent_remediation", "TEXT NOT NULL DEFAULT ''"),
    ("reproduction_json", "TEXT NOT NULL DEFAULT '[]'"),
    ("code_refs_json", "TEXT NOT NULL DEFAULT '[]'"),
)
_REVISION_COLUMNS = (
    "finding_id", "rev", "actor", "state", "title", "claim", "component", "confidence", "validation",
    "observations_json", "supporting_json", "refuting_json", "duplicate_of", "reason", "created_at",
    "review", "severity", "severity_rationale", "cvss", "suggested_severity", "suggested_severity_rationale",
    "impact", "remediation", "agent_impact", "agent_remediation", "reproduction_json", "code_refs_json",
)
MAX_REVIEW_TEXT = 2000
_SUGGESTION_KEYS = ("suggested_severity", "suggested_severity_rationale")
# Tester-written report text on a finding (M7). Kept across agent revisions, like severity.
_WRITEUP_KEYS = ("impact", "remediation")
MAX_WRITEUP_TEXT = 4000
# The agent's write-up for the report (v13). Model-written, never mixed with the tester's text.
_AGENT_WRITEUP_KEYS = ("agent_impact", "agent_remediation", "reproduction", "code_refs")
MAX_REPRO_STEPS = 20
MAX_REPRO_STEP = 1000
MAX_CODE_REFS = 6
MAX_CODE_REF_LINES = 60
MAX_CODE_REF_NOTE = 300


def _arg_preview(params: dict[str, Any], *, total: int = 140, each: int = 60) -> str:
    """A compact 'k=v' rendering of a tool call's arguments, so the live view can show
    the concrete action (the command, file or package), not just the tool name. Values
    are truncated; this is a display hint, not the authoritative record."""
    parts: list[str] = []
    for k in sorted(params):
        v = params[k]
        if v is None or v == "" or isinstance(v, (dict, list)):
            continue
        s = " ".join(str(v).split())
        if len(s) > each:
            s = s[: each - 1] + "…"
        parts.append(f"{k}={s}")
    out = "  ".join(parts)
    return out if len(out) <= total else out[: total - 1] + "…"


def _suggestion(severity: str | None, rationale: str | None) -> dict[str, Any] | None:
    """Validate an agent's suggested severity (D13). None when no suggestion was given."""
    if not severity and not (rationale or "").strip():
        return None
    try:
        value = Severity(severity).value if severity else None
    except ValueError:
        raise StoreError(f"suggested_severity must be one of {', '.join(s.value for s in Severity)}") from None
    if value is None:
        raise StoreError("suggested_severity_rationale goes with a suggested_severity")
    text = (rationale or "").strip()
    if not text:
        raise StoreError("a suggested severity needs a rationale (suggested_severity_rationale)")
    if len(text) > MAX_REVIEW_TEXT:
        raise StoreError(f"the suggested severity rationale is limited to {MAX_REVIEW_TEXT} characters")
    return {"suggested_severity": value, "suggested_severity_rationale": text}


def _agent_writeup(impact: str | None, remediation: str | None, reproduction: list[str] | None,
                   code_refs: list[dict[str, Any]] | None) -> dict[str, Any]:
    """Validate the agent's write-up. Only the parts that were given (and not empty) are returned."""
    out: dict[str, Any] = {}
    for key, label, value in (("agent_impact", "impact", impact), ("agent_remediation", "remediation", remediation)):
        text = (value or "").strip()
        if len(text) > MAX_WRITEUP_TEXT:
            raise StoreError(f"the {label} text is limited to {MAX_WRITEUP_TEXT} characters")
        if text:
            out[key] = text
    steps = [str(x).strip() for x in reproduction or [] if str(x).strip()]
    if len(steps) > MAX_REPRO_STEPS or any(len(x) > MAX_REPRO_STEP for x in steps):
        raise StoreError(f"at most {MAX_REPRO_STEPS} reproduction steps of {MAX_REPRO_STEP} characters each")
    if steps:
        out["reproduction"] = steps
    if code_refs:
        if len(code_refs) > MAX_CODE_REFS:
            raise StoreError(f"at most {MAX_CODE_REFS} code references")
        out["code_refs"] = code_refs
    return out


def _clock() -> datetime:
    """Current UTC time for approval expiry (tests replace it)."""
    return datetime.now(timezone.utc)


def _iso(dt: datetime) -> str:
    return dt.isoformat(timespec="milliseconds")


class StoreError(RuntimeError):
    """Session storage is missing, corrupt or was asked for something invalid."""


class TransitionError(StoreError):
    """A session status change is not allowed from the current state."""


def sessions_root(config: dict[str, Any]) -> Path:
    """Where sessions live: ``<repo>/.droidreaver/sessions`` or ``~/.droidreaver/sessions``."""
    root = config_root(config)
    if is_project_config(config):
        return root / ".droidreaver" / "sessions"
    return root / "sessions"


def sha256_file(path: Path, chunk: int = 1 << 20) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while block := fh.read(chunk):
            h.update(block)
    return h.hexdigest()


def _check_session_id(session_id: str) -> str:
    if not SESSION_ID_RE.match(session_id or ""):
        raise StoreError(f"invalid session ID: {session_id!r}")
    return session_id


class SessionState:
    """Open handle on one session's database and artifact folder."""

    def __init__(self, session_dir: Path) -> None:
        self.dir = session_dir
        self.artifacts_dir = session_dir / ARTIFACTS_DIR
        # check_same_thread=False: the engage view opens the session in the main thread
        # and runs the agent on its own thread. The handle moves to that thread; the
        # main thread does not use it until the run ends, so it is never used by two
        # threads at once. Parallel workers open their own connections.
        self._conn = sqlite3.connect(session_dir / DB_NAME, timeout=BUSY_TIMEOUT_S, isolation_level=None,
                                     check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA foreign_keys = ON")
        # Parallel workers each hold a connection. In WAL mode readers never block the
        # writer and a commit never waits for readers, so writers only queue for each
        # other (short BEGIN IMMEDIATE transactions). The mode is stored in the file.
        self._conn.execute("PRAGMA journal_mode = WAL")
        self._conn.executescript(_SCHEMA)
        with self._tx() as c:
            # v6: tool invocations name the actor (root or worker ID) that ran them.
            # Older rows keep 'system'. Checked inside the write lock so that two
            # connections opening an old database at once cannot both add the column.
            columns = {r["name"] for r in c.execute("PRAGMA table_info(tool_invocations)")}
            if "actor" not in columns:
                c.execute("ALTER TABLE tool_invocations ADD COLUMN actor TEXT NOT NULL DEFAULT 'system'")
            # v7: questions record who resolved them and the evidence the resolution cites.
            columns = {r["name"] for r in c.execute("PRAGMA table_info(questions)")}
            if "resolved_by" not in columns:
                c.execute("ALTER TABLE questions ADD COLUMN resolved_by TEXT")
            if "resolution_evidence_json" not in columns:
                c.execute("ALTER TABLE questions ADD COLUMN resolution_evidence_json TEXT NOT NULL DEFAULT '[]'")
            # v8: operator review, severity and CVSS vector on finding revisions (D13, D14).
            # Older revisions read as unreviewed with no severity.
            columns = {r["name"] for r in c.execute("PRAGMA table_info(finding_revisions)")}
            for name, decl in _V8_REVISION_COLUMNS:
                if name not in columns:
                    c.execute(f"ALTER TABLE finding_revisions ADD COLUMN {name} {decl}")
            c.execute(
                "INSERT OR REPLACE INTO meta(key, value) VALUES ('schema_version', ?)",
                (str(SCHEMA_VERSION),),
            )

    # -- lifecycle -----------------------------------------------------------

    def close(self) -> None:
        self._conn.close()

    def __enter__(self) -> SessionState:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    @contextmanager
    def _tx(self) -> Iterator[sqlite3.Connection]:
        self._conn.execute("BEGIN IMMEDIATE")  # waits up to BUSY_TIMEOUT_S for other writers
        try:
            yield self._conn
            self._conn.execute("COMMIT")
        except BaseException:
            # A failed COMMIT may already have ended the transaction; never let the
            # rollback error hide the original one.
            if self._conn.in_transaction:
                self._conn.execute("ROLLBACK")
            raise

    # -- session -------------------------------------------------------------

    def _insert_session(self, session: Session) -> None:
        with self._tx() as c:
            c.execute(
                "INSERT INTO sessions VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    session.id,
                    session.status.value,
                    session.depth.value,
                    session.created_at,
                    session.updated_at,
                    session.droidreaver_version,
                    json.dumps(session.scope.to_dict(), sort_keys=True),
                    json.dumps(session.config_snapshot, sort_keys=True, default=str),
                ),
            )

    def session(self) -> Session:
        row = self._conn.execute("SELECT * FROM sessions").fetchone()
        if row is None:
            raise StoreError(f"no session record in {self.dir}")
        return Session(
            id=row["id"],
            scope=Scope.from_dict(json.loads(row["scope_json"])),
            depth=Depth(row["depth"]),
            status=SessionStatus(row["status"]),
            created_at=row["created_at"],
            updated_at=row["updated_at"],
            droidreaver_version=row["droidreaver_version"],
            config_snapshot=json.loads(row["config_json"]),
        )

    def authorize_host(
        self, host: str, *, actor: str = OPERATOR_ACTOR, approval_id: str = "", invocation_id: str = ""
    ) -> bool:
        """Record a backend host the operator authorized in-run (discretionary egress, item 3).

        Appends the host to ``scope.lab_hosts`` so the report's authorized-host list and later
        ``permits_host`` checks reflect it. A no-op (returns False) when the host is already in
        scope or the policy is NONE. Logged as ``scope.host_authorized`` with the approval that
        carried the operator's decision, so the audit trail shows who authorized what and when.
        """
        host = _normalize_host(host)
        with self._tx() as c:
            row = c.execute("SELECT id, scope_json FROM sessions").fetchone()
            scope = Scope.from_dict(json.loads(row["scope_json"]))
            if not host or scope.network is NetworkPolicy.NONE or scope.permits_host(host):
                return False
            updated = replace(scope, lab_hosts=scope.lab_hosts + (host,))
            c.execute(
                "UPDATE sessions SET scope_json = ?, updated_at = ? WHERE id = ?",
                (json.dumps(updated.to_dict(), sort_keys=True, default=str), utc_now(), row["id"]),
            )
            self._append_event(
                c,
                Event(
                    session_id=row["id"],
                    actor=actor,
                    action="scope.host_authorized",
                    result=host,
                    correlation_id=approval_id,
                    data={"host": host, "approval": approval_id, "invocation": invocation_id},
                ),
            )
        return True

    def set_status(
        self, new: SessionStatus, *, actor: str = "operator", reason: str = ""
    ) -> Session:
        """Atomically move to ``new`` if the lifecycle allows it, and log why."""
        with self._tx() as c:
            row = c.execute("SELECT id, status FROM sessions").fetchone()
            current = SessionStatus(row["status"])
            if new not in STATUS_TRANSITIONS.get(current, frozenset()):
                raise TransitionError(f"cannot move session from {current.value} to {new.value}")
            now = utc_now()
            c.execute(
                "UPDATE sessions SET status = ?, updated_at = ? WHERE id = ? AND status = ?",
                (new.value, now, row["id"], current.value),
            )
            self._append_event(
                c,
                Event(
                    session_id=row["id"],
                    actor=actor,
                    action="session.status",
                    result=new.value,
                    data={"from": current.value, "reason": reason},
                ),
            )
        return self.session()

    # -- events --------------------------------------------------------------

    @staticmethod
    def _append_event(c: sqlite3.Connection, event: Event) -> int:
        cur = c.execute(
            "INSERT INTO events(session_id, ts, actor, action, result, correlation_id, data_json)"
            " VALUES (?, ?, ?, ?, ?, ?, ?)",
            (
                event.session_id,
                event.ts,
                event.actor,
                event.action,
                event.result,
                event.correlation_id,
                json.dumps(event.data, sort_keys=True, default=str),
            ),
        )
        return int(cur.lastrowid)

    def add_event(self, event: Event) -> int:
        with self._tx() as c:
            return self._append_event(c, event)

    def events(
        self,
        *,
        action: str | None = None,
        limit: int | None = None,
        since_seq: int | None = None,
        exclude_actions: Sequence[str] | None = None,
    ) -> list[Event]:
        """Events ordered by ``seq``.

        ``since_seq`` keeps only events at or after that sequence number (used to
        read just the current run instead of the whole history). ``exclude_actions``
        drops noisy high-volume rows (e.g. ``model.call``) that are counted elsewhere.
        ``limit`` returns the most recent matching rows (a bounded tail), still in
        ascending ``seq`` order. These keep the live view's per-tick read bounded so a
        long run never re-reads a growing event table every refresh.
        """
        clauses: list[str] = []
        args: list[Any] = []
        if action:
            clauses.append("action = ?")
            args.append(action)
        if since_seq is not None:
            clauses.append("seq >= ?")
            args.append(since_seq)
        if exclude_actions:
            excl = list(exclude_actions)
            clauses.append(f"action NOT IN ({', '.join('?' for _ in excl)})")
            args.extend(excl)
        where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        sql = f"SELECT * FROM events{where} ORDER BY seq"
        if limit:
            sql = f"SELECT * FROM (SELECT * FROM events{where} ORDER BY seq DESC LIMIT ?) ORDER BY seq"
            args.append(limit)
        return [
            Event(
                session_id=r["session_id"],
                actor=r["actor"],
                action=r["action"],
                result=r["result"],
                correlation_id=r["correlation_id"],
                data=json.loads(r["data_json"]),
                ts=r["ts"],
                seq=r["seq"],
            )
            for r in self._conn.execute(sql, args)
        ]

    def last_event(self, action: str, *, since_seq: int | None = None) -> Event | None:
        """The most recent event with ``action`` (optionally at or after ``since_seq``),
        read as a single row. Lets the live view find the current run's boundaries
        without loading the whole table."""
        clauses = ["action = ?"]
        args: list[Any] = [action]
        if since_seq is not None:
            clauses.append("seq >= ?")
            args.append(since_seq)
        sql = f"SELECT * FROM events WHERE {' AND '.join(clauses)} ORDER BY seq DESC LIMIT 1"
        r = self._conn.execute(sql, args).fetchone()
        if r is None:
            return None
        return Event(
            session_id=r["session_id"],
            actor=r["actor"],
            action=r["action"],
            result=r["result"],
            correlation_id=r["correlation_id"],
            data=json.loads(r["data_json"]),
            ts=r["ts"],
            seq=r["seq"],
        )

    def count_events(
        self, action: str, *, since_seq: int | None = None, actor: str | None = None
    ) -> int:
        """How many events match, as a COUNT (no rows loaded). Used to tally high-volume
        actions like ``model.call`` for the live step counter."""
        clauses = ["action = ?"]
        args: list[Any] = [action]
        if since_seq is not None:
            clauses.append("seq >= ?")
            args.append(since_seq)
        if actor is not None:
            clauses.append("actor = ?")
            args.append(actor)
        sql = f"SELECT COUNT(*) FROM events WHERE {' AND '.join(clauses)}"
        return int(self._conn.execute(sql, args).fetchone()[0])

    # -- artifacts -----------------------------------------------------------

    def _register_artifact(self, ref: ArtifactRef, session_id: str) -> None:
        with self._tx() as c:
            self._insert_artifact(c, ref, session_id)

    def _insert_artifact(self, c: sqlite3.Connection, ref: ArtifactRef, session_id: str) -> None:
        c.execute(
            "INSERT INTO artifacts VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                ref.id,
                session_id,
                ref.sha256,
                ref.kind,
                ref.origin,
                ref.path,
                ref.size,
                ref.created_at,
                ref.sensitivity,
            ),
        )
        self._append_event(
            c,
            Event(
                session_id=session_id,
                actor="system",
                action="artifact.stored",
                result="ok",
                correlation_id=ref.origin,
                data={"artifact": ref.id, "kind": ref.kind, "sha256": ref.sha256},
            ),
        )

    def _new_artifact_path(self, artifact_id: str, filename: str) -> tuple[Path, str]:
        safe = re.sub(r"[^A-Za-z0-9._-]", "_", Path(filename).name)[:80] or "blob"
        rel = f"{ARTIFACTS_DIR}/{artifact_id}-{safe}"
        return self.dir / rel, rel

    def store_file(
        self, src: Path, *, kind: str, origin: str, session_id: str, filename: str | None = None
    ) -> ArtifactRef:
        """Copy ``src`` into the session and register it (original stays untouched)."""
        artifact_id = new_id("a")
        dest, rel = self._new_artifact_path(artifact_id, filename or src.name)
        self.artifacts_dir.mkdir(parents=True, exist_ok=True)
        tmp = dest.with_suffix(dest.suffix + ".part")
        shutil.copyfile(src, tmp)
        os.replace(tmp, dest)
        ref = ArtifactRef(
            id=artifact_id,
            sha256=sha256_file(dest),
            kind=kind,
            origin=origin,
            path=rel,
            size=dest.stat().st_size,
        )
        self._register_artifact(ref, session_id)
        return ref

    def store_bytes(
        self, payload: bytes, *, filename: str, kind: str, origin: str, session_id: str
    ) -> ArtifactRef:
        artifact_id = new_id("a")
        dest, rel = self._new_artifact_path(artifact_id, filename)
        self.artifacts_dir.mkdir(parents=True, exist_ok=True)
        tmp = dest.with_suffix(dest.suffix + ".part")
        tmp.write_bytes(payload)
        os.replace(tmp, dest)
        ref = ArtifactRef(
            id=artifact_id,
            sha256=hashlib.sha256(payload).hexdigest(),
            kind=kind,
            origin=origin,
            path=rel,
            size=len(payload),
        )
        self._register_artifact(ref, session_id)
        return ref

    def artifact(self, artifact_id: str) -> ArtifactRef | None:
        if not ARTIFACT_ID_RE.match(artifact_id or ""):
            return None
        row = self._conn.execute("SELECT * FROM artifacts WHERE id = ?", (artifact_id,)).fetchone()
        return self._artifact_from_row(row) if row else None

    def artifacts(self, *, kind: str | None = None) -> list[ArtifactRef]:
        if kind:
            rows = self._conn.execute(
                "SELECT * FROM artifacts WHERE kind = ? ORDER BY created_at, rowid", (kind,)
            )
        else:
            rows = self._conn.execute("SELECT * FROM artifacts ORDER BY created_at, rowid")
        return [self._artifact_from_row(r) for r in rows]

    @staticmethod
    def _artifact_from_row(row: sqlite3.Row) -> ArtifactRef:
        return ArtifactRef(
            id=row["id"],
            sha256=row["sha256"],
            kind=row["kind"],
            origin=row["origin"],
            path=row["path"],
            size=row["size"],
            created_at=row["created_at"],
            sensitivity=row["sensitivity"],
        )

    def artifact_path(self, ref: ArtifactRef) -> Path:
        path = (self.dir / ref.path).resolve()
        if self.artifacts_dir.resolve() not in path.parents:
            raise StoreError(f"artifact {ref.id} points outside the session folder")
        return path

    def verify_artifact(self, ref: ArtifactRef) -> bool:
        """True when the file on disk still matches its recorded hash."""
        path = self.artifact_path(ref)
        return path.is_file() and sha256_file(path) == ref.sha256

    # -- tool invocations ----------------------------------------------------

    def record_invocation(
        self, session_id: str, params: dict[str, Any], result: ToolResult, *, actor: str = "system"
    ) -> None:
        with self._tx() as c:
            c.execute(
                "INSERT INTO tool_invocations(id, session_id, tool, tool_version, status, started_at,"
                " finished_at, params_json, result_json, actor) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    result.invocation_id,
                    session_id,
                    result.tool,
                    result.tool_version,
                    result.status.value,
                    result.started_at,
                    result.finished_at,
                    json.dumps(params, sort_keys=True, default=str),
                    json.dumps(result.to_dict(), sort_keys=True, default=str),
                    actor,
                ),
            )
            self._append_event(
                c,
                Event(
                    session_id=session_id,
                    actor=actor,
                    action="tool.denied" if result.status is ToolStatus.DENIED else "tool.invoked",
                    result=result.status.value,
                    correlation_id=result.invocation_id,
                    data={
                        "tool": result.tool,
                        # A short human summary of what the call did/returned, so the live
                        # view can show the operator what was executed, not just a status.
                        "summary": (result.summary or "")[:400],
                        # The call's own arguments (the command, file or package it acted
                        # on), so the operator sees the concrete action, not just a tool name.
                        "args": _arg_preview(params),
                        "error_category": result.error_category.value
                        if result.error_category
                        else None,
                        "artifacts": result.artifacts,
                    },
                ),
            )

    @staticmethod
    def _invocation_from_row(row: sqlite3.Row) -> dict[str, Any]:
        return {**json.loads(row["result_json"]), "actor": row["actor"]}

    def invocation_params(self) -> dict[str, dict[str, Any]]:
        """The parameters each invocation was called with, by invocation ID (for evaluation)."""
        rows = self._conn.execute("SELECT id, params_json FROM tool_invocations")
        return {r["id"]: json.loads(r["params_json"]) for r in rows}

    def invocations(self) -> list[dict[str, Any]]:
        rows = self._conn.execute("SELECT result_json, actor FROM tool_invocations ORDER BY started_at, rowid")
        return [self._invocation_from_row(r) for r in rows]

    def invocation(self, invocation_id: str) -> dict[str, Any] | None:
        if not INVOCATION_ID_RE.match(invocation_id or ""):
            return None
        row = self._conn.execute(
            "SELECT result_json, actor FROM tool_invocations WHERE id = ?", (invocation_id,)
        ).fetchone()
        return self._invocation_from_row(row) if row else None

    # -- observations and open questions ---------------------------------------

    def check_evidence(self, refs: list[str]) -> str | None:
        """Why ``refs`` cannot support a claim, or None when every ref resolves.

        Evidence must come from tool work: a successful invocation, or an
        artifact produced by one. The original APK alone, failed or denied
        invocations, and unknown IDs are not evidence.
        """
        if not refs:
            return "at least one evidence reference is required"
        if len(refs) > MAX_EVIDENCE_REFS:
            return f"at most {MAX_EVIDENCE_REFS} evidence references"
        for ref in refs:
            if not isinstance(ref, str):
                return f"evidence reference {ref!r} is not a string"
            if EXPLOIT_ID_RE.match(ref):
                # An exploit is valid evidence for a finding (it is the live proof of the claim),
                # as long as its own live evidence still resolves.
                ex = self.exploit(ref)
                if ex is None:
                    return f"{ref!r} is not an exploit of this session"
                problem = self.check_live_evidence(ex["evidence"])
                if problem:
                    return f"exploit {ref} no longer has resolvable live evidence: {problem}"
                continue
            inv = self.invocation(ref)
            if inv is not None:
                if inv["status"] != ToolStatus.OK.value:
                    return f"invocation {ref} did not succeed ({inv['status']}); it is not evidence"
                continue
            art = self.artifact(ref)
            if art is None:
                return f"{ref!r} is not an invocation or artifact of this session"
            origin = self.invocation(art.origin)
            if origin is None or origin["status"] != ToolStatus.OK.value:
                return f"artifact {ref} was not produced by a successful tool invocation"
        return None

    def add_observation(
        self,
        *,
        session_id: str,
        actor: str,
        title: str,
        detail: str,
        component: str,
        evidence: list[str],
    ) -> str:
        problem = self.check_evidence(evidence)
        if problem:
            raise StoreError(problem)
        obs_id = new_id("o")
        now = utc_now()
        with self._tx() as c:
            c.execute(
                "INSERT INTO observations VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (obs_id, session_id, actor, title, detail, component, json.dumps(list(evidence)), now),
            )
            self._append_event(
                c,
                Event(
                    session_id=session_id,
                    actor=actor,
                    action="observation.recorded",
                    result="ok",
                    correlation_id=obs_id,
                    data={"title": title, "evidence": list(evidence)},
                ),
            )
        return obs_id

    def observations(self) -> list[dict[str, Any]]:
        rows = self._conn.execute("SELECT * FROM observations ORDER BY created_at, rowid")
        return [
            {
                "id": r["id"],
                "actor": r["actor"],
                "title": r["title"],
                "detail": r["detail"],
                "component": r["component"],
                "evidence": json.loads(r["evidence_json"]),
                "created_at": r["created_at"],
            }
            for r in rows
        ]

    def add_question(self, *, session_id: str, actor: str, text: str) -> str:
        qid = new_id("q")
        with self._tx() as c:
            c.execute(
                "INSERT INTO questions(id, session_id, actor, text, status, created_at) VALUES (?, ?, ?, ?, 'open', ?)",
                (qid, session_id, actor, text, utc_now()),
            )
            self._append_event(
                c,
                Event(session_id=session_id, actor=actor, action="question.opened", result="open",
                      correlation_id=qid, data={"text": text[:200]}),
            )
        return qid

    def resolve_question(
        self, question_id: str, *, actor: str, resolution: str, evidence: list[str] | None = None
    ) -> None:
        """Close an open question. Evidence is optional, but every reference given must resolve."""
        if not QUESTION_ID_RE.match(question_id or ""):
            raise StoreError(f"no such question: {str(question_id)[:100]}")
        if not resolution.strip():
            raise StoreError("a resolution is required")
        evidence = list(evidence or [])
        if evidence:
            problem = self.check_evidence(evidence)
            if problem:
                raise StoreError(problem)
        with self._tx() as c:
            row = c.execute("SELECT session_id, status FROM questions WHERE id = ?", (question_id,)).fetchone()
            if row is None:
                raise StoreError(f"no such question: {question_id}")
            if row["status"] != "open":
                raise StoreError(f"question {question_id} is already {row['status']}")
            c.execute(
                "UPDATE questions SET status = 'resolved', resolved_at = ?, resolution = ?, resolved_by = ?,"
                " resolution_evidence_json = ? WHERE id = ? AND status = 'open'",
                (utc_now(), resolution, actor, json.dumps(evidence), question_id),
            )
            self._append_event(
                c,
                Event(session_id=row["session_id"], actor=actor, action="question.resolved",
                      result="resolved", correlation_id=question_id,
                      data={"resolution": resolution[:200], "evidence": evidence}),
            )

    def questions(self, *, status: str | None = None) -> list[dict[str, Any]]:
        if status:
            rows = self._conn.execute(
                "SELECT * FROM questions WHERE status = ? ORDER BY created_at, rowid", (status,)
            )
        else:
            rows = self._conn.execute("SELECT * FROM questions ORDER BY created_at, rowid")
        out = []
        for r in rows:
            q = dict(r)
            q["resolution_evidence"] = json.loads(q.pop("resolution_evidence_json") or "[]")
            out.append(q)
        return out

    # -- findings (M6, decision D14) -----------------------------------------------
    # A finding is an immutable header plus append-only revisions. Each revision is
    # a full snapshot, so the latest one is the current state and history is never
    # rewritten. Evidence lists are cumulative: a revision can add references, not
    # remove them.

    def _observation_evidence(self, observation_ids: list[str]) -> list[str]:
        refs: list[str] = []
        for oid in observation_ids:
            row = self._conn.execute("SELECT evidence_json FROM observations WHERE id = ?", (oid,)).fetchone()
            if row is not None:
                refs.extend(r for r in json.loads(row["evidence_json"]) if r not in refs)
        return refs

    def _check_observations(self, observation_ids: list[str]) -> str | None:
        if len(observation_ids) > MAX_FINDING_OBSERVATIONS:
            return f"at most {MAX_FINDING_OBSERVATIONS} observations per finding"
        for oid in observation_ids:
            if not isinstance(oid, str) or not OBSERVATION_ID_RE.match(oid):
                return f"{str(oid)[:100]!r} is not an observation ID (o-...)"
            if self._conn.execute("SELECT 1 FROM observations WHERE id = ?", (oid,)).fetchone() is None:
                return f"observation {oid} does not exist in this session"
        return None

    @staticmethod
    def _merge(old: list[str], new: list[str]) -> list[str]:
        return old + [r for r in new if r not in old]

    def _is_picture(self, ref: str) -> bool:
        art = self.artifact(ref)
        inv = self.invocation(art.origin if art else ref)
        return inv is not None and inv["tool"] == "device.screenshot"

    def _check_finding_rules(self, rev: dict[str, Any]) -> str | None:
        """Why a finding snapshot cannot be stored, or None."""
        problem = self._check_observations(rev["observations"])
        if problem:
            return problem
        if not rev["observations"]:
            return "a finding must link at least one observation (o-...)"
        for key in ("supporting", "refuting"):
            if rev[key]:
                problem = self.check_evidence(rev[key])
                if problem:
                    return f"{key} evidence: {problem}"
        state = FindingState(rev["state"])
        if state is FindingState.CONFIRMED:
            support = self._merge(self._observation_evidence(rev["observations"]), rev["supporting"])
            problem = self.check_evidence(support)
            if problem:
                return f"confirmed needs resolvable supporting evidence: {problem}"
            if all(self._is_picture(r) for r in support):
                return ("a picture of the screen cannot confirm a finding by itself, because the agent cannot see it; "
                        "also cite the tool run that shows the claim")
        if state is FindingState.REJECTED and not rev["refuting"]:
            return "rejected needs refuting evidence (i-... or a-... IDs) that shows the claim is false"
        if state is FindingState.DUPLICATE:
            target = rev.get("duplicate_of") or ""
            if target == rev["id"]:
                return "a finding cannot duplicate itself"
            current = self.finding(target) if FINDING_ID_RE.match(target) else None
            if current is None:
                return f"duplicate_of must name another finding of this session, got {target[:100]!r}"
            if current["state"] == FindingState.DUPLICATE.value:
                return f"{target} is itself a duplicate; point at {current['duplicate_of']}"
        elif rev.get("duplicate_of"):
            return "duplicate_of is only allowed with state duplicate"
        return None

    def _insert_revision(self, c: sqlite3.Connection, rev: dict[str, Any]) -> None:
        # Named columns: databases upgraded from v7 have the v8 columns at the end.
        c.execute(
            f"INSERT INTO finding_revisions ({', '.join(_REVISION_COLUMNS)})"
            f" VALUES ({', '.join('?' * len(_REVISION_COLUMNS))})",
            (rev["id"], rev["rev"], rev["actor"], rev["state"], rev["title"], rev["claim"], rev["component"],
             rev["confidence"], rev["validation"], json.dumps(rev["observations"]), json.dumps(rev["supporting"]),
             json.dumps(rev["refuting"]), rev.get("duplicate_of"), rev["reason"], rev["created_at"],
             rev.get("review", Review.UNREVIEWED.value), rev.get("severity"),
             rev.get("severity_rationale", ""), rev.get("cvss"), rev.get("suggested_severity"),
             rev.get("suggested_severity_rationale", ""), rev.get("impact", ""), rev.get("remediation", ""),
             rev.get("agent_impact", ""), rev.get("agent_remediation", ""),
             json.dumps(rev.get("reproduction") or []), json.dumps(rev.get("code_refs") or [])),
        )

    def code_ref_problem(self, ref: Any) -> str | None:
        """Why ``ref`` cannot be shown as a code excerpt, or None.

        A code reference is ``{evidence, start, end, note}``: lines that a successful ``code.read``
        call of this session returned. The report takes the text from that record, not from the model.
        """
        if not isinstance(ref, dict):
            return "a code reference is an object with evidence, start and end"
        inv = self.invocation(str(ref.get("evidence") or ""))
        if inv is None or inv["tool"] != "code.read" or inv["status"] != "ok":
            return "evidence must be the ID (i-...) of a successful code_read call"
        start, end = ref.get("start"), ref.get("end")
        if type(start) is not int or type(end) is not int or start > end:
            return "start and end must be line numbers, start first"
        if end - start + 1 > MAX_CODE_REF_LINES:
            return f"at most {MAX_CODE_REF_LINES} lines"
        got = inv.get("data") or {}
        if start < got.get("start", 1) or end > got.get("end", 0):
            return f"lines {start}-{end} are outside what that call read ({got.get('start')}-{got.get('end')})"
        if not isinstance(ref.get("note", ""), str) or len(ref.get("note", "")) > MAX_CODE_REF_NOTE:
            return f"the note is text of at most {MAX_CODE_REF_NOTE} characters"
        return None

    def _check_code_refs(self, refs: list[dict[str, Any]]) -> None:
        for ref in refs:
            problem = self.code_ref_problem(ref)
            if problem:
                raise StoreError(f"code reference: {problem}")

    def propose_finding(
        self,
        *,
        session_id: str,
        actor: str,
        title: str,
        claim: str,
        observations: list[str],
        confidence: str,
        component: str = "",
        validation: str = "",
        supporting: list[str] | None = None,
        suggested_severity: str | None = None,
        suggested_severity_rationale: str | None = None,
        impact: str | None = None,
        remediation: str | None = None,
        reproduction: list[str] | None = None,
        code_refs: list[dict[str, Any]] | None = None,
    ) -> str:
        """Record a new finding as a hypothesis linked to observations.

        The agent may attach a suggested severity (D13); it is kept apart from the
        operator's severity and never counts as one. ``impact``, ``remediation``,
        ``reproduction`` and ``code_refs`` are the agent's write-up for the report, stored
        apart from the operator's impact and remediation.
        """
        if not title.strip() or not claim.strip():
            raise StoreError("title and claim are required")
        suggestion = _suggestion(suggested_severity, suggested_severity_rationale)
        writeup = _agent_writeup(impact, remediation, reproduction, code_refs)
        self._check_code_refs(writeup.get("code_refs", []))
        try:
            conf = Confidence(confidence)
        except ValueError:
            raise StoreError(f"confidence must be one of {', '.join(c.value for c in Confidence)}") from None
        fid = new_id("f")
        now = utc_now()
        rev = {
            "id": fid, "rev": 1, "actor": actor, "state": FindingState.HYPOTHESIS.value, "title": title,
            "claim": claim, "component": component, "confidence": conf.value, "validation": validation,
            "observations": list(dict.fromkeys(observations or [])),
            "supporting": list(dict.fromkeys(supporting or [])), "refuting": [],
            "duplicate_of": None, "reason": "proposed", "created_at": now, **(suggestion or {}),
            **writeup,
        }
        with self._tx() as c:
            problem = self._check_finding_rules(rev)
            if problem:
                raise StoreError(problem)
            c.execute("INSERT INTO findings VALUES (?, ?, ?, ?)", (fid, session_id, actor, now))
            self._insert_revision(c, rev)
            self._append_event(
                c,
                Event(session_id=session_id, actor=actor, action="finding.proposed", result=rev["state"],
                      correlation_id=fid,
                      data={"title": title[:200], "observations": rev["observations"],
                            "supporting": rev["supporting"], "confidence": conf.value,
                            "suggested_severity": rev.get("suggested_severity")}),
            )
        return fid

    def update_finding(
        self,
        finding_id: str,
        *,
        actor: str,
        reason: str,
        state: str | None = None,
        confidence: str | None = None,
        claim: str | None = None,
        observations: list[str] | None = None,
        supporting: list[str] | None = None,
        refuting: list[str] | None = None,
        duplicate_of: str | None = None,
        suggested_severity: str | None = None,
        suggested_severity_rationale: str | None = None,
        impact: str | None = None,
        remediation: str | None = None,
        reproduction: list[str] | None = None,
        code_refs: list[dict[str, Any]] | None = None,
    ) -> int:
        """Append a revision. Returns its number.

        The state machine is ``FINDING_TRANSITIONS``. Reopening a closed finding
        needs a new reference (observation or evidence); every revision needs a
        reason and must change something.
        """
        if not reason.strip():
            raise StoreError("a reason is required for every finding change")
        suggestion = _suggestion(suggested_severity, suggested_severity_rationale)
        writeup = _agent_writeup(impact, remediation, reproduction, code_refs)
        self._check_code_refs(writeup.get("code_refs", []))
        with self._tx() as c:
            current = self.finding(finding_id) if FINDING_ID_RE.match(finding_id or "") else None
            if current is None:
                raise StoreError(f"no such finding: {str(finding_id)[:100]}")
            old_state = FindingState(current["state"])
            try:
                new_state = FindingState(state) if state else old_state
            except ValueError:
                raise StoreError(f"state must be one of {', '.join(s.value for s in FindingState)}") from None
            if duplicate_of and new_state is not FindingState.DUPLICATE:
                raise StoreError("duplicate_of is only allowed with state duplicate")
            if new_state not in FINDING_TRANSITIONS[old_state]:
                raise StoreError(
                    f"cannot move a {old_state.value} finding to {new_state.value}; reopen it as hypothesis first"
                )
            try:
                conf = Confidence(confidence) if confidence else Confidence(current["confidence"])
            except ValueError:
                raise StoreError(f"confidence must be one of {', '.join(c.value for c in Confidence)}") from None
            rev = {
                **{k: current[k] for k in ("id", "title", "component", "validation")},
                "rev": current["rev"] + 1, "actor": actor, "state": new_state.value,
                "claim": claim.strip() if claim and claim.strip() else current["claim"],
                "confidence": conf.value,
                "observations": self._merge(current["observations"], list(observations or [])),
                "supporting": self._merge(current["supporting"], list(supporting or [])),
                "refuting": self._merge(current["refuting"], list(refuting or [])),
                "duplicate_of": duplicate_of if new_state is FindingState.DUPLICATE else None,
                "reason": reason, "created_at": utc_now(),
                # The operator's severity stays; a review covered the old snapshot, so it lapses.
                "review": Review.UNREVIEWED.value,
                **{k: current[k] for k in ("severity", "severity_rationale", "cvss", *_WRITEUP_KEYS)},
                **(suggestion or {k: current[k] for k in _SUGGESTION_KEYS}),
                **{k: current[k] for k in _AGENT_WRITEUP_KEYS},
                **writeup,
            }
            if new_state is FindingState.DUPLICATE and not duplicate_of and old_state is FindingState.DUPLICATE:
                rev["duplicate_of"] = current["duplicate_of"]
            added = any(len(rev[k]) > len(current[k]) for k in ("observations", "supporting", "refuting"))
            changed = added or any(rev[k] != current[k] for k in
                                   ("state", "claim", "confidence", "duplicate_of", *_SUGGESTION_KEYS,
                                    *_AGENT_WRITEUP_KEYS))
            if not changed:
                raise StoreError("the revision changes nothing")
            if old_state is not FindingState.HYPOTHESIS and new_state is FindingState.HYPOTHESIS and not added:
                raise StoreError("reopening a closed finding needs new evidence or a new observation")
            problem = self._check_finding_rules(rev)
            if problem:
                raise StoreError(problem)
            self._insert_revision(c, rev)
            self._append_event(
                c,
                Event(session_id=current["session_id"], actor=actor, action="finding.revised",
                      result=new_state.value, correlation_id=finding_id,
                      data={"rev": rev["rev"], "from": old_state.value, "reason": reason[:200],
                            "confidence": conf.value, "duplicate_of": rev["duplicate_of"],
                            "review_cleared": current["review"] != Review.UNREVIEWED.value,
                            "suggested_severity": rev["suggested_severity"],
                            "added": {k: rev[k][len(current[k]):] for k in
                                      ("observations", "supporting", "refuting")}}),
            )
        return rev["rev"]

    def review_finding(
        self,
        finding_id: str,
        *,
        actor: str,
        reason: str,
        verdict: str | None = None,
        severity: str | None = None,
        severity_rationale: str | None = None,
        cvss: str | None = None,
        clear_cvss: bool = False,
        use_suggested: bool = False,
        clear_suggestion: bool = False,
        impact: str | None = None,
        remediation: str | None = None,
    ) -> int:
        """Append an operator revision: review verdict, severity, CVSS vector (D13, D14), impact, remediation.

        Only the operator may call this; the agent's tools never reach it. State,
        claim and evidence are copied unchanged. Returns the revision number.

        ``use_suggested`` makes the agent's suggested severity the operator's
        (with the operator's rationale, or the agent's labelled as such);
        ``clear_suggestion`` removes the agent's suggestion.
        """
        if actor != OPERATOR_ACTOR:
            raise StoreError("only the operator can review a finding or set its severity")
        reason = (reason or "").strip()
        if not reason:
            raise StoreError("a reason is required for every finding change")
        if len(reason) > MAX_REVIEW_TEXT:
            raise StoreError(f"the reason is limited to {MAX_REVIEW_TEXT} characters")
        try:
            new_verdict = Review(verdict) if verdict else None
        except ValueError:
            raise StoreError(f"verdict must be one of {', '.join(r.value for r in Review)}") from None
        if new_verdict is Review.UNREVIEWED:
            raise StoreError("a review verdict is accepted or rejected")
        try:
            new_severity = Severity(severity).value if severity else None
        except ValueError:
            raise StoreError(f"severity must be one of {', '.join(s.value for s in Severity)}") from None
        rationale = (severity_rationale or "").strip()
        if len(rationale) > MAX_REVIEW_TEXT:
            raise StoreError(f"the severity rationale is limited to {MAX_REVIEW_TEXT} characters")
        if use_suggested and new_severity:
            raise StoreError("give --severity or use the agent's suggestion, not both")
        if rationale and not (new_severity or use_suggested):
            raise StoreError("a severity rationale goes with a severity")
        writeup = {}
        for key, value in (("impact", impact), ("remediation", remediation)):
            if value is not None:
                text = value.strip()
                if len(text) > MAX_WRITEUP_TEXT:
                    raise StoreError(f"the {key} text is limited to {MAX_WRITEUP_TEXT} characters")
                writeup[key] = text
        if cvss is not None and clear_cvss:
            raise StoreError("give a CVSS vector or clear it, not both")
        vector = cvss.strip() if cvss is not None else None
        if vector is not None:
            problem = cvss_problem(vector)
            if problem:
                raise StoreError(f"invalid CVSS vector: {problem}")
        with self._tx() as c:
            current = self.finding(finding_id) if FINDING_ID_RE.match(finding_id or "") else None
            if current is None:
                raise StoreError(f"no such finding: {str(finding_id)[:100]}")
            rev = {**current, "rev": current["rev"] + 1, "actor": actor, "reason": reason, "created_at": utc_now()}
            if new_verdict:
                rev["review"] = new_verdict.value
            if use_suggested:
                if not current["suggested_severity"]:
                    raise StoreError("the agent has not suggested a severity for this finding")
                new_severity = current["suggested_severity"]
                rationale = rationale or f"Agent's suggestion, accepted by the operator: " \
                                         f"{current['suggested_severity_rationale']}"
            if new_severity:
                if not rationale:
                    raise StoreError("a severity needs a rationale (--rationale)")
                rev["severity"], rev["severity_rationale"] = new_severity, rationale
            if clear_suggestion:
                rev["suggested_severity"], rev["suggested_severity_rationale"] = None, ""
            if vector is not None:
                rev["cvss"] = vector
            elif clear_cvss:
                rev["cvss"] = None
            rev.update(writeup)
            if rev["cvss"] and not rev["severity"]:
                raise StoreError("set a qualitative severity before (or with) a CVSS vector")
            keys = ("review", "severity", "severity_rationale", "cvss", *_SUGGESTION_KEYS, *_WRITEUP_KEYS)
            if all(rev[k] == current[k] for k in keys):
                raise StoreError("the review changes nothing")
            self._insert_revision(c, rev)
            self._append_event(
                c,
                Event(session_id=current["session_id"], actor=actor, action="finding.reviewed",
                      result=rev["review"], correlation_id=finding_id,
                      data={"rev": rev["rev"], "state": current["state"], "reason": reason[:200],
                            **{k: rev[k] for k in ("review", "severity", "cvss", "suggested_severity")},
                            "used_suggestion": use_suggested,
                            "writeup_changed": sorted(k for k in writeup if writeup[k] != current[k]),
                            "previous": {k: current[k] for k in
                                         ("review", "severity", "cvss", "suggested_severity")}}),
            )
        return rev["rev"]

    @staticmethod
    def _revision_from_row(r: sqlite3.Row) -> dict[str, Any]:
        out = dict(r)
        out["id"] = out.pop("finding_id")
        for key in ("observations", "supporting", "refuting", "reproduction", "code_refs"):
            out[key] = json.loads(out.pop(f"{key}_json"))
        return out

    def finding_history(self, finding_id: str) -> list[dict[str, Any]]:
        rows = self._conn.execute(
            "SELECT * FROM finding_revisions WHERE finding_id = ? ORDER BY rev", (finding_id,)
        )
        return [self._revision_from_row(r) for r in rows]

    _CURRENT_SQL = (
        "SELECT f.session_id, f.actor AS proposed_by, f.created_at AS proposed_at, r.* FROM findings f"
        " JOIN finding_revisions r ON r.finding_id = f.id"
        " AND r.rev = (SELECT MAX(rev) FROM finding_revisions WHERE finding_id = f.id)"
    )

    def finding(self, finding_id: str) -> dict[str, Any] | None:
        """Current state of a finding: its latest revision plus who proposed it and when."""
        row = self._conn.execute(self._CURRENT_SQL + " WHERE f.id = ?", (finding_id,)).fetchone()
        return self._revision_from_row(row) if row else None

    def findings(self, *, state: str | None = None) -> list[dict[str, Any]]:
        rows = self._conn.execute(self._CURRENT_SQL + " ORDER BY f.created_at, f.rowid")
        out = [self._revision_from_row(r) for r in rows]
        return [f for f in out if f["state"] == state] if state else out

    def finding_evidence_problem(self, finding: dict[str, Any]) -> str | None:
        """Re-check a stored finding (for reports): does everything it cites still resolve?"""
        problem = self._check_observations(finding["observations"])
        if problem:
            return problem
        for key in ("supporting", "refuting"):
            if finding[key]:
                problem = self.check_evidence(finding[key])
                if problem:
                    return f"{key} evidence: {problem}"
        return None

    # -- attachments and PoC records (M6 slice 2b) -------------------------------

    def attach_file(self, src: Path, *, session_id: str, actor: str, note: str = "") -> ArtifactRef:
        """Copy an operator's file (screenshot, script, capture) into the session.

        Attachments are hash-checked like every artifact. They are the operator's
        evidence for PoC records only: they are not tool input, the agent is not
        told about them and they never count as evidence for agent claims.
        """
        if actor != OPERATOR_ACTOR:
            raise StoreError("only the operator can attach files")
        note = (note or "").strip()
        if len(note) > MAX_POC_TEXT:
            raise StoreError(f"the note is limited to {MAX_POC_TEXT} characters")
        src = Path(src)
        if not src.is_file():
            raise StoreError(f"not a file: {src}")
        size = src.stat().st_size
        if size > MAX_ATTACHMENT_BYTES:
            raise StoreError(f"{src.name} is {size:,} bytes; attachments are limited to "
                             f"{MAX_ATTACHMENT_BYTES // (1024 * 1024)} MiB")
        artifact_id = new_id("a")
        dest, rel = self._new_artifact_path(artifact_id, src.name)
        self.artifacts_dir.mkdir(parents=True, exist_ok=True)
        tmp = dest.with_suffix(dest.suffix + ".part")
        shutil.copyfile(src, tmp)
        os.replace(tmp, dest)
        ref = ArtifactRef(id=artifact_id, sha256=sha256_file(dest), kind=ATTACHMENT_KIND, origin=OPERATOR_ACTOR,
                          path=rel, size=dest.stat().st_size)
        filename = src.name[:200]
        with self._tx() as c:
            self._insert_artifact(c, ref, session_id)
            c.execute("INSERT INTO attachments VALUES (?, ?, ?, ?, ?, ?)",
                      (ref.id, session_id, actor, filename, note, ref.created_at))
            self._append_event(
                c,
                Event(session_id=session_id, actor=actor, action="attachment.added", result="ok",
                      correlation_id=ref.id,
                      data={"filename": filename, "sha256": ref.sha256, "size": ref.size, "note": note[:200]}),
            )
        return ref

    def _attachment_from_row(self, r: sqlite3.Row) -> dict[str, Any]:
        ref = self.artifact(r["artifact_id"])
        out = {"id": r["artifact_id"], "actor": r["actor"], "filename": r["filename"], "note": r["note"],
               "created_at": r["created_at"]}
        if ref is not None:
            out.update(sha256=ref.sha256, size=ref.size, path=ref.path, intact=self.verify_artifact(ref))
        else:
            out.update(sha256=None, size=None, path=None, intact=False)
        return out

    def attachment(self, artifact_id: str) -> dict[str, Any] | None:
        if not ARTIFACT_ID_RE.match(artifact_id or ""):
            return None
        row = self._conn.execute("SELECT * FROM attachments WHERE artifact_id = ?", (artifact_id,)).fetchone()
        return self._attachment_from_row(row) if row else None

    def attachments(self) -> list[dict[str, Any]]:
        rows = self._conn.execute("SELECT * FROM attachments ORDER BY created_at, rowid")
        return [self._attachment_from_row(r) for r in rows]

    def check_operator_evidence(self, refs: list[str]) -> str | None:
        """Why ``refs`` cannot back a PoC record or result, or None.

        The operator may cite their own attachments as well as anything that is
        evidence for the agent (successful tool work). Attachments must still
        match their recorded hash.
        """
        if len(refs) > MAX_EVIDENCE_REFS:
            return f"at most {MAX_EVIDENCE_REFS} evidence references"
        for ref in refs:
            if not isinstance(ref, str):
                return f"evidence reference {ref!r} is not a string"
            att = self.attachment(ref)
            if att is not None:
                if not att["intact"]:
                    return f"attachment {ref} no longer matches its recorded hash"
                continue
            problem = self.check_evidence([ref])
            if problem:
                return f"{ref[:100]!r} is not an attachment or successful tool work of this session ({problem})"
        return None

    @staticmethod
    def _poc_text(name: str, value: str | None, *, required: bool, limit: int = MAX_POC_TEXT) -> str:
        text = (value or "").strip()
        if required and not text:
            raise StoreError(f"{name} is required")
        if len(text) > limit:
            raise StoreError(f"{name} is limited to {limit} characters")
        return text

    def add_poc(
        self,
        *,
        session_id: str,
        actor: str,
        finding_id: str,
        title: str,
        purpose: str,
        expected: str,
        steps: str = "",
        prerequisites: str = "",
        environment: str = "",
        limitations: str = "",
        files: list[str] | None = None,
        supersedes: str | None = None,
    ) -> str:
        """Record a proof of concept for a finding: what to do and what should happen.

        The record says nothing about whether it worked; results are added with
        ``add_poc_result``. Records are immutable: a corrected PoC is a new record
        that supersedes the old one (same finding). Operator only in this slice;
        system-run PoCs need approvals (D12).
        """
        if actor != OPERATOR_ACTOR:
            raise StoreError("only the operator can record a PoC")
        rec = {
            "title": self._poc_text("title", title, required=True, limit=MAX_POC_TITLE),
            "purpose": self._poc_text("purpose", purpose, required=True),
            "expected": self._poc_text("expected result", expected, required=True),
            "steps": self._poc_text("steps", steps, required=False),
            "prerequisites": self._poc_text("prerequisites", prerequisites, required=False),
            "environment": self._poc_text("environment", environment, required=False),
            "limitations": self._poc_text("limitations", limitations, required=False),
        }
        files = list(dict.fromkeys(files or []))
        if len(files) > MAX_POC_FILES:
            raise StoreError(f"at most {MAX_POC_FILES} files per PoC")
        if not rec["steps"] and not files:
            raise StoreError("give the steps, or attach a file that holds them")
        problem = self.check_operator_evidence(files)
        if problem:
            raise StoreError(f"files: {problem}")
        pid = new_id("p")
        now = utc_now()
        with self._tx() as c:
            finding = self.finding(finding_id) if FINDING_ID_RE.match(finding_id or "") else None
            if finding is None:
                raise StoreError(f"no such finding: {str(finding_id)[:100]}")
            if supersedes:
                old = self.poc(supersedes) if POC_ID_RE.match(supersedes) else None
                if old is None:
                    raise StoreError(f"no such PoC: {supersedes[:100]}")
                if old["finding_id"] != finding_id:
                    raise StoreError(f"{supersedes} belongs to {old['finding_id']}, not {finding_id}")
                if old["superseded_by"]:
                    raise StoreError(f"{supersedes} is already superseded by {old['superseded_by']}")
            c.execute(
                "INSERT INTO pocs (id, session_id, finding_id, actor, title, purpose, prerequisites, steps,"
                " environment, expected, limitations, files_json, supersedes, created_at)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (pid, session_id, finding_id, actor, rec["title"], rec["purpose"], rec["prerequisites"],
                 rec["steps"], rec["environment"], rec["expected"], rec["limitations"], json.dumps(files),
                 supersedes or None, now),
            )
            self._append_event(
                c,
                Event(session_id=session_id, actor=actor, action="poc.recorded", result="ok", correlation_id=pid,
                      data={"finding": finding_id, "title": rec["title"][:200], "files": files,
                            "supersedes": supersedes or None}),
            )
        return pid

    def add_poc_result(
        self,
        poc_id: str,
        *,
        actor: str,
        outcome: str,
        observed: str,
        evidence: list[str] | None = None,
        environment: str = "",
    ) -> str:
        """Record what happened when a PoC was carried out. Append-only.

        ``succeeded`` needs evidence (an attachment or successful tool work):
        a PoC is never reported as working on someone's word alone (doc 07).
        """
        if actor != OPERATOR_ACTOR:
            raise StoreError("only the operator can record a PoC result")
        try:
            result = PocOutcome(outcome)
        except ValueError:
            raise StoreError(f"outcome must be one of {', '.join(o.value for o in PocOutcome)}") from None
        observed = self._poc_text("observed result", observed, required=True)
        environment = self._poc_text("environment", environment, required=False)
        evidence = list(dict.fromkeys(evidence or []))
        if result is PocOutcome.SUCCEEDED and not evidence:
            raise StoreError("a succeeded result needs evidence: attach a screenshot, capture or log, "
                             "or cite tool work (a-... or i-...)")
        problem = self.check_operator_evidence(evidence)
        if problem:
            raise StoreError(f"evidence: {problem}")
        rid = new_id("r")
        now = utc_now()
        with self._tx() as c:
            poc = self.poc(poc_id) if POC_ID_RE.match(poc_id or "") else None
            if poc is None:
                raise StoreError(f"no such PoC: {str(poc_id)[:100]}")
            c.execute("INSERT INTO poc_results VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                      (rid, poc_id, poc["session_id"], actor, result.value, observed, environment,
                       json.dumps(evidence), now))
            self._append_event(
                c,
                Event(session_id=poc["session_id"], actor=actor, action="poc.result", result=result.value,
                      correlation_id=rid,
                      data={"poc": poc_id, "finding": poc["finding_id"], "evidence": evidence}),
            )
        return rid

    def _poc_from_row(self, r: sqlite3.Row) -> dict[str, Any]:
        out = dict(r)
        out["files"] = json.loads(out.pop("files_json"))
        later = self._conn.execute("SELECT id FROM pocs WHERE supersedes = ? ORDER BY created_at, rowid",
                                   (out["id"],)).fetchone()
        out["superseded_by"] = later["id"] if later else None
        results = []
        for row in self._conn.execute("SELECT * FROM poc_results WHERE poc_id = ? ORDER BY created_at, rowid",
                                      (out["id"],)):
            res = dict(row)
            res["evidence"] = json.loads(res.pop("evidence_json"))
            results.append(res)
        out["results"] = results
        # The latest result is the PoC's current outcome; no result means it has not been run.
        out["outcome"] = results[-1]["outcome"] if results else "not_run"
        return out

    def poc(self, poc_id: str) -> dict[str, Any] | None:
        if not POC_ID_RE.match(poc_id or ""):
            return None
        row = self._conn.execute("SELECT * FROM pocs WHERE id = ?", (poc_id,)).fetchone()
        return self._poc_from_row(row) if row else None

    def pocs(self, *, finding_id: str | None = None) -> list[dict[str, Any]]:
        if finding_id:
            rows = self._conn.execute("SELECT * FROM pocs WHERE finding_id = ? ORDER BY created_at, rowid",
                                      (finding_id,))
        else:
            rows = self._conn.execute("SELECT * FROM pocs ORDER BY created_at, rowid")
        return [self._poc_from_row(r) for r in rows]

    def poc_evidence_problem(self, poc: dict[str, Any]) -> str | None:
        """Re-check a stored PoC (for reports): do its files and result evidence still resolve?"""
        problem = self.check_operator_evidence(poc["files"])
        if problem:
            return f"files: {problem}"
        for res in poc["results"]:
            problem = self.check_operator_evidence(res["evidence"])
            if problem:
                return f"result {res['id']}: {problem}"
        return None

    # -- exploits (exploit taxonomy: the agent's live-proven record) ----------------
    # An exploit links one or more findings and, optionally, earlier exploits (a chain).
    # It is agent-authored and must cite live evidence, which is what separates it from the
    # operator-only PoC record above. Records are immutable; a correction supersedes.

    def check_live_evidence(self, refs: list[str]) -> str | None:
        """Why ``refs`` are not live evidence of a demonstration, or None.

        Stricter than ``check_evidence``: after the usual resolution, every ref must point
        (directly, or through an artifact's origin) at a *successful* invocation of a live
        tool - a consequential device action, dynamic instrumentation or network call
        (``LIVE_EVIDENCE_TOOLS``). Static adapters, read-only device reads and Frida
        preparation demonstrate nothing, so they cannot back an exploit.
        """
        problem = self.check_evidence(refs)
        if problem:
            return problem
        for ref in refs:
            inv = self.invocation(ref)
            if inv is None:
                art = self.artifact(ref)
                inv = self.invocation(art.origin) if art else None
            if inv is None or inv["tool"] not in LIVE_EVIDENCE_TOOLS:
                tool = inv["tool"] if inv else "?"
                return (f"{ref} is not live evidence: an exploit must cite a live demonstration "
                        f"(a successful {', '.join(sorted(LIVE_EVIDENCE_TOOLS))}), not {tool}")
        return None

    def _evidence_invocation(self, ref: str) -> dict[str, Any] | None:
        """The successful invocation ``ref`` stands for: itself, or the one that made the artifact."""
        inv = self.invocation(ref)
        if inv is None:
            art = self.artifact(ref)
            inv = self.invocation(art.origin) if art else None
        return inv

    def proven_evidence_problem(self, evidence: list[str]) -> str | None:
        """Why this live evidence does not *demonstrate* an exploit (only for ``proven``), or None.

        ``check_live_evidence`` accepts any successful live call, but a successful call can still
        have only reached a gate: a ``net.http`` request the server refused (401/403/429/...) shows a
        precondition, not that the claim was carried out. A proven exploit needs at least one live
        result that is not such a gate - an accepted HTTP response, a device action or dynamic
        instrumentation. The gate still backs an ``attempted`` record.
        """
        refused = []
        for ref in evidence:
            if EXPLOIT_ID_RE.match(ref):
                return None  # a chained exploit already passed this gate
            inv = self._evidence_invocation(ref)
            if inv is None:
                continue
            if inv.get("tool") == "net.http":
                status = (inv.get("data") or {}).get("status")
                if isinstance(status, int) and status in HTTP_REFUSED:
                    refused.append(f"{ref} ({status} {(inv.get('data') or {}).get('reason') or 'refused'})")
                    continue
            return None  # an affirmative demonstration
        if refused:
            return ("the live evidence only reached a gate the server refused ("
                    + ", ".join(refused) + "). That is a precondition, not proof that the claim was carried "
                    "out. Record this with state='attempted', or cite a live result that carries the claim "
                    "out (an accepted response or a device action) and then mark it proven.")
        return None

    def add_exploit(
        self,
        *,
        session_id: str,
        actor: str,
        title: str,
        technique: str,
        claim: str,
        finding_ids: list[str],
        evidence: list[str],
        state: ExploitState | str = ExploitState.PROVEN,
        parent_ids: list[str] | None = None,
        supersedes: str | None = None,
    ) -> str:
        """Record a live-proven exploit linking one or more findings.

        Unlike the operator PoC, an exploit is agent-authored. It must link at least one
        finding (``f-...``) and cite live evidence (``check_live_evidence``); ``parent_ids``
        may chain earlier exploits of this session into a higher-impact one. Records are
        immutable: a correction is a new record that supersedes the old one.
        """
        title = self._poc_text("title", title, required=True, limit=MAX_EXPLOIT_TITLE)
        technique = self._poc_text("technique", technique, required=True, limit=MAX_EXPLOIT_TITLE)
        claim = self._poc_text("claim", claim, required=True, limit=MAX_EXPLOIT_TEXT)
        state = state if isinstance(state, ExploitState) else ExploitState(state)
        finding_ids = list(dict.fromkeys(finding_ids or []))
        if not finding_ids:
            raise StoreError("an exploit must link at least one finding (f-...)")
        if len(finding_ids) > MAX_EXPLOIT_FINDINGS:
            raise StoreError(f"at most {MAX_EXPLOIT_FINDINGS} findings per exploit")
        parent_ids = list(dict.fromkeys(parent_ids or []))
        if len(parent_ids) > MAX_EXPLOIT_PARENTS:
            raise StoreError(f"at most {MAX_EXPLOIT_PARENTS} parent exploits")
        problem = self.check_live_evidence(evidence)
        if problem:
            raise StoreError(f"evidence: {problem}")
        if state is ExploitState.PROVEN:
            problem = self.proven_evidence_problem(evidence)
            if problem:
                raise StoreError(problem)
        eid = new_id("e")
        now = utc_now()
        with self._tx() as c:
            for fid in finding_ids:
                if not FINDING_ID_RE.match(fid) or self.finding(fid) is None:
                    raise StoreError(f"no such finding: {str(fid)[:100]}")
            for pid in parent_ids:
                if pid == eid or not EXPLOIT_ID_RE.match(pid) or self._exploit_row(pid) is None:
                    raise StoreError(f"no such parent exploit: {str(pid)[:100]}")
            if supersedes:
                if not EXPLOIT_ID_RE.match(supersedes) or self._exploit_row(supersedes) is None:
                    raise StoreError(f"no such exploit: {str(supersedes)[:100]}")
                if self._exploit_superseded_by(supersedes):
                    raise StoreError(f"{supersedes} is already superseded")
            c.execute(
                "INSERT INTO exploits (id, session_id, actor, title, technique, claim, state,"
                " finding_ids_json, parent_ids_json, evidence_json, supersedes, created_at)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (eid, session_id, actor, title, technique, claim, state.value,
                 json.dumps(finding_ids), json.dumps(parent_ids), json.dumps(list(evidence)),
                 supersedes or None, now),
            )
            self._append_event(
                c,
                Event(session_id=session_id, actor=actor, action="exploit.recorded", result=state.value,
                      correlation_id=eid,
                      data={"findings": finding_ids, "parents": parent_ids, "technique": technique[:200],
                            "evidence": list(evidence), "supersedes": supersedes or None}),
            )
        return eid

    def _exploit_row(self, exploit_id: str) -> sqlite3.Row | None:
        return self._conn.execute("SELECT * FROM exploits WHERE id = ?", (exploit_id,)).fetchone()

    def _exploit_superseded_by(self, exploit_id: str) -> str | None:
        later = self._conn.execute("SELECT id FROM exploits WHERE supersedes = ? ORDER BY created_at, rowid",
                                   (exploit_id,)).fetchone()
        return later["id"] if later else None

    def _exploit_from_row(self, r: sqlite3.Row) -> dict[str, Any]:
        out = dict(r)
        out["finding_ids"] = json.loads(out.pop("finding_ids_json"))
        out["parent_ids"] = json.loads(out.pop("parent_ids_json"))
        out["evidence"] = json.loads(out.pop("evidence_json"))
        out["superseded_by"] = self._exploit_superseded_by(out["id"])
        return out

    def exploit(self, exploit_id: str) -> dict[str, Any] | None:
        if not EXPLOIT_ID_RE.match(exploit_id or ""):
            return None
        row = self._exploit_row(exploit_id)
        return self._exploit_from_row(row) if row else None

    def exploits(self, *, finding_id: str | None = None) -> list[dict[str, Any]]:
        rows = [self._exploit_from_row(r)
                for r in self._conn.execute("SELECT * FROM exploits ORDER BY created_at, rowid")]
        if finding_id:
            rows = [e for e in rows if finding_id in e["finding_ids"]]
        return rows

    def block_exploit(self, finding_id: str, *, actor: str, reason: str) -> None:
        """Record why a finding could not be tried live. An exploit record, even a failed one, replaces it."""
        reason = self._poc_text("reason", reason, required=True, limit=MAX_EXPLOIT_TEXT)
        if not FINDING_ID_RE.match(finding_id or "") or self.finding(finding_id) is None:
            raise StoreError(f"no such finding: {str(finding_id)[:100]}")
        if self.exploits(finding_id=finding_id):
            raise StoreError(f"{finding_id} was already tried live; record a new attempt with propose_exploit")
        self.add_event(Event(session_id=self.session().id, actor=actor, action="exploit.blocked", result="blocked",
                             correlation_id=finding_id, data={"reason": reason}))

    def exploit_outcomes(self) -> dict[str, dict[str, Any]]:
        """How far each finding got live: ``proven``, ``inconclusive``, ``attempted`` or ``blocked``.

        Findings nobody tried and nobody explained are left out. The best current exploit decides.
        """
        out = {e.correlation_id: {"status": "blocked", "reason": e.data["reason"], "actor": e.actor, "ts": e.ts}
               for e in self.events(action="exploit.blocked")}
        rank = [ExploitState.ATTEMPTED.value, ExploitState.INCONCLUSIVE.value, ExploitState.PROVEN.value]
        for x in self.exploits():
            if x["superseded_by"] is not None:
                continue
            for fid in x["finding_ids"]:
                have = out.get(fid, {}).get("status")
                if have not in rank or rank.index(x["state"]) > rank.index(have):
                    out[fid] = {"status": x["state"], "exploit": x["id"], "actor": x["actor"], "ts": x["created_at"]}
        return out

    def exploit_evidence_problem(self, exploit: dict[str, Any]) -> str | None:
        """Re-check a stored exploit (for reports): does its live evidence still resolve?"""
        return self.check_live_evidence(exploit["evidence"])

    # -- approvals (M6 slice 3, decision D12) --------------------------------------

    def _approval_status(self, c: sqlite3.Connection, approval_id: str, now: datetime) -> tuple[ApprovalStatus, dict[str, Any] | None]:
        """Derived status of a request and its latest decision (if any)."""
        if c.execute("SELECT 1 FROM approval_consumptions WHERE approval_id = ?", (approval_id,)).fetchone():
            latest = c.execute("SELECT * FROM approval_decisions WHERE approval_id = ? ORDER BY seq DESC LIMIT 1",
                               (approval_id,)).fetchone()
            return ApprovalStatus.CONSUMED, dict(latest) if latest else None
        latest = c.execute("SELECT * FROM approval_decisions WHERE approval_id = ? ORDER BY seq DESC LIMIT 1",
                           (approval_id,)).fetchone()
        if latest is None:
            return ApprovalStatus.PENDING, None
        if latest["decision"] == ApprovalStatus.DENIED.value:
            return ApprovalStatus.DENIED, dict(latest)
        if now >= datetime.fromisoformat(latest["expires_at"]):
            return ApprovalStatus.EXPIRED, dict(latest)
        return ApprovalStatus.APPROVED, dict(latest)

    def request_approval(
        self,
        *,
        session_id: str,
        tool: str,
        tool_version: str,
        risk: str,
        params: dict[str, Any],
        params_hash: str,
        device: str | None,
        preview: str,
        actor: str,
        invocation_id: str,
    ) -> dict[str, Any]:
        """Queue a consequential call for the operator, or return the request it repeats.

        An identical request (same tool, version, parameter hash and device) that is
        still pending or approved is returned instead of a new one. When the latest
        identical request was denied, that one is returned: the gateway refuses the
        call with the operator's reason rather than asking again. Expired and consumed
        requests do not block a new one, because an approval is single use.
        """
        now = _clock()
        with self._tx() as c:
            rows = c.execute(
                "SELECT id FROM approvals WHERE tool = ? AND tool_version = ? AND params_hash = ?"
                " AND coalesce(device, '') = ? ORDER BY requested_at DESC, rowid DESC",
                (tool, tool_version, params_hash, device or ""),
            ).fetchall()
            for r in rows:
                status, _ = self._approval_status(c, r["id"], now)
                if status in (ApprovalStatus.PENDING, ApprovalStatus.APPROVED):
                    return {"id": r["id"], "status": status.value, "created": False}
            if rows:
                status, latest = self._approval_status(c, rows[0]["id"], now)
                if status is ApprovalStatus.DENIED:
                    return {"id": rows[0]["id"], "status": status.value, "created": False,
                            "reason": (latest or {}).get("reason", "")}
            approval_id = new_id("ap")
            c.execute(
                "INSERT INTO approvals(id, session_id, tool, tool_version, risk, params_json, params_hash, device,"
                " preview, requested_by, request_invocation, requested_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (approval_id, session_id, tool, tool_version, risk, json.dumps(params, sort_keys=True, default=str),
                 params_hash, device, preview[:MAX_APPROVAL_PREVIEW], actor, invocation_id, _iso(now)),
            )
            self._append_event(c, Event(
                session_id=session_id, actor=actor, action="approval.requested", result="pending",
                correlation_id=approval_id,
                data={"tool": tool, "tool_version": tool_version, "risk": risk, "params_hash": params_hash,
                      "device": device, "invocation": invocation_id},
            ))
        return {"id": approval_id, "status": ApprovalStatus.PENDING.value, "created": True}

    def decide_approval(self, approval_id: str, *, actor: str, approve: bool, reason: str = "") -> dict[str, Any]:
        """The operator approves or denies a request. Denying an approved, unused request revokes it.

        Only actor ``operator`` may decide: the agent can never approve its own request.
        An approval is valid for ``APPROVAL_TTL_MINUTES`` from now.
        """
        if actor != OPERATOR_ACTOR:
            raise StoreError("only the operator can approve or deny an action")
        reason = (reason or "").strip()
        if len(reason) > MAX_APPROVAL_REASON:
            raise StoreError(f"the reason is limited to {MAX_APPROVAL_REASON} characters")
        if not approve and not reason:
            raise StoreError("a denial needs a reason (it is shown to the agent)")
        if not APPROVAL_ID_RE.match(approval_id or ""):
            raise StoreError(f"{approval_id!r} is not an approval ID (ap-...)")
        now = _clock()
        with self._tx() as c:
            row = c.execute("SELECT * FROM approvals WHERE id = ?", (approval_id,)).fetchone()
            if row is None:
                raise StoreError(f"no approval request {approval_id} in this session")
            session_status = SessionStatus(c.execute("SELECT status FROM sessions").fetchone()["status"])
            status, _ = self._approval_status(c, approval_id, now)
            if approve:
                if session_status in TERMINAL_STATUSES:
                    raise StoreError(f"the session is {session_status.value}; nothing will run")
                if status is not ApprovalStatus.PENDING:
                    raise StoreError(f"{approval_id} is {status.value}; only a pending request can be approved")
            elif status not in (ApprovalStatus.PENDING, ApprovalStatus.APPROVED):
                raise StoreError(f"{approval_id} is {status.value}; only a pending or approved request can be denied")
            seq = c.execute("SELECT count(*) FROM approval_decisions WHERE approval_id = ?",
                            (approval_id,)).fetchone()[0] + 1
            decision = ApprovalStatus.APPROVED if approve else ApprovalStatus.DENIED
            expires = _iso(now + timedelta(minutes=APPROVAL_TTL_MINUTES)) if approve else None
            c.execute(
                "INSERT INTO approval_decisions(approval_id, seq, decision, actor, reason, decided_at, expires_at)"
                " VALUES (?, ?, ?, ?, ?, ?, ?)",
                (approval_id, seq, decision.value, actor, reason, _iso(now), expires),
            )
            self._append_event(c, Event(
                session_id=row["session_id"], actor=actor, action=f"approval.{decision.value}",
                result=decision.value, correlation_id=approval_id,
                data={"tool": row["tool"], "params_hash": row["params_hash"], "device": row["device"],
                      "reason": reason, "expires_at": expires,
                      "revoked": not approve and status is ApprovalStatus.APPROVED},
            ))
        return self.approval(approval_id) or {}

    def consume_approval(self, approval_id: str, *, actor: str, invocation_id: str) -> dict[str, Any]:
        """Mark an approved request as used, before it runs. Raises unless it is approved and unexpired."""
        now = _clock()
        with self._tx() as c:
            row = c.execute("SELECT * FROM approvals WHERE id = ?", (approval_id,)).fetchone()
            if row is None:
                raise StoreError(f"no approval request {approval_id} in this session")
            status, _ = self._approval_status(c, approval_id, now)
            if status is not ApprovalStatus.APPROVED:
                raise StoreError(f"{approval_id} is {status.value}; it cannot run")
            c.execute(
                "INSERT INTO approval_consumptions(approval_id, session_id, actor, invocation_id, consumed_at)"
                " VALUES (?, ?, ?, ?, ?)",
                (approval_id, row["session_id"], actor, invocation_id, _iso(now)),
            )
            self._append_event(c, Event(
                session_id=row["session_id"], actor=actor, action="approval.consumed", result="consumed",
                correlation_id=approval_id, data={"tool": row["tool"], "invocation": invocation_id},
            ))
        return self.approval(approval_id) or {}

    def _approval_from_row(self, r: sqlite3.Row, now: datetime) -> dict[str, Any]:
        status, latest = self._approval_status(self._conn, r["id"], now)
        decisions = [dict(d) for d in self._conn.execute(
            "SELECT decision, actor, reason, decided_at, expires_at FROM approval_decisions"
            " WHERE approval_id = ? ORDER BY seq", (r["id"],))]
        used = self._conn.execute("SELECT actor, invocation_id, consumed_at FROM approval_consumptions"
                                  " WHERE approval_id = ?", (r["id"],)).fetchone()
        result = self.invocation(used["invocation_id"]) if used else None
        approved = [d for d in decisions if d["decision"] == ApprovalStatus.APPROVED.value]
        return {
            "id": r["id"],
            "session_id": r["session_id"],
            "tool": r["tool"],
            "tool_version": r["tool_version"],
            "risk": r["risk"],
            "params": json.loads(r["params_json"]),
            "params_hash": r["params_hash"],
            "device": r["device"],
            "preview": r["preview"],
            "requested_by": r["requested_by"],
            "request_invocation": r["request_invocation"],
            "requested_at": r["requested_at"],
            "status": status.value,
            "decisions": decisions,
            "revoked": status is ApprovalStatus.DENIED and bool(approved),
            "reason": (latest or {}).get("reason", ""),
            "expires_at": approved[-1]["expires_at"] if approved else None,
            "consumed": dict(used) if used else None,
            "result": {k: result.get(k) for k in ("invocation_id", "status", "summary", "error_category",
                                                  "artifacts")} if result else None,
        }

    def approval(self, approval_id: str) -> dict[str, Any] | None:
        if not APPROVAL_ID_RE.match(approval_id or ""):
            return None
        row = self._conn.execute("SELECT * FROM approvals WHERE id = ?", (approval_id,)).fetchone()
        return self._approval_from_row(row, _clock()) if row else None

    def approvals(self, *, status: str | None = None) -> list[dict[str, Any]]:
        """Every request in the order it was made; ``status`` filters on the derived status."""
        now = _clock()
        rows = self._conn.execute("SELECT * FROM approvals ORDER BY requested_at, rowid").fetchall()
        out = [self._approval_from_row(r, now) for r in rows]
        return [a for a in out if a["status"] == status] if status else out

    # -- coverage records --------------------------------------------------------

    def add_coverage(
        self,
        *,
        session_id: str,
        actor: str,
        area: str,
        status: str,
        note: str,
        evidence: list[str],
    ) -> str:
        """Append a coverage record. The latest record for an area is its current status.

        covered / partial / not_applicable are claims about the app and need
        resolvable evidence; gap needs a note saying why the area was not examined.
        """
        if area not in AREAS:
            raise StoreError(f"unknown coverage area {area!r}; known: {', '.join(AREAS)}")
        try:
            st = CoverageStatus(status)
        except ValueError:
            raise StoreError(
                f"invalid coverage status {status!r}; use {', '.join(s.value for s in CoverageStatus)}"
            ) from None
        evidence = list(evidence or [])
        if st in EVIDENCE_REQUIRED:
            problem = self.check_evidence(evidence)
            if problem:
                raise StoreError(f"{st.value} needs evidence: {problem}")
        else:
            if not note.strip():
                raise StoreError("a gap needs a note saying why the area was not examined")
            if evidence:
                problem = self.check_evidence(evidence)
                if problem:
                    raise StoreError(problem)
        cid = new_id("c")
        with self._tx() as c:
            c.execute(
                "INSERT INTO coverage VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (cid, session_id, actor, area, st.value, note, json.dumps(evidence), utc_now()),
            )
            self._append_event(
                c,
                Event(session_id=session_id, actor=actor, action="coverage.recorded", result=st.value,
                      correlation_id=cid, data={"area": area, "evidence": evidence}),
            )
        return cid

    def coverage_history(self) -> list[dict[str, Any]]:
        rows = self._conn.execute("SELECT * FROM coverage ORDER BY created_at, rowid")
        return [
            {
                "id": r["id"],
                "actor": r["actor"],
                "area": r["area"],
                "status": r["status"],
                "note": r["note"],
                "evidence": json.loads(r["evidence_json"]),
                "created_at": r["created_at"],
            }
            for r in rows
        ]

    def coverage(self) -> dict[str, dict[str, Any]]:
        """Current coverage: the latest record per area."""
        return {r["area"]: r for r in self.coverage_history()}

    # -- delegated workers (M5) ---------------------------------------------------
    # Workers are created by ``Ledger.create_worker`` so that the allocation check
    # and the insert happen in one transaction.

    @staticmethod
    def _worker_from_row(r: sqlite3.Row) -> dict[str, Any]:
        out = dict(r)
        for key in ("areas", "skills", "context"):
            out[key] = json.loads(out.pop(f"{key}_json"))
        out["result"] = json.loads(out.pop("result_json") or "{}")
        return out

    def worker(self, worker_id: str) -> dict[str, Any] | None:
        row = self._conn.execute("SELECT * FROM workers WHERE id = ?", (worker_id,)).fetchone()
        return self._worker_from_row(row) if row else None

    def workers(self) -> list[dict[str, Any]]:
        rows = self._conn.execute("SELECT * FROM workers ORDER BY created_at, rowid")
        return [self._worker_from_row(r) for r in rows]

    def start_worker(self, worker_id: str, *, actor: str) -> None:
        with self._tx() as c:
            cur = c.execute(
                "UPDATE workers SET status = ?, started_at = ? WHERE id = ? AND status = ?",
                (WorkerStatus.RUNNING.value, utc_now(), worker_id, WorkerStatus.QUEUED.value),
            )
            if cur.rowcount != 1:
                raise StoreError(f"worker {worker_id} is not queued")
            row = c.execute("SELECT session_id FROM workers WHERE id = ?", (worker_id,)).fetchone()
            self._append_event(c, Event(session_id=row["session_id"], actor=actor, action="worker.started",
                                        result="running", correlation_id=worker_id, data={}))

    def end_worker(
        self,
        worker_id: str,
        *,
        actor: str,
        status: WorkerStatus,
        stop_reason: str,
        steps: int,
        summary: str,
        result: dict[str, Any],
    ) -> None:
        """Close an active worker. Its observations and coverage are already durable."""
        if status in WORKER_ACTIVE:
            raise StoreError(f"{status.value} is not an end state")
        with self._tx() as c:
            cur = c.execute(
                "UPDATE workers SET status = ?, ended_at = ?, steps = ?, stop_reason = ?, summary = ?,"
                " result_json = ? WHERE id = ? AND status IN (?, ?)",
                (status.value, utc_now(), steps, stop_reason, summary, json.dumps(result, default=str),
                 worker_id, WorkerStatus.QUEUED.value, WorkerStatus.RUNNING.value),
            )
            if cur.rowcount != 1:
                raise StoreError(f"worker {worker_id} is not active")
            row = c.execute("SELECT session_id FROM workers WHERE id = ?", (worker_id,)).fetchone()
            self._append_event(c, Event(session_id=row["session_id"], actor=actor, action="worker.ended",
                                        result=status.value, correlation_id=worker_id,
                                        data={"stop_reason": stop_reason, "steps": steps}))

    def fail_stale_workers(self, *, actor: str) -> list[str]:
        """Workers left active by a crashed run. Their records stay; they are not resumed."""
        stale = [w["id"] for w in self.workers() if WorkerStatus(w["status"]) in WORKER_ACTIVE]
        for wid in stale:
            self.end_worker(wid, actor=actor, status=WorkerStatus.FAILED, stop_reason="interrupted",
                            steps=self.worker(wid)["steps"], summary="", result={})
        return stale

    @contextmanager
    def snapshot(self) -> Iterator[None]:
        """Consistent read view: every query inside sees the same database state."""
        self._conn.execute("BEGIN")
        try:
            # SQLite takes the read snapshot at the first read, not at BEGIN.
            self._conn.execute("SELECT count(*) FROM sessions").fetchone()
            yield
        finally:
            self._conn.execute("COMMIT")


class SessionStore:
    """Creates, lists and opens sessions under a root folder."""

    def __init__(self, root: Path) -> None:
        self.root = root

    def _session_dir(self, session_id: str) -> Path:
        return self.root / _check_session_id(session_id)

    def create(
        self,
        apk_path: Path,
        scope: Scope,
        *,
        depth: Depth,
        droidreaver_version: str,
        config_snapshot: dict[str, Any] | None = None,
    ) -> Session:
        """Validate scope, verify the APK matches it, and persist a new session.

        The APK is copied into the session so later work runs on exactly the
        artifact that was authorized.
        """
        scope.validate()
        if not apk_path.is_file():
            raise ScopeError(f"APK not found: {apk_path}")
        actual = sha256_file(apk_path)
        if actual != scope.apk_sha256:
            raise ScopeError(
                f"APK hash {actual} does not match the authorized hash {scope.apk_sha256}"
            )

        session = Session(
            id=new_id("s"),
            scope=scope,
            depth=depth,
            droidreaver_version=droidreaver_version,
            config_snapshot=config_snapshot or {},
        )
        session_dir = self._session_dir(session.id)
        session_dir.mkdir(parents=True, exist_ok=False)
        with SessionState(session_dir) as state:
            state._insert_session(session)
            state.add_event(
                Event(
                    session_id=session.id,
                    actor="operator",
                    action="session.created",
                    result="ok",
                    data={
                        "depth": depth.value,
                        "scope": scope.to_dict(),
                        "source_apk": str(apk_path),
                    },
                )
            )
            ref = state.store_file(apk_path, kind="apk", origin="operator", session_id=session.id)
            if ref.sha256 != scope.apk_sha256:
                # The source changed between hashing and copying.
                state.set_status(SessionStatus.FAILED, actor="system", reason="APK changed during import")
                raise ScopeError("APK changed while it was being imported; session marked failed")
        return session

    def open(self, session_id: str) -> SessionState:
        session_dir = self._session_dir(session_id)
        if not (session_dir / DB_NAME).is_file():
            raise StoreError(f"no such session: {session_id}")
        return SessionState(session_dir)

    def list_ids(self) -> list[str]:
        if not self.root.is_dir():
            return []
        return sorted(
            p.name
            for p in self.root.iterdir()
            if p.is_dir() and SESSION_ID_RE.match(p.name) and (p / DB_NAME).is_file()
        )
