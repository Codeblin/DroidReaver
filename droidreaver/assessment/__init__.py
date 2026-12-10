"""Assessment foundations: sessions, scope, events, artifacts and tool contracts.

This package is the first layer of the agentic pentest architecture described in
``blueprints/``. It contains no model or agent code: it records *what* is
authorized and *what happened*, so later layers (provider, orchestrator,
workers) have a durable, auditable state to build on.

Manual DroidReaver workflows do not depend on anything in here.
"""

from droidreaver.assessment.models import (
    ArtifactRef,
    Depth,
    ErrorCategory,
    Event,
    NetworkPolicy,
    Risk,
    Scope,
    ScopeError,
    Session,
    SessionStatus,
    ToolResult,
    ToolStatus,
)

__all__ = [
    "ArtifactRef",
    "Depth",
    "ErrorCategory",
    "Event",
    "NetworkPolicy",
    "Risk",
    "Scope",
    "ScopeError",
    "Session",
    "SessionStatus",
    "ToolResult",
    "ToolStatus",
]
