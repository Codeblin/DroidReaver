"""Structured tool gateway with scope and policy enforcement (blueprints 04, 08).

Every agent-facing capability is a ``ToolSpec``: a stable name, version, typed
parameters, risk class and prerequisites. ``ToolGateway.invoke`` is the only
way to run one. It validates the request against the session scope *before*
the handler runs, records every attempt (including denials) in the session,
and stores large outputs as artifacts so only a bounded summary is returned.

Nothing in here executes arbitrary commands, and nothing a tool returns can
change the policy.

Consequential tools (decision D12) never run when they are called. The gateway
checks the call like any other (parameters, scope, prerequisites), then queues
an approval request bound to the exact tool, version, parameter hash, device
and risk, and returns ``pending``. Only ``run_approved`` executes them: once per
operator approval, consumed before the handler starts, with the binding checked
again against the registered tool.
"""

from __future__ import annotations

import copy
import json
import os
import shutil
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from droidreaver.assessment.models import (
    ATTACHMENT_KIND,
    ApprovalStatus,
    ArtifactRef,
    ErrorCategory,
    Event,
    NetworkPolicy,
    OPERATOR_ACTOR,
    Risk,
    Session,
    SessionStatus,
    ToolResult,
    ToolStatus,
    _normalize_host,
    new_id,
    params_hash,
    utc_now,
)
from droidreaver.assessment.store import SessionState, StoreError
from droidreaver.utils import detect_platform

# Parameter types the gateway understands. "artifact" and "device" are checked
# against the session scope, not just their Python type.
PARAM_TYPES: dict[str, type | tuple[type, ...]] = {
    "str": str,
    "int": int,
    "bool": bool,
    "artifact": str,
    "device": str,
    "package": str,
    # A backend hostname checked against the session's program scope (bug-bounty host scope, B5).
    "host": str,
    # The name of a DroidReaver registry tool to install, checked against the session's
    # install allowance and the curated, non-device-mutating subset (agent-triggered install).
    "tool": str,
    # A larger free-text field (e.g. an agent-authored script's body); bounded well
    # above the 512-char cap on ordinary strings but still limited (see TEXT_PARAM_MAX).
    "text": str,
}

# Upper bound for a "text" parameter. Ordinary "str" params are capped at 512 chars.
TEXT_PARAM_MAX = 64 * 1024

# Sessions in these states accept new tool work. Paused/stopping/terminal do not.
LAB_AUTO_REASON = "lab auto mode: pre-approved by the operator when confirming the scope"

ACTIVE_STATUSES = frozenset({SessionStatus.INITIALIZING, SessionStatus.RUNNING})


@dataclass(frozen=True)
class ParamSpec:
    type: str
    required: bool = True
    description: str = ""
    # Value the handler uses when an optional parameter is omitted. Lets callers
    # recognize that ``{}`` and ``{"offset": 0}`` are the same request.
    default: Any = None


@dataclass
class OutputFile:
    """A handler output. ``payload`` for small outputs; ``path`` for large files the
    handler wrote under the session folder (copied in, then the handler's copy may go)."""

    filename: str
    payload: bytes | None = None
    kind: str = "tool-output"
    path: Path | None = None


@dataclass
class ToolOutcome:
    """What a handler returns. The gateway turns it into a ``ToolResult``."""

    summary: str
    data: dict[str, Any] = field(default_factory=dict)
    files: list[OutputFile] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    exit_status: int | None = None
    # Scratch folders under the session to delete once the files are stored.
    cleanup: list[Path] = field(default_factory=list)


@dataclass
class ToolContext:
    """What a handler may use: resolved inputs, never raw paths from the request."""

    state: SessionState
    session: Session
    invocation_id: str
    artifacts: dict[str, ArtifactRef]
    timeout_s: float


class ToolFailure(Exception):
    """Raised by a handler for an expected, categorized failure."""

    def __init__(self, message: str, category: ErrorCategory = ErrorCategory.TOOL_ERROR) -> None:
        super().__init__(message)
        self.category = category


Handler = Callable[[ToolContext, dict[str, Any]], ToolOutcome]


@dataclass(frozen=True)
class ToolSpec:
    name: str
    version: str
    description: str
    risk: Risk
    handler: Handler
    params: dict[str, ParamSpec] = field(default_factory=dict)
    # Registry tool names that must be installed (decision D3: never auto-installed).
    requires: tuple[str, ...] = ()
    # Platforms (``detect_platform`` names) where the tool cannot work, with the reason shown.
    unsupported: dict[str, str] = field(default_factory=dict)
    timeout_s: float = 60.0
    # Consequential tools: renders the exact operation (e.g. the adb argv) for the
    # operator's approval prompt. Without one, the tool name and parameters are shown.
    preview: Callable[[dict[str, Any]], str] | None = None
    # Consequential tools only: may run without a per-call prompt in a lab-auto session
    # (Scope.lab_auto). Anything not marked, such as a future install or repackage, is always queued.
    lab_auto: bool = False

    def normalized(self, params: dict[str, Any]) -> dict[str, Any]:
        """``params`` with documented defaults filled in."""
        out = {n: p.default for n, p in self.params.items() if p.default is not None}
        out.update(params)
        return out

    def describe(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "version": self.version,
            "description": self.description,
            "risk": self.risk.value,
            "params": {
                k: {"type": p.type, "required": p.required, "description": p.description}
                for k, p in self.params.items()
            },
            "requires": list(self.requires),
            "timeout_s": self.timeout_s,
        }

    def render_preview(self, params: dict[str, Any]) -> str:
        """What the operator approves, in plain words. Never fails."""
        if self.preview is not None:
            try:
                text = str(self.preview(params))
                if text.strip():
                    return text
            except Exception:  # noqa: BLE001 - a broken preview falls back to the raw call
                pass
        args = " ".join(f"{k}={json.dumps(v, default=str)}" for k, v in sorted(params.items()))
        return f"{self.name} {args}".strip()


_SPECS: dict[str, ToolSpec] = {}


def register(spec: ToolSpec) -> ToolSpec:
    if spec.name in _SPECS:
        raise ValueError(f"tool {spec.name!r} is already registered")
    for pname, p in spec.params.items():
        if p.type not in PARAM_TYPES:
            raise ValueError(f"{spec.name}.{pname}: unknown param type {p.type!r}")
    _SPECS[spec.name] = spec
    return spec


def get_spec(name: str) -> ToolSpec | None:
    _load_builtin_adapters()
    return _SPECS.get(name)


def list_specs() -> list[ToolSpec]:
    _load_builtin_adapters()
    return sorted(_SPECS.values(), key=lambda s: s.name)


_builtins_loaded = False


def _load_builtin_adapters() -> None:
    global _builtins_loaded
    if _builtins_loaded:
        return
    _builtins_loaded = True
    from droidreaver.assessment.adapters import (  # noqa: F401
        apk_inventory,
        apk_manifest,
        apk_network_config,
        apk_runtime,
        arsenal,
        arsenal_install,
        artifact_read,
        code_il2cpp,
        code_native,
        code_tools,
        console_bridge,
        device_actions,
        device_screenshot,
        device_tools,
        native_investigate,
        net_http,
        net_intercept,
        scripts,
    )


def _default_prereq_check(tool_name: str) -> bool:
    """Installed by DroidReaver (install dir, active venv) or on PATH."""
    from droidreaver.registry import get_tool
    from droidreaver.utils import is_binary_available

    try:
        tool = get_tool(tool_name)
    except KeyError:
        return False
    if tool_name == "ghidra":
        # Used through its folder, which the operator may point to without having it on PATH.
        from droidreaver.config import default_config_path, load_config
        from droidreaver.ghidra import resolve_install_dir

        return resolve_install_dir(load_config(default_config_path()), os.environ) is not None
    try:
        from droidreaver.config import default_config_path, load_config
        from droidreaver.runtime import resolve_executable

        # An explicit path reads the config without creating one.
        resolve_executable(load_config(default_config_path()), tool, tool.binary_name or tool.name)
        return True
    except Exception:  # noqa: BLE001 - RunError, unreadable config: fall back to PATH
        return is_binary_available(tool.binary_name)


class ToolGateway:
    """Validates, executes and records tool invocations for one session."""

    def __init__(
        self,
        state: SessionState,
        *,
        prereq_check: Callable[[str], bool] = _default_prereq_check,
    ) -> None:
        self.state = state
        self._prereq_check = prereq_check

    def with_state(self, state: SessionState) -> ToolGateway:
        """The same gateway (policy, prerequisite check) on another connection to the session.

        SQLite connections belong to one thread; a worker thread gets its own.
        """
        clone = copy.copy(self)
        clone.state = state
        return clone

    def available(self, tool: str) -> bool:
        """True when ``tool`` is registered and every prerequisite is installed."""
        spec = get_spec(tool)
        return (
            spec is not None
            and detect_platform() not in spec.unsupported
            and all(self._prereq_check(n) for n in spec.requires)
        )

    def invoke(self, tool: str, params: dict[str, Any] | None = None, *, actor: str = "system") -> ToolResult:
        """Run ``tool``; the invocation is recorded under ``actor`` (``root``, a worker ID or ``system``).

        A consequential tool is not run: the call is queued for operator approval
        and the result has status ``pending`` with the approval ID in ``data``.
        """
        return self._invoke(tool, dict(params or {}), actor=actor, invocation_id=new_id("i"), approval=None)

    def run_approved(
        self,
        *,
        actor: str = "system",
        on_start: Callable[[dict[str, Any]], None] | None = None,
        stop: Callable[[], bool] | None = None,
    ) -> list[tuple[dict[str, Any], ToolResult]]:
        """Run every approved, unexpired, unused request once (D12). Returns (approval, result) pairs.

        Each approval is consumed in its own transaction before its handler starts, so
        an interruption or crash can lose an approved action but never repeats one.
        The binding (tool version, risk, parameter hash, device) and the scope are
        checked again; a mismatch is recorded as a denied invocation. ``stop`` is asked before
        each one, so a pause or stop leaves the rest approved instead of using them up;
        ``on_start`` is called with each approval as it starts.
        """
        out = []
        for rec in self.state.approvals(status=ApprovalStatus.APPROVED.value):
            if stop is not None and stop():
                break
            invocation_id = new_id("i")
            try:
                rec = self.state.consume_approval(rec["id"], actor=actor, invocation_id=invocation_id)
            except StoreError:  # expired, revoked or taken by another runner meanwhile
                continue
            if on_start is not None:
                on_start(rec)
            result = self._invoke(rec["tool"], dict(rec["params"]), actor=actor,
                                  invocation_id=invocation_id, approval=rec)
            self.state.add_event(Event(
                session_id=rec["session_id"], actor=actor, action="approval.executed", result=result.status.value,
                correlation_id=rec["id"], data={"tool": rec["tool"], "invocation": invocation_id},
            ))
            out.append((rec, result))
        return out

    def _invoke(
        self,
        tool: str,
        params: dict[str, Any],
        *,
        actor: str,
        invocation_id: str,
        approval: dict[str, Any] | None,
    ) -> ToolResult:
        session = self.state.session()
        started = utc_now()
        lab_run: list[str] = []  # the approval ID once lab auto mode approved this call

        def finish(
            status: ToolStatus,
            summary: str,
            *,
            category: ErrorCategory | None = None,
            version: str = "",
            **extra: Any,
        ) -> ToolResult:
            result = ToolResult(
                invocation_id=invocation_id,
                tool=tool,
                tool_version=version,
                status=status,
                started_at=started,
                finished_at=utc_now(),
                summary=summary,
                error_category=category,
                **extra,
            )
            self.state.record_invocation(session.id, _loggable(params), result, actor=actor)
            if lab_run:
                self.state.add_event(Event(
                    session_id=session.id, actor="system", action="approval.executed", result=status.value,
                    correlation_id=lab_run[0], data={"tool": tool, "invocation": invocation_id, "lab_auto": True},
                ))
            return result

        def deny(category: ErrorCategory, summary: str, version: str = "") -> ToolResult:
            return finish(ToolStatus.DENIED, summary, category=category, version=version)

        spec = get_spec(tool)
        if spec is None:
            return deny(ErrorCategory.UNKNOWN_TOOL, f"unknown tool: {tool}")
        v = spec.version

        if session.status not in ACTIVE_STATUSES:
            return deny(
                ErrorCategory.POLICY_DENIED,
                f"session is {session.status.value}; no new tool work is accepted",
                v,
            )

        problem = _validate_params(spec, params)
        if problem:
            return deny(ErrorCategory.INVALID_PARAMS, problem, v)

        if approval is not None:
            problem = _binding_problem(spec, params, approval, session.id)
            if problem:
                return deny(ErrorCategory.POLICY_DENIED, f"approval {approval['id']} no longer matches: {problem}", v)

        artifacts: dict[str, ArtifactRef] = {}
        proposed_hosts: list[str] = []  # out-of-scope hosts the operator authorized for this approved call
        for pname, p in spec.params.items():
            if pname not in params:
                continue
            value = params[pname]
            if p.type == "artifact":
                ref = self.state.artifact(value)
                if ref is None:
                    apk = ", ".join(a.id for a in self.state.artifacts(kind="apk"))
                    return deny(
                        ErrorCategory.OUT_OF_SCOPE,
                        f"{pname}: artifact {value!r} does not belong to this session"
                        + (f"; the target APK is {apk}" if apk and pname == "apk" else ""),
                        v,
                    )
                if ref.kind == ATTACHMENT_KIND:
                    return deny(
                        ErrorCategory.POLICY_DENIED,
                        f"{pname}: {value} is an operator attachment, which is not tool input",
                        v,
                    )
                if not self.state.verify_artifact(ref):
                    return deny(
                        ErrorCategory.INTEGRITY,
                        f"{pname}: artifact {value} no longer matches its recorded hash",
                        v,
                    )
                artifacts[pname] = ref
            elif p.type == "device" and not session.scope.permits_device(value):
                return deny(
                    ErrorCategory.OUT_OF_SCOPE,
                    f"{pname}: device {value!r} is not in the session scope",
                    v,
                )
            elif p.type == "package" and not session.scope.permits_package(value):
                return deny(
                    ErrorCategory.OUT_OF_SCOPE,
                    f"{pname}: package {value!r} is not in the session scope "
                    "(add it with another --also-package at session init)",
                    v,
                )
            elif p.type == "host" and not session.scope.permits_host(value):
                # Discretionary egress (item 3): an unlisted host on a consequential tool is not
                # refused outright - it is routed through per-call operator approval below, and an
                # approved run records it into the scope. A read-only tool (which cannot be approval
                # gated) and the strict LAB_ONLY / NONE policies still refuse an out-of-scope host.
                discretionary = (
                    session.scope.network is NetworkPolicy.DISCRETIONARY
                    and spec.risk is not Risk.READ_ONLY
                    and bool(_normalize_host(value))
                )
                if not discretionary:
                    return deny(
                        ErrorCategory.OUT_OF_SCOPE,
                        f"{pname}: host {value!r} is not in the authorized program scope "
                        "(add it as an in-scope host, or the network policy forbids it)",
                        v,
                    )
                if approval is not None:
                    proposed_hosts.append(value)
            elif p.type == "tool":
                from droidreaver.assessment.adapters.arsenal_install import installable_problem

                problem = installable_problem(value, session.scope)
                if problem:
                    return deny(ErrorCategory.OUT_OF_SCOPE, f"{pname}: {problem}", v)

        unsupported = spec.unsupported.get(detect_platform())
        if unsupported:
            return finish(ToolStatus.ERROR, unsupported, category=ErrorCategory.UNAVAILABLE, version=v)

        missing = [name for name in spec.requires if not self._prereq_check(name)]
        if missing:
            return finish(
                ToolStatus.ERROR,
                f"required tools are not installed: {', '.join(missing)} "
                "(run `droidreaver up` or `droidreaver install` first)",
                category=ErrorCategory.UNAVAILABLE,
                version=v,
            )

        if spec.risk is not Risk.READ_ONLY and approval is None:
            if not (session.scope.lab_auto and spec.lab_auto):
                return self._queue(spec, params, session, actor=actor, invocation_id=invocation_id,
                                   finish=finish, deny=deny)
            approval, refused = self._lab_approve(spec, params, session, actor=actor, invocation_id=invocation_id)
            if refused:
                return deny(ErrorCategory.POLICY_DENIED, refused, v)
            lab_run.append(approval["id"])

        # The operator approved this consequential call, which named a host not yet in scope
        # (discretionary egress): record it before the handler runs, so the authorization is in
        # the audit trail and the scope even if the request itself then fails.
        for host in proposed_hosts:
            self.state.authorize_host(
                host, approval_id=(approval or {}).get("id", ""), invocation_id=invocation_id
            )

        ctx = ToolContext(
            state=self.state,
            session=session,
            invocation_id=invocation_id,
            artifacts=artifacts,
            timeout_s=spec.timeout_s,
        )
        try:
            outcome = spec.handler(ctx, params)
        except ToolFailure as e:
            status = ToolStatus.TIMEOUT if e.category is ErrorCategory.TIMEOUT else ToolStatus.ERROR
            return finish(status, str(e), category=e.category, version=v)
        except Exception as e:  # noqa: BLE001 - a broken adapter must not crash the session
            return finish(
                ToolStatus.ERROR,
                f"{type(e).__name__}: {e}",
                category=ErrorCategory.INTERNAL,
                version=v,
            )

        stored = []
        try:
            self._store_outputs(outcome, invocation_id, session.id, stored)
        finally:
            self._cleanup(outcome.cleanup)
        return finish(
            ToolStatus.OK,
            outcome.summary,
            version=v,
            data=outcome.data,
            artifacts=stored,
            warnings=list(outcome.warnings),
            exit_status=outcome.exit_status,
        )

    def _lab_approve(self, spec: ToolSpec, params: dict[str, Any], session: Session, *, actor: str,
                     invocation_id: str) -> tuple[dict[str, Any] | None, str]:
        """Lab auto mode: request, approve (as the operator's standing pre-approval) and consume in one go.

        The audit trail is the same as a manual approval: approval.requested, approval.approved
        (reason names lab auto mode and when the scope was confirmed), approval.consumed and
        approval.executed. An exact call the operator denied earlier stays denied.
        """
        normalized = spec.normalized(params)
        rec = self.state.request_approval(
            session_id=session.id, tool=spec.name, tool_version=spec.version, risk=spec.risk.value,
            params=normalized, params_hash=params_hash(normalized), device=_devices(spec, normalized),
            preview=spec.render_preview(normalized), actor=actor, invocation_id=invocation_id,
        )
        if rec["status"] == ApprovalStatus.DENIED.value:
            return None, (f"the operator denied this exact call ({rec['id']}): {rec.get('reason') or 'no reason'}. "
                          "Do not ask again; record what could not be checked.")
        try:
            if rec["status"] == ApprovalStatus.PENDING.value:
                self.state.decide_approval(
                    rec["id"], actor=OPERATOR_ACTOR, approve=True,
                    reason=f"{LAB_AUTO_REASON} (scope confirmed {session.scope.confirmed_at})",
                )
            rec = self.state.consume_approval(rec["id"], actor="system", invocation_id=invocation_id)
        except StoreError as e:
            return None, f"lab auto mode could not approve this call: {e}"
        return rec, ""

    def _queue(self, spec: ToolSpec, params: dict[str, Any], session: Session, *, actor: str,
               invocation_id: str, finish: Callable[..., ToolResult], deny: Callable[..., ToolResult]) -> ToolResult:
        """Record an approval request for a consequential call instead of running it."""
        normalized = spec.normalized(params)
        rec = self.state.request_approval(
            session_id=session.id, tool=spec.name, tool_version=spec.version, risk=spec.risk.value,
            params=normalized, params_hash=params_hash(normalized), device=_devices(spec, normalized),
            preview=spec.render_preview(normalized), actor=actor, invocation_id=invocation_id,
        )
        if rec["status"] == ApprovalStatus.DENIED.value:
            return deny(ErrorCategory.POLICY_DENIED,
                        f"the operator denied this exact call ({rec['id']}): {rec.get('reason') or 'no reason'}. "
                        "Do not ask again; record what could not be checked.", spec.version)
        if rec["status"] == ApprovalStatus.APPROVED.value:
            summary = (f"{spec.name} is already approved as {rec['id']}; the system runs it once, between "
                       "your steps or when the session is resumed. It has not run yet.")
        elif rec["created"]:
            summary = (f"{spec.name} is {spec.risk.value}: queued for operator approval as {rec['id']}. It has not "
                       "run. If the operator approves, the system runs it once, between your steps or when "
                       "the session is resumed, and gives you the result. Continue with other work.")
        else:
            summary = (f"{spec.name} with these parameters is already waiting for operator approval as "
                       f"{rec['id']}. It has not run. Continue with other work.")
        return finish(ToolStatus.PENDING, summary, version=spec.version,
                      data={"approval_id": rec["id"], "approval_status": rec["status"]})

    def _cleanup(self, paths: list[Path]) -> None:
        root = self.state.dir.resolve()
        for p in paths:
            rp = Path(p).resolve()
            if root in rp.parents:  # never delete outside the session folder
                shutil.rmtree(rp, ignore_errors=True)

    def _store_outputs(self, outcome: ToolOutcome, invocation_id: str, session_id: str, stored: list[str]) -> None:
        for f in outcome.files:
            if f.path is not None:
                ref = self.state.store_file(
                    f.path, kind=f.kind, origin=invocation_id, session_id=session_id, filename=f.filename
                )
            else:
                ref = self.state.store_bytes(
                    f.payload or b"",
                    filename=f.filename,
                    kind=f.kind,
                    origin=invocation_id,
                    session_id=session_id,
                )
            stored.append(ref.id)


def _devices(spec: ToolSpec, params: dict[str, Any]) -> str | None:
    """The device serial(s) a call targets, comma-joined in parameter order, or None."""
    serials = [str(params[n]) for n, p in spec.params.items() if p.type == "device" and n in params]
    return ",".join(serials) or None


def _binding_problem(spec: ToolSpec, params: dict[str, Any], approval: dict[str, Any], session_id: str) -> str | None:
    """Why an approved request may not run as this tool call, or None (D12)."""
    if approval["session_id"] != session_id:
        return "it belongs to another session"
    if spec.version != approval["tool_version"]:
        return f"{spec.name} is now version {spec.version}, approved was {approval['tool_version']}"
    if spec.risk.value != approval["risk"]:
        return f"{spec.name} is now {spec.risk.value}, approved was {approval['risk']}"
    normalized = spec.normalized(params)
    if params_hash(normalized) != approval["params_hash"]:
        return "the parameters differ from the approved ones"
    if _devices(spec, normalized) != approval["device"]:
        return "the device differs from the approved one"
    return None


def _validate_params(spec: ToolSpec, params: dict[str, Any]) -> str | None:
    unknown = sorted(set(params) - set(spec.params))
    if unknown:
        return f"unknown parameter(s): {', '.join(unknown)}"
    for pname, p in spec.params.items():
        if pname not in params:
            if p.required:
                return f"missing required parameter: {pname}"
            continue
        value = params[pname]
        expected = PARAM_TYPES[p.type]
        # bool is a subclass of int; don't accept True for an int parameter.
        if (p.type == "int" and isinstance(value, bool)) or not isinstance(value, expected):
            return f"{pname}: expected {p.type}, got {type(value).__name__}"
        # An optional parameter left at its declared default is always acceptable, including an
        # empty-string default (e.g. net.http's body/reason). Without this, normalized() fills the
        # default in and the non-empty check below would then reject the stored approval on re-run.
        if not p.required and value == p.default:
            continue
        if p.type == "text":
            if not value or len(value) > TEXT_PARAM_MAX:
                return f"{pname}: must be a non-empty string of at most {TEXT_PARAM_MAX} characters"
        elif isinstance(value, str) and (not value or len(value) > 512):
            return f"{pname}: must be a non-empty string of at most 512 characters"
    return None


def _loggable(params: dict[str, Any]) -> dict[str, Any]:
    """Params are recorded for audit; make sure they are JSON-safe and bounded."""
    try:
        text = json.dumps(params, default=str)
    except (TypeError, ValueError):
        return {"_unserializable": True}
    if len(text) > 4096:
        return {"_truncated": text[:4096]}
    return params
