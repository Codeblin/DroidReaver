"""``droidreaver session`` — create and inspect assessment sessions.

First CLI surface of the agentic architecture (milestone M1). No AI is
involved: it records an explicitly confirmed scope, stores the target APK and
runs read-only tools through the policy gateway.
"""

from __future__ import annotations

import json
import sys
import time
from contextlib import contextmanager
from dataclasses import replace
from pathlib import Path
from typing import Any, Iterator

import click
from rich.console import Console
from rich.markup import escape
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from droidreaver import __version__
from droidreaver.assessment.budget import (
    BudgetExhausted,
    BudgetLimits,
    Ledger,
    LedgerError,
    micros_to_usd,
    usd_to_micros,
)
from droidreaver.assessment.gateway import ToolGateway, get_spec, list_specs
from droidreaver.assessment.instructions import (
    InstructionError,
    active_notes,
    load_instructions,
    store_instructions,
)
from droidreaver.assessment.live import steps_text
from droidreaver.assessment.models import (
    TERMINAL_STATUSES,
    APPROVAL_TTL_MINUTES,
    DEFAULT_DEPTH,
    ApprovalStatus,
    Depth,
    OPERATOR_ACTOR,
    FindingState,
    NetworkPolicy,
    PocOutcome,
    Review,
    Scope,
    ScopeError,
    SessionStatus,
    Severity,
    ToolStatus,
    utc_now,
)
from droidreaver.assessment.store import SessionStore, StoreError, sessions_root, sha256_file
from droidreaver.config import ensure_config, load_config

console = Console()
err_console = Console(stderr=True)

_SECRET_HINTS = ("key", "token", "secret", "password", "credential")


def _store() -> tuple[SessionStore, dict]:
    ensure_config()
    cfg = load_config()
    return SessionStore(sessions_root(cfg)), cfg


def _config_snapshot(cfg: dict) -> dict[str, Any]:
    """Config values relevant to reproducibility, with anything secret-looking dropped."""
    snap: dict[str, Any] = {}
    for section in ("settings", "pins", "active"):
        values = cfg.get(section) or {}
        snap[section] = {
            k: v for k, v in values.items() if not any(h in k.lower() for h in _SECRET_HINTS)
        }
    return snap


def _parse_usd(value: str | None) -> int | None:
    if value is None:
        return None
    try:
        return usd_to_micros(value)
    except (ArithmeticError, ValueError):
        raise click.BadParameter(f"not a valid non-negative amount: {value!r}", param_hint="--budget-usd")


NO_WORKER_LIMIT = -1  # engage's default for session_run: as many workers as the work needs


def agents_text(max_workers: int | None, max_parallel: int | None) -> str:
    if max_workers == 0:
        return "root only"
    count = "as many workers as needed" if max_workers in (None, NO_WORKER_LIMIT) else f"up to {max_workers} worker(s)"
    if not max_parallel:
        return f"root + {count}, all at the same time"
    at_once = max_parallel if max_workers in (None, NO_WORKER_LIMIT) else min(max_parallel, max_workers)
    return f"root + {count}, up to {at_once} at a time"


def _limits_text(limits: BudgetLimits) -> str:
    parts = []
    parts.append(f"${micros_to_usd(limits.max_cost_micros)}" if limits.max_cost_micros is not None else "no money limit")
    parts.append(f"{limits.max_tokens:,} tokens" if limits.max_tokens is not None else "no token limit")
    parts.append(f"{limits.closing_reserve_pct}% kept for closing work")
    return ", ".join(parts)


def _scope_panel(scope: Scope, apk: Path, depth: Depth) -> Panel:
    rows = [
        f"[bold]APK[/]            {apk}",
        f"[bold]SHA-256[/]        {scope.apk_sha256}",
        f"[bold]Package[/]        {scope.package_name}  [dim](operator-declared)[/]",
        f"[bold]Also packages[/]  {', '.join(scope.permitted_packages) or '[dim]none[/]'}",
        f"[bold]Authorized by[/]  {scope.authorized_by}",
        f"[bold]Note[/]           {scope.authorization_note or '[dim]-[/]'}",
        f"[bold]Devices[/]        {', '.join(scope.permitted_devices) or '[dim]none[/]'}",
        f"[bold]Network[/]        {scope.network.value}"
        + (f"  ({', '.join(scope.lab_hosts)})" if scope.lab_hosts else ""),
        f"[bold]Exclusions[/]     {', '.join(scope.exclusions) or '[dim]none[/]'}",
        f"[bold]Depth[/]          {depth.value}",
        f"[bold]Tool install[/]   "
        + ("[yellow]enabled[/]: the agent may install registry-vetted analysis/decoder tools "
           "(each install waits for your approval; never device-mutating tooling)"
           if scope.allow_tool_install else "[dim]disabled[/]"),
        "[bold]Screenshots[/]    "
        + ("[yellow]enabled[/]: the agent may take pictures of the target app's screen as evidence"
           if scope.screenshots else "[dim]disabled[/]"),
    ]
    if scope.lab_auto:
        rows.append("[bold]Approvals[/]      [yellow]lab auto mode[/]: device actions on the devices above (start "
                    "activity, broadcast, provider query, run-as, backup) run without asking; each is logged")
    elif scope.permitted_devices:
        rows.append("[bold]Approvals[/]      each device action waits for your approval")
    return Panel("\n".join(rows), title="Assessment scope", border_style="cyan")


@click.group("session", invoke_without_command=True)
@click.pass_context
def session_group(ctx: click.Context) -> None:
    """Assessment sessions: scope, evidence and read-only tools."""
    if ctx.invoked_subcommand is None:
        ctx.invoke(session_list)


@session_group.command("init")
@click.argument("apk", type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.option("--package", "package_name", required=True, help="Primary authorized application ID, e.g. com.example.app")
@click.option("--also-package", "also_packages", multiple=True,
              help="Additional authorized application ID (repeatable); the agent may act on these too")
@click.option("--authorized-by", required=True, help="Who authorized this test (person, ticket or program)")
@click.option("--note", default="", help="Authorization reference or rules of engagement")
@click.option("--device", "devices", multiple=True, help="Permitted device serial (repeatable)")
@click.option("--lab-host", "lab_hosts", multiple=True,
              help="Pre-authorized backend host (repeatable); makes the policy a strict allow-list. "
                   "Default (no --lab-host): the agent proposes hosts it discovers for per-call approval")
@click.option("--no-network", "no_network", is_flag=True, default=False,
              help="No network egress at all: the agent cannot test any backend host (overrides discretionary)")
@click.option("--exclude", "exclusions", multiple=True, help="Explicitly excluded system (repeatable)")
@click.option(
    "--depth",
    type=click.Choice([d.value for d in Depth]),
    default=DEFAULT_DEPTH.value,
    show_default=True,
    help="Thoroughness intent; never changes scope",
)
@click.option("--budget-usd", type=str, default=None, help="Money limit for model usage (USD); needs pricing")
@click.option("--max-tokens", type=click.IntRange(min=0), default=None, help="Token limit for model usage")
@click.option("--allow-tool-install", "allow_tool_install", is_flag=True, default=False,
              help="Let the agent install registry-vetted analysis/decoder tools (operator-approved "
                   "per install; never device-mutating tooling). Off by default.")
@click.option("--screenshots", "screenshots", is_flag=True, default=False,
              help="Let the agent take pictures of the target app's screen as evidence for the report. "
                   "Needs a --device. Off by default.")
@click.option("--lab-auto/--no-lab-auto", "lab_auto", default=None,
              help="Lab auto mode: pre-approve the device actions on the permitted devices. "
                   "Default: on when a --device is in scope. --no-lab-auto queues every device action for approval.")
@click.option("--yes", "-y", "assume_yes", is_flag=True, help="Confirm the scope without prompting")
def session_init(
    apk: Path,
    package_name: str,
    authorized_by: str,
    note: str,
    devices: tuple[str, ...],
    lab_hosts: tuple[str, ...],
    no_network: bool,
    exclusions: tuple[str, ...],
    depth: str,
    budget_usd: str | None,
    max_tokens: int | None,
    assume_yes: bool,
    allow_tool_install: bool = False,
    screenshots: bool = False,
    lab_auto: bool | None = None,
    also_packages: tuple[str, ...] = (),
    quiet: bool = False,
) -> str:
    """Create a session for an authorized APK after confirming its scope.

    Lab auto mode is on by default when a --device is in scope: the device
    actions (start activity, broadcast, provider query, run-as, backup) on the
    permitted devices run when the agent calls them, without a per-action
    approval. Each is still recorded as an approval request, an operator
    decision naming lab auto mode, and its run. Pass --no-lab-auto to queue
    every device action for approval instead. Use lab auto only on a lab device
    or emulator you control.

    Pass --also-package to authorize additional application IDs beyond the
    primary target; the agent may act on those too (Scope v2).
    """
    if lab_auto is None:
        lab_auto = bool(devices)  # on by default once a device is in scope
    if lab_auto and not devices:
        raise click.UsageError("lab auto mode needs at least one --device")
    if screenshots and not devices:
        raise click.UsageError("--screenshots needs at least one --device")
    if no_network and lab_hosts:
        raise click.UsageError("--no-network cannot be combined with --lab-host")
    if no_network:
        network = NetworkPolicy.NONE
    elif lab_hosts:
        network = NetworkPolicy.LAB_ONLY
    else:
        network = NetworkPolicy.DISCRETIONARY
    store, cfg = _store()
    max_cost = _parse_usd(budget_usd)
    depth_v = Depth(depth)
    draft = Scope(
        apk_sha256=sha256_file(apk),
        package_name=package_name,
        authorized_by=authorized_by,
        authorization_note=note,
        permitted_packages=tuple(also_packages),
        permitted_devices=tuple(devices),
        lab_hosts=tuple(lab_hosts),
        network=network,
        exclusions=tuple(exclusions),
        lab_auto=lab_auto,
        allow_tool_install=allow_tool_install,
        screenshots=screenshots,
    )
    if not quiet:
        console.print(_scope_panel(draft, apk, depth_v))

    if not assume_yes:
        if not sys.stdin.isatty():
            console.print("[red]Scope must be confirmed. Re-run interactively or pass --yes.[/]")
            sys.exit(2)
        if not click.confirm("Confirm you are authorized to test this target within this scope", default=False):
            console.print("[yellow]Scope not confirmed; no session created.[/]")
            sys.exit(1)

    scope = replace(draft, confirmed_at=utc_now())
    try:
        session = store.create(
            apk,
            scope,
            depth=depth_v,
            droidreaver_version=__version__,
            config_snapshot=_config_snapshot(cfg),
        )
    except (ScopeError, StoreError) as e:
        console.print(f"[red]Session not created:[/] {e}")
        sys.exit(2)

    console.print(f"[bold green]◈ Session created:[/] [cyan]{session.id}[/]")
    with store.open(session.id) as state:
        apk_id = state.artifacts(kind="apk")[0].id
        limits = Ledger(state).set_limits(
            max_cost_micros=max_cost, max_tokens=max_tokens, reason="set at session init"
        )
    if quiet:
        return session.id
    console.print(f"[dim]Stored in {store.root / session.id}[/]")
    console.print(f"Budget: {_limits_text(limits)}")
    console.print(f"APK artifact: [cyan]{apk_id}[/]")
    console.print(
        f"Next: [cyan]droidreaver session tool {session.id} apk.inventory -p apk={apk_id}[/]"
    )
    return session.id


@session_group.command("list")
def session_list() -> None:
    """List sessions in this workspace."""
    store, _ = _store()
    ids = store.list_ids()
    if not ids:
        console.print("[dim]No sessions yet. Create one with[/] [cyan]droidreaver session init <apk> ...[/]")
        return
    table = Table(title="Assessment sessions", header_style="bold cyan")
    for col in ("Session", "Status", "Depth", "Package", "Created"):
        table.add_column(col)
    for sid in ids:
        try:
            with store.open(sid) as state:
                s = state.session()
            table.add_row(s.id, s.status.value, s.depth.value, s.scope.package_name, s.created_at)
        except Exception as e:  # noqa: BLE001 - one broken session must not hide the others
            table.add_row(sid, "[red]unreadable[/]", "", "", str(e)[:60])
    console.print(table)


@session_group.command("show")
@click.argument("session_id", required=False)
@click.option("--events", "n_events", default=10, show_default=True, help="Number of recent events to show")
def session_show(session_id: str | None, n_events: int) -> None:
    """Show a session's scope, artifacts, tool runs and recent events."""
    store, _ = _store()
    session_id = _resolve(store, session_id)
    try:
        state = store.open(session_id)
    except StoreError as e:
        console.print(f"[red]{escape(str(e))}[/]")
        sys.exit(1)
    with state:
        s = state.session()
        apk_refs = state.artifacts(kind="apk")
        apk_label = Path(apk_refs[0].path) if apk_refs else Path("?")
        console.print(_scope_panel(s.scope, apk_label, s.depth))
        console.print(f"[bold]Status[/] {s.status.value}   [bold]Created[/] {s.created_at}   "
                      f"[bold]DroidReaver[/] {s.droidreaver_version}")

        arts = Table(title="Artifacts", header_style="bold cyan")
        for col in ("ID", "Kind", "Origin", "Size", "SHA-256", "Intact"):
            arts.add_column(col)
        for ref in state.artifacts():
            ok = state.verify_artifact(ref)
            arts.add_row(ref.id, ref.kind, ref.origin, str(ref.size), ref.sha256[:16] + "…",
                         "[green]yes[/]" if ok else "[red]NO[/]")
        console.print(arts)

        runs = state.invocations()
        if runs:
            t = Table(title="Tool invocations", header_style="bold cyan")
            for col in ("Invocation", "Tool", "Status", "Summary"):
                t.add_column(col, overflow="fold")
            for r in runs:
                t.add_row(r["invocation_id"], r["tool"], r["status"], r["summary"][:120])
            console.print(t)

        obs = state.observations()
        if obs:
            t = Table(title="Observations (unverified)", header_style="bold cyan")
            for col in ("ID", "Title", "Component", "Evidence"):
                t.add_column(col, overflow="fold")
            for o in obs:
                t.add_row(o["id"], o["title"], o["component"] or "-", ", ".join(o["evidence"]))
            console.print(t)
        from droidreaver.assessment.depth import AREAS, profile_for

        current = state.coverage()
        expected = profile_for(s.depth).areas
        t = Table(title=f"Coverage ({s.depth.value} depth)", header_style="bold cyan")
        for col in ("Area", "Expected", "Status", "Note"):
            t.add_column(col, overflow="fold")
        for area in list(expected) + [a for a in current if a not in expected]:
            rec = current.get(area)
            t.add_row(f"{AREAS[area].title} ({area})", "yes" if area in expected else "no",
                      rec["status"] if rec else "[dim]not recorded[/]", escape(rec["note"][:120]) if rec else "")
        console.print(t)

        workers = state.workers()
        if workers:
            t = Table(title="Workers", header_style="bold cyan")
            for col in ("ID", "Objective", "Status", "Steps", "Follow-ups"):
                t.add_column(col, overflow="fold")
            for w in workers:
                t.add_row(w["id"], escape(w["objective"][:160]),
                          w["status"] + (f" ({w['stop_reason']})" if w["stop_reason"] and w["status"] != "completed" else ""),
                          steps_text(w["steps"], w["max_steps"]),
                          escape("; ".join(w["result"].get("follow_ups", []))[:200]) or "-")
            console.print(t)

        findings = state.findings()
        if findings:
            t = Table(title="Findings", header_style="bold cyan")
            for col in ("ID", "State", "Review", "Severity", "Confidence", "Title", "Observations"):
                t.add_column(col, overflow="fold")
            for f in findings:
                t.add_row(f["id"], f["state"], _review_cell(f), _severity_cell(f), f["confidence"],
                          escape(f["title"]), ", ".join(f["observations"]))
            console.print(t)

        pocs = state.pocs()
        if pocs:
            t = Table(title="PoC records (entered by the tester)", header_style="bold cyan")
            for col in ("ID", "Finding", "Title", "Latest result", "Results"):
                t.add_column(col, overflow="fold")
            for p in pocs:
                t.add_row(p["id"], p["finding_id"], escape(p["title"]),
                          p["outcome"].replace("_", " ") + (" (superseded)" if p["superseded_by"] else ""),
                          str(len(p["results"])))
            console.print(t)

        approvals = state.approvals()
        if approvals:
            t = Table(title="Approval requests", header_style="bold cyan")
            for col in ("ID", "Status", "Action", "Requested by", "Result"):
                t.add_column(col, overflow="fold")
            for a in approvals:
                t.add_row(a["id"], _approval_status_cell(a), escape(a["preview"][:160]), a["requested_by"],
                          f"{a['result']['invocation_id']} ({a['result']['status']})" if a["result"] else "-")
            console.print(t)

        open_q = state.questions(status="open")
        if open_q:
            t = Table(title="Open questions", header_style="bold cyan")
            t.add_column("ID")
            t.add_column("Question", overflow="fold")
            for q in open_q:
                t.add_row(q["id"], q["text"])
            console.print(t)

        ev = Table(title=f"Recent events (last {n_events})", header_style="bold cyan")
        for col in ("#", "Time", "Actor", "Action", "Result"):
            ev.add_column(col)
        for e in state.events(limit=n_events):
            ev.add_row(str(e.seq), e.ts, e.actor, e.action, e.result)
        console.print(ev)


@session_group.command("watch")
@click.argument("session_id", required=False)
@click.option("--interval", type=click.FloatRange(0.2, 30.0), default=1.0, show_default=True,
              help="Seconds between refreshes")
@click.option("--once", is_flag=True, help="Print the current view once and exit")
def session_watch(session_id: str | None, interval: float, once: bool) -> None:
    """Watch a session's agent run live (read-only).

    Shows budget, steps, workers, findings, coverage, pending approvals and
    recent activity, refreshed from the session's records. It only reads: it
    never takes the runner lock or changes the session, so it is safe to run
    in a second terminal next to `session run` or `engage`. Ctrl+C or q stops
    watching; the run continues.

    Keys: p pauses the run, s stops it (asks first), a lists pending approvals
    (y approves, n denies, each asks first), w shows workers (task, areas,
    recent tools, summary), f lists findings. Controls use the same records as
    `session pause/stop/approve/deny`: the agent sees a pause or stop before its
    next step, and an approved action runs once at that point too (or on resume).
    """
    from droidreaver.assessment.live import LiveObserver, render, snapshot

    store, _ = _store()
    session_id = _resolve(store, session_id)
    with _open(store, session_id) as state:
        snap = snapshot(state)
        session_dir = state.dir
    if once or not snap["active"] or not console.is_terminal:
        console.print(render(snap))
        if not snap["active"] and not once:
            console.print("[dim]No agent run is in progress on this session; this is its current state.[/]")
        return

    from rich.live import Live

    from droidreaver.assessment.live_controls import LiveController
    from droidreaver.keys import KeyReader

    try:
        with KeyReader() as keys, Live(console=console, auto_refresh=False, screen=True) as live, \
                LiveObserver(session_dir, live, interval=interval, controller=LiveController(allow_quit=True),
                             keys=keys, dashboard=True) as observer:
            while not observer.quit and (observer.last is None or observer.last["active"]):
                time.sleep(0.2)
    except KeyboardInterrupt:
        console.print("[yellow]Stopped watching.[/] The run continues; "
                      f"[cyan]droidreaver session pause {session_id}[/] or [cyan]session stop[/] controls it.")
        return
    if observer.quit:
        console.print("Stopped watching. The run continues unless you paused or stopped it.")
        return
    run = (observer.last or {}).get("run") or {}
    console.print(f"Run ended: {run.get('reason') or 'stopped'}. "
                  f"Report: [cyan]droidreaver session report {session_id}[/]")


@contextmanager
def web_dashboard(source: Any, *, enabled: bool, port: int | None = None, open_it: bool = False) -> Iterator[Any]:
    """Serve ``source`` (a session folder or a feed) in the browser; yields None when off.

    A dashboard on the default port that cannot start never stops a run; a port the
    operator named must work. A browser opens only with ``open_it``; a run prints the link.
    """
    if not enabled:
        yield None
        return
    from droidreaver.assessment.web import Dashboard, SessionFeed, open_browser

    feed = SessionFeed(source) if isinstance(source, Path) else source
    try:
        dash = Dashboard(feed, port=port)
    except OSError as e:
        feed.close()
        if port is not None:
            raise click.UsageError(f"cannot serve the web dashboard on port {port}: {e}") from None
        console.print(f"[yellow]Web dashboard not started: {escape(str(e))}[/]")
        yield None
        return
    with dash:
        console.print(f"Web dashboard: [link={dash.url}]{dash.url}[/link]  "
                      "[dim](this machine only; the link carries the key, so do not share it)[/]", soft_wrap=True)
        if open_it:
            open_browser(dash.url)
        yield dash


@session_group.command("dashboard")
@click.argument("session_id", required=False)
@click.option("--port", type=click.IntRange(1, 65535), default=None,
              help="Port on 127.0.0.1 (default: 8765, or a free one when it is taken)")
@click.option("--no-open", is_flag=True, help="Only print the link; do not open a browser")
def session_dashboard(session_id: str | None, port: int | None, no_open: bool) -> None:
    """Open a session in the web dashboard, during or after its run.

    Shows what the terminal view shows: activity, agents and their messages,
    findings, coverage, budget and approvals, plus report downloads. You can
    message agents, decide approvals, pause and stop from it. It is served on
    127.0.0.1 only, for the browser that opened the printed link, until Ctrl+C.
    Closing it never stops a run.
    """
    store, _ = _store()
    session_id = _resolve(store, session_id)
    with _open(store, session_id) as state:
        session_dir = state.dir
    with web_dashboard(Path(session_dir), enabled=True, port=port, open_it=not no_open) as dash:
        if dash is None:
            sys.exit(1)
        console.print("[dim]Press Ctrl+C to close it.[/]")
        try:
            while True:
                time.sleep(0.5)
        except KeyboardInterrupt:
            console.print("Dashboard closed.")


@session_group.command("tools")
def session_tools() -> None:
    """List tools available to sessions (and later, to agents)."""
    table = Table(title="Session tools", header_style="bold cyan")
    for col in ("Tool", "Version", "Risk", "Parameters", "Description"):
        table.add_column(col, overflow="fold")
    for spec in list_specs():
        params = ", ".join(
            f"{n}:{p.type}{'' if p.required else '?'}" for n, p in spec.params.items()
        )
        table.add_row(spec.name, spec.version, spec.risk.value, params, spec.description)
    console.print(table)


@session_group.command("skills")
@click.argument("skill_id", required=False)
def session_skills(skill_id: str | None) -> None:
    """List the skills, or show one skill in full.

    Lists the built-in skills plus operator skills from the folders named in
    the config ([skills] dirs = ["~/droidreaver-skills"]). Operator skills are
    checked like built-in ones; any invalid file is reported and refused.
    """
    from droidreaver.assessment.skills import SkillError, library_for_config

    try:
        library = library_for_config(load_config())
    except SkillError as e:
        console.print(f"[red]Skill library is invalid:[/] {escape(str(e))}", soft_wrap=True)
        sys.exit(1)
    if skill_id:
        skill = library.get(skill_id)
        if skill is None:
            console.print(f"[red]No such skill:[/] {escape(skill_id)}")
            sys.exit(1)
        d = skill.to_dict()
        body = [f"[bold]{escape(skill.title)}[/]  v{skill.version}", "", escape(skill.summary), "",
                f"[bold]Relevant:[/] {escape(skill.when)}"]
        if skill.is_operator:
            body[1:1] = [f"[yellow]Operator skill[/] {escape(skill.path)}", f"[dim]sha256 {skill.sha256}[/]"]
        for key in ("areas", "tools", "references", "evidence", "limitations", "safety"):
            if d[key]:
                body.append(f"[bold]{key.capitalize()}[/]")
                body += [f"  - {escape(v)}" for v in d[key]]
        body += ["", escape(skill.guidance)]
        console.print(Panel("\n".join(body), title=skill.id, border_style="cyan"))
        return
    table = Table(title="Skills", header_style="bold cyan")
    table.add_column("Skill", no_wrap=True)
    for col in ("Version", "Source", "Areas", "Summary"):
        table.add_column(col, overflow="fold")
    for sk in library.list():
        table.add_row(escape(sk.id), sk.version, "[yellow]operator[/]" if sk.is_operator else "built-in",
                      ", ".join(sk.areas) or "all", escape(sk.summary))
    console.print(table)
    operator = [sk for sk in library.list() if sk.is_operator]
    if operator:
        folders = sorted({str(Path(sk.path).parent) for sk in operator})
        console.print(f"[dim]{len(operator)} operator skill(s) from {escape(', '.join(folders))}[/]")


def _coerce_params(tool: str, raw: tuple[str, ...]) -> dict[str, Any]:
    spec = get_spec(tool)
    params: dict[str, Any] = {}
    for item in raw:
        if "=" not in item:
            raise click.BadParameter(f"expected key=value, got {item!r}", param_hint="--param")
        key, value = item.split("=", 1)
        ptype = spec.params[key].type if spec and key in spec.params else "str"
        if ptype == "int":
            try:
                params[key] = int(value)
            except ValueError:
                params[key] = value  # let the gateway reject it with a recorded denial
        elif ptype == "bool":
            params[key] = value.lower() in ("1", "true", "yes", "on")
        else:
            params[key] = value
    return params


@session_group.command("tool")
@click.argument("session_id")
@click.argument("tool")
@click.option("--param", "-p", "raw_params", multiple=True, help="Tool parameter as key=value (repeatable)")
@click.option("--json", "as_json", is_flag=True, help="Print the full structured result")
def session_tool(session_id: str, tool: str, raw_params: tuple[str, ...], as_json: bool) -> None:
    """Run a session tool through the policy gateway.

    Example: droidreaver session tool <id> apk.inventory -p apk=<artifact-id>
    """
    store, _ = _store()
    try:
        state = store.open(session_id)
    except StoreError as e:
        console.print(f"[red]{escape(str(e))}[/]")
        sys.exit(1)
    with state:
        params = _coerce_params(tool, raw_params)
        result = ToolGateway(state).invoke(tool, params)

    if as_json:
        click.echo(json.dumps(result.to_dict(), indent=2))
    else:
        color = {"ok": "green", "denied": "red", "error": "red", "timeout": "yellow",
                 "pending": "yellow"}[result.status.value]
        console.print(f"[{color}]{result.status.value.upper()}[/] {result.tool} "
                      f"[dim]({result.invocation_id})[/]")
        console.print(result.summary)
        for w in result.warnings:
            console.print(f"[yellow]warning:[/] {w}")
        for a in result.artifacts:
            console.print(f"[dim]artifact:[/] {a}")
        if result.status is ToolStatus.PENDING:
            console.print(f"Review it with [cyan]droidreaver session approvals {session_id}[/]; an approved "
                          f"action runs once on the next [cyan]session run[/].")
    sys.exit(0 if result.status is ToolStatus.OK else 1)


def _resolve(store: SessionStore, session_id: str | None) -> str:
    """The given session, or the most recent one when no ID is given."""
    if session_id:
        return session_id
    ids = store.list_ids()  # IDs sort by creation time
    if not ids:
        err_console.print("[red]No sessions yet.[/] Start one with [cyan]droidreaver engage -t <apk> ...[/]")
        sys.exit(1)
    err_console.print(f"[dim]Using the latest session {ids[-1]}[/]")
    return ids[-1]


def _open(store: SessionStore, session_id: str):
    try:
        return store.open(session_id)
    except StoreError as e:
        console.print(f"[red]{escape(str(e))}[/]")
        sys.exit(1)


@session_group.command("budget")
@click.argument("session_id", required=False)
@click.option("--usd", "new_usd", default=None, help="New money limit in USD (use 'none' to remove)")
@click.option("--tokens", "new_tokens", default=None, help="New token limit (use 'none' to remove)")
@click.option("--reason", default="", help="Why the limit changed (recorded in the event log)")
@click.option("--yes", "-y", "assume_yes", is_flag=True, help="Apply a limit change without prompting")
@click.option("--json", "as_json", is_flag=True, help="Print the budget summary as JSON")
def session_budget(
    session_id: str | None,
    new_usd: str | None,
    new_tokens: str | None,
    reason: str,
    assume_yes: bool,
    as_json: bool,
) -> None:
    """Show model usage and limits, or change the limits (operator action)."""
    store, _ = _store()
    session_id = _resolve(store, session_id)
    with _open(store, session_id) as state:
        ledger = Ledger(state)
        if new_usd is not None or new_tokens is not None:
            cur = ledger.limits()
            cost = cur.max_cost_micros
            tokens = cur.max_tokens
            if new_usd is not None:
                cost = None if new_usd.lower() == "none" else _parse_usd(new_usd)
            if new_tokens is not None:
                if new_tokens.lower() == "none":
                    tokens = None
                else:
                    try:
                        tokens = int(new_tokens)
                    except ValueError:
                        raise click.BadParameter("must be an integer or 'none'", param_hint="--tokens")
            proposed = BudgetLimits(cost, tokens, cur.closing_reserve_pct)
            console.print(f"Current:  {_limits_text(cur)}")
            console.print(f"Proposed: {_limits_text(proposed)}")
            if not assume_yes:
                if not sys.stdin.isatty():
                    console.print("[red]Limit changes must be confirmed. Re-run interactively or pass --yes.[/]")
                    sys.exit(2)
                if not click.confirm("Apply this budget change", default=False):
                    console.print("[yellow]Budget unchanged.[/]")
                    sys.exit(1)
            try:
                ledger.set_limits(
                    max_cost_micros=cost,
                    max_tokens=tokens,
                    closing_reserve_pct=cur.closing_reserve_pct,
                    reason=reason,
                )
            except LedgerError as e:
                console.print(f"[red]{escape(str(e))}[/]")
                sys.exit(2)
            console.print("[green]Budget updated.[/]")
        summary = ledger.summary()

    if as_json:
        click.echo(json.dumps(summary, indent=2))
        return
    lim = summary["limits"]
    t = Table(title="Model budget", header_style="bold cyan", show_header=False)
    t.add_column("", style="bold")
    t.add_column("")
    t.add_row("Money limit", f"${lim['max_cost_usd']}" if lim["max_cost_usd"] else "none")
    t.add_row("Spent (settled)", f"${summary['settled_cost_usd']}")
    t.add_row("Reserved (in flight)", f"${summary['reserved_cost_usd']}")
    t.add_row("Remaining", f"${summary['remaining_cost_usd']}" if summary["remaining_cost_usd"] else "-")
    t.add_row("Token limit", f"{lim['max_tokens']:,}" if lim["max_tokens"] is not None else "none")
    t.add_row("Tokens charged", f"{summary['settled_tokens']:,}")
    t.add_row("Tokens remaining", f"{summary['remaining_tokens']:,}" if summary["remaining_tokens"] is not None else "-")
    t.add_row("Input / output / cached", f"{summary['input_tokens']:,} / {summary['output_tokens']:,} / "
              f"{summary['cached_input_tokens']:,}")
    t.add_row("Calls", ", ".join(f"{k}: {v}" for k, v in summary["calls_by_status"].items()) or "0")
    if summary["earmarked_tokens"] or summary["earmarked_cost_usd"] not in (None, "0.000000"):
        t.add_row("Held for active workers", f"{summary['earmarked_tokens']:,} tokens, ${summary['earmarked_cost_usd']}")
    t.add_row("Closing reserve", f"{lim['closing_reserve_pct']}%")
    if summary["unknown_usage_calls"]:
        t.add_row("[yellow]Unknown usage[/]", f"{summary['unknown_usage_calls']} call(s) charged at reservation")
    if summary["unpriced_calls"]:
        t.add_row("[yellow]Unpriced[/]", f"{summary['unpriced_calls']} call(s) with no pricing configured")
    console.print(t)


@session_group.command("model-check")
@click.argument("session_id", required=False)
def session_model_check(session_id: str | None) -> None:
    """Send one tiny, fixed prompt to the configured model, accounted to this session.

    Verifies provider configuration, API key and pricing, and first reports
    capability mismatches that would stop a run (nothing is sent if there are
    any). Only the fixed prompt is sent: no target data.
    """
    from droidreaver.assessment.agent import AgentLimits
    from droidreaver.assessment.llm import AccountedModel, SessionInactive
    from droidreaver.providers import Message, ModelRequest, ProviderError, Role
    from droidreaver.providers.factory import build_provider, capability_issues, load_agent_settings

    store, cfg = _store()
    session_id = _resolve(store, session_id)
    try:
        settings = load_agent_settings(cfg)
        provider = build_provider(settings)
    except ProviderError as e:
        console.print(f"[red]{escape(str(e))}[/]")
        sys.exit(2)
    caps = provider.capabilities()
    console.print(f"[dim]{settings.provider}/{escape(settings.model)}: tool calls "
                  f"{'yes' if caps.tool_calls else 'no'}, max output {caps.max_output_tokens} tokens, context "
                  f"{caps.context_window if caps.context_window else 'not published'}[/]")
    issues = capability_issues(settings, caps, max_output_tokens=AgentLimits().max_output_tokens)
    style = {"error": "red", "warning": "yellow", "info": "dim"}
    for level, msg in issues:
        console.print(f"[{style[level]}]{level}: {escape(msg)}[/]")
    if any(level == "error" for level, _ in issues):
        console.print("[red]Not sent:[/] fix the mismatch above first; an agent run would be refused.")
        sys.exit(2)

    request = ModelRequest(
        messages=(Message(Role.USER, "Reply with the single word OK."),),
        max_output_tokens=256,
    )
    with _open(store, session_id) as state:
        model = AccountedModel(state, provider, pricing=settings.pricing, actor="operator", max_retries=0)
        try:
            response = model.complete(request)
        except (BudgetExhausted, LedgerError, SessionInactive) as e:
            console.print(f"[red]Refused:[/] {e}")
            sys.exit(1)
        except ProviderError as e:
            console.print(f"[red]{e.kind.value}:[/] {e}")
            sys.exit(1)
    u = response.usage
    console.print(f"[green]OK[/] {response.provider}/{response.model}: {response.content.strip()[:80]!r}")
    console.print(
        f"[dim]tokens in/out/cached: {u.input_tokens}/{u.output_tokens}/{u.cached_input_tokens} "
        f"({u.source.value}); finish: {response.finish_reason}[/]"
    )


def _agent_tools(state) -> list[str]:
    from droidreaver.assessment.agent import default_tools
    from droidreaver.assessment.gateway import ToolGateway

    gw = ToolGateway(state)
    return [t if gw.available(t) else f"[dim]{t} (not installed)[/]" for t in default_tools(state.session().scope)]


@session_group.command("run")
@click.argument("session_id", required=False)
@click.option("--max-steps", type=click.IntRange(min=1), default=None,
              help="Stop the agent after this many model calls (default: no limit)")
@click.option("--workers", "max_workers", type=click.IntRange(min=0), default=None,
              help="Most workers the agent may start in this run; 0 disables delegation (default: as in the "
                   "session's last run, off in a new session)")
@click.option("--parallel", "max_parallel", type=click.IntRange(min=0), default=None,
              help="Most workers that run at the same time; 1 runs them one after another, 0 is no limit "
                   "(default: as in the session's last run, otherwise no limit)")
@click.option("--instruction", "-i", "instruction", default=None,
              help="A free-text instruction for the agent and its workers (e.g. \"ignore intents\")")
@click.option("--instructions", "-I", "instructions_files", multiple=True,
              type=click.Path(exists=True, dir_okay=False, path_type=Path),
              help="A Markdown file of instructions, e.g. rules of engagement (repeatable)")
@click.option("--yes", "-y", "assume_yes", is_flag=True, help="Start without the confirmation prompt")
@click.option("--plain", is_flag=True, help="No live view; show a spinner only (the default when not a terminal)")
@click.option("--mask-provider", is_flag=True,
              help="Mask secrets and personal data out of everything sent to the model provider (and the stored "
                   "transcript). Off by default: the agent reasons over the raw tool output.")
@click.option("--web/--no-web", "web", default=None,
              help="Serve the web dashboard for this run on 127.0.0.1 and print its link "
                   "(default: on with the live view, off with --plain)")
@click.option("--web-port", type=click.IntRange(1, 65535), default=None,
              help="Port for the web dashboard (default: 8765, or a free one when it is taken)")
def session_run(session_id: str | None, max_steps: int | None, max_workers: int | None, assume_yes: bool,
                max_parallel: int | None, plain: bool = False, quiet: bool = False,
                mask_provider: bool = False, web: bool | None = None, web_port: int | None = None,
                instruction: str | None = None, instructions_files: tuple[Path, ...] = ()) -> None:
    """Run the supervised analysis agent on a session (read-only tools).

    The agent gets the static APK tools, plus read-only device tools when the
    scope authorizes a device; the system then probes each authorized device
    (read-only) before the agent starts.

    Tool results about the APK are sent to the configured model provider as-is;
    pass --mask-provider to mask secrets and personal data out of them first. The
    run stops at the budget (if one is set), on Ctrl+C or when the agent finishes; a
    stopped run pauses the session and can be resumed. In the dashboard, a message
    to any agent restarts the work after it ended. A completed session can be run again.

    With --workers, the agent may hand bounded tasks to workers. Each worker gets
    the same read-only tools and no delegation, and spends from the session budget.
    They run at the same time, at most N with --parallel N. `session pause` or
    `session stop` from another terminal, or Ctrl+C, also stops running workers.

    In a terminal the run shows a live view (budget, steps, workers, findings,
    coverage, recent activity) with keys: p pause, s stop, a approvals, w
    workers, f findings (see `session watch --help`). `session watch` shows the
    same view from another terminal. Use --plain for a spinner only.

    The same run can be followed in the browser, with the same controls, on a page
    served on this machine only. Click the printed link or press Ctrl+O to open it
    (--no-web turns it off; `session dashboard` opens any session, also after the run).

    Instructions given with -i or -I are kept in the session for the agent and
    its workers, on this run and later ones. A file given again after a change
    replaces its earlier version. They never change scope, approvals or budget.
    """
    import signal

    from droidreaver.assessment.agent import AgentError, AgentLimits, SupervisedAgent
    from droidreaver.assessment.depth import profile_for
    from droidreaver.assessment.llm import AccountedModel
    from droidreaver.assessment.runlock import RunnerBusy
    from droidreaver.assessment.skills import SkillError, library_for_config
    from droidreaver.providers import CancelToken, ProviderError
    from droidreaver.providers.factory import build_provider, load_agent_settings

    try:
        instructions = load_instructions(instruction, instructions_files)
    except InstructionError as e:
        raise click.UsageError(str(e)) from None
    store, cfg = _store()
    session_id = _resolve(store, session_id)
    try:
        settings = load_agent_settings(cfg)
        provider = build_provider(settings)
    except ProviderError as e:
        console.print(f"[red]{escape(str(e))}[/]")
        sys.exit(2)
    try:
        skills = library_for_config(cfg)
    except SkillError as e:
        console.print(f"[red]Skill library is invalid:[/] {escape(str(e))}\n"
                      "Fix or remove the file, or the folder in \\[skills] dirs. Check with "
                      "[cyan]droidreaver session skills[/].", soft_wrap=True)
        sys.exit(2)
    operator_skills = [sk for sk in skills.list() if sk.is_operator]

    with _open(store, session_id) as state:
        limits = Ledger(state).limits()
        last_run = state.last_event("agent.started")
        last = (last_run.data.get("limits") or {}) if last_run is not None else {}
        if max_workers is None:
            max_workers = last.get("max_workers", 0)  # None there means the last run had no limit
        elif max_workers == NO_WORKER_LIMIT:
            max_workers = None
        if max_parallel is None:
            max_parallel = last.get("max_parallel_workers")
        max_parallel = max_parallel or None  # 0 is no limit
        if state.session().status in TERMINAL_STATUSES - {SessionStatus.COMPLETED}:
            console.print(f"[red]Session {session_id} is {state.session().status.value}; it cannot be run.[/]")
            sys.exit(2)
        given = {i.path for i in instructions if i.path}
        kept = [e.data for e in active_notes(state) if e.data.get("file") and e.data.get("path") not in given]
        guidance = [i.label for i in instructions] + [f"{k['file']} (from an earlier run)" for k in kept]
        ready = state.approvals(status=ApprovalStatus.APPROVED.value)
        devices = state.session().scope.permitted_devices
        lab_auto = state.session().scope.lab_auto
        panel = Panel(
            "\n".join([
                f"[bold]Session[/]   {session_id}",
                f"[bold]Provider[/]  {settings.provider} / {settings.model}"
                + (f"  [dim]{settings.base_url}[/]" if settings.base_url else ""),
                f"[bold]Budget[/]    {_limits_text(limits)}",
                "[bold]Agents[/]    " + agents_text(max_workers, max_parallel)
                + (f"; the agent stops after {max_steps} model calls" if max_steps else "; no step limit"),
                f"[bold]Depth[/]     {state.session().depth.value} "
                f"({len(profile_for(state.session().depth).areas)} coverage areas expected)",
                "[bold]Sent[/]      tool results about this APK (manifest, resources, inventory, decompiled code "
                "excerpts)"
                + (", and from the authorized device(s): device properties, the target app's package state, "
                   "log lines and, for any approved action, its output (e.g. provider rows or private file "
                   "contents)" if devices else "")
                + (", with secrets and e-mail addresses masked out first" if mask_provider
                   else ", as-is (pass --mask-provider to mask secrets and e-mail addresses first)")
                + ". Each request is kept as a transcript artifact.",
            ] + ([f"[bold]Skills[/]    {len(operator_skills)} operator skill(s) from outside DroidReaver "
                  "(the index is in the briefing, a skill's text is sent when the agent loads it): "
                  + escape(", ".join(sk.ref for sk in operator_skills))] if operator_skills else []) + [
                *([f"[bold]Guidance[/]  your instructions, sent in full to the agent and its workers: "
                   + escape(", ".join(guidance))] if guidance else []),
                "[bold]Tools[/]     " + ", ".join(_agent_tools(state))
                + (f" (device tools on {', '.join(devices)}; read-only tools run directly, the app-driving "
                   + ("actions run without asking (lab auto mode, each one logged)" if lab_auto
                      else "actions are queued for your approval") + "; no network)" if devices
                   else " (read-only, no device, no network)"),
            ] + ([f"[bold]Probe[/]     the system runs a read-only capability probe of {', '.join(devices)} "
                  "before the agent starts (nothing on the device is changed)"] if devices else [])
              + ([f"[bold]Approved[/]  {len(ready)} approved action(s) run once, by the system, before the "
                  "agent starts: " + ", ".join(a["id"] for a in ready)] if ready else [])),
            title="Agent run", border_style="cyan",
        )
        if not quiet:
            console.print(panel)
        if not assume_yes:
            if not sys.stdin.isatty():
                console.print("[red]Agent runs must be confirmed. Re-run interactively or pass --yes.[/]")
                sys.exit(2)
            if not click.confirm("Send this data to the provider and start the run", default=False):
                console.print("[yellow]Not started.[/]")
                sys.exit(1)

        try:
            store_instructions(state, instructions)
        except InstructionError as e:
            console.print(f"[red]{escape(str(e))}[/] (including the instructions already in the session)")
            sys.exit(2)

        cancel = CancelToken()
        previous = signal.getsignal(signal.SIGINT)

        def on_interrupt(_sig, _frame):  # first Ctrl+C stops cleanly, second aborts
            if cancel.cancelled:
                signal.signal(signal.SIGINT, previous)
                raise KeyboardInterrupt
            cancel.cancel("operator interrupt")
            console.print("[yellow]Stopping after the current step… (Ctrl+C again to abort)[/]")

        signal.signal(signal.SIGINT, on_interrupt)
        try:
            model = AccountedModel(state, provider, pricing=settings.pricing, mask_provider=mask_provider)
            agent = SupervisedAgent(state, model, cancel=cancel, skills=skills, limits=AgentLimits(
                max_steps=max_steps, max_workers=max_workers, max_parallel_workers=max_parallel,
                max_finish_nudges=3, max_gather_streak=12, enforce_delegation=True, exhaust_scope=True,
                worker_max_share_pct=None))
            from droidreaver.assessment import tui

            # In a live view the operator can approve in place: let the agent wait for a decision and
            # carry through (install + continue) instead of pausing for a separate `session run`.
            interactive = not plain and console.is_terminal
            with web_dashboard(state.dir, enabled=interactive if web is None else web, port=web_port) as dash:
                agent.wait_for_approvals = interactive or dash is not None
                # After the work ends, a message to any agent restarts it. That needs a view to write in.
                full_view = interactive and tui.available()
                agent.stay_open = full_view or dash is not None
                if agent.stay_open and not full_view:
                    console.print("When the work ends, the run stays open for messages from the page. "
                                  "Press Ctrl+C here to end it.", soft_wrap=True)
                if not interactive:
                    with console.status("[cyan]Agent working…[/]"):
                        result = agent.run()
                elif full_view:
                    # The full-screen Textual view; the agent runs on a worker thread.
                    result = tui.run_session(state.dir, worker=agent.run, cancel=cancel, web=dash)
                else:
                    # Fallback when the `ui` extra is not installed: the rich live view.
                    from rich.live import Live

                    from droidreaver.assessment.live import LiveObserver
                    from droidreaver.assessment.live_controls import LiveController
                    from droidreaver.keys import KeyReader

                    with KeyReader() as keys, \
                            Live(console=console, auto_refresh=False, screen=True) as live, \
                            LiveObserver(state.dir, live, controller=LiveController(), keys=keys, dashboard=True):
                        result = agent.run()
        except RunnerBusy as e:
            console.print(f"[red]{escape(str(e))}[/]")
            sys.exit(1)
        except AgentError as e:
            console.print(f"[red]{escape(str(e))}[/]")
            sys.exit(2)
        finally:
            signal.signal(signal.SIGINT, previous)

    color = "green" if result.reason.value == "finished" else "yellow"
    from droidreaver.assessment.live import stop_text

    why = f" ({stop_text(result.reason.value)})" if result.reason.value != "finished" else ""
    console.print(f"[{color}]Run ended: {result.reason.value}[/]{why} after {result.steps} step(s); "
                  f"session is [bold]{result.status.value}[/].")
    if result.detail:
        console.print(f"[dim]{result.detail}[/]")
    console.print(f"Observations recorded by the agent: {len(result.observations)}; questions: {len(result.questions)}"
                  + (f"; findings proposed or revised: {len(result.findings)} (see session findings)"
                     if result.findings else "")
                  + (f"; workers: {len(result.workers)} (see session show)" if result.workers else "") + ".")
    if result.reason.value == "awaiting-approval":
        console.print(f"The agent asked for consequential actions. Review them with "
                      f"[cyan]droidreaver session approvals {session_id}[/], then "
                      f"[cyan]session approve[/] or [cyan]session deny[/]; approved ones run once when you resume.")
    if result.status.value == "paused":
        console.print(f"Resume with [cyan]droidreaver session run {session_id}[/] or end it with "
                      f"[cyan]droidreaver session stop {session_id}[/].")
    console.print(f"Report: [cyan]droidreaver session report {session_id}[/]")
    console.print(f"Browse the whole run: [cyan]droidreaver session dashboard {session_id}[/]")


@session_group.command("pause")
@click.argument("session_id", required=False)
@click.option("--reason", default="paused by operator", help="Recorded in the event log")
def session_pause(session_id: str | None, reason: str) -> None:
    """Pause a running session from another terminal; resume it with `session run`.

    The agent and its workers stop at their next step (a model call or tool run
    already in progress finishes first). Recorded work is kept.
    """
    from droidreaver.assessment.models import SessionStatus
    from droidreaver.assessment.store import TransitionError

    store, _ = _store()
    session_id = _resolve(store, session_id)
    with _open(store, session_id) as state:
        status = state.session().status
        if status is not SessionStatus.RUNNING:
            console.print(f"[red]Only a running session can be paused; {session_id} is {status.value}.[/]")
            sys.exit(1)
        try:
            state.set_status(SessionStatus.PAUSED, reason=reason)
        except TransitionError as e:  # changed by the runner meanwhile
            console.print(f"[red]{escape(str(e))}[/]")
            sys.exit(1)
        console.print(f"Session {session_id} is now [bold]paused[/]. Resume with "
                      f"[cyan]droidreaver session run {session_id}[/].")


@session_group.command("stop")
@click.argument("session_id", required=False)
@click.option("--reason", default="stopped by operator", help="Recorded in the event log")
@click.option("--yes", "-y", "assume_yes", is_flag=True, help="Stop the latest session without prompting")
def session_stop(session_id: str | None, reason: str, assume_yes: bool) -> None:
    """End a session: no further agent runs. Recorded work is kept for the report.

    Without SESSION_ID the latest session is stopped after confirmation.
    """
    from droidreaver.assessment.models import SessionStatus
    from droidreaver.assessment.store import TransitionError

    store, _ = _store()
    implicit = not session_id
    session_id = _resolve(store, session_id)
    if implicit and not assume_yes:
        if not sys.stdin.isatty():
            console.print("[red]Name the session or pass --yes to stop the latest one.[/]")
            sys.exit(2)
        if not click.confirm(f"Stop session {session_id}", default=False):
            sys.exit(1)
    with _open(store, session_id) as state:
        status = state.session().status
        try:
            if status is SessionStatus.INITIALIZING:
                state.set_status(SessionStatus.CANCELLED, reason=reason)
            elif status is SessionStatus.PAUSED:
                state.set_status(SessionStatus.STOPPING, reason=reason)
                state.set_status(SessionStatus.PARTIAL, reason=reason)
            elif status is SessionStatus.RUNNING:
                # The runner sees this before its next step and finishes as partial.
                state.set_status(SessionStatus.STOPPING, reason=reason)
            else:
                raise TransitionError(f"session is already {status.value}")
        except TransitionError as e:
            console.print(f"[red]{escape(str(e))}[/]")
            sys.exit(1)
        console.print(f"Session {session_id} is now [bold]{state.session().status.value}[/].")


def _severity_cell(f: dict[str, Any]) -> str:
    """The operator's severity, or the agent's suggestion marked as such."""
    if f["severity"]:
        return f["severity"]
    if f.get("suggested_severity"):
        return f"[dim]{f['suggested_severity']}? (agent suggestion)[/]"
    return "-"


def _poc_cell(state, finding_id: str) -> str:
    """Latest results of a finding's current PoCs, e.g. ``succeeded`` or ``not run, failed``."""
    outcomes = [p["outcome"].replace("_", " ") for p in state.pocs(finding_id=finding_id) if not p["superseded_by"]]
    return ", ".join(outcomes) or "-"


def _review_cell(f: dict[str, Any]) -> str:
    return {"accepted": "[green]accepted[/]", "rejected": "[red]rejected[/]"}.get(f["review"], "[yellow]unreviewed[/]")


@session_group.command("findings")
@click.argument("session_id", required=False)
@click.option("--state", "state_filter", type=click.Choice([s.value for s in FindingState]), default=None,
              help="Only findings in this state")
@click.option("--history", "history_id", default=None, metavar="FINDING_ID",
              help="Show every revision of one finding (f-...)")
@click.option("--json", "as_json", is_flag=True, help="Print the findings as JSON")
def session_findings(session_id: str | None, state_filter: str | None, history_id: str | None,
                     as_json: bool) -> None:
    """List a session's findings and their current state, or one finding's history.

    Findings are proposed and revised by the agent and stay unreviewed until
    you review them with `droidreaver session review`.
    """
    store, _ = _store()
    session_id = _resolve(store, session_id)
    with _open(store, session_id) as state:
        if history_id:
            history = state.finding_history(history_id)
            if not history:
                console.print(f"[red]No finding {escape(history_id)} in session {session_id}.[/]")
                sys.exit(1)
            if as_json:
                click.echo(json.dumps(history, indent=2, sort_keys=True))
                return
            t = Table(title=f"History of {history_id}", header_style="bold cyan")
            for col in ("Rev", "Time", "Actor", "State", "Review", "Severity", "Confidence", "Reason",
                        "Supporting", "Refuting"):
                t.add_column(col, overflow="fold")
            for h in history:
                t.add_row(str(h["rev"]), h["created_at"], h["actor"],
                          h["state"] + (f" of {h['duplicate_of']}" if h["duplicate_of"] else ""),
                          _review_cell(h), _severity_cell(h),
                          h["confidence"], escape(h["reason"]), ", ".join(h["supporting"]) or "-",
                          ", ".join(h["refuting"]) or "-")
            console.print(t)
            last = history[-1]
            console.print(f"[bold]{escape(last['title'])}[/]")
            console.print(f"[dim]Claim (model-written):[/] {escape(last['claim'])}")
            if last["validation"]:
                console.print(f"[dim]How to validate (model-written):[/] {escape(last['validation'])}")
            console.print(f"Observations: {', '.join(last['observations'])}")
            if last["severity"]:
                console.print(f"Severity (operator): {last['severity']} — {escape(last['severity_rationale'])}")
            if last["suggested_severity"]:
                console.print(f"[dim]Suggested severity (model-written, unverified):[/] {last['suggested_severity']}"
                              f" — {escape(last['suggested_severity_rationale'])}")
            if last["cvss"]:
                console.print(f"CVSS vector (as entered, not scored): {escape(last['cvss'])}")
            return
        findings = state.findings(state=state_filter)
        if as_json:
            click.echo(json.dumps(findings, indent=2, sort_keys=True))
            return
        if not findings:
            console.print("No findings" + (f" in state {state_filter}" if state_filter else "") + ".")
            return
        t = Table(title="Findings", header_style="bold cyan")
        for col in ("ID", "State", "Review", "Severity", "Confidence", "Title", "Component", "Rev", "PoC",
                    "Evidence"):
            t.add_column(col, overflow="fold")
        for f in findings:
            problem = state.finding_evidence_problem(f)
            t.add_row(f["id"], f["state"] + (f" of {f['duplicate_of']}" if f["duplicate_of"] else ""),
                      _review_cell(f), _severity_cell(f),
                      f["confidence"], escape(f["title"]), escape(f["component"]) or "-", str(f["rev"]),
                      _poc_cell(state, f["id"]),
                      "[green]resolves[/]" if problem is None else f"[red]{escape(problem)}[/]")
        console.print(t)
        unreviewed = sum(f["review"] == Review.UNREVIEWED.value for f in findings)
        if unreviewed:
            console.print(f"{unreviewed} of {len(findings)} finding(s) not yet reviewed: "
                          "droidreaver session review f-... --accept | --reject --reason \"...\"")
        console.print(f"[dim]History of one finding: droidreaver session findings {session_id} --history f-...[/]")


@session_group.command("review")
@click.argument("finding_id")
@click.option("--accept", is_flag=True, help="You agree with the finding's current state")
@click.option("--reject", is_flag=True, help="You disagree with the agent's conclusion (listed as disputed)")
@click.option("--severity", type=click.Choice([s.value for s in Severity]), default=None,
              help="Qualitative severity (needs --rationale)")
@click.option("--rationale", default=None, help="Why this severity")
@click.option("--cvss", default=None, metavar="VECTOR",
              help="Optional CVSS 3.1 or 4.0 vector, e.g. CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N")
@click.option("--clear-cvss", is_flag=True, help="Remove the CVSS vector")
@click.option("--use-suggested-severity", is_flag=True,
              help="Make the agent's suggested severity yours (--rationale optional)")
@click.option("--clear-suggestion", is_flag=True, help="Remove the agent's suggested severity")
@click.option("--impact", default=None, help="Your impact statement for the report (an empty string clears it)")
@click.option("--remediation", default=None, help="Your remediation advice for the report (an empty string clears it)")
@click.option("--reason", "-r", required=True, help="Why (recorded in the finding's history)")
@click.option("--session", "session_id", default=None, help="Session ID (default: the latest session)")
def session_review(finding_id: str, accept: bool, reject: bool, severity: str | None, rationale: str | None,
                   cvss: str | None, clear_cvss: bool, use_suggested_severity: bool, clear_suggestion: bool,
                   impact: str | None, remediation: str | None, reason: str, session_id: str | None) -> None:
    """Review a finding (f-...): accept or reject the agent's conclusion, set severity and a CVSS vector.

    Every change is a new revision in the finding's append-only history, with
    your reason. Severity and CVSS are yours only: the agent can only suggest
    a severity, which you can take over (--use-suggested-severity), replace
    (--severity) or remove (--clear-suggestion).
    DroidReaver checks the CVSS syntax and stores the vector as written; it
    does not compute a score. If the agent later revises the finding, the
    review lapses and the finding is unreviewed again.
    --impact and --remediation are your text for the report; they are never
    shown to the agent and stay when the agent revises the finding.
    """
    if accept and reject:
        raise click.UsageError("use --accept or --reject, not both")
    if not (accept or reject or severity or cvss or clear_cvss or use_suggested_severity or clear_suggestion
            or impact is not None or remediation is not None):
        raise click.UsageError("nothing to record: give --accept, --reject, --severity, --use-suggested-severity, "
                               "--clear-suggestion, --cvss, --clear-cvss, --impact or --remediation")
    verdict = Review.ACCEPTED.value if accept else Review.REJECTED.value if reject else None
    store, _ = _store()
    session_id = _resolve(store, session_id)
    with _open(store, session_id) as state:
        try:
            rev = state.review_finding(finding_id, actor=OPERATOR_ACTOR, reason=reason, verdict=verdict,
                                       severity=severity, severity_rationale=rationale, cvss=cvss,
                                       clear_cvss=clear_cvss, use_suggested=use_suggested_severity,
                                       clear_suggestion=clear_suggestion, impact=impact,
                                       remediation=remediation)
        except StoreError as e:
            console.print(f"[red]{escape(str(e))}[/]")
            sys.exit(1)
        f = state.finding(finding_id) or {}
    console.print(f"[green]Finding {finding_id} revision {rev}:[/] state {f.get('state')}, review "
                  f"{f.get('review')}, severity {f.get('severity') or '-'}"
                  + (f", CVSS {escape(f['cvss'])}" if f.get("cvss") else ""))


@session_group.command("resolve")
@click.argument("question_id")
@click.option("--resolution", "-r", required=True, help="The answer to the question")
@click.option("--session", "session_id", default=None, help="Session ID (default: the latest session)")
def session_resolve(question_id: str, resolution: str, session_id: str | None) -> None:
    """Answer an open question (q-...). The agent sees the answer on its next run."""
    store, _ = _store()
    session_id = _resolve(store, session_id)
    with _open(store, session_id) as state:
        try:
            state.resolve_question(question_id, actor="operator", resolution=resolution)
        except StoreError as e:
            console.print(f"[red]{escape(str(e))}[/]")
            sys.exit(1)
    console.print(f"[green]Question {question_id} resolved.[/]")


# -- approvals (M6 slice 3, decision D12) ----------------------------------------------


def _approval_status_cell(a: dict[str, Any]) -> str:
    color = {"pending": "yellow", "approved": "green", "consumed": "dim", "denied": "red", "expired": "dim"}
    label = a["status"] + (" (revoked)" if a["revoked"] else "")
    if a["status"] == ApprovalStatus.APPROVED.value and a["expires_at"]:
        label += f", until {a['expires_at']}"
    return f"[{color[a['status']]}]{label}[/]"


def _approval_panel(a: dict[str, Any]) -> Panel:
    rows = [
        f"[bold]Request[/]   {a['id']}  {_approval_status_cell(a)}",
        f"[bold]Action[/]    {escape(a['preview'])}",
        f"[bold]Tool[/]      {a['tool']} v{a['tool_version']} ({a['risk']})",
        f"[bold]Device[/]    {a['device'] or '-'}",
        f"[bold]Params[/]    {escape(json.dumps(a['params'], sort_keys=True))}",
        f"[bold]Hash[/]      {a['params_hash']}",
        f"[bold]Asked by[/]  {a['requested_by']} at {a['requested_at']}",
    ]
    for d in a["decisions"]:
        rows.append(f"[bold]{d['decision'].capitalize():<9}[/] by {d['actor']} at {d['decided_at']}"
                    + (f": {escape(d['reason'])}" if d["reason"] else "")
                    + (f" (valid until {d['expires_at']})" if d["expires_at"] else ""))
    if a["result"]:
        rows.append(f"[bold]Ran as[/]    {a['result']['invocation_id']} ({a['result']['status']}) "
                    f"{escape((a['result']['summary'] or '')[:300])}")
    return Panel("\n".join(rows), title="Approval request", border_style="yellow")


@session_group.command("approvals")
@click.argument("session_id", required=False)
@click.option("--all", "show_all", is_flag=True, help="Also show consumed, denied and expired requests")
@click.option("--json", "as_json", is_flag=True, help="Print the requests as JSON")
def session_approvals(session_id: str | None, show_all: bool, as_json: bool) -> None:
    """List consequential actions the agent asked to run (ap-...).

    Each request shows the exact operation, tool version, device and parameter
    hash it is bound to. Approve or deny it with `session approve` or `session
    deny`. Approved actions run once, by the system, at the running agent's next
    step or when the session is resumed with `session run`; an approval expires after the validity window.
    """
    store, _ = _store()
    session_id = _resolve(store, session_id)
    with _open(store, session_id) as state:
        approvals = state.approvals()
    shown = approvals if show_all else [a for a in approvals if a["status"] in
                                        (ApprovalStatus.PENDING.value, ApprovalStatus.APPROVED.value)]
    if as_json:
        click.echo(json.dumps(shown, indent=2, sort_keys=True))
        return
    if not shown:
        console.print("No approval requests" + (" waiting." if approvals and not show_all else ".")
                      + (f" [dim]{len(approvals)} in total; see --all.[/]" if approvals and not show_all else ""))
        return
    for a in shown:
        console.print(_approval_panel(a))
    pending = [a["id"] for a in shown if a["status"] == ApprovalStatus.PENDING.value]
    if pending:
        console.print(f"Approve with [cyan]droidreaver session approve {pending[0]} --session {session_id}[/] or "
                      f"deny with [cyan]droidreaver session deny {pending[0]} --reason \"...\" --session {session_id}[/].")


@session_group.command("approve")
@click.argument("approval_id")
@click.option("--reason", default="", help="Optional note (recorded with the approval)")
@click.option("--session", "session_id", default=None, help="Session ID (default: the latest session)")
@click.option("--yes", "-y", "assume_yes", is_flag=True, help="Approve without the confirmation prompt")
def session_approve(approval_id: str, reason: str, session_id: str | None, assume_yes: bool) -> None:
    """Approve one consequential action (ap-...) to run once.

    The approval covers exactly the shown tool version, parameters and device,
    is single use, and expires after the validity window. It runs at
    the agent's next step, or when you resume the session with `session run`.
    """
    store, _ = _store()
    session_id = _resolve(store, session_id)
    with _open(store, session_id) as state:
        a = state.approval(approval_id)
        if a is None:
            console.print(f"[red]No approval request {escape(approval_id)} in session {session_id}.[/]")
            sys.exit(1)
        console.print(_approval_panel(a))
        if not assume_yes:
            if not sys.stdin.isatty():
                console.print("[red]Approvals must be confirmed. Re-run interactively or pass --yes.[/]")
                sys.exit(2)
            if not click.confirm(f"Approve this action to run once within {APPROVAL_TTL_MINUTES} minutes",
                                 default=False):
                console.print("[yellow]Not approved.[/]")
                sys.exit(1)
        try:
            a = state.decide_approval(approval_id, actor=OPERATOR_ACTOR, approve=True, reason=reason)
        except StoreError as e:
            console.print(f"[red]{escape(str(e))}[/]")
            sys.exit(1)
    console.print(f"[green]Approved {approval_id}[/] until {a['expires_at']}. It runs once at the agent's next step, or when you resume: "
                  f"[cyan]droidreaver session run {session_id}[/]")


@session_group.command("deny")
@click.argument("approval_id")
@click.option("--reason", "-r", required=True, help="Why (recorded and shown to the agent)")
@click.option("--session", "session_id", default=None, help="Session ID (default: the latest session)")
def session_deny(approval_id: str, reason: str, session_id: str | None) -> None:
    """Deny a requested action (ap-...), or revoke an approval that has not run yet.

    A denial is final for that exact call; the agent sees your reason and is
    refused if it asks for the same call again.
    """
    store, _ = _store()
    session_id = _resolve(store, session_id)
    with _open(store, session_id) as state:
        try:
            a = state.decide_approval(approval_id, actor=OPERATOR_ACTOR, approve=False, reason=reason)
        except StoreError as e:
            console.print(f"[red]{escape(str(e))}[/]")
            sys.exit(1)
    console.print(f"[green]{'Revoked' if a['revoked'] else 'Denied'} {approval_id}.[/]")


# -- attachments and PoC records (M6 slice 2b) ------------------------------------------


def _attach_paths(state, session_id: str, paths: tuple[Path, ...], note: str = "") -> list[str]:
    ids = []
    for path in paths:
        try:
            ref = state.attach_file(path, session_id=session_id, actor=OPERATOR_ACTOR, note=note)
        except StoreError as e:
            console.print(f"[red]{escape(str(e))}[/]")
            sys.exit(1)
        console.print(f"[dim]Attached {escape(path.name)} as {ref.id} (sha256 {ref.sha256[:16]}…)[/]")
        ids.append(ref.id)
    return ids


@session_group.command("attach")
@click.argument("files", nargs=-1, required=True, type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.option("--note", default="", help="What the file shows (kept with the attachment)")
@click.option("--session", "session_id", default=None, help="Session ID (default: the latest session)")
def session_attach(files: tuple[Path, ...], note: str, session_id: str | None) -> None:
    """Attach files you made (screenshots, scripts, logs, captures) to a session.

    Each file is copied into the session and hash-checked, and gets an a-... ID
    to cite in `session poc add --file` or `session poc result --evidence`.
    Attachments are never shown or sent to the agent and are not tool input.
    """
    store, _ = _store()
    session_id = _resolve(store, session_id)
    with _open(store, session_id) as state:
        ids = _attach_paths(state, state.session().id, files, note)
    for path, aid in zip(files, ids):
        click.echo(f"{aid}  {path.name}")


@session_group.group("poc")
def session_poc() -> None:
    """Record proofs of concept for findings and what happened when you ran them.

    A PoC record says what to do and what should happen; results say what
    happened. A result of "succeeded" needs evidence (an attachment or tool work).
    """


@session_poc.command("add")
@click.argument("finding_id")
@click.option("--title", required=True, help="Short name of the demonstration")
@click.option("--purpose", required=True, help="What the PoC demonstrates about the finding")
@click.option("--expected", required=True, help="The result that would demonstrate the finding")
@click.option("--steps", default="", help="How to carry it out (or attach a file that holds the steps)")
@click.option("--prerequisites", default="", help="What must be in place first (device, build, account)")
@click.option("--environment", default="", help="Where it applies, e.g. 'Pixel 6 emulator, API 34, app 1.2.0'")
@click.option("--limitations", default="", help="What the PoC does not show")
@click.option("--file", "file_ids", multiple=True, metavar="ID", help="An attachment (a-...) of the PoC (repeatable)")
@click.option("--attach", "attach_paths", multiple=True, type=click.Path(exists=True, dir_okay=False, path_type=Path),
              help="Attach a file and add it to the PoC (repeatable)")
@click.option("--supersedes", default=None, metavar="POC_ID", help="A PoC (p-...) of the same finding this replaces")
@click.option("--session", "session_id", default=None, help="Session ID (default: the latest session)")
def session_poc_add(finding_id: str, title: str, purpose: str, expected: str, steps: str, prerequisites: str,
                    environment: str, limitations: str, file_ids: tuple[str, ...], attach_paths: tuple[Path, ...],
                    supersedes: str | None, session_id: str | None) -> None:
    """Record a PoC for a finding (f-...). It has no result until you add one with `session poc result`."""
    store, _ = _store()
    session_id = _resolve(store, session_id)
    with _open(store, session_id) as state:
        if state.finding(finding_id) is None:
            console.print(f"[red]No finding {escape(finding_id)} in session {session_id}.[/]")
            sys.exit(1)
        files = list(file_ids) + _attach_paths(state, state.session().id, attach_paths, f"PoC: {title}")
        try:
            pid = state.add_poc(session_id=state.session().id, actor=OPERATOR_ACTOR, finding_id=finding_id,
                                title=title, purpose=purpose, expected=expected, steps=steps,
                                prerequisites=prerequisites, environment=environment, limitations=limitations,
                                files=files, supersedes=supersedes)
        except StoreError as e:
            console.print(f"[red]{escape(str(e))}[/]")
            sys.exit(1)
    console.print(f"[green]PoC {pid} recorded for {finding_id}[/] (not run yet). Record what happened with: "
                  f"droidreaver session poc result {pid} --outcome succeeded|failed|inconclusive --observed \"...\"")


@session_poc.command("result")
@click.argument("poc_id")
@click.option("--outcome", required=True, type=click.Choice([o.value for o in PocOutcome]),
              help="What happened when you carried out the PoC")
@click.option("--observed", required=True, help="What you observed")
@click.option("--evidence", "evidence_ids", multiple=True, metavar="ID",
              help="An attachment (a-...) or tool work (i-..., a-...) that shows it (repeatable)")
@click.option("--attach", "attach_paths", multiple=True, type=click.Path(exists=True, dir_okay=False, path_type=Path),
              help="Attach a file as evidence (repeatable)")
@click.option("--environment", default="", help="Where you ran it, e.g. 'emulator-5554, API 34, app 1.2.0'")
@click.option("--session", "session_id", default=None, help="Session ID (default: the latest session)")
def session_poc_result(poc_id: str, outcome: str, observed: str, evidence_ids: tuple[str, ...],
                       attach_paths: tuple[Path, ...], environment: str, session_id: str | None) -> None:
    """Record the result of carrying out a PoC (p-...). Results are kept in order; the latest counts."""
    store, _ = _store()
    session_id = _resolve(store, session_id)
    with _open(store, session_id) as state:
        poc = state.poc(poc_id)
        if poc is None:
            console.print(f"[red]No PoC {escape(poc_id)} in session {session_id}.[/]")
            sys.exit(1)
        if outcome == PocOutcome.SUCCEEDED.value and not (evidence_ids or attach_paths):
            console.print("[red]A succeeded result needs evidence: --attach a screenshot, capture or log, "
                          "or --evidence a-.../i-...[/]")
            sys.exit(1)
        evidence = list(evidence_ids) + _attach_paths(state, state.session().id, attach_paths,
                                                      f"PoC {poc_id} result")
        try:
            rid = state.add_poc_result(poc_id, actor=OPERATOR_ACTOR, outcome=outcome, observed=observed,
                                       evidence=evidence, environment=environment)
        except StoreError as e:
            console.print(f"[red]{escape(str(e))}[/]")
            sys.exit(1)
    console.print(f"[green]Result {rid} recorded:[/] {poc_id} ({poc['finding_id']}) {outcome}")


@session_poc.command("list")
@click.argument("finding_id", required=False)
@click.option("--session", "session_id", default=None, help="Session ID (default: the latest session)")
@click.option("--json", "as_json", is_flag=True, help="Print the PoC records and results as JSON")
def session_poc_list(finding_id: str | None, session_id: str | None, as_json: bool) -> None:
    """List PoC records (all, or one finding's) with their latest result."""
    store, _ = _store()
    session_id = _resolve(store, session_id)
    with _open(store, session_id) as state:
        pocs = state.pocs(finding_id=finding_id)
        if as_json:
            click.echo(json.dumps(pocs, indent=2, sort_keys=True))
            return
        if not pocs:
            console.print("No PoC records" + (f" for {escape(finding_id)}" if finding_id else "") + ".")
            return
        t = Table(title="PoC records", header_style="bold cyan")
        for col in ("ID", "Finding", "Title", "Latest result", "Results", "Files", "Evidence"):
            t.add_column(col, overflow="fold")
        for p in pocs:
            problem = state.poc_evidence_problem(p)
            outcome = p["outcome"].replace("_", " ") + (f" (superseded by {p['superseded_by']})"
                                                        if p["superseded_by"] else "")
            t.add_row(p["id"], p["finding_id"], escape(p["title"]), outcome, str(len(p["results"])),
                      ", ".join(p["files"]) or "-",
                      "[green]resolves[/]" if problem is None else f"[red]{escape(problem)}[/]")
        console.print(t)
        console.print("[dim]Details of one PoC: droidreaver session poc show p-...[/]")


@session_poc.command("show")
@click.argument("poc_id")
@click.option("--session", "session_id", default=None, help="Session ID (default: the latest session)")
def session_poc_show(poc_id: str, session_id: str | None) -> None:
    """Show one PoC record and every result recorded for it."""
    store, _ = _store()
    session_id = _resolve(store, session_id)
    with _open(store, session_id) as state:
        p = state.poc(poc_id)
        if p is None:
            console.print(f"[red]No PoC {escape(poc_id)} in session {session_id}.[/]")
            sys.exit(1)
        console.print(f"[bold]{escape(p['title'])}[/]  {p['id']} for {p['finding_id']}, recorded {p['created_at']}")
        for label, key in (("Purpose", "purpose"), ("Prerequisites", "prerequisites"), ("Environment", "environment"),
                           ("Steps", "steps"), ("Expected", "expected"), ("Limitations", "limitations")):
            if p[key]:
                console.print(f"[bold]{label}:[/] {escape(p[key])}")
        for aid in p["files"]:
            att = state.attachment(aid)
            console.print(f"[bold]File:[/] {aid}" + (f" {escape(att['filename'])}" if att else ""))
        if p["supersedes"]:
            console.print(f"Supersedes {p['supersedes']}")
        if p["superseded_by"]:
            console.print(f"[yellow]Superseded by {p['superseded_by']}[/]")
        if not p["results"]:
            console.print("[yellow]No result yet: this PoC has not been run.[/]")
            return
        t = Table(title="Results", header_style="bold cyan")
        for col in ("ID", "Time", "Outcome", "Observed", "Environment", "Evidence"):
            t.add_column(col, overflow="fold")
        for r in p["results"]:
            t.add_row(r["id"], r["created_at"], r["outcome"], escape(r["observed"]), escape(r["environment"]) or "-",
                      ", ".join(r["evidence"]) or "-")
        console.print(t)

@session_group.command("report")
@click.argument("session_id", required=False)
@click.option("--format", "fmt", type=click.Choice(["md", "json", "html", "docx", "pdf"]), default="md",
              show_default=True, help="docx, html and pdf are the client-grade layout; docx and pdf need --output")
@click.option("--browser", default=None, metavar="PATH",
              help="With --format pdf: the Edge, Chrome or Chromium to print with (default: DROIDREAVER_BROWSER, "
                   "then an installed one)")
@click.option("--audience", type=click.Choice(["internal", "client"]), default="internal", show_default=True,
              help="client: refuses while findings are unreviewed, leaves out working notes, redacts secrets "
                   "and marks evidence restricted")
@click.option("--classification", default="Confidential", show_default=True,
              help="Classification shown on the cover and footer")
@click.option("--include-observations", is_flag=True,
              help="With --audience client: also list the unverified observations in an appendix")
@click.option("--pictures/--no-pictures", "pictures", default=None,
              help="Show the pictures the agent took as evidence, or leave them out. Default: shown in an internal "
                   "report, left out of a client report, because pictures cannot be redacted")
@click.option("--output", "-o", type=click.Path(dir_okay=False, path_type=Path), default=None,
              help="Also write the report to this file")
def session_report(session_id: str | None, fmt: str, audience: str, classification: str,
                   include_observations: bool, output: Path | None, browser: str | None = None,
                   pictures: bool | None = None) -> None:
    """Render a report from the session's records (no model involved).

    The report is stored in the session as an artifact and printed, or written
    to --output. For a client deliverable use --format docx or pdf (or html,
    then the browser's Print to PDF) with --audience client.

    --format pdf prints the HTML layout with an Edge, Chrome or Chromium that is
    already installed, headless and offline, with a throwaway profile.
    DroidReaver never installs a browser.
    """
    from droidreaver.assessment.client_report import ReportGateError, for_audience, render_docx, render_html
    from droidreaver.assessment.models import Event
    from droidreaver.assessment.report import build_report, choose_pictures, load_pictures, render_markdown

    if fmt in ("docx", "pdf") and output is None:
        raise click.UsageError(f"--format {fmt} writes a binary file: give --output report.{fmt}")
    if browser and fmt != "pdf":
        raise click.UsageError("--browser goes with --format pdf")
    browser_path = None
    if fmt == "pdf":
        from droidreaver.assessment.pdf import PdfError, find_browser

        try:
            browser_path = find_browser(browser)
        except PdfError as e:
            console.print(f"[red]{escape(str(e))}[/]")
            sys.exit(2)
        if browser_path is None:
            console.print("[red]No Edge, Chrome or Chromium found to print the PDF with.[/] Point to one with "
                          "[cyan]--browser PATH[/] or [cyan]DROIDREAVER_BROWSER[/], or use [cyan]--format docx[/] "
                          "or [cyan]--format html[/] and the browser's Print to PDF. DroidReaver does not install "
                          "browsers.")
            sys.exit(2)
    if include_observations and audience != "client":
        raise click.UsageError("--include-observations goes with --audience client (internal reports always "
                               "include observations)")
    store, _ = _store()
    session_id = _resolve(store, session_id)
    with _open(store, session_id) as state:
        try:
            report = build_report(state)
            left_out = choose_pictures(report, redacted=audience == "client", wanted=pictures)
            report = for_audience(report, audience, include_observations=include_observations,
                                  classification=classification)
        except ReportGateError as e:
            console.print(f"[red]Client report refused:[/] {escape(str(e))}")
            sys.exit(1)
        if left_out and pictures is None:
            err_console.print(f"[yellow]{left_out} picture(s) left out, because pictures cannot be redacted.[/] "
                              "Check them, then add [cyan]--pictures[/] to include them.")
        images = load_pictures(state, report) if fmt in ("html", "pdf", "docx") else {}
        if fmt == "md":
            data = render_markdown(report).encode("utf-8")
        elif fmt == "json":
            data = (json.dumps(report, indent=2, sort_keys=True) + "\n").encode("utf-8")
        elif fmt == "html":
            data = render_html(report, pictures=images).encode("utf-8")
        elif fmt == "pdf":
            from droidreaver.assessment.pdf import PdfError, html_to_pdf

            try:
                printed = html_to_pdf(render_html(report, pictures=images), browser_path)
                data = printed.data
                if not printed.sandboxed:
                    console.print(f"[yellow]{browser_path.name} could not start its sandbox here; the PDF was "
                                  "printed without it (local file, no scripts, networking off).[/]")
            except PdfError as e:
                console.print(f"[red]PDF not written:[/] {escape(str(e))}")
                sys.exit(1)
        else:
            data = render_docx(report, pictures=images)
        ref = state.store_bytes(
            data,
            filename=f"report-{audience}.{fmt}" if audience != "internal" else f"report.{fmt}",
            kind="report",
            origin="operator",
            session_id=report["session"]["id"],
        )
        state.add_event(Event(session_id=report["session"]["id"], actor="operator", action="report.rendered",
                              result="ok", correlation_id=ref.id,
                              data={"format": fmt, "audience": audience, "counts": report["counts"],
                                    "redactions": report["redactions"],
                                    **({"browser": browser_path.name, "browser_sandbox": printed.sandboxed}
                                       if browser_path else {})}))
    if output:
        output.write_bytes(data)
        console.print(f"Report written to {output} [dim](artifact {ref.id})[/]")
    else:
        click.echo(data.decode("utf-8"), nl=False)


@session_group.command("report-key")
@click.argument("session_id", required=False)
def session_report_key(session_id: str | None) -> None:
    """Show the password for an `engage` password-locked report.

    `engage` encrypts the PDF with a random password; it is saved in the session (and in
    a key file next to the PDF) so a frozen or closed window can never lock you out. If
    you would rather not deal with the locked PDF at all, regenerate the report unlocked
    with `droidreaver session report <session_id>`.
    """
    store, _ = _store()
    session_id = _resolve(store, session_id)
    with _open(store, session_id) as state:
        locked = state.last_event("report.locked")
    if locked is None:
        console.print("[yellow]No password-locked report for this session.[/] "
                      f"Make one with [cyan]droidreaver engage[/], or render an unlocked report with "
                      f"[cyan]droidreaver session report {session_id}[/].")
        return
    data = locked.data or {}
    password = data.get("password")
    if not password:
        console.print("[yellow]This locked report predates key storage, so its password was not saved.[/] "
                      f"Regenerate the report unlocked with [cyan]droidreaver session report {session_id}[/].")
        return
    path = data.get("path") or "(unknown path)"
    console.print(Panel(
        f"[bold]Report[/]    {path}\n[bold]Password[/]  [bold cyan]{password}[/]\n"
        f"[dim]Or regenerate it unlocked: droidreaver session report {session_id}[/]",
        title="Password-locked report", border_style="green"))
