"""``droidreaver session`` — create and inspect assessment sessions.

First CLI surface of the agentic architecture (milestone M1). No AI is
involved: it records an explicitly confirmed scope, stores the target APK and
runs read-only tools through the policy gateway.
"""

from __future__ import annotations

import json
import sys
from dataclasses import replace
from pathlib import Path
from typing import Any

import click
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from droidreaver import __version__
from droidreaver.assessment.gateway import ToolGateway, get_spec, list_specs
from droidreaver.assessment.models import (
    DEFAULT_DEPTH,
    Depth,
    NetworkPolicy,
    Scope,
    ScopeError,
    ToolStatus,
    utc_now,
)
from droidreaver.assessment.store import SessionStore, StoreError, sessions_root, sha256_file
from droidreaver.config import ensure_config, load_config

console = Console()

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


def _scope_panel(scope: Scope, apk: Path, depth: Depth) -> Panel:
    rows = [
        f"[bold]APK[/]            {apk}",
        f"[bold]SHA-256[/]        {scope.apk_sha256}",
        f"[bold]Package[/]        {scope.package_name}  [dim](operator-declared)[/]",
        f"[bold]Authorized by[/]  {scope.authorized_by}",
        f"[bold]Note[/]           {scope.authorization_note or '[dim]-[/]'}",
        f"[bold]Devices[/]        {', '.join(scope.permitted_devices) or '[dim]none[/]'}",
        f"[bold]Network[/]        {scope.network.value}"
        + (f"  ({', '.join(scope.lab_hosts)})" if scope.lab_hosts else ""),
        f"[bold]Exclusions[/]     {', '.join(scope.exclusions) or '[dim]none[/]'}",
        f"[bold]Depth[/]          {depth.value}",
    ]
    return Panel("\n".join(rows), title="Assessment scope", border_style="cyan")


@click.group("session", invoke_without_command=True)
@click.pass_context
def session_group(ctx: click.Context) -> None:
    """Assessment sessions: scope, evidence and read-only tools."""
    if ctx.invoked_subcommand is None:
        ctx.invoke(session_list)


@session_group.command("init")
@click.argument("apk", type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.option("--package", "package_name", required=True, help="Authorized application ID, e.g. com.example.app")
@click.option("--authorized-by", required=True, help="Who authorized this test (person, ticket or program)")
@click.option("--note", default="", help="Authorization reference or rules of engagement")
@click.option("--device", "devices", multiple=True, help="Permitted device serial (repeatable)")
@click.option("--lab-host", "lab_hosts", multiple=True, help="Permitted lab host (repeatable); default is no network")
@click.option("--exclude", "exclusions", multiple=True, help="Explicitly excluded system (repeatable)")
@click.option(
    "--depth",
    type=click.Choice([d.value for d in Depth]),
    default=DEFAULT_DEPTH.value,
    show_default=True,
    help="Thoroughness intent; never changes scope",
)
@click.option("--yes", "-y", "assume_yes", is_flag=True, help="Confirm the scope without prompting")
def session_init(
    apk: Path,
    package_name: str,
    authorized_by: str,
    note: str,
    devices: tuple[str, ...],
    lab_hosts: tuple[str, ...],
    exclusions: tuple[str, ...],
    depth: str,
    assume_yes: bool,
) -> None:
    """Create a session for an authorized APK after confirming its scope."""
    store, cfg = _store()
    depth_v = Depth(depth)
    draft = Scope(
        apk_sha256=sha256_file(apk),
        package_name=package_name,
        authorized_by=authorized_by,
        authorization_note=note,
        permitted_devices=tuple(devices),
        lab_hosts=tuple(lab_hosts),
        network=NetworkPolicy.LAB_ONLY if lab_hosts else NetworkPolicy.NONE,
        exclusions=tuple(exclusions),
    )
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
    console.print(f"[dim]Stored in {store.root / session.id}[/]")
    with store.open(session.id) as state:
        apk_id = state.artifacts(kind="apk")[0].id
    console.print(f"APK artifact: [cyan]{apk_id}[/]")
    console.print(
        f"Next: [cyan]droidreaver session tool {session.id} apk.inventory -p apk={apk_id}[/]"
    )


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
@click.argument("session_id")
@click.option("--events", "n_events", default=10, show_default=True, help="Number of recent events to show")
def session_show(session_id: str, n_events: int) -> None:
    """Show a session's scope, artifacts, tool runs and recent events."""
    store, _ = _store()
    try:
        state = store.open(session_id)
    except StoreError as e:
        console.print(f"[red]{e}[/]")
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

        ev = Table(title=f"Recent events (last {n_events})", header_style="bold cyan")
        for col in ("#", "Time", "Actor", "Action", "Result"):
            ev.add_column(col)
        for e in state.events(limit=n_events):
            ev.add_row(str(e.seq), e.ts, e.actor, e.action, e.result)
        console.print(ev)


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
        console.print(f"[red]{e}[/]")
        sys.exit(1)
    with state:
        params = _coerce_params(tool, raw_params)
        result = ToolGateway(state).invoke(tool, params)

    if as_json:
        click.echo(json.dumps(result.to_dict(), indent=2))
    else:
        color = {"ok": "green", "denied": "red", "error": "red", "timeout": "yellow"}[result.status.value]
        console.print(f"[{color}]{result.status.value.upper()}[/] {result.tool} "
                      f"[dim]({result.invocation_id})[/]")
        console.print(result.summary)
        for w in result.warnings:
            console.print(f"[yellow]warning:[/] {w}")
        for a in result.artifacts:
            console.print(f"[dim]artifact:[/] {a}")
    sys.exit(0 if result.status is ToolStatus.OK else 1)
