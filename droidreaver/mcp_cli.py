"""`droidreaver mcp serve`: a read-only MCP server over stdio for one session (M8 slice 2)."""

from __future__ import annotations

import sys

import click

from droidreaver.session_cli import _open, _resolve, _store, err_console


@click.group("mcp")
def mcp_group() -> None:
    """Expose one assessment session to an MCP client (read-only)."""


@mcp_group.command("serve")
@click.argument("session_id", required=False)
def mcp_serve(session_id: str | None) -> None:
    """Serve SESSION_ID (default: the latest) over stdio to an MCP client.

    The client can run the session's read-only tools (APK, code, artifacts and,
    when a device is in scope, read-only device tools) and read the session's
    findings, coverage and report. Every call goes through the same gateway,
    scope checks and audit log as the CLI, recorded as actor `mcp`, and every
    result is redacted. Actions that change a device or the app are not
    offered; approve those in DroidReaver. Tools run only while the session
    accepts tool work (initializing or running), exactly as for `session tool`;
    resources are readable in any state.

    Tool output is sent to the MCP client and, from there, to whatever model
    the client uses. Example (Claude Code):

        claude mcp add droidreaver -- droidreaver mcp serve s-...
    """
    from droidreaver.assessment.mcp_server import McpServer, serve

    store, _ = _store()
    session_id = _resolve(store, session_id)  # messages go to stderr; stdout is the protocol
    with _open(store, session_id) as state:
        server = McpServer(state)
        err_console.print(f"[dim]droidreaver mcp: serving session {session_id} "
                          f"({len(server.tools)} read-only tools) on stdio[/]")
        for stream in (sys.stdin, sys.stdout):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace", newline="\n" if stream is sys.stdout else None)
            except (AttributeError, ValueError, OSError):
                pass  # not a reconfigurable text stream (e.g. under a test runner)
        try:
            serve(server, sys.stdin, sys.stdout)
        except KeyboardInterrupt:
            pass
