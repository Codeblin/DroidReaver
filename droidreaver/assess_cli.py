"""One-command assessment flow and guided model setup.

``droidreaver assess`` chains the session commands (init, run, report) for the
common case. ``droidreaver agent setup`` writes the ``[agent]`` config section.
The ``droidreaver session ...`` commands stay available for step-by-step use;
nothing here bypasses their confirmations, scope checks or budget rules.
"""

from __future__ import annotations

import os
import re
import sys
from decimal import Decimal, InvalidOperation
from pathlib import Path

import click
from rich.markup import escape
from rich.panel import Panel

from droidreaver.assessment.instructions import (
    Instruction,
    InstructionError,
    load_instructions,
    store_instructions,
)
from droidreaver.assessment.models import DEFAULT_DEPTH, Depth
from droidreaver.session_cli import console, session_init, session_report, session_run

_SAFE_NAME = re.compile(r"[^A-Za-z0-9._-]+")


def _provider_ready(budget_usd: str | None) -> None:
    """Fail before creating a session if the provider cannot be used."""
    from droidreaver.config import ensure_config, load_config
    from droidreaver.providers import ProviderError
    from droidreaver.assessment.agent import AgentLimits
    from droidreaver.providers.factory import build_provider, capability_issues, load_agent_settings

    ensure_config()
    try:
        settings = load_agent_settings(load_config())
        provider = build_provider(settings)
    except ProviderError as e:
        console.print(f"[red]{escape(str(e))}[/]")
        console.print("Set up the model provider with [cyan]droidreaver agent setup[/].")
        sys.exit(2)
    errors = [m for level, m in capability_issues(
        settings, provider.capabilities(), max_output_tokens=AgentLimits().max_output_tokens) if level == "error"]
    if errors:
        for m in errors:
            console.print(f"[red]{escape(m)}[/]")
        sys.exit(2)
    if budget_usd is not None and settings.pricing is None:
        console.print(
            f"[red]--budget-usd needs pricing for {escape(settings.model)}.[/] Add it with "
            "[cyan]droidreaver agent setup[/], or use [cyan]--max-tokens[/] instead."
        )
        sys.exit(2)




def _read_manifest_basics(apk: Path) -> tuple[str | None, str | None]:
    """Best-effort (package, version_name) read straight from the APK manifest.

    Used to pre-fill the pentest scope so the operator rarely types --package.
    The operator still confirms the package before anything runs; a filename or
    manifest never silently authorizes a target.
    """
    import zipfile

    from droidreaver.assessment.adapters.apk_manifest import MANIFEST, analyze
    from droidreaver.assessment.axml import parse

    try:
        with zipfile.ZipFile(apk) as zf:
            raw = zf.read(MANIFEST)
        rec, _ = analyze(parse(raw).root)
    except Exception:  # noqa: BLE001 - unreadable manifest just means we ask for --package
        return None, None
    version = rec.get("version_name")
    return (rec.get("package") or None), (str(version) if version is not None else None)


def _one_connected_device(package: str | None) -> tuple[str | None, bool, str]:
    """A single connected adb device to offer for the run, if there is exactly one.

    Returns (serial, app_installed, note). serial is None when there is not
    exactly one device (then the operator passes --device). Never raises: a
    missing or broken adb just means no device is offered.
    """
    from droidreaver.config import load_config
    from droidreaver.device import list_devices, list_installed_packages

    try:
        cfg = load_config()
        serials = list_devices(cfg)
    except Exception:  # noqa: BLE001 - no adb, no device: static-only run
        return None, False, ""
    if len(serials) != 1:
        note = (f"{len(serials)} devices connected; name one with --device" if serials
                else "no device connected; static-only run")
        return None, False, note
    serial = serials[0]
    installed = False
    if package:
        try:
            installed = package in list_installed_packages(cfg, serial, query=package)
        except Exception:  # noqa: BLE001
            installed = False
    return serial, installed, ""


@click.command("assess")
@click.argument("apk", type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.option("--package", "package_name", required=True, help="Authorized application ID, e.g. com.example.app")
@click.option("--authorized-by", required=True, help="Who authorized this test (person, ticket or program)")
@click.option("--note", default="", help="Authorization reference or rules of engagement")
@click.option("--device", "devices", multiple=True,
              help="Authorized device or emulator serial (repeatable); enables read-only device tools")
@click.option("--lab-host", "lab_hosts", multiple=True,
              help="In-scope backend host for active/network work (repeatable); e.g. api.example.com or "
                   "*.example.com. Sets network to lab-only. Default: no network.")
@click.option("--exclude", "exclusions", multiple=True,
              help="Explicitly out-of-scope host (repeatable); an exclusion always wins over an in-scope match")
@click.option("--depth", type=click.Choice([d.value for d in Depth]), default=DEFAULT_DEPTH.value,
              show_default=True, help="Thoroughness intent; never changes scope")
@click.option("--budget-usd", type=str, default=None, help="Money limit for model usage (USD); needs pricing")
@click.option("--max-tokens", type=click.IntRange(min=1), default=None, help="Token limit for model usage")
@click.option("--max-steps", type=click.IntRange(1, 200), default=40, show_default=True,
              help="Maximum model calls by the agent")
@click.option("--workers", "max_workers", type=click.IntRange(0, 8), default=0, show_default=True,
              help="Workers the agent may delegate tasks to; 0 disables delegation")
@click.option("--parallel", "max_parallel", type=click.IntRange(1, 4), default=1, show_default=True,
              help="Workers that may run at the same time (with --workers)")
@click.option("--instruction", "-i", "instruction", default=None,
              help="A free-text instruction for the agent and its workers (e.g. \"ignore intents\")")
@click.option("--instructions", "-I", "instructions_files", multiple=True,
              type=click.Path(exists=True, dir_okay=False, path_type=Path),
              help="A Markdown file of instructions, e.g. rules of engagement (repeatable)")
@click.option("--output", "-o", type=click.Path(dir_okay=False, path_type=Path), default=None,
              help="Report file (default: <package>-<session>-report.md in the current folder)")
@click.option("--allow-tool-install", "allow_tool_install", is_flag=True, default=False,
              help="Let the agent install registry-vetted analysis/decoder tools (operator-approved "
                   "per install; never device-mutating tooling). Off by default.")
@click.option("--yes", "-y", "assume_yes", is_flag=True,
              help="Confirm the scope and the data sent to the provider without prompting")
@click.pass_context
def assess(
    ctx: click.Context,
    apk: Path,
    package_name: str,
    authorized_by: str,
    note: str,
    devices: tuple[str, ...],
    lab_hosts: tuple[str, ...],
    exclusions: tuple[str, ...],
    depth: str,
    budget_usd: str | None,
    max_tokens: int | None,
    max_steps: int,
    max_workers: int,
    max_parallel: int,
    instruction: str | None,
    instructions_files: tuple[Path, ...],
    output: Path | None,
    allow_tool_install: bool,
    assume_yes: bool,
) -> None:
    """Assess an authorized APK in one go: create a session, run the agent, write the report.

    Same steps and confirmations as `session init`, `session run` and
    `session report`. A run that stops early (budget, steps, Ctrl+C) still gets
    a report; resume it with `droidreaver session run`.

    \b
    Example:
      droidreaver assess app.apk --package com.example.app --authorized-by "ticket 42" --budget-usd 0.50
      droidreaver assess app.apk --package com.example.app --authorized-by "lab" --device emulator-5554 --max-tokens 300000

    With --device, the agent also gets device tools for that serial only: the
    read-only tools run directly and the app-driving actions (start activity,
    broadcast, provider query, run-as, backup) are queued for your approval. The
    system probes the device first. The app must already be installed.
    """
    if budget_usd is None and max_tokens is None:
        raise click.UsageError("set a budget with --budget-usd or --max-tokens")
    instructions = _load_instructions(instruction, instructions_files)
    _provider_ready(budget_usd)

    console.rule("[bold cyan]1/3 Session")
    sid = ctx.invoke(
        session_init, apk=apk, package_name=package_name, authorized_by=authorized_by, note=note,
        devices=devices, lab_hosts=lab_hosts, exclusions=exclusions, depth=depth, budget_usd=budget_usd,
        max_tokens=max_tokens, allow_tool_install=allow_tool_install, assume_yes=assume_yes,
    )

    _store_instructions(sid, instructions)

    console.rule("[bold cyan]2/3 Agent run")
    try:
        ctx.invoke(session_run, session_id=sid, max_steps=max_steps, max_workers=max_workers,
                   max_parallel=max_parallel, assume_yes=assume_yes)
    except SystemExit as e:
        if e.code not in (0, None):
            console.print(f"Session [cyan]{sid}[/] was created but not run. Start it later with "
                          f"[cyan]droidreaver session run {sid}[/].")
            raise

    console.rule("[bold cyan]3/3 Report")
    if output is None:
        output = Path.cwd() / f"{_SAFE_NAME.sub('_', package_name)}-{sid}-report.md"
    ctx.invoke(session_report, session_id=sid, fmt="md", output=output)


@click.command("engage")
# Flags are GNU-style: a long --flag with a short -x alias. The old single-dash
# long forms (-target, -device, …) stay as hidden aliases so nothing documented
# breaks; Click matches a declared single-dash name exactly before short grouping.
@click.option("--target", "-t", "-target", "target", default=None,
              help="Package already installed on the device, or a path to an APK file")
@click.option("--demo", "demo", is_flag=True,
              help="Drive the live dashboard with scripted fake agents — no model, no device, no cost")
@click.option("--device", "-d", "-device", "device", default=None, help="Authorized device/emulator serial")
@click.option("--instruction", "-i", "-instruction", "instruction", default=None,
              help="A free-text instruction for the agent and its workers (e.g. \"ignore intents\")")
@click.option("--instructions", "-I", "-instructions", "instructions_files",
              type=click.Path(exists=True, dir_okay=False, path_type=Path), multiple=True,
              help="A Markdown file of instructions, e.g. rules of engagement (repeatable)")
@click.option("--basic", "-basic", "depth_flag", flag_value="basic", help="Basic depth")
@click.option("--extended", "-extended", "depth_flag", flag_value="extended", help="Extended depth")
@click.option("--deep", "-deep", "depth_flag", flag_value="deep", help="Deep depth")
@click.option("--authorized-by", "-authorized-by", "authorized_by", default=None,
              help="Who authorized this test (default: saved by `agent setup`)")
@click.option("--budget-usd", "-b", "-budget-usd", "budget_usd", default=None,
              help="USD budget (default: saved by `agent setup`)")
@click.option("--max-tokens", "-max-tokens", "max_tokens", type=click.IntRange(min=1), default=None,
              help="Token budget instead of USD")
@click.option("--workers", "-w", "-workers", "max_workers", type=click.IntRange(0, 8), default=3, show_default=True)
@click.option("--parallel", "-p", "-parallel", "max_parallel", type=click.IntRange(1, 4), default=2, show_default=True)
@click.option("--max-steps", "-max-steps", "max_steps", type=click.IntRange(1, 200), default=40, show_default=True)
@click.option("--no-lab", "-no-lab", "no_lab", is_flag=True, help="Keep per-action approvals even on a device")
@click.option("--allow-tool-install", "allow_tool_install", is_flag=True, default=False,
              help="Let the agent install registry-vetted analysis/decoder tools (approve each live in "
                   "the dashboard; never device-mutating tooling). Off by default.")
@click.option("--output", "-o", "output", type=click.Path(dir_okay=False, path_type=Path), default=None,
              help="Report file (default: <package>-<session>-report.pdf, password-locked)")
@click.option("--browser", "-browser", "browser", default=None, metavar="PATH",
              help="Browser to print the PDF with (default: DROIDREAVER_BROWSER, then an installed one)")
@click.option("--plain", is_flag=True, help="No live view; show a spinner only")
@click.option("--mask-provider", "-mask-provider", "mask_provider", is_flag=True,
              help="Mask secrets and personal data out of everything sent to the model provider (and the stored "
                   "transcript). Off by default: the agent reasons over the raw tool output.")
@click.option("--yes", "-y", "assume_yes", is_flag=True, help="Skip the single start prompt")
@click.pass_context
def engage(
    ctx: click.Context,
    target: str | None,
    demo: bool,
    device: str | None,
    instruction: str | None,
    instructions_files: tuple[Path, ...],
    depth_flag: str | None,
    authorized_by: str | None,
    budget_usd: str | None,
    max_tokens: int | None,
    max_workers: int,
    max_parallel: int,
    max_steps: int,
    no_lab: bool,
    allow_tool_install: bool,
    output: Path | None,
    browser: str | None,
    plain: bool,
    mask_provider: bool,
    assume_yes: bool,
) -> None:
    """Engage a target with the pentest agent — one command, one window.

    \b
    Examples:
      droidreaver engage --target com.dev.ai --device emulator-5544 --instruction "ignore intents" --basic
      droidreaver engage -t com.dev.ai -d emulator-5544 -I scope.md --extended
      droidreaver engage -t app.apk --deep
      droidreaver engage --demo        (drive the dashboard with no model or device)

    Flags are GNU-style: a long --flag with a short alias (-t target, -d device,
    -i instruction, -I instructions, -b budget-usd, -w workers, -p parallel).
    The older single-dash forms (-target, -device, …) still work.

    --target is a package installed on the device (its APK is pulled off the
    device) or a path to an APK file. With a device, the agent gets the device
    tools and runs in lab auto mode (in-scope actions run without a per-action
    prompt) unless -no-lab is given. Provider, model, budget and authorizer come
    from `droidreaver agent setup`; engage errors if the model is not set.
    """
    import tempfile

    from droidreaver.config import ensure_config, load_config

    if demo:
        _run_demo(plain)
        return

    if not target:
        raise click.UsageError("-target is required (a package on the device or an APK path). "
                               "Or try --demo to drive the dashboard with no model or device.")

    _require_ui(plain)

    ensure_config()
    cfg = load_config()
    agent_cfg = cfg.get("agent") if isinstance(cfg.get("agent"), dict) else {}
    if not agent_cfg.get("provider") or not agent_cfg.get("model"):
        raise click.UsageError(
            "no model configured. Run `droidreaver agent setup` first (it saves the provider, model, "
            "budget and authorizer engage uses).")

    instructions = _load_instructions(instruction, instructions_files)
    depth = depth_flag or "extended"

    # Resolve the target: an existing file is an APK path; otherwise a package on the device.
    apk_path: Path
    package_name: str
    target_path = Path(target)
    if target_path.is_file():
        apk_path = target_path
        pkg, version = _read_manifest_basics(apk_path)
        if not pkg:
            raise click.UsageError("could not read the package from the APK; this APK may be malformed")
        package_name = pkg
    else:
        from droidreaver.assessment.models import PACKAGE_RE

        if not PACKAGE_RE.match(target):
            raise click.UsageError(f"-target {target!r} is neither an existing APK file nor a valid package name")
        if not device:
            raise click.UsageError(f"-target {target} is a package: add -device <serial> so its APK can be pulled, "
                                   "or pass an APK file path instead")
        from droidreaver.device import DeviceError, pull_base_apk

        console.print(f"[dim]Pulling {escape(target)} from {escape(device)}…[/]")
        try:
            apk_path = pull_base_apk(load_config(), target, Path(tempfile.mkdtemp(prefix="dr-engage-")), device)
        except DeviceError as e:
            raise click.UsageError(str(e)) from None
        package_name = target
        _, version = _read_manifest_basics(apk_path)

    devices = (device,) if device else ()
    lab_auto = bool(devices) and not no_lab

    authorized_by = authorized_by or agent_cfg.get("authorized_by")
    if not authorized_by:
        if sys.stdin.isatty():
            authorized_by = click.prompt("Authorized by (who authorized this test)")
        else:
            raise click.UsageError("no authorizer: pass -authorized-by, or save one with `droidreaver agent setup`")

    if budget_usd is None and max_tokens is None:
        budget_usd = agent_cfg.get("default_budget_usd")
        if budget_usd is None:
            raise click.UsageError("no budget: pass -budget-usd or -max-tokens, or save a default with "
                                   "`droidreaver agent setup`")
    if budget_usd is not None:
        budget_usd = str(budget_usd)
    _provider_ready(budget_usd)

    _engage_summary(target, apk_path, package_name, version, authorized_by, devices, lab_auto, depth,
                    budget_usd, max_tokens, max_steps, max_workers, max_parallel, cfg, instructions)
    if not assume_yes:
        if not sys.stdin.isatty():
            console.print("[red]An engagement must be confirmed. Re-run interactively or pass -y.[/]")
            sys.exit(2)
        if not click.confirm("Start the engagement", default=False):
            console.print("[yellow]Not started.[/]")
            sys.exit(1)

    sid = ctx.invoke(
        session_init, apk=apk_path, package_name=package_name, authorized_by=authorized_by, note="",
        devices=devices, lab_hosts=(), exclusions=(), depth=depth, budget_usd=budget_usd,
        max_tokens=max_tokens, allow_tool_install=allow_tool_install, assume_yes=True, lab_auto=lab_auto, quiet=True,
    )
    _store_instructions(sid, instructions)
    console.print(f"[dim]Session [cyan]{sid}[/]. Watch from another terminal with "
                  f"[cyan]droidreaver session watch {sid}[/].[/]")

    try:
        ctx.invoke(session_run, session_id=sid, max_steps=max_steps, max_workers=max_workers,
                   max_parallel=max_parallel, assume_yes=True, plain=plain, quiet=True,
                   mask_provider=mask_provider)
    except SystemExit as e:
        if e.code not in (0, None):
            console.print(f"Session [cyan]{sid}[/] did not finish. Resume it with "
                          f"[cyan]droidreaver session run {sid}[/].")
            raise

    _engage_end_summary(sid)
    _engage_locked_report(ctx, sid, package_name, output, browser)


def _engage_end_summary(sid: str) -> None:
    """ROOT's short, results-only summary when the run ends (no detail; detail is the report)."""
    from droidreaver.assessment.live import render_summary, snapshot
    from droidreaver.session_cli import _store

    store, _cfg = _store()
    with store.open(sid) as state:
        console.print(render_summary(snapshot(state)))


def _ask_redact_report() -> bool:
    """Ask, right before the report is written, whether to redact secrets and personal
    data from it. Default (and the non-interactive answer) is no: the report then shows
    exactly what was found. Redaction is only ever for the final report, never for the
    live conversation during the engagement."""
    if not sys.stdin.isatty():
        return False
    return click.confirm("Redact secrets and personal data from the report?", default=False)


def _engage_locked_report(ctx: click.Context, sid: str, package_name: str, output: Path | None,
                          browser: str | None) -> None:
    """Write the report as a password-locked PDF (random password, shown once).

    Asks first whether to redact the report (default no → the full findings). Falls back
    to a Markdown report when no browser is available to print the PDF, or when pypdf is
    not installed, and says so.
    """
    from droidreaver.assessment.client_report import for_audience, render_html
    from droidreaver.assessment.models import Event
    from droidreaver.assessment.pdf import PdfError, encrypt_pdf, find_browser, generate_password, html_to_pdf
    from droidreaver.assessment.report import build_report, render_markdown
    from droidreaver.session_cli import _store

    stem = f"{_SAFE_NAME.sub('_', package_name)}-{sid}-report"
    redact_secrets = _ask_redact_report()
    kind_label = "redacted" if redact_secrets else "full (unredacted)"
    try:
        browser_path = find_browser(browser)
    except PdfError:
        browser_path = None

    store, _cfg = _store()
    with store.open(sid) as state:
        report = for_audience(build_report(state), "internal", redact_secrets=redact_secrets)

        # No browser (or PDF printing failed): write the report as unlocked Markdown.
        def _write_markdown(reason: str | None) -> None:
            md_out = output if (output and output.suffix == ".md") else Path.cwd() / f"{stem}.md"
            md_out.write_text(render_markdown(report), encoding="utf-8")
            note = f"[yellow]{reason}[/] " if reason else ""
            console.print(f"{note}Report written to {md_out} [dim](Markdown, unlocked, {kind_label})[/].")
            state.add_event(Event(session_id=sid, actor="operator", action="report.rendered", result="ok",
                                  data={"path": str(md_out), "format": "md", "redacted": redact_secrets,
                                        "redactions": report["redactions"]}))

        if browser_path is None:
            _write_markdown("No browser found to print a PDF, so the report is Markdown. "
                            "Install Edge/Chrome/Chromium for the password-locked PDF.")
            return

        pdf_out = output if (output and output.suffix == ".pdf") else Path.cwd() / f"{stem}.pdf"
        try:
            printed = html_to_pdf(render_html(report), browser_path)
            password = generate_password()
            locked = encrypt_pdf(printed.data, password)
        except PdfError as e:
            _write_markdown(f"Could not produce the locked PDF ({escape(str(e))}); writing Markdown instead.")
            return
        pdf_out.write_bytes(locked)
        # Persist the key so a frozen or closed window can never trap it: a sidecar file
        # next to the PDF, and the session store itself (retrievable with
        # `droidreaver session report-key <sid>`). This trades some of the locked PDF's
        # secrecy for never locking the operator out of their own report; the same report
        # also regenerates unlocked from the store via `droidreaver session report`.
        key_out = pdf_out.with_suffix(pdf_out.suffix + ".key.txt")
        try:
            key_out.write_text(
                f"Password for {pdf_out.name}:\n{password}\n\n"
                "This PDF is AES-256 encrypted; this file holds its password so you are not\n"
                "locked out. Delete this file if you want the PDF to stay secret. The same\n"
                f"report also regenerates unlocked with: droidreaver session report {sid}\n",
                encoding="utf-8")
            key_note = f"\n[bold]Key file[/]  {key_out}"
        except OSError as e:
            key_out = None
            key_note = f"\n[yellow]Could not write the key file ({escape(str(e))}).[/]"
        state.add_event(Event(session_id=sid, actor="operator", action="report.locked", result="ok",
                              data={"path": str(pdf_out), "encrypted": True, "password": password,
                                    "key_file": str(key_out) if key_out else None,
                                    "redacted": redact_secrets, "redactions": report["redactions"]}))
    console.print(Panel(
        f"[bold]Report[/]    {pdf_out}  [dim]({kind_label})[/]\n[bold]Password[/]  [bold cyan]{password}[/]{key_note}\n"
        "[dim]The PDF is encrypted. The password is saved in the key file above and in the\n"
        "session, so you can recover it with 'droidreaver session report-key " + sid + "'. "
        "The report\nalso regenerates unlocked with 'droidreaver session report " + sid + "'.[/]",
        title="Password-locked report", border_style="green"))


def _require_ui(plain: bool) -> None:
    """Engage's live view needs Textual; error clearly if it is missing (unless --plain)."""
    if plain:
        return
    from droidreaver.assessment import tui

    if not tui.available():
        raise click.UsageError(tui.INSTALL_HINT)


def _run_demo(plain: bool) -> None:
    """Drive the engage dashboard with scripted fake agents — no model, no device, no cost."""
    import threading

    from droidreaver.assessment import tui

    if plain or not tui.available():
        from droidreaver.assessment.demo import run_demo as _rich_demo

        if not plain and not tui.available():
            console.print(f"[yellow]{escape(tui.INSTALL_HINT)}[/] Showing the basic demo instead.")
        _rich_demo(console, plain=plain)
        return

    from droidreaver.assessment.demo import DemoWorld, _script

    world = DemoWorld()
    stop = threading.Event()
    tui.run_demo(world, script=lambda: _script(world, stop), stop_event=stop)


def _load_instructions(instruction: str | None, files: tuple[Path, ...]) -> list[Instruction]:
    """Read the instructions before anything is created, so a bad file stops the command early."""
    try:
        return load_instructions(instruction, files)
    except InstructionError as e:
        raise click.UsageError(str(e)) from None


def _store_instructions(sid: str, items: list[Instruction]) -> None:
    from droidreaver.session_cli import _store

    store, _cfg = _store()
    with store.open(sid) as state:
        store_instructions(state, items)


def _instruction_rows(items: list[Instruction]) -> list[str]:
    return [f"[bold]Instruction[/]    "
            + escape(i.label if i.name else (i.text if len(i.text) < 100 else i.text[:97] + "…"))
            for i in items]


def _engage_summary(target, apk_path, package_name, version, authorized_by, devices, lab_auto, depth,
                    budget_usd, max_tokens, max_steps, max_workers, max_parallel, cfg, instructions) -> None:
    agent_cfg = cfg.get("agent") if isinstance(cfg.get("agent"), dict) else {}
    provider = agent_cfg.get("provider", "?")
    model = agent_cfg.get("model", "?")
    budget = f"${budget_usd}" if budget_usd is not None else (f"{max_tokens:,} tokens" if max_tokens else "no limit")
    rows = [
        f"[bold]Target[/]         {escape(package_name)}" + (f"  v{escape(version)}" if version else ""),
        f"[bold]Source[/]         {escape(str(apk_path))}",
        f"[bold]Authorized by[/]  {escape(authorized_by)}",
        f"[bold]Provider[/]       {escape(provider)} / {escape(model)}",
        f"[bold]Depth[/]          {depth}",
        f"[bold]Budget[/]         {budget}",
        f"[bold]Agents[/]         root + up to {max_workers} worker(s), {min(max_parallel, max_workers)} at a time"
        if max_workers else f"[bold]Agents[/]         root only",
    ]
    if devices:
        rows.append(f"[bold]Device[/]         {', '.join(devices)}"
                    + ("  [yellow](lab auto mode: in-scope actions run without asking, each logged)[/]"
                       if lab_auto else "  (each device action waits for your approval)"))
    else:
        rows.append("[bold]Device[/]         none (static analysis only)")
    rows += _instruction_rows(instructions)
    rows.append("[bold]Sent[/]           tool results about this app"
                + (" and the authorized device" if devices else "") + ", redacted for secrets, to the provider")
    console.print(Panel("\n".join(rows), title="DroidReaver engagement", border_style="cyan"))


@click.command("pentest")
@click.argument("apk", type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.option("--package", "package_name", default=None,
              help="Application ID to test (default: read from the APK manifest)")
@click.option("--authorized-by", default=None,
              help="Who authorized this test (default: saved by `agent setup`)")
@click.option("--note", default="", help="Authorization reference or rules of engagement")
@click.option("--device", "devices", multiple=True,
              help="Authorized device/emulator serial (repeatable); default: the one connected device, if any")
@click.option("--no-device", is_flag=True, help="Static-only run; ignore any connected device")
@click.option("--lab/--no-lab", "lab", default=None,
              help="Lab auto mode: run in-scope device actions without asking (default: on when a device is used)")
@click.option("--depth", type=click.Choice([d.value for d in Depth]), default="extended", show_default=True,
              help="Thoroughness intent; never changes scope")
@click.option("--budget-usd", type=str, default=None,
              help="Money limit for model usage (USD); default: saved by `agent setup`")
@click.option("--max-tokens", type=click.IntRange(min=1), default=None, help="Token limit instead of a USD budget")
@click.option("--max-steps", type=click.IntRange(1, 200), default=40, show_default=True,
              help="Maximum model calls by the agent")
@click.option("--workers", "max_workers", type=click.IntRange(0, 8), default=3, show_default=True,
              help="Workers the agent may delegate to; 0 disables delegation")
@click.option("--parallel", "max_parallel", type=click.IntRange(1, 4), default=2, show_default=True,
              help="Workers that may run at the same time")
@click.option("--instruction", "-i", "instruction", default=None,
              help="A free-text instruction for the agent and its workers (e.g. \"ignore intents\")")
@click.option("--instructions", "-I", "instructions_files", multiple=True,
              type=click.Path(exists=True, dir_okay=False, path_type=Path),
              help="A Markdown file of instructions, e.g. rules of engagement (repeatable)")
@click.option("--output", "-o", type=click.Path(dir_okay=False, path_type=Path), default=None,
              help="Report file (default: <package>-<session>-report.md in the current folder)")
@click.option("--plain", is_flag=True, help="No live view; show a spinner only")
@click.option("--yes", "-y", "assume_yes", is_flag=True, help="Skip the single start prompt")
@click.pass_context
def pentest(
    ctx: click.Context,
    apk: Path,
    package_name: str | None,
    authorized_by: str | None,
    note: str,
    devices: tuple[str, ...],
    no_device: bool,
    lab: bool | None,
    depth: str,
    budget_usd: str | None,
    max_tokens: int | None,
    max_steps: int,
    max_workers: int,
    max_parallel: int,
    instruction: str | None,
    instructions_files: tuple[Path, ...],
    output: Path | None,
    plain: bool,
    assume_yes: bool,
) -> None:
    """Pentest an authorized APK in one command.

    Reads the package from the APK, takes the provider, budget and
    "authorized by" saved by `droidreaver agent setup`, offers the one
    connected device (with lab auto mode so in-scope device actions run
    without per-action prompts), runs the agent with a live view and writes
    the report. One confirmation unless you pass -y.

    \b
    Example:
      droidreaver pentest app.apk
      droidreaver pentest app.apk --device emulator-5554 --budget-usd 1.00
      droidreaver pentest app.apk --no-device --depth basic

    Every flag of `session init`/`run`/`report` is available here as an
    override; the step-by-step `session ...` commands still work unchanged.
    """
    from droidreaver.config import ensure_config, load_config

    instructions = _load_instructions(instruction, instructions_files)

    ensure_config()
    cfg = load_config()
    agent_cfg = cfg.get("agent") if isinstance(cfg.get("agent"), dict) else {}

    manifest_pkg, version = _read_manifest_basics(apk)
    package_name = package_name or manifest_pkg
    if not package_name:
        raise click.UsageError(
            "could not read the package from the APK; name it with --package")

    authorized_by = authorized_by or agent_cfg.get("authorized_by")
    if not authorized_by:
        if sys.stdin.isatty():
            authorized_by = click.prompt("Authorized by (who authorized this test)")
        else:
            raise click.UsageError(
                "no authorizer: pass --authorized-by, or save one with `droidreaver agent setup`")

    if budget_usd is None and max_tokens is None:
        budget_usd = agent_cfg.get("default_budget_usd")
        if budget_usd is None:
            raise click.UsageError(
                "no budget: pass --budget-usd or --max-tokens, or save a default with `droidreaver agent setup`")
    if budget_usd is not None:
        budget_usd = str(budget_usd)

    _provider_ready(budget_usd)

    device_note = ""
    if no_device:
        devices = ()
    elif not devices:
        serial, installed, device_note = _one_connected_device(package_name)
        if serial is not None:
            devices = (serial,)
            if not installed:
                device_note = (f"{package_name} is not installed on {serial}; install it for device checks, "
                               "or the run stays static")

    lab_auto = bool(devices) if lab is None else (lab and bool(devices))

    _pentest_summary(apk, package_name, version, authorized_by, devices, lab_auto,
                     depth, budget_usd, max_tokens, max_steps, max_workers, max_parallel, cfg, device_note,
                     instructions)
    if not assume_yes:
        if not sys.stdin.isatty():
            console.print("[red]A pentest must be confirmed. Re-run interactively or pass --yes.[/]")
            sys.exit(2)
        if not click.confirm("Start the pentest", default=False):
            console.print("[yellow]Not started.[/]")
            sys.exit(1)

    sid = ctx.invoke(
        session_init, apk=apk, package_name=package_name, authorized_by=authorized_by, note=note,
        devices=devices, lab_hosts=(), exclusions=(), depth=depth, budget_usd=budget_usd,
        max_tokens=max_tokens, assume_yes=True, lab_auto=lab_auto, quiet=True,
    )
    _store_instructions(sid, instructions)
    console.print(f"[dim]Session [cyan]{sid}[/]. Watch from another terminal with "
                  f"[cyan]droidreaver session watch {sid}[/].[/]")

    try:
        ctx.invoke(session_run, session_id=sid, max_steps=max_steps, max_workers=max_workers,
                   max_parallel=max_parallel, assume_yes=True, plain=plain, quiet=True)
    except SystemExit as e:
        if e.code not in (0, None):
            console.print(f"Session [cyan]{sid}[/] was created but did not finish. Resume it with "
                          f"[cyan]droidreaver session run {sid}[/].")
            raise

    if output is None:
        output = Path.cwd() / f"{_SAFE_NAME.sub('_', package_name)}-{sid}-report.md"
    ctx.invoke(session_report, session_id=sid, fmt="md", output=output)


def _pentest_summary(apk, package_name, version, authorized_by, devices, lab_auto, depth,
                     budget_usd, max_tokens, max_steps, max_workers, max_parallel, cfg, device_note,
                     instructions) -> None:
    agent_cfg = cfg.get("agent") if isinstance(cfg.get("agent"), dict) else {}
    provider = agent_cfg.get("provider", "?")
    model = agent_cfg.get("model", "?")
    if budget_usd is not None:
        budget = f"${budget_usd}"
    elif max_tokens is not None:
        budget = f"{max_tokens:,} tokens"
    else:
        budget = "no limit"
    rows = [
        f"[bold]APK[/]            {apk}",
        f"[bold]Package[/]        {escape(package_name)}" + (f"  v{escape(version)}" if version else ""),
        f"[bold]Authorized by[/]  {escape(authorized_by)}",
        f"[bold]Provider[/]       {escape(provider)} / {escape(model)}",
        f"[bold]Depth[/]          {depth}",
        f"[bold]Budget[/]         {budget}",
        f"[bold]Steps[/]          up to {max_steps} model calls"
        + (f", up to {max_workers} worker(s), {min(max_parallel, max_workers)} at a time"
           if max_workers else ""),
    ]
    if devices:
        rows.append(f"[bold]Device[/]         {', '.join(devices)}"
                    + ("  [yellow](lab auto mode: in-scope actions run without asking, each logged)[/]"
                       if lab_auto else "  (each device action waits for your approval)"))
    else:
        rows.append("[bold]Device[/]         none (static analysis only)")
    rows += _instruction_rows(instructions)
    rows.append("[bold]Sent[/]           tool results about this APK"
                + (" and the authorized device" if devices else "")
                + ", redacted for secrets, to the provider above")
    if device_note:
        rows.append(f"[dim]{escape(device_note)}[/]")
    console.print(Panel("\n".join(rows), title="DroidReaver pentest", border_style="cyan"))


# -- agent setup ------------------------------------------------------------------

PROVIDERS = ("zai", "anthropic", "openai", "openrouter", "local", "openai-compatible", "mock")

DEFAULT_MODELS = {"zai": "glm-4.6", "anthropic": "claude-opus-5-5"}

# Suggested prices for `agent setup` only (maintainer decision, revises D6). They are
# copied into droidreaver.toml, which stays the only source used for accounting, so a
# price change never silently alters an existing config. USD per 1M tokens.
PRICES_CHECKED = {"zai": "2026-12-13", "anthropic": "2026-11-03"}
PRICES_SOURCE = {
    "zai": "https://docs.z.ai/guides/overview/pricing",
    "anthropic": "https://platform.claude.com/docs/en/about-claude/pricing",
}
KNOWN_PRICES: dict[str, dict[str, dict[str, str]]] = {
    "anthropic": {
        "claude-opus-5-5": {"input": "4", "cached": "0.2", "output": "20"},
        "claude-sonnet-5-5": {"input": "2", "cached": "0.1", "output": "10"},
        "claude-fable-5-2": {"input": "8", "cached": "0.2", "output": "40"},
    },
    "zai": {
        "glm-4.6": {"input": "0.6", "cached": "0.11", "output": "2.2"},
        "glm-4.7": {"input": "0.6", "cached": "0.11", "output": "2.2"},
        "glm-4.5": {"input": "0.6", "cached": "0.11", "output": "2.2"},
        "glm-4.5-air": {"input": "0.2", "cached": "0.03", "output": "1.1"},
    },
}


def _price(value: str | None, name: str, *, required: bool) -> float | None:
    if value is None or str(value).strip() == "":
        if required:
            raise click.BadParameter("a price is required", param_hint=name)
        return None
    try:
        d = Decimal(str(value).strip())
    except InvalidOperation:
        raise click.BadParameter(f"not a number: {value!r}", param_hint=name) from None
    if d < 0:
        raise click.BadParameter("must not be negative", param_hint=name)
    return float(d)


@click.group("agent")
def agent_group() -> None:
    """Model provider setup for the analysis agent."""


@agent_group.command("setup")
@click.option("--provider", type=click.Choice(PROVIDERS), default=None, help="Model provider")
@click.option("--model", default=None, help="Model name, e.g. glm-4.6")
@click.option("--base-url", default=None,
              help="API base URL (required for openai-compatible; for local, e.g. http://localhost:1234/v1)")
@click.option("--input-price", default=None, help="USD per 1M input tokens")
@click.option("--output-price", default=None, help="USD per 1M output tokens")
@click.option("--cached-price", default=None, help="USD per 1M cached input tokens (optional)")
@click.option("--no-pricing", is_flag=True, help="Skip pricing (token budgets only)")
@click.option("--authorized-by", default=None, help="Default authorizer for `pentest` (who authorized the tests)")
@click.option("--default-budget-usd", default=None, help="Default USD budget for `pentest`")
@click.option("--yes", "-y", "assume_yes", is_flag=True, help="Replace an existing [agent] section without asking")
def agent_setup(
    provider: str | None,
    model: str | None,
    base_url: str | None,
    input_price: str | None,
    output_price: str | None,
    cached_price: str | None,
    no_pricing: bool,
    authorized_by: str | None,
    default_budget_usd: str | None,
    assume_yes: bool,
) -> None:
    """Write the [agent] section of droidreaver.toml (asks for anything not given).

    For known Z.ai and Anthropic models the prices are filled in from the
    provider's pricing page (date shown); check them, and override with
    --input-price etc. They are copied into the config, which is what
    accounting uses. The local provider (Ollama by default, LM Studio with
    --base-url) is priced at 0 and needs no key. API keys are never written to
    the config: set the environment variable this command names.
    """
    from droidreaver.config import (
        config_path_of,
        ensure_config,
        load_config,
        save_config,
    )
    from droidreaver.providers.factory import PRESETS

    interactive = sys.stdin.isatty()
    ensure_config()
    cfg = load_config()
    existing = cfg.get("agent") if isinstance(cfg.get("agent"), dict) else None
    if existing and existing.get("provider") and not assume_yes:
        console.print(f"Current: provider {existing.get('provider')}, model {existing.get('model')}")
        if not interactive or not click.confirm("Replace the current [agent] settings", default=False):
            console.print("[yellow]Unchanged.[/] Pass --yes to replace them non-interactively.")
            sys.exit(1)

    def ask(value, prompt, **kw):
        if value is not None:
            return value
        if not interactive:
            if "default" in kw:
                return kw["default"]
            raise click.UsageError(f"{prompt} is required when not running interactively")
        return click.prompt(prompt, **kw)

    provider = ask(provider, "Provider", type=click.Choice(PROVIDERS), default="zai")
    model = ask(model, "Model", default=DEFAULT_MODELS.get(provider))
    section: dict = {"provider": provider, "model": model}
    if provider == "openai-compatible":
        base_url = ask(base_url, "API base URL (https://...)")
    if base_url:
        from droidreaver.providers import ProviderError
        from droidreaver.providers.openai_compat import check_base_url

        try:
            check_base_url(provider, base_url, allow_loopback_http=provider == "local")
        except ProviderError as e:
            raise click.BadParameter(str(e), param_hint="--base-url") from None
        section["base_url"] = base_url

    if provider == "local" and input_price is None and not no_pricing:
        # A model on this machine costs nothing per token; token budgets still apply.
        input_price, output_price = "0", output_price or "0"

    if provider != "mock" and not no_pricing:
        known = KNOWN_PRICES.get(provider, {}).get(str(model).lower()) if input_price is None else None
        if known:
            console.print(f"Known prices for {escape(model)} (USD per 1M tokens, checked "
                          f"{PRICES_CHECKED[provider]} at "
                          f"{PRICES_SOURCE[provider]}): input {known['input']}, cached {known['cached']}, "
                          f"output {known['output']}. Check them; prices change.")
            if not interactive:
                input_price, output_price = known["input"], output_price or known["output"]
                cached_price = cached_price if cached_price is not None else known["cached"]
        elif interactive and input_price is None:
            console.print("Prices in USD per 1 million tokens, from the provider's current pricing page. "
                          "Leave input empty to skip pricing (token budgets only).")
        inp = _price(ask(input_price, "Input price", default=known["input"] if known else ""),
                     "--input-price", required=False)
        if inp is not None:
            out = _price(ask(output_price, "Output price", **({"default": known["output"]} if known else {})),
                         "--output-price", required=True)
            cached = _price(ask(cached_price, "Cached input price (empty if not offered)",
                                default=known["cached"] if known else ""),
                            "--cached-price", required=False)
            pricing = {"input_per_mtok": inp, "output_per_mtok": out}
            if cached is not None:
                pricing["cached_input_per_mtok"] = cached
            section["pricing"] = {model: pricing}

    existing_section = existing or {}
    authorized_by = authorized_by if authorized_by is not None else existing_section.get("authorized_by")
    if authorized_by is None and interactive:
        authorized_by = click.prompt("Default 'authorized by' for pentest (who authorized the tests)",
                                     default=existing_section.get("authorized_by", ""), show_default=False) or None
    if authorized_by:
        section["authorized_by"] = str(authorized_by).strip()

    default_budget = default_budget_usd if default_budget_usd is not None else existing_section.get("default_budget_usd")
    if default_budget is None and interactive:
        default_budget = click.prompt("Default pentest budget in USD (empty to set one each run)",
                                      default=str(existing_section.get("default_budget_usd", "")),
                                      show_default=False) or None
    if default_budget:
        _price(str(default_budget), "--default-budget-usd", required=False)  # validate it is a number
        section["default_budget_usd"] = str(default_budget).strip()

    cfg["agent"] = section
    path = save_config(cfg)
    lines = [f"[bold]Provider[/]  {provider}", f"[bold]Model[/]     {model}"]
    if "pricing" in section:
        p = section["pricing"][model]
        lines.append(f"[bold]Pricing[/]   in ${p['input_per_mtok']} / out ${p['output_per_mtok']}"
                     + (f" / cached ${p['cached_input_per_mtok']}" if "cached_input_per_mtok" in p else "")
                     + " per 1M tokens")
    else:
        lines.append("[bold]Pricing[/]   none: use --max-tokens budgets")
    if "authorized_by" in section:
        lines.append(f"[bold]Authorizer[/] {section['authorized_by']}  [dim](default for pentest)[/]")
    if "default_budget_usd" in section:
        lines.append(f"[bold]Budget[/]     ${section['default_budget_usd']}  [dim](default for pentest)[/]")
    lines.append(f"[bold]Saved to[/]  {config_path_of(cfg) if path is None else path}")
    console.print(Panel("\n".join(lines), title="Agent settings", border_style="cyan"))

    if provider in PRESETS and not PRESETS[provider].requires_key:
        console.print("No API key needed. Start the local server and load a model that supports tool calls.")
    elif provider in PRESETS:
        env = PRESETS[provider].key_env
        if os.environ.get(env):
            console.print(f"[green]{env} is set.[/]")
        else:
            console.print(f"[yellow]{env} is not set.[/] Set it in your shell before running an assessment:")
            console.print(f"  cmd (this window):         [cyan]set {env}=<your key>[/]")
            console.print(f"  PowerShell (this window):  [cyan]$env:{env} = \"<your key>\"[/]")
            console.print(f"  PowerShell (permanent):    [cyan]setx {env} \"<your key>\"[/]  (open a new window after)")
            console.print(f"  bash/zsh:                  [cyan]export {env}=<your key>[/]")
    console.print("Next: [cyan]droidreaver pentest <apk>[/]  (or the step-by-step [cyan]session[/] commands)")
