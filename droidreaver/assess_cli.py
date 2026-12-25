"""The run command (`engage`) and guided model setup.

``droidreaver engage`` chains the session commands (init, run, report) and is the
only command that does so; its flags decide scope, depth, budget and output.
``droidreaver agent setup`` writes the ``[agent]`` config section. The
``droidreaver session ...`` commands stay available for step-by-step use; nothing
here bypasses their scope checks or budget rules.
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
from droidreaver.session_cli import (
    NO_WORKER_LIMIT,
    agents_text,
    console,
    session_init,
    session_run,
    web_dashboard,
)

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

    Used to fill in the scope so the operator rarely types --package.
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


def _resolve_devices(devices: tuple[str, ...]) -> tuple[str, ...]:
    """The device serials in scope: duplicates dropped, ``auto`` replaced by the one connected device.

    Devices are only ever used when named (or asked for with ``auto``), because a device in
    scope turns on lab auto mode.
    """
    devices = tuple(dict.fromkeys(devices))
    if "auto" not in devices:
        return devices
    if len(devices) > 1:
        raise click.UsageError("--device auto cannot be combined with a named device")
    from droidreaver.config import load_config
    from droidreaver.device import DeviceError, list_devices

    try:
        serials = list_devices(load_config())
    except (DeviceError, OSError) as e:
        raise click.UsageError(f"--device auto: could not list devices: {e}") from None
    if len(serials) != 1:
        found = f"{len(serials)} devices are connected ({', '.join(serials)})" if serials else "no device is connected"
        raise click.UsageError(f"--device auto needs exactly one connected device, but {found}; "
                               "name one with --device SERIAL, or leave --device out for a static run")
    return (serials[0],)


@click.command("engage")
# Flags are GNU-style: a long --flag with a short -x alias. The old single-dash
# long forms (-target, -device, …) stay as hidden aliases so nothing documented
# breaks; Click matches a declared single-dash name exactly before short grouping.
@click.option("--target", "-t", "-target", "target", default=None,
              help="Package already installed on the device, or a path to an APK file")
@click.option("--demo", "demo", is_flag=True,
              help="Drive the live dashboard with scripted fake agents — no model, no device, no cost")
@click.option("--package", "package_override", default=None,
              help="Application ID to authorize for an APK target (default: read from its manifest)")
@click.option("--also-package", "also_packages", multiple=True,
              help="Additional authorized application ID (repeatable); the agent may act on these too")
@click.option("--device", "-d", "-device", "devices", multiple=True,
              help="Authorized device/emulator serial (repeatable), or 'auto' for the one connected device. "
                   "Without it the run is static and no device is touched")
@click.option("--lab-host", "lab_hosts", multiple=True,
              help="Pre-authorized backend host (repeatable); e.g. api.example.com or *.example.com. Makes the "
                   "policy a strict allow-list. Default: the agent proposes hosts it discovers for per-call approval")
@click.option("--no-network", "no_network", is_flag=True, default=False,
              help="No network egress at all: the agent cannot test any backend host (overrides the default)")
@click.option("--exclude", "exclusions", multiple=True,
              help="Explicitly out-of-scope host (repeatable); an exclusion always wins over an in-scope match")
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
@click.option("--note", default="", help="Authorization reference, e.g. a ticket (kept in the scope and report)")
@click.option("--budget-usd", "-b", "-budget-usd", "budget_usd", default=None,
              help="USD budget, a hard limit; 'none' for no limit (default: the one saved by `agent setup`, "
                   "otherwise no limit)")
@click.option("--max-tokens", "-max-tokens", "max_tokens", type=click.IntRange(min=1), default=None,
              help="Token budget instead of USD")
@click.option("--workers", "-w", "-workers", "max_workers", type=click.IntRange(min=0), default=None,
              help="Most workers the run may start; 0 turns them off (default: no limit)")
@click.option("--parallel", "-p", "-parallel", "max_parallel", type=click.IntRange(min=0), default=0,
              help="Most workers that run at the same time (default: no limit)")
@click.option("--max-steps", "-max-steps", "max_steps", type=click.IntRange(min=1), default=None,
              help="Stop the main agent after this many model calls (default: no limit)")
@click.option("--no-lab", "-no-lab", "no_lab", is_flag=True, help="Keep per-action approvals even on a device")
@click.option("--allow-tool-install", "allow_tool_install", is_flag=True, default=False,
              help="Let the agent install registry-vetted analysis/decoder tools (approve each live in "
                   "the dashboard; never device-mutating tooling). Off by default.")
@click.option("--screenshots", "screenshots", is_flag=True, default=False,
              help="Let the agent take pictures of the target app's screen as evidence for the report. "
                   "Needs a --device. Off by default.")
@click.option("--output", "-o", "output", type=click.Path(dir_okay=False, path_type=Path), default=None,
              help="Report file: .pdf (password-locked) or .md (Markdown, unlocked). "
                   "Default: <package>-<session>-report.pdf")
@click.option("--redact-report/--no-redact-report", "redact_report", default=None,
              help="Mask secrets and personal data in the report, or not, without asking at the end "
                   "(default: ask in a terminal, otherwise not masked)")
@click.option("--browser", "-browser", "browser", default=None, metavar="PATH",
              help="Browser to print the PDF with (default: DROIDREAVER_BROWSER, then an installed one)")
@click.option("--plain", is_flag=True, help="No live view; show a spinner only")
@click.option("--mask-provider", "-mask-provider", "mask_provider", is_flag=True,
              help="Mask secrets and personal data out of everything sent to the model provider (and the stored "
                   "transcript). Off by default: the agent reasons over the raw tool output.")
@click.option("--web/--no-web", "web", default=None,
              help="Serve the web dashboard for this run on 127.0.0.1 and print its link "
                   "(default: on with the live view, off with --plain)")
@click.option("--web-port", type=click.IntRange(1, 65535), default=None,
              help="Port for the web dashboard (default: 8765, or a free one when it is taken)")
@click.option("--yes", "-y", "assume_yes", is_flag=True, help="Skip the single start prompt")
@click.pass_context
def engage(
    ctx: click.Context,
    target: str | None,
    demo: bool,
    package_override: str | None,
    also_packages: tuple[str, ...],
    devices: tuple[str, ...],
    lab_hosts: tuple[str, ...],
    no_network: bool,
    exclusions: tuple[str, ...],
    instruction: str | None,
    instructions_files: tuple[Path, ...],
    depth_flag: str | None,
    authorized_by: str | None,
    note: str,
    budget_usd: str | None,
    max_tokens: int | None,
    max_workers: int | None,
    max_parallel: int,
    max_steps: int | None,
    no_lab: bool,
    allow_tool_install: bool,
    screenshots: bool,
    output: Path | None,
    redact_report: bool | None,
    browser: str | None,
    plain: bool,
    mask_provider: bool,
    web: bool | None,
    web_port: int | None,
    assume_yes: bool,
) -> None:
    """Engage a target with the pentest agent — one command, one window.

    \b
    Examples:
      droidreaver engage --target com.dev.ai --device emulator-5544 --instruction "ignore intents" --basic
      droidreaver engage -t com.dev.ai -d emulator-5544 -I scope.md --extended
      droidreaver engage -t app.apk --deep
      droidreaver engage -t app.apk -d auto --lab-host api.example.com
      droidreaver engage -t app.apk --plain -y -o report.md --no-redact-report   (unattended)
      droidreaver engage --demo        (drive the dashboard with no model or device)

    Flags are GNU-style: a long --flag with a short alias (-t target, -d device,
    -i instruction, -I instructions, -b budget-usd, -w workers, -p parallel).
    The older single-dash forms (-target, -device, …) still work.

    --target is a package installed on the device (its APK is pulled off the
    device) or a path to an APK file. With a device, the agent gets the device
    tools and runs in lab auto mode (in-scope actions run without a per-action
    prompt) unless --no-lab is given. Provider, model, budget and authorizer come
    from `droidreaver agent setup`; engage errors if the model is not set.

    The run ends when the scope is exhausted or a budget you set is used up. In
    the dashboard you can then write to any agent to start it again; the report
    is written when you close it. A run that stops early still gets a
    report; resume it with `droidreaver session run`.

    With the live view the run can also be followed in the browser, on this machine
    only, with the same controls and report downloads. Click the link in the view or
    press Ctrl+O to open it (--no-web turns it off).
    """
    import tempfile

    from droidreaver.config import ensure_config, load_config

    if demo:
        _run_demo(plain, web=web is not False, web_port=web_port)
        return

    if not target:
        raise click.UsageError("-target is required (a package on the device or an APK path). "
                               "Or try --demo to drive the dashboard with no model or device.")

    _require_ui(plain)
    if output is not None and output.suffix.lower() not in (".pdf", ".md"):
        raise click.UsageError("--output must end in .pdf (password-locked) or .md (Markdown). For other formats "
                               "run `droidreaver session report --format ...` afterwards")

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
    devices = _resolve_devices(devices)
    apk_path: Path
    package_name: str
    target_path = Path(target)
    if target_path.is_file():
        apk_path = target_path
        pkg, version = _read_manifest_basics(apk_path)
        if not (package_override or pkg):
            raise click.UsageError("could not read the package from the APK; name it with --package")
        package_name = package_override or pkg
        if pkg and package_name != pkg:
            console.print(f"[yellow]The APK's manifest says {escape(pkg)}, but the scope will authorize "
                          f"{escape(package_name)} (--package).[/]")
    else:
        from droidreaver.assessment.models import PACKAGE_RE

        if not PACKAGE_RE.match(target):
            raise click.UsageError(f"-target {target!r} is neither an existing APK file nor a valid package name")
        if package_override and package_override != target:
            raise click.UsageError("--package goes with an APK target; use --also-package to authorize more packages")
        if not devices:
            raise click.UsageError(f"-target {target} is a package: add -device <serial> so its APK can be pulled, "
                                   "or pass an APK file path instead")
        from droidreaver.device import DeviceError, pull_base_apk

        console.print(f"[dim]Pulling {escape(target)} from {escape(devices[0])}…[/]")
        try:
            apk_path = pull_base_apk(load_config(), target, Path(tempfile.mkdtemp(prefix="dr-engage-")), devices[0])
        except DeviceError as e:
            raise click.UsageError(str(e)) from None
        package_name = target
        _, version = _read_manifest_basics(apk_path)

    if screenshots and not devices:
        raise click.UsageError("--screenshots needs a --device to take pictures of")
    lab_auto = bool(devices) and not no_lab

    authorized_by = authorized_by or agent_cfg.get("authorized_by")
    if not authorized_by:
        if sys.stdin.isatty():
            authorized_by = click.prompt("Authorized by (who authorized this test)")
        else:
            raise click.UsageError("no authorizer: pass -authorized-by, or save one with `droidreaver agent setup`")

    if max_workers is None:
        max_workers = NO_WORKER_LIMIT
    if budget_usd is None and max_tokens is None:
        budget_usd = agent_cfg.get("default_budget_usd")
    elif budget_usd is not None and budget_usd.strip().lower() == "none":
        budget_usd = None
    if budget_usd is not None:
        budget_usd = str(budget_usd)
    _provider_ready(budget_usd)

    _engage_summary(target, apk_path, package_name, version, authorized_by, devices, lab_auto, depth,
                    budget_usd, max_tokens, max_steps, max_workers, max_parallel, cfg, instructions,
                    also_packages=also_packages, lab_hosts=lab_hosts, no_network=no_network,
                    exclusions=exclusions, note=note, mask_provider=mask_provider,
                    screenshots=screenshots)
    if not assume_yes:
        if not sys.stdin.isatty():
            console.print("[red]An engagement must be confirmed. Re-run interactively or pass -y.[/]")
            sys.exit(2)
        if not click.confirm("Start the engagement", default=False):
            console.print("[yellow]Not started.[/]")
            sys.exit(1)

    sid = ctx.invoke(
        session_init, apk=apk_path, package_name=package_name, authorized_by=authorized_by, note=note,
        also_packages=also_packages, devices=devices, lab_hosts=lab_hosts, no_network=no_network,
        exclusions=exclusions, depth=depth, budget_usd=budget_usd,
        max_tokens=max_tokens, allow_tool_install=allow_tool_install, screenshots=screenshots,
        assume_yes=True, lab_auto=lab_auto, quiet=True,
    )
    _store_instructions(sid, instructions)
    console.print(f"[dim]Session [cyan]{sid}[/]. Watch from another terminal with "
                  f"[cyan]droidreaver session watch {sid}[/].[/]")

    try:
        ctx.invoke(session_run, session_id=sid, max_steps=max_steps, max_workers=max_workers,
                   max_parallel=max_parallel, assume_yes=True, plain=plain, quiet=True,
                   mask_provider=mask_provider, web=web, web_port=web_port)
    except SystemExit as e:
        if e.code not in (0, None):
            console.print(f"Session [cyan]{sid}[/] did not finish. Resume it with "
                          f"[cyan]droidreaver session run {sid}[/].")
            raise

    _engage_end_summary(sid)
    _engage_report(sid, package_name, output, browser, redact_report)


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


def _engage_report(sid: str, package_name: str, output: Path | None, browser: str | None,
                   redact_report: bool | None = None) -> None:
    """Write the report as a password-locked PDF (random password), or as Markdown for a .md output.

    Unless ``redact_report`` says so already, asks first whether to redact the report
    (default no → the full findings). Falls back
    to a Markdown report when no browser is available to print the PDF, or when pypdf is
    not installed, and says so.
    """
    from droidreaver.assessment.client_report import for_audience, render_html
    from droidreaver.assessment.models import Event
    from droidreaver.assessment.pdf import PdfError, encrypt_pdf, find_browser, generate_password, html_to_pdf
    from droidreaver.assessment.report import build_report, choose_pictures, load_pictures, render_markdown
    from droidreaver.session_cli import _store

    stem = f"{_SAFE_NAME.sub('_', package_name)}-{sid}-report"
    redact_secrets = _ask_redact_report() if redact_report is None else redact_report
    markdown = output is not None and output.suffix.lower() == ".md"
    kind_label = "redacted" if redact_secrets else "full (unredacted)"
    try:
        browser_path = None if markdown else find_browser(browser)
    except PdfError:
        browser_path = None

    store, _cfg = _store()
    with store.open(sid) as state:
        report = build_report(state)
        if left_out := choose_pictures(report, redacted=redact_secrets):
            console.print(f"[yellow]{left_out} picture(s) left out, because pictures cannot be redacted.[/]")
        report = for_audience(report, "internal", redact_secrets=redact_secrets)

        # Asked for with -o x.md, or no browser (or PDF printing failed): unlocked Markdown.
        def _write_markdown(reason: str | None) -> None:
            md_out = output if markdown else Path.cwd() / f"{stem}.md"
            md_out.write_text(render_markdown(report), encoding="utf-8")
            note = f"[yellow]{reason}[/] " if reason else ""
            console.print(f"{note}Report written to {md_out} [dim](Markdown, unlocked, {kind_label})[/].")
            state.add_event(Event(session_id=sid, actor="operator", action="report.rendered", result="ok",
                                  data={"path": str(md_out), "format": "md", "redacted": redact_secrets,
                                        "redactions": report["redactions"]}))

        if markdown:
            _write_markdown(None)
            return
        if browser_path is None:
            _write_markdown("No browser found to print a PDF, so the report is Markdown. "
                            "Install Edge/Chrome/Chromium for the password-locked PDF.")
            return

        pdf_out = output if output else Path.cwd() / f"{stem}.pdf"
        try:
            printed = html_to_pdf(render_html(report, pictures=load_pictures(state, report)), browser_path)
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


def _run_demo(plain: bool, *, web: bool = False, web_port: int | None = None) -> None:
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
    from droidreaver.assessment.web import DemoFeed

    world = DemoWorld()
    stop = threading.Event()
    with web_dashboard(DemoFeed(world), enabled=web, port=web_port) as dash:
        tui.run_demo(world, script=lambda: _script(world, stop), stop_event=stop, web=dash)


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
                    budget_usd, max_tokens, max_steps, max_workers, max_parallel, cfg, instructions,
                    *, also_packages=(), lab_hosts=(), no_network=False, exclusions=(), note="",
                    mask_provider=False, screenshots=False) -> None:
    agent_cfg = cfg.get("agent") if isinstance(cfg.get("agent"), dict) else {}
    provider = agent_cfg.get("provider", "?")
    model = agent_cfg.get("model", "?")
    budget = "[yellow]no limit[/] (set one with -b)"
    if budget_usd is not None or max_tokens:
        budget = f"${budget_usd}" if budget_usd is not None else f"{max_tokens:,} tokens"
    rows = [
        f"[bold]Target[/]         {escape(package_name)}" + (f"  v{escape(version)}" if version else ""),
        f"[bold]Source[/]         {escape(str(apk_path))}",
        f"[bold]Authorized by[/]  {escape(authorized_by)}" + (f"  [dim]({escape(note)})[/]" if note else ""),
        f"[bold]Provider[/]       {escape(provider)} / {escape(model)}",
        f"[bold]Depth[/]          {depth}",
        f"[bold]Budget[/]         {budget}",
        f"[bold]Agents[/]         {agents_text(max_workers, max_parallel)}"
        + (f"; the root stops after {max_steps} model calls" if max_steps else ""),
    ]
    if devices:
        rows.append(f"[bold]Device[/]         {', '.join(devices)}"
                    + ("  [yellow](lab auto mode: in-scope actions run without asking, each logged)[/]"
                       if lab_auto else "  (each device action waits for your approval)"))
        rows.append("[bold]Probe[/]          read-only capability probe of the device before the agent starts")
        if screenshots:
            rows.append("[bold]Screenshots[/]    the agent may take pictures of the target app for the report "
                        "(stored in the session, never sent to the provider)")
    else:
        rows.append("[bold]Device[/]         none (static analysis only)")
    if also_packages:
        rows.append(f"[bold]Also in scope[/]  {escape(', '.join(also_packages))}")
    if no_network:
        network_row = "no egress (the agent cannot test any backend host)"
    elif lab_hosts:
        network_row = f"strict allow-list: {escape(', '.join(lab_hosts))} (each request waits for your approval)"
    else:
        network_row = "discretionary: the agent proposes hosts it discovers; each request waits for your approval"
    rows.append("[bold]Network[/]        " + network_row)
    if exclusions:
        rows.append(f"[bold]Excluded[/]       {escape(', '.join(exclusions))}")
    rows += _instruction_rows(instructions)
    rows.append("[bold]Sent[/]           tool results about this app"
                + (" and the authorized device (properties, app state, log lines, action output)" if devices else "")
                + ", to the provider, "
                + ("with secrets and e-mail addresses masked" if mask_provider
                   else "as-is (--mask-provider masks secrets and e-mail addresses)"))
    console.print(Panel("\n".join(rows), title="DroidReaver engagement", border_style="cyan"))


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
@click.option("--authorized-by", default=None, help="Default authorizer for `engage` (who authorized the tests)")
@click.option("--default-budget-usd", default=None, help="Default USD budget for `engage`")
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
        authorized_by = click.prompt("Default 'authorized by' for engage (who authorized the tests)",
                                     default=existing_section.get("authorized_by", ""), show_default=False) or None
    if authorized_by:
        section["authorized_by"] = str(authorized_by).strip()

    default_budget = default_budget_usd if default_budget_usd is not None else existing_section.get("default_budget_usd")
    if default_budget is None and interactive:
        default_budget = click.prompt("Default engage budget in USD (empty for no limit)",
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
        lines.append(f"[bold]Authorizer[/] {section['authorized_by']}  [dim](default for engage)[/]")
    if "default_budget_usd" in section:
        lines.append(f"[bold]Budget[/]     ${section['default_budget_usd']}  [dim](default for engage)[/]")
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
    console.print("Next: [cyan]droidreaver engage -t <apk>[/]  (or the step-by-step [cyan]session[/] commands)")
