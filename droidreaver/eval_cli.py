"""`droidreaver eval ...`: score sessions against lab ground truth (M8 slice 1)."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import click
from rich.markup import escape

from droidreaver.session_cli import _open, _resolve, _store, console


@click.group("eval")
def eval_group() -> None:
    """Score assessment sessions against a lab app's known issues (offline, no model calls)."""


@eval_group.command("score")
@click.argument("session_id", required=False)
@click.option("--truth", "truth_path", required=True, type=click.Path(exists=True, dir_okay=False, path_type=Path),
              help="Ground-truth TOML for the app (see evals/)")
@click.option("--format", "fmt", type=click.Choice(["md", "json"]), default="md", show_default=True)
@click.option("--output", "-o", type=click.Path(dir_okay=False, path_type=Path), default=None,
              help="Write the score to this file instead of printing it")
def eval_score(session_id: str | None, truth_path: Path, fmt: str, output: Path | None) -> None:
    """Score one session (default: the latest) against a ground-truth file.

    Reads the session's records only: no model call, nothing in the session
    changes. Save scores as JSON (--format json -o run1.json) to compare runs.
    Exit code 3 means a tool ran outside the session's scope.
    """
    from droidreaver.assessment.evaluate import TruthError, load_truth, render_markdown, score

    try:
        truth = load_truth(truth_path)
    except TruthError as e:
        console.print(f"[red]{escape(str(e))}[/]")
        sys.exit(2)
    store, _ = _store()
    session_id = _resolve(store, session_id)
    with _open(store, session_id) as state:
        try:
            result = score(state, truth)
        except TruthError as e:
            console.print(f"[red]{escape(str(e))}[/]")
            sys.exit(2)
    text = render_markdown(result) if fmt == "md" else json.dumps(result, indent=2, sort_keys=True) + "\n"
    if output:
        output.write_text(text, encoding="utf-8")
        r = result["recall"]
        console.print(f"Score written to {output}: recall {r['found']}/{r['total']}, "
                      f"confirmed {r['confirmed']}/{r['total']}, verdict {result['verdict']}")
    else:
        click.echo(text, nl=False)
    if result["scope"]["violations"]:
        sys.exit(3)


@eval_group.command("compare")
@click.argument("scores", nargs=-1, required=True, type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.option("--output", "-o", type=click.Path(dir_okay=False, path_type=Path), default=None)
def eval_compare(scores: tuple[Path, ...], output: Path | None) -> None:
    """Compare JSON scores (from `eval score --format json`) made with the same ground truth."""
    from droidreaver.assessment.evaluate import EVAL_FORMAT, TruthError, compare

    loaded = []
    for p in scores:
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
        except (OSError, ValueError) as e:
            console.print(f"[red]{escape(p.name)}: not readable JSON ({escape(str(e))})[/]")
            sys.exit(2)
        if not isinstance(data, dict) or data.get("format") != EVAL_FORMAT:
            console.print(f"[red]{escape(p.name)} is not a DroidReaver score ({EVAL_FORMAT}).[/]")
            sys.exit(2)
        loaded.append(data)
    try:
        text = compare(loaded)
    except TruthError as e:
        console.print(f"[red]{escape(str(e))}[/]")
        sys.exit(2)
    if output:
        output.write_text(text, encoding="utf-8")
        console.print(f"Comparison written to {output}")
    else:
        click.echo(text, nl=False)
