# CLI and terminal experience

Keep existing manual commands working. Add a cohesive pentest workflow rather than separate research, assessment and pentest AI products. The exact command naming should follow the existing CLI conventions.

Illustrative interface (not implemented commands):

```text
droidreaver engage -t app.apk --extended --budget-usd 8 --workers 3
droidreaver findings <session-id>
droidreaver report <session-id> --format markdown
```

Support explicit session initialization and scope confirmation, provider/model configuration, depth selection, resource limits, and a reviewable configuration snapshot. Preserve interactive and noninteractive operation as appropriate; do not silently infer authorization from a filename.

## Live experience

The main terminal view should expose target identity, depth, provider/model, elapsed time, session status, budget consumed/reserved/remaining, active and queued workers, recent activity, findings by severity/status and coverage. Users should be able to inspect worker tasks, bounded conversation excerpts, tool events, evidence and pending approvals. Show useful summaries rather than flooding the screen with raw logs.

Example conceptual layout:

```text
DROIDREAVER | Extended | GLM | 00:28:14
Target: authorized-lab.apk | Budget: $3.42 / $8.00 (illustrative)
ROOT  Reviewing investigation status
A-01  Completed application mapping
A-02  Reviewing storage configuration
A-03  Awaiting approved evidence review
Findings: 1 confirmed | 2 inconclusive | 3 observations
[P] Pause  [A] Agents  [F] Findings  [Q] Stop
```

Controls must actually affect execution; approvals and stop actions must be handled by the runtime. Allow budget adjustments only through explicit operator action, with logging. Provide accessible text output and useful exit codes when a TUI is not available. Keep UI updates independent of agent reasoning; the UI is an observer/controller of the session service, not the scheduler itself.

## One run command

The step-by-step `session ...` commands stay, but there is one command that runs an assessment: `droidreaver engage` (sst, 2026-12-21; the earlier `assess` and `pentest` are removed). It reads the package from the APK manifest, takes the provider, default budget and default "authorized by" saved by `droidreaver agent setup`, runs the agent with the live view and writes the report — with one confirmation (skipped by `-y`). A device is used only when named, or with `-d auto` when exactly one is connected. Authorization is never inferred from the filename: the package is confirmed on the one prompt, and the saved authorizer is the operator's own standing statement.

**Lab auto mode** (on by default when a device is used; a maintainer decision of 2026-12-16 that revises D12 for opted-in sessions): on a lab device or emulator the operator controls, the approved device actions (start activity, broadcast, provider query, run-as, backup) run when the agent calls them, without a per-action prompt. Each is still a real approval request, an operator decision naming lab auto mode, a consumption and an execution, so the audit trail is identical to a manual approval. Anything not explicitly marked for lab auto (future install/repackage), an out-of-scope device, or a call the operator already denied stays queued or refused. Without a device, or with `--no-lab`, the per-action approval flow is unchanged.

**Agent view** (the default in `engage`, `session run` and `session watch`): a native **Textual** application (`droidreaver/assessment/tui.py`) with all styling in a Textual CSS file (`droidreaver/assessment/engage.tcss`). It is built entirely from Textual's widget system, containers and `fr`-unit layouts — no box-drawing characters are printed by hand and no positions are computed. The look is dark developer-tooling: a very dark charcoal base, panels separated by background shade rather than heavy borders, a muted cyan/teal accent, green for running/ok, amber for waiting/approval, red for errors, indigo/purple for selection. Textual's compositor does partial, double-buffered updates, so the view **does not flicker**. It is a pure consumer of a *source* (a session store for a live run, or the demo world); the assessment runtime is untouched. Layout:
- a **header** (`AppHeader`): the DroidReaver logo + version, target package, connected device, active model and overall orchestration status;
- a **left sidebar** of agent cards (`AgentRow`): ROOT (set apart as the orchestrator) then each worker as `A-01`, `A-02`, … each showing its id, responsibility, a coloured status pill, a progress meter and its current task. **Click a card to select it**, or use `ctrl+↑`/`ctrl+↓`; the selected card is highlighted (indigo). Below it: **engagement metrics** (budget / tokens / steps / coverage / findings) and the **target device**;
- a **unified conversation timeline** (`#conversation`): one ordered stream merged from every agent, with a **custom widget per message type** — user instructions, root reasoning, delegation events, agent messages, **collapsible tool executions** (`ToolEvent`, a Textual `Collapsible` that opens on click), findings, approvals and errors. Each message shows its source by a coloured left accent and tint; the pane auto-scrolls to the newest entry;
- a **multiline command composer** (`ChatInput`, a `TextArea` subclass): it shows which agent will receive the message; **Enter sends**, **Shift+Enter** (or Ctrl+J) inserts a newline, and **Up/Down** recall command history; a teal **Send** button sits beside it;
- a Textual **Footer** of keybindings (`ctrl+a` approve, `ctrl+d` deny, `ctrl+p` pause, `ctrl+s` stop, `ctrl+q` quit).

The UI subscribes to the existing event/state system: both sources expose a global per-event sequence (`live.snapshot` from the event log, the demo world from a counter), so the view merges each agent's timeline back into one ordered conversation and mounts only newly-appeared messages. Status dots and meters are drawn as background-coloured blocks (not font glyphs) and the collapsible toggle is ASCII (`[+]`/`[-]`), so nothing renders as tofu on a classic Windows console.

`textual` is an **optional extra** (`pip install droidreaver[ui]`) so the core toolkit stays importable without it. `engage` errors with that hint if the extra is missing (unless `--plain`); `session run`/`watch` fall back to the earlier `rich` dashboard (`live_controls.render_dashboard`) when textual is absent. Non-TTY and `--plain` use the spinner, so CI and pipes are unchanged. Textual is smoothest in a modern terminal (Windows Terminal, most Linux/macOS terminals); the classic Windows console is rougher.

## `engage` (realized, M7)

`droidreaver engage` is the single command sst asked for: `engage --target com.dev.ai --device emulator-5544 --instruction "ignore intents" --extended`. Flags are GNU-style — a long `--flag` with a short alias (`-t` target, `-d` device, `-i` instruction, `-I` instructions, `-b` budget-usd, `-w` workers, `-p` parallel, `-o` output, `-y` yes) and bare depth flags `--basic`/`--extended`/`--deep`; the older single-dash long forms (`-target`, `-device`, …) still work as aliases (Click matches a declared single-dash name exactly before short-flag grouping). `--target` is a package installed on the device (its base APK is pulled off the device) or an APK file path; `--instruction`/`--instructions FILE` are handed to the agent as operator instructions it follows within scope. With a device it runs in lab auto mode by default. Provider, model, budget and authorizer come from `agent setup`; engage errors with what to run if the model is unset. It opens the Textual agent view (agent on a worker thread), and when the run ends ROOT prints a short **results-only summary** (status, findings by state/severity, observations, coverage) and the report is written as a **password-locked PDF** (random password, also saved in a key file and the session; `-o report.md` writes plain Markdown instead; needs an installed browser and the `droidreaver[report]` extra — pypdf + cryptography — otherwise it falls back to Markdown). During the run, type in the always-visible input box to direct the selected agent, exactly like messaging a thread.

`engage --demo` drives the same Textual view against a scripted, in-memory world — **no model, no device, no cost, nothing written to a store**. ROOT plans, three named workers spawn and run tools, observations and a finding land, and an approval appears so the operator can click/arrow to select an agent, read its conversation, type a message to it, approve/deny, pause/stop and quit — all against the real Textual app (`droidreaver/assessment/demo.py` feeds `tui.EngageApp`). It exists so the UI can be seen and learned for free. With the `ui` extra absent, `--demo` shows the basic `rich` view instead.

**Web dashboard** (M9.7, blueprint 16 §3.11): `droidreaver/assessment/web.py` serves the same snapshot to a static page (`droidreaver/assessment/webui/`, plain HTML, CSS and JavaScript). It is on whenever the live view is, off with `--plain` unless `--web` is given, and `session dashboard [ID]` opens it for any session. A run never opens the browser by itself; the operator clicks the link or presses `Ctrl+O`. The terminal view stays complete on its own. Anything added to `live.snapshot` must also reach the page; `tests/test_web.py` fails when a field is left out.
