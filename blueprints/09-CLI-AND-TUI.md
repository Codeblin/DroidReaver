# CLI and terminal experience

Keep existing manual commands working. Add a cohesive pentest workflow rather than separate research, assessment and pentest AI products. The exact command naming should follow the existing CLI conventions.

Illustrative interface (not implemented commands):

```text
droidreaver pentest app.apk --depth extended --provider zai --budget-usd 8 --max-agents 3 --timeout 120m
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

## Simple pentest mode (realized, M7 slice 5)

The step-by-step `session ...` commands stay, but the common path is one command: `droidreaver pentest app.apk`. It reads the package from the APK manifest, takes the provider, default budget and default "authorized by" saved by `droidreaver agent setup`, offers the single connected device (if any), runs the agent with the live view and writes the report — with one confirmation (skipped by `-y`). Every `session init`/`run`/`report` flag is available as an override. Authorization is never inferred from the filename: the package is confirmed on the one prompt, and the saved authorizer is the operator's own standing statement.

**Lab auto mode** (`--lab`, on by default when a device is used; a maintainer decision of 2026-12-16 that revises D12 for opted-in sessions): on a lab device or emulator the operator controls, the approved device actions (start activity, broadcast, provider query, run-as, backup) run when the agent calls them, without a per-action prompt. Each is still a real approval request, an operator decision naming lab auto mode, a consumption and an execution, so the audit trail is identical to a manual approval. Anything not explicitly marked for lab auto (future install/repackage), an out-of-scope device, or a call the operator already denied stays queued or refused. Without a device, or with `--no-lab`, the per-action approval flow is unchanged.

**Agent view** (the default in `engage`, `session run` and `session watch`): a full-screen **Textual** app (`droidreaver/assessment/tui.py`), built for this tool. Textual's compositor does partial, double-buffered updates, so the view **does not flicker**, and it brings a real always-visible input box and real mouse support. It is a pure consumer of a *source* (a session store for a live run, or the demo world); the assessment runtime is untouched. Layout:
- a **status header**: target package, depth, provider/model, elapsed clock, budget, live status dot, and findings / observations / coverage / steps;
- a **left sidebar** of named agents — ROOT (Coordinator) then each worker as `A-01`, `A-02`, … with its role and a coloured status dot (green running, yellow awaiting approval with a ⏸, red failed, dim queued). **Click an agent to select it**, or use `↑/↓`; the selected row is highlighted;
- a **large conversation pane** for the selected agent: its own timeline — what it runs (tool calls), says (observations, finding claims, questions), marks (coverage, skills) and asks for (device actions);
- a **findings / approvals** panel (pending approvals are listed; `ctrl+a` approves the top one, `ctrl+d` denies);
- a **pinned input box**, always visible and usable: type a message and press Enter to send it to the selected agent (like messaging a thread) — no modal key;
- a **footer** of keybindings (`ctrl+p` pause, `ctrl+s` stop, `ctrl+q` quit).

`textual` is an **optional extra** (`pip install droidreaver[ui]`) so the core toolkit stays importable without it. `engage` errors with that hint if the extra is missing (unless `--plain`); `session run`/`watch` fall back to the earlier `rich` dashboard (`live_controls.render_dashboard`) when textual is absent. Non-TTY and `--plain` use the spinner, so CI and pipes are unchanged. Textual is smoothest in a modern terminal (Windows Terminal, most Linux/macOS terminals); the classic Windows console is rougher.

## `engage` (realized, M7)

`droidreaver engage` is the single command sst asked for: `engage --target com.dev.ai --device emulator-5544 --instruction "ignore intents" --extended`. Flags are GNU-style — a long `--flag` with a short alias (`-t` target, `-d` device, `-i` instruction, `-I` instructions, `-b` budget-usd, `-w` workers, `-p` parallel, `-o` output, `-y` yes) and bare depth flags `--basic`/`--extended`/`--deep`; the older single-dash long forms (`-target`, `-device`, …) still work as aliases (Click matches a declared single-dash name exactly before short-flag grouping). `--target` is a package installed on the device (its base APK is pulled off the device) or an APK file path; `--instruction`/`--instructions FILE` are handed to the agent as operator instructions it follows within scope. With a device it runs in lab auto mode by default. Provider, model, budget and authorizer come from `agent setup`; engage errors with what to run if the model is unset. It opens the Textual agent view (agent on a worker thread), and when the run ends ROOT prints a short **results-only summary** (status, findings by state/severity, observations, coverage) and the report is written as a **password-locked PDF** (random password shown once, never stored; needs an installed browser and the `droidreaver[report]` extra — pypdf + cryptography — otherwise it falls back to Markdown). During the run, type in the always-visible input box to direct the selected agent, exactly like messaging a thread.

`engage --demo` drives the same Textual view against a scripted, in-memory world — **no model, no device, no cost, nothing written to a store**. ROOT plans, three named workers spawn and run tools, observations and a finding land, and an approval appears so the operator can click/arrow to select an agent, read its conversation, type a message to it, approve/deny, pause/stop and quit — all against the real Textual app (`droidreaver/assessment/demo.py` feeds `tui.EngageApp`). It exists so the UI can be seen and learned for free. With the `ui` extra absent, `--demo` shows the basic `rich` view instead.
