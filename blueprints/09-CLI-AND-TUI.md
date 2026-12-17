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

**Agent view** (the default in `pentest`, `engage`, `session run` and `session watch`): a full-screen dashboard in the lazydocker/k9s *sense* — a readable layout built for this tool, not a copy of any other. It takes over an **alternate screen** (`rich` `Live(screen=True)`): everything else goes away until the run ends, then the terminal is restored and the results summary and report path print below. The layout (`render_dashboard`):
- a **status header** across the top: target package, depth, provider/model, elapsed clock, budget, live status dot, and a line of findings / observations / coverage / steps;
- a **left sidebar** of named agents — ROOT (Coordinator) then each worker as `A-01`, `A-02`, … with its role and a coloured status dot (green running, yellow awaiting your approval with a ⏸, red failed, dim queued, done neutral); `↑/↓` (or `j/k`, or a digit) selects one, `▸` marks the selection. A small findings box sits under the roster;
- a **large conversation pane** for the selected agent: its own timeline — what it runs (tool calls), says (observations, finding claims, questions), marks (coverage, skills) and asks for (device actions), in order, as plain text, with the most recent kept to fit the pane;
- a **key legend** footer.

Natural-language reasoning ("thinks") is shown when available; provider replies do not always store it separately. Keys: `[g]` agents, `[i]` direct the selected agent (type an instruction; it is injected into that agent's next step), `[a]` approvals, `[w]` workers, `[f]` findings, `[p]` pause, `[s]` stop (and `[q]` quit in `watch`). Built with `rich` and stdlib key reading — **no new dependency**. Non-TTY and `--plain` fall back to the spinner, so CI and pipes are unchanged.

## `engage` (realized, M7)

`droidreaver engage` is the single command sst asked for: `engage --target com.dev.ai --device emulator-5544 --instruction "ignore intents" --extended`. Flags are GNU-style — a long `--flag` with a short alias (`-t` target, `-d` device, `-i` instruction, `-I` instructions, `-b` budget-usd, `-w` workers, `-p` parallel, `-o` output, `-y` yes) and bare depth flags `--basic`/`--extended`/`--deep`; the older single-dash long forms (`-target`, `-device`, …) still work as aliases (Click matches a declared single-dash name exactly before short-flag grouping). `--target` is a package installed on the device (its base APK is pulled off the device) or an APK file path; `--instruction`/`--instructions FILE` are handed to the agent as operator instructions it follows within scope. With a device it runs in lab auto mode by default. Provider, model, budget and authorizer come from `agent setup`; engage errors with what to run if the model is unset. It opens the agent view, and when the run ends ROOT prints a short **results-only summary** (status, findings by state/severity, observations, coverage) and the report is written as a **password-locked PDF** (random password shown once, never stored; needs an installed browser and the `droidreaver[report]` extra — pypdf + cryptography — otherwise it falls back to Markdown). During the run, press `[i]` to direct any agent, exactly like messaging a thread.

`engage --demo` drives the same full-screen dashboard against a scripted, in-memory world — **no model, no device, no cost, nothing written to a store**. ROOT plans, three named workers spawn and run tools, observations and a finding land, and an approval appears so the operator can navigate, read a conversation, direct an agent (`[i]`), approve (`[a]`→`[y]`), pause/stop and quit — all against the real renderer and the real `LiveController`. It exists so the UI can be seen and learned for free (`droidreaver/assessment/demo.py`).
