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

**Agent view** (the default pane in `pentest`, `engage`, `session run` and `session watch`): an agent-centric layout rather than a copy of any other tool. A **tree** shows ROOT with each worker beneath it, coloured by state (green running, yellow awaiting your approval with a ⏸ marker, red failed, dim queued, done neutral); `↑/↓` selects one. The right pane is the selected agent's own timeline — what it runs (tool calls and results), what it says (observations, finding claims, questions it opens), what it marks (coverage, skills) and what it asks for (approved/queued device actions), in order, as plain text. The status board (budget, steps, findings, coverage, recent activity) stays above it. Natural-language reasoning ("thinks") is not yet shown because provider replies do not store it separately; it arrives with the provider work. `[g]` agents, `[i]` direct the selected agent (type an instruction; it is injected into that agent's next step), `[a]` approvals, `[w]` workers, `[f]` findings, `[p]` pause, `[s]` stop. Built with `rich` and stdlib key reading — no new dependency. Non-TTY and `--plain` fall back to the spinner, so CI and pipes are unchanged.

## `engage` (realized, M7)

`droidreaver engage` is the single command sst asked for: `engage -target com.dev.ai -device emulator-5544 -instruction "ignore intents" -extended`. `-target` is a package installed on the device (its base APK is pulled off the device) or an APK file path; single-dash flags and bare `-basic`/`-extended`/`-deep`; `-instruction`/`-instructions FILE` are handed to the agent as operator instructions it follows within scope. With a device it runs in lab auto mode by default. Provider, model, budget and authorizer come from `agent setup`; engage errors with what to run if the model is unset. It opens the agent view, and when the run ends ROOT prints a short **results-only summary** (status, findings by state/severity, observations, coverage) and the report is written as a **password-locked PDF** (random password shown once, never stored; needs an installed browser and the `droidreaver[report]` extra — pypdf + cryptography — otherwise it falls back to Markdown). During the run, press `[i]` to direct any agent, exactly like messaging a thread.
