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
