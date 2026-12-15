# Decision record and open questions

## Agreed product decisions

- Evolve DroidReaver into an Android-native end-to-end agentic penetration testing platform; retain the existing deterministic core and manual operation.
- One root orchestrator; dynamic generic workers in one direct child layer. Workers suggest follow-up work; only root delegates. No fixed specialist agent team.
- Skills are independently extensible knowledge, not hardcoded agent classes. Tools expose structured interfaces and results.
- One pentest workflow with Basic, Extended and Deep profiles; Extended is the proposed default. Depth controls thoroughness, not authorization or spend.
- Independent resource limits: tokens, money, concurrency, time; visible accounting and report preservation.
- Persistent session state, application context, observations, hypotheses, evidence, findings, PoC artifacts and reports. Evidence and review determine verification status.
- Support controlled validation and reproducible PoC evidence in explicitly authorized environments, subject to runtime policy and approvals.
- Demonstrated exploitation on authorized targets is an intended capability and a primary deliverable for black-box client engagements and research (maintainer, 2026-12-15): the agent will, in later milestones, build and run PoC exploits, patch, repackage, re-sign and install on authorized lab devices. It is sequenced last (roadmap M9 native analysis, then M10 exploitation) and stays inside fixed invariants: typed tools only (no raw shell), session-scoped targets only (never production or the app's real backend), operator approval per engagement or action, and full evidence/audit. This refines, and does not contradict, the "no unrestricted execution / no production exploitation" non-goals.
- Expose native binary analysis (Ghidra/radare2) to the agent through read-only adapters (maintainer, 2026-12-15); the registry already ships the tools, but each needs a typed adapter before the agent can use it.
- Professional reporting at every depth, including partial runs. No DefectDojo integration or export.
- Model-independent provider architecture; future MCP interoperability. No requirement to buy local AI hardware.
- Implement incrementally; one reliable supervised agent before multi-agent parallelism.

## Open engineering questions (resolve against actual repository)

- Which existing modules provide reusable typed execution and workspace APIs? What documented features are actually implemented?
- What is the smallest persistence strategy that fits existing state and concurrency requirements?
- Which provider SDK or minimal abstraction best fits the current dependency policy? Which models actually support required structured calls?
- What concrete tool adapters should comprise the initial read-only capability set?
- How should device resource leases and cancellation map to current process/device management?
- Which exact validation mechanisms are suitable for controlled environments, with what approval and isolation boundaries?
- What default budgets and concurrency limits are supported by measured runs rather than guesses?
- What CLI/TUI framework is already in use, and what interaction conventions should be retained?
- Which report format conventions and optional severity scoring standards suit existing users?
- What versioning/migration strategy preserves backwards compatibility?

## Provenance and limitations

This package consolidates the conversation's product and architecture decisions. It is not a source-code audit; the internal repository implementation has not been independently verified here. Proposed contracts, naming, storage layout, milestone boundaries, and defaults are design suggestions, subject to repository inspection and maintainer decisions. No claim is made that any proposed feature already exists or that the architecture guarantees vulnerability discovery.
