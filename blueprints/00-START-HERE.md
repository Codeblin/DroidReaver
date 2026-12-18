# DroidReaver — architecture and implementation companion

Status: agreed product direction; proposed architecture, not a claim about implemented features.

This package describes what DroidReaver is evolving into and the constraints that should survive implementation. It is not a request to implement everything in one pass. The coding assistant already knows the repository; use that context to reconcile this blueprint with the actual code, preserve working functionality and make incremental changes.

## Read order

| Document | Subject |
|---|---|
| `01-VISION.md` | Identity, product goals and non-goals |
| `02-ARCHITECTURE.md` | Boundaries, integration with the existing core |
| `03-AGENT-RUNTIME.md` | Dynamic, flat orchestration and worker lifecycle |
| `04-TOOLS-AND-SKILLS.md` | Android knowledge, tool contracts and extensibility |
| `05-DEPTH-AND-BUDGET.md` | Basic / Extended / Deep, resource accounting |
| `06-ASSESSMENT-STATE.md` | Persistent sessions, artifacts and evidence |
| `07-FINDINGS-AND-VALIDATION.md` | Finding lifecycle, controlled validation and PoC evidence |
| `08-SCOPE-AND-SAFETY.md` | Authorization, isolation, approvals and auditability |
| `09-CLI-AND-TUI.md` | Interaction model and live visibility |
| `10-REPORTING.md` | Professional penetration testing deliverables |
| `11-PROVIDERS-AND-MCP.md` | Provider neutrality, context and external interfaces |
| `12-IMPLEMENTATION-ROADMAP.md` | Small, testable milestones and release gates |
| `13-TESTING-AND-EVALUATION.md` | Regression tests and quality measurement |
| `14-DECISIONS-AND-OPEN-QUESTIONS.md` | Agreed decisions versus unresolved implementation choices |
| `15-M0-GAP-ANALYSIS.md` | Repository audit, gap analysis, first change and pending decisions (living status) |
| `16-AUTONOMOUS-AGENT.md` | M9 direction: autonomous operator of the full arsenal — agreed design and slicing |

## How to use this package

1. Read the vision and inspect the actual repository. Identify the existing entry points, services, tool registry, process runner, workspace layout and tests. Do not invent replacements for things that already work.
2. Compare the current implementation against the architecture and document gaps. Flag contradictions and migration risks before coding.
3. Work on one milestone at a time. Propose a small change, explain why it fits the architecture, implement it, test it and record decisions. Keep existing manual commands usable.
4. Treat examples and proposed names as illustrations, not mandatory API or filesystem conventions. Prefer existing project conventions and avoid unnecessary dependencies.
5. Do not begin with a multi-agent demo or a giant prompt. Build reliable contracts and state first; prove one supervised agent works before adding delegation.
6. Maintain a living implementation status and update the roadmap as real constraints emerge. Never claim that a test passed or a vulnerability was confirmed without evidence.

## Definition of success

A researcher can initialize an authorized Android test, select a depth profile and resource limits, observe a dynamic investigation, review evidence-backed findings, and export a professional report. The runtime remains bounded, auditable and usable without AI for existing manual workflows.

## Important interpretation

These documents are product and architectural guidance. They do not contain target-specific exploitation recipes, executable exploit generation instructions or a grant of authorization. Validation must be restricted to approved, controlled environments; on live bounty programs, program rules and explicit scope take precedence. No DefectDojo integration or export is planned.
