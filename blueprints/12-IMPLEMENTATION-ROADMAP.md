# Incremental implementation roadmap

These are milestones, not release dates or an instruction to implement the entire package now. For each milestone, inspect the existing implementation, propose a small coherent change, add tests, document limitations and review before proceeding. Keep compatibility with existing user workflows.

## M0 — Repository audit and design alignment

Map current entry points, tool registry and runners, environment/device management, workspace, configuration, CI, manual console and existing tests. Identify reuse points and refactoring hazards. Deliver a short gap analysis, proposed first change and decisions requiring maintainer input. Do not rewrite the project.

## M1 — Contracts and assessment foundations

Add session identity/configuration, scope records, typed tool results, artifact references and an event mechanism in the smallest way compatible with current design. Expose a narrow read-only tool adapter. Gate: existing tests pass; invalid scope and tool requests are rejected; artifacts are traceable.

## M2 — Provider and accounting foundations

Add a mock provider, one real configurable provider, normalized usage, budget reservations and explicit cancellation. Gate: mocked billing tests, concurrent reservation tests, error/timeout tests and safe credential handling pass. Real provider tests should be opt-in and bounded.

## M3 — Single supervised agent

Use a narrow set of read-only tools on a controlled fixture. Persist observations and unresolved questions, inspect the event log and render a simple report. Gate: bounded execution, repeatable evidence references, no unsupported confirmed findings. Avoid multi-agent complexity here.

## M4 — Skill library and depth profiles

Implement discoverable, versioned skills and Basic/Extended/Deep policy-independent intent profiles. Add context selection and coverage records. Gate: profile choice changes investigation thoroughness without changing scope; context and resource constraints remain enforced.

## M5 — Dynamic flat delegation

Allow the root to request generic workers with task-local contexts; enforce one worker layer, concurrency, reservations and cancellation. Begin sequentially, then introduce bounded parallelism. Gate: follow-up delegation works with fixture data; workers cannot recursively spawn or exceed resource allocations; no duplicated spend or lost evidence.

## M6 — Findings, controlled validation and PoC evidence

Introduce durable hypothesis/finding states, review, evidence requirements and approved lab demonstration artifact management. Select concrete supported validation mechanisms with maintainer input. Gate: rejected/inconclusive/confirmed states are distinct; approval checks, evidence linkage and audit logs are tested. Do not introduce unrestricted execution.

## M7 — Professional reporting and terminal UX

Add deterministic Markdown/JSON reports, coverage/limitations, progress views, worker inspection, approval controls and pause/stop. Add HTML/PDF after rendering tests. Gate: report counts match records, evidence references are valid and interrupted runs still render. No DefectDojo output.

## M8 — External interfaces and evaluation

Expose carefully selected MCP capabilities, expand providers and refine reliability based on benchmark results. Gate: policy consistency across interfaces, stable compatibility, documented measured limitations.

## Working agreement

Maintain small changes, automated tests and a record of architectural decisions. Do not introduce a dependency merely because it is fashionable. Preserve useful manual functionality. When a design assumption conflicts with repository reality, explain the conflict and propose alternatives instead of blindly applying this blueprint. A milestone is complete only when its acceptance criteria are met or explicitly revised with a documented reason.
