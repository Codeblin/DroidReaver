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

## M9 — Native binary analysis

Give the agent read-only adapters over native code: Ghidra (headless) and/or radare2 on `.so` libraries, with bounded tools for JNI/exported symbols, imports, strings and per-function disassembly or decompilation, and dedicated handling to recover Dart from Flutter `libapp.so`. Closes the native gap the DEX-only code tools leave (blueprint 04). Gate: native output is stored as artifacts and cited like other evidence; tools are bounded and fail clearly when Ghidra/radare2 is not installed (never auto-installed); nothing executes the analyzed binary.

## M10 — Demonstrated exploitation on authorized targets

The headline capability for authorized black-box engagements (blueprints 01, 07): the agent builds and runs proof-of-concept exploits, patches/modifies the app, repackages (Apktool), re-signs (apksigner / uber-apk-signer / zipalign) and installs on an authorized lab device, chaining the dynamic tooling from M6. Every action is a typed, consequential, operator-approved tool bound to the session scope; the least reversible ones (install, repackage-and-run) surface the exact operation for approval. Gate: no exploitation or packaging action runs outside scope or without an operator approval; every step links to a PoC record and evidence; a success is claimed only with recorded evidence; pause/stop propagate and state-changing actions are never auto-repeated on recovery; a full run against an authorized lab target is audited end to end. Not production targets, not the app's real backend, never a raw shell.

## Working agreement

Maintain small changes, automated tests and a record of architectural decisions. Do not introduce a dependency merely because it is fashionable. Preserve useful manual functionality. When a design assumption conflicts with repository reality, explain the conflict and propose alternatives instead of blindly applying this blueprint. A milestone is complete only when its acceptance criteria are met or explicitly revised with a documented reason.
