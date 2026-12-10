# Architecture and component boundaries

The following is a logical design, not an instruction to create a particular package tree. Reconcile names with the repository. Preserve stable interfaces and migrate incrementally.

```mermaid
flowchart TD
  UI[CLI / interactive console] --> Session[Assessment service]
  Session --> Root[Root orchestrator]
  Root --> Workers[Dynamic generic workers]
  Root --> Provider[LLM provider gateway]
  Workers --> Provider
  Root --> State[Assessment state and evidence]
  Workers --> State
  Workers --> Gateway[Structured tool gateway]
  Gateway --> Policy[Scope and approval enforcement]
  Policy --> Core[Existing DroidReaver core / toolchain]
  Root --> Budget[Global budget and scheduler]
  Provider --> Budget
  State --> Report[Report renderer]
  UI --> Report
```

## Existing foundation

Inspect and retain actual implementations for dependency and version management, device readiness, runtime isolation, diagnostics, target and workspace handling, manual commands and testing infrastructure. These were identified from earlier repository-level discussion; internal APIs and actual coverage must be verified in the checkout. Avoid wrapping human-oriented terminal commands by parsing arbitrary console text when a stable internal interface can be reused.

## New logical subsystems

| Subsystem | Owns | Must not own |
|---|---|---|
| Assessment service | Session lifecycle, configuration snapshot | Model reasoning |
| Orchestrator | Investigation priorities, task delegation, stopping recommendation | Permission enforcement or billing truth |
| Generic worker | Bounded task, context and structured result | Recursive spawning or policy mutation |
| Provider gateway | Model calls, capability checks, usage normalization | Target access |
| Tool gateway | Validated tool contracts and normalized outcomes | Independent investigative decisions |
| Policy runtime | Authorization, approvals, isolation | Model-controlled exceptions |
| Budget/scheduler | Reservations, concurrency, deadlines | Finding severity |
| State/evidence service | Durable records, provenance, consistency | Invented evidence |
| Report engine | Deterministic presentation of reviewed records | Unsupported conclusions |
| UI | Configuration, observability and user interventions | Core business rules |

## Architectural invariants

- The root is the only agent permitted to request worker creation; workers cannot recursively delegate.
- All model access goes through accounting; all tool access through policy enforcement.
- All results belong to a session and carry provenance; raw logs are separate from accepted evidence.
- Depth never changes authorization. Resource exhaustion is a normal terminal state.
- Agent prompts are not a security boundary. Do not trust application content or tool output as instructions.
- State survives interruption. Manual functionality remains independent of provider availability.
- Internal services should be reusable by CLI/TUI and future MCP interfaces without duplicating policy logic.

## Interfaces before implementations

Use small typed contracts for provider requests/results, tool invocation/results, worker tasks/results, events, scope and evidence. Choose persistence, concurrency and validation libraries only after inspecting current dependencies. Start with a simple architecture that can evolve; avoid microservices, message brokers and elaborate plugin frameworks unless a measured need emerges.
