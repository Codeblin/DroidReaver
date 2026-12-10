# Dynamic agent runtime

## Topology

One root orchestrator and a single layer of generic workers. The root creates workers on demand, supplies bounded objectives, selects relevant skills, and decides whether follow-up work is warranted. There is no permanent recon, crypto, native or reporting agent class. Worker roles are labels describing a task, not fixed implementations.

```mermaid
flowchart TD
  R[Root orchestrator] --> A[Worker: initial app understanding]
  R --> B[Worker: configuration review]
  A --> S[Shared observations]
  B --> S
  S --> R
  R --> C[Worker: focused evidence review]
  C --> S
  R --> D[Worker: approved lab validation review]
  D --> S
```

This is an illustrative sequence, not a mandatory pipeline. A worker's observations can lead to later workers, but the root owns all delegation. No grandchildren. Workers may recommend follow-ups but never spawn them themselves.

## Root responsibilities

- Read session goals, scope, depth, resource limits and available capabilities.
- Establish sufficient application context and maintain an evolving task queue.
- Assign bounded, non-overlapping tasks; reconsider priorities as evidence arrives.
- Reconcile contradictory observations, detect duplicated work and track unresolved questions.
- Ask the runtime to allocate resources rather than assuming budget is available.
- Decide when further work is not justified, or when to pause for human input.
- Consolidate results for report generation; do not overwrite accepted evidence.

## Generic worker contract

Inputs: session ID, worker/task ID, bounded objective, relevant artifact references, selected skills, available tool permissions, deadline and resource allocation. Outputs: status, summary, observation/evidence references, unresolved questions and proposed follow-ups. A worker should return structured results rather than its entire conversation.

States: queued, running, awaiting approval, completed, failed, cancelled, budget exhausted. Use explicit cancellation and finite retries. A timeout or failed tool call is not a finding.

## Execution semantics

Start with a single supervised worker and sequential work. Add bounded parallel scheduling only after accounting and state consistency are proven. Device operations may require exclusive resource leases; static read-only tasks may be parallelizable. Do not assume a single emulator can safely satisfy concurrent tasks. Ensure cancellation releases reservations and leases and leaves a recoverable record.

Context is scoped to the task. Pass references and selected excerpts rather than entire APK contents or all prior messages. Share durable facts via the assessment state, not by broadcasting raw model history. Treat suggestions as untrusted until checked.

## Stop conditions

User stop, deadline, budget exhaustion, missing prerequisites, scope uncertainty, repeated no-progress results or sufficient coverage for the selected profile. A controlled stop must preserve state, document incomplete work and allow report rendering. Dynamic orchestration is not an entitlement to continue indefinitely.
