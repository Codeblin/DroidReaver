# Testing depth and resource governance

One penetration testing workflow with three depth profiles. Profiles are intent and thoroughness settings, not separate products, permission levels or fixed sequences of agents.

| Dimension | Basic | Extended | Deep |
|---|---|---|---|
| Purpose | Rapid assessment / triage | Standard pentest | Comprehensive controlled pentest |
| Static review | Broad initial review | Detailed targeted review | Thorough review as resources allow |
| Runtime observation | Limited | Targeted | Extensive where authorized |
| Native review | Inventory / initial review | Relevant components | Thorough relevant analysis |
| Evidence correlation | Initial | Detailed | Revisit uncertainties and contradictions |
| Validation | Limited approved checks | Controlled validation | Thorough approved lab validation and reproducibility |
| Report | Yes | Yes | Yes |

Extended is the proposed default. Deep does not guarantee completeness, permit destructive actions or expand target scope. A Basic run may still uncover an important issue; it must not automatically classify it as low severity.

## Independent controls

Depth, provider/model, token limits, monetary budget, concurrent workers, deadline, per-tool timeouts and permissions are independent. Users can choose Deep with a small budget, in which case coverage will be incomplete. Exact default numbers are implementation decisions to calibrate, not promises about cost or coverage.

## Accounting

Maintain a session ledger with per-request and per-worker input/output tokens, cached/reasoning tokens where reported, provider/model, pricing snapshot, reserved cost, settled cost, timestamps and status. Separate actual provider-reported usage from estimates and unknown usage. Handle retries, errors, streaming cancellation and provider discrepancies.

Before a model request, atomically reserve a bounded estimated maximum cost/tokens using known pricing and output limits; reconcile after completion and release unused reservation. Count root, workers, summaries and report-related model usage. Never permit concurrent workers to each independently spend the same remaining budget. If pricing or usage cannot be bounded, fail closed for strict monetary limits or ask the operator to choose an explicit token-only policy. Provider-side billing may differ; do not promise a mathematically exact external invoice cap.

Keep a configurable closing reserve for consolidation and reporting; report generation must also work deterministically without any remaining model budget. Use finite retries, task deadlines, progress checks and context management to avoid waste. On exhaustion, stop issuing new calls, cancel or settle in-flight work safely, preserve results and report coverage gaps.

## Visibility

Expose current cost estimate, settled usage, reservations, remaining resources, active/queued workers and elapsed time. Show a clear reason when a run ends. Pause, stop and budget changes require explicit operator action, with an auditable record. Do not silently increase a limit.

Example user-selected configuration: Extended, Z.ai, $8, three concurrent workers, 120 minutes. This is illustrative and not a recommended cost estimate for every APK.
