# Testing, benchmarking and quality

Test the infrastructure independently of the model. Use deterministic fixtures and a scripted mock provider to exercise state transitions, budgets, cancellation, permissions, errors and reporting. Model behavior is probabilistic; measure it rather than treating a successful demo as a guarantee.

## Test layers

- Unit: schemas, scope decisions, usage arithmetic, state transitions, severity/status rendering, redaction.
- Integration: tool adapters with fixture artifacts, session persistence, concurrent reservations, cancellation, recovery, exclusive device leases and report snapshots.
- Security: untrusted artifact content/prompt injection, scope mismatch, denied action, malformed tool arguments, attempted recursive delegation, unauthorized network access, secret leakage and approval replay.
- End-to-end: controlled Android test apps/emulators with known expected observations, including negative examples and incomplete runs.
- Compatibility: existing manual CLI workflows, platform requirements, tool versions and provider capability mismatches.

## Evaluation metrics

Record verified finding precision, known-issue recall on suitable fixtures, unsupported claim rate, evidence completeness, duplicate rate, coverage, completion time, token/cost per run, tool-call reliability, human interventions and scope violations. A scope violation is a blocking failure, not a performance tradeoff. Report benchmark configuration, model and tool versions, test corpus and uncertainty. Compare Basic/Extended/Deep on the same fixtures and repeat runs to estimate variance.

Evaluate models on the same task set and budget constraints before selecting defaults. Do not optimize solely for number of findings, generated tokens or aggressive behavior. For real bug bounty programs, follow program-specific authorization and automation rules; a lab benchmark is not proof of real-world success.
