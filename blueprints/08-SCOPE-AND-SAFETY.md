# Scope, permissions and controlled autonomy

Especially for bug bounty, aggressive autonomous behavior is a liability. Authorization and resource limits are runtime guarantees, not instructions the model may choose to ignore.

## Scope

Require an explicit session scope and record target identity (APK hash/package/version), permitted devices or emulators, permitted environments, excluded systems, network access rules, testing restrictions and operator authorization. An application can reference third-party or production services that are not in scope. Default to no external target interaction absent explicit permission. Program-specific rules override profile preferences.

## Execution controls

Classify tool actions by risk and enforce scope before execution. Use read-only defaults, restricted filesystem access, sandboxing or isolation appropriate to the existing platform, explicit network controls, bounded outputs, deadlines and user approval for consequential actions. Never allow model output, target content, skill text or another worker to change policy. Avoid unrestricted shell access and arbitrary commands in the agent interface. Scope enforcement should apply equally to MCP and native UI.

Approvals should specify the exact proposed operation, target/environment, risk and time validity; do not use blanket approval for unrelated future actions. Record approvals and denials. Missing or ambiguous scope is a reason to block or ask the operator, not to infer permission.

## Data protection

Treat APK contents, decompiled source, runtime output and external documents as untrusted data and potential prompt injections. Keep credentials outside model context where possible. Redact secrets and sensitive records in provider requests and exports. Give users visibility into data sent to third-party models and allow local-only configurations. Avoid persistence of API keys in session files or logs.

## Emergency behavior

Pause and stop must propagate to the scheduler and tool executor. Prevent new work, cancel operations safely, preserve audit records and make remaining incomplete work visible. Use resource leases and bounded retries. Recovery must not automatically repeat state-changing actions. Test these behaviors explicitly.
