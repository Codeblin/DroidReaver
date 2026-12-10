# Persistent assessment state and evidence

The session, not the chat transcript, is the source of truth. Build on existing workspace conventions instead of imposing a new filesystem layout blindly.

## Logical entities

| Entity | Key information |
|---|---|
| Session | ID, target identity, configuration, status, timestamps, version |
| Scope | Authorized package/artifact/device/environment, exclusions, approvals |
| Task / worker | ID, parent root, objective, skills, status, resource limits |
| Artifact | ID, content hash, origin, type, path/reference, sensitivity |
| Observation | ID, description, relevant component, evidence references, source task |
| Hypothesis / finding | ID, state, affected component, supporting/refuting evidence, revision |
| Coverage | Domain/check, status, reason, evidence, limitations |
| Usage | Provider call, reservation, usage, cost, status |
| Event | Time, actor, action, result, correlation ID |
| Report | Version, input snapshot, format, creation time |

Illustrative storage areas: configuration, scope, artifacts, application map, observations, evidence, findings, PoC artifacts, agent activity, logs, usage and reports. Choose storage after examining current workspace behavior. A small database plus artifact files may be appropriate, but no particular backend is mandated.

## Evidence requirements

Preserve provenance: originating artifact hash, tool and version, invocation reference, timestamps, relevant location and transformation history. Store original and derived outputs distinctly. Evidence should be independently inspectable; a model summary alone is not proof. Track contradictory evidence and confidence separately from severity.

Use stable IDs and reference artifacts rather than duplicating large blobs. Redact secrets and personal data from prompts, logs and exports according to session policy; retain original evidence only where authorized, with access restrictions. Never silently rewrite raw evidence.

## Lifecycle and resilience

Session states should distinguish initializing, running, paused, stopping, completed, partial, failed and cancelled. Use atomic or transactional state changes. Handle duplicate events and concurrent updates; make report rendering operate on a stable snapshot. Recover interrupted sessions without automatically replaying consequential actions or double-counting spend. Record app version/hash and tool versions so resumed work can detect target drift.
