# Tools, skills and Android knowledge

Tools execute bounded operations; skills provide knowledge and methodological guidance; agents reason over results. Keep the three separate.

## Tool registry

Reuse existing tool discovery and execution infrastructure where possible. Give each exposed capability a stable name, typed parameters, result schema, version and prerequisites, risk/permission classification, timeout, output limits and required resources. Avoid exposing unrestricted shell execution as the default agent interface.

Suggested result fields: invocation ID, tool/version, status, timestamps, bounded summary, artifact references, warnings, error category and exit status where meaningful. Store large outputs in the session workspace instead of putting them into the model context. Fail clearly when a tool is absent or incompatible.

Initial adapters should prioritize read-only application artifact inspection, manifest/configuration parsing, package inventory, code navigation, device readiness and permitted observation collection. Existing tools such as JADX, Apktool, ADB, Frida or MobSF are candidates only where actually present or deliberately added; verify current support rather than assuming it.

## Skill library

Skills are versioned, discoverable and loaded on demand, not mandatory agent classes. A skill should describe when it is relevant, its knowledge references, applicable tools, limitations, expected evidence and safety considerations. Keep descriptions short enough for context-efficient selection. Community contributions should be reviewable and treated as data, not privileged runtime instructions.

Suggested Android domains:

- Architecture, manifest, lifecycle, activities/services/receivers/providers and permissions.
- Storage, cryptography, Keystore, authentication and session handling.
- Network security and trust configuration, WebViews, platform interaction and IPC.
- Native code and JNI, dependencies, integrity and resilience.
- Reconnaissance methodology, evidence review, controlled lab validation, reporting.

Use OWASP MASVS, MASTG, MASWE and CWE as reference frameworks, not as proof that a weakness is exploitable. Pin versions and preserve attribution/licensing. Record which guidance was used; allow coverage gaps and not-applicable statuses.

## Extension model

A contributor should be able to add a tool adapter or a skill without modifying orchestration logic. Test contracts, invalid inputs, timeouts and policy decisions. Skills cannot grant permissions, bypass limits, trigger execution automatically or alter trusted configuration. Tool output and target content can contain prompt injection; isolate them from system instructions.
