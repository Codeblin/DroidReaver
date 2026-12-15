# Vulnerability hypotheses, validation and PoC evidence

A pentest product must do more than list suspicious patterns. Its deliverable is evidence-backed security findings and a transparent account of what remains uncertain.

## Finding lifecycle

Observation → hypothesis → evidence review → approved validation (when appropriate) → confirmed, inconclusive or rejected. A finding may be reopened when new evidence arrives. Preserve revisions and the reasons for state changes. Deduplicate related observations without erasing their provenance.

Suggested finding fields: stable ID, title, affected component and app version, description, status, confidence, severity and rationale, relevant CWE/MASVS mapping, prerequisites, impact and limitations, evidence references, validation outcome, remediation, review history and related findings. CVSS may be optional with a transparent vector and rationale; do not fabricate metrics.

## Validation and proof-of-concept artifacts

The product should support reproducible, non-destructive security demonstrations in explicitly authorized lab or test environments. Treat a proposed PoC artifact separately from its execution and separately from a verified result. An artifact record can include purpose, prerequisites, environment identity, expected/observed result, evidence references, reviewer approval and limitations. A researcher may attach manually created demonstrations. Do not claim a PoC succeeded unless recorded evidence supports it.

Keep validation behind the same runtime policy gateway as all other tools. Consequential actions require explicit approval; an agent cannot authorize itself. Default to read-only and isolated testing; live services are not implicitly authorized merely because an APK references them. The exact supported lab validation mechanisms should be selected with the maintainer after the core is reliable.

## Demonstrated exploitation (authorized, sequenced last)

Demonstrating a real exploit chain against an explicitly authorized target is an intended capability, not something the product refuses. Authorized black-box client engagements and research are primary use cases (blueprint 01): clients want to see how an attacker would actually exploit their application. The agent should be able to build and run a proof-of-concept exploit, patch or modify the app, repackage, re-sign and install it on an authorized lab device, and chain dynamic tooling to prove impact.

"Do not include an unrestricted exploit-generation or execution subsystem in the initial implementation" is about *unrestricted* and *sequencing*, not a permanent exclusion. Exploitation is built after the static and dynamic layers are reliable (roadmap M9-M10), and it stays inside these invariants:

- Every exploitation or packaging action is a typed, risk-classified tool, never a raw shell. No arbitrary command execution as the agent interface.
- It runs only against targets and devices named in the session scope: authorized lab or client-test environments, never production systems or the app's real backend.
- Each consequential action is operator-approved (per engagement or per action) and recorded; the agent never authorizes itself. The least reversible actions (install, repackage-and-run) always surface the exact operation for approval.
- Every step links to evidence and to a PoC record; a success is claimed only with recorded evidence. Pause and stop propagate, and state-changing actions are not auto-repeated on recovery.

These controls are what make demonstrated exploitation deliverable in a client report: the engagement can prove the agent stayed in scope, kept an audit trail and did nothing unauthorized.

Deep prioritizes thorough evidence review and controlled reproducibility, but scope and safety remain unchanged. When validation is unavailable, state that clearly and retain a hypothesis as inconclusive rather than presenting it as confirmed.

## Review

Require review of the evidence-to-claim relationship and impact. Reject findings based solely on model speculation or generic scanner rules. Report confirmed findings separately from unverified observations. Human review remains necessary before a report is delivered to a client or bounty program.
