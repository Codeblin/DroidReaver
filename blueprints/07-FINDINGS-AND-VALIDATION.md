# Vulnerability hypotheses, findings, exploits and proof

A pentest product must do more than list suspicious patterns. Its deliverable is evidence-backed security results and a transparent account of what remains uncertain.

## The north-star model: hypothesis → finding → exploit (sst 2026-12-21)

The lifecycle has three substantive states plus the usual off-ramps:

- **Hypothesis** — a suspected weakness drawn from reasoning or static signals. Not yet backed by tool evidence.
- **Finding** — a hypothesis backed by evidence from *successful tool work* (static or dynamic). A finding is a credible, evidenced weakness, but it is **not yet proven**.
- **Exploit** — a finding that has been **tested against whatever method it requires** and **demonstrated live against a real, authorized, in-scope target**. This is the only thing the product may call *proven*.

Off-ramps from any state: **inconclusive** (the required test could not resolve it) and **rejected** (the test disproved it or it was a false signal). States preserve append-only revisions with actor, reason and resolvable evidence; related observations are deduplicated without erasing provenance.

### What "proof" means — live only

**Proof is a live demonstration against something real. Offline reasoning, a decompiled recipe, or a PoC script that was merely written is NOT proof** and never, on its own, promotes a finding to an exploit. A finding becomes an exploit only when its required method has actually run against the in-scope target (device, app at runtime, or an in-scope backend) and recorded evidence shows the expected effect. Where that live test cannot be run, the result stays a **finding** (or **inconclusive**), explicitly not an exploit — never dressed up as confirmed.

> This supersedes the earlier framing (doc 15 §37) that an offline self-PoC runner was itself "a proving mechanism." An offline runner can *support* a finding's evidence, but it does not produce proof; only a live test does.

### The orchestrator chains findings and exploits

The orchestrator (root agent) is responsible for **combining findings and exploits into new ones**. A recovered key becomes input to a decryption step; a decrypted blob yields a credential; a credential is tested against an in-scope backend to produce a new exploit. Chaining is a first-class orchestration duty, not a side effect: each new link is its own hypothesis → finding → exploit path with its own evidence.

### Each state tests against its required method

A finding declares the method required to prove it (e.g. a runtime Frida hook, an on-device data-storage read, an HTTP request to an in-scope endpoint, a repackage-and-run). Driving a finding to an exploit means running *that* method, under the gateway and approval model, and recording the outcome. A finding with no runnable method in the current environment is reported honestly as a finding whose proof is pending the right environment.

Suggested result fields: stable ID, title, affected component and app version, description, state (hypothesis/finding/exploit/inconclusive/rejected/duplicate), confidence, severity and rationale, relevant CWE/MASVS mapping, required proof method, prerequisites, impact and limitations, evidence references, the exploit/validation outcome, chained-from/chained-to links, remediation, and review history. CVSS may be optional with a transparent vector and rationale entered by the operator; do not fabricate metrics.

## Validation and proof-of-concept artifacts

The product supports reproducible, non-destructive security demonstrations in explicitly authorized lab or test environments. Keep a proposed PoC artifact, its execution, and a verified live result as **three distinct things**: writing a PoC is not running it, and running it offline is not proving it. An artifact record can include purpose, prerequisites, environment identity, expected/observed result, evidence references, reviewer approval and limitations. A researcher may attach manually created demonstrations. Do not claim a PoC succeeded — still less that a finding is an exploit — unless recorded evidence of a live run supports it.

Keep all validation behind the same runtime policy gateway as every other tool. Consequential actions require explicit approval; an agent cannot authorize itself. Default to the least intrusive method that can still prove the finding; live services are not implicitly authorized merely because an APK references them — they must be in the session's program scope.

## Demonstrated exploitation (the headline capability, now sequenced earlier)

Demonstrating a real exploit chain against an explicitly authorized target is the product's headline capability, not something it refuses. Authorized black-box client engagements and research are primary use cases (blueprint 01): clients want to see how an attacker would actually exploit their application. The agent should be able to run dynamic tooling (Frida and the rest of the arsenal) in any form, build and run proof-of-concept exploits, test findings against the backend over HTTP, decompile and patch binaries, repackage, re-sign and install on an authorized lab device, and chain all of it to prove impact.

"Do not include an unrestricted exploit-generation or execution subsystem in the initial implementation" is about *unrestricted*, not a permanent exclusion. Exploitation stays inside these invariants:

- Every exploitation or packaging action is a typed, risk-classified tool, never a raw shell. No arbitrary command execution as the agent interface.
- It runs only against targets, hosts and devices named in the session scope: authorized lab or client-test environments, never production systems or an out-of-scope backend.
- Each consequential action is operator-approved (per engagement or per action) and recorded; the agent never authorizes itself. The least reversible actions (install, repackage-and-run) always surface the exact operation for approval. Under lab-auto, in-scope read/dynamic steps run freely; the thin approval floor (binary patch, repackage/install, out-of-scope/cross-package, egress to a new host) always prompts.
- Every step links to evidence and to a PoC/exploit record; a result is called an *exploit* only with recorded evidence of a live run. Pause and stop propagate, and state-changing actions are not auto-repeated on recovery.

These controls are what make demonstrated exploitation deliverable in a client report: the engagement can prove the agent stayed in scope, kept an audit trail and did nothing unauthorized.

Depth profiles change thoroughness, not scope or safety: Deep prioritizes thorough evidence review and controlled reproducibility. When a live test is unavailable, state that clearly and retain the result as a finding or inconclusive rather than presenting it as an exploit.

## Review

Require review of the evidence-to-claim relationship and impact. Reject results based solely on model speculation or generic scanner rules. Report exploits (live-proven) separately from findings (evidenced but unproven) and from unverified observations. Human review remains necessary before a report is delivered to a client or bounty program.
