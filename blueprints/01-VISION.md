# Product vision

DroidReaver is an open-source, AI-native Android penetration testing platform combining agentic intelligence, reverse engineering, integrated security tooling and reproducible testing environments. Its purpose is an end-to-end authorized Android penetration test, not just an LLM chat interface or automated checklist.

## What the product should accomplish

- Understand an application and its architecture using static artifacts and permitted runtime observations.
- Identify security-relevant observations and reason about potential vulnerabilities rather than simply echoing scanner output.
- Maintain a dynamic investigation that adapts to evidence, uncertainties, depth and resources.
- Support controlled validation and reproducible proof-of-concept evidence in authorized test environments, with review and approval boundaries.
- Demonstrate how an attacker would exploit the application end to end, on explicitly authorized lab targets: build and run proof-of-concept exploits, patch, repackage, re-sign and install the app, and drive dynamic tooling, each action scoped, operator-approved and audited. This is a primary deliverable for black-box client engagements and research, not an optional add-on. It is sequenced last because it is the most powerful and least reversible capability (see roadmap M9-M10 and blueprint 07).
- Distinguish suspected, inconclusive, rejected and confirmed findings.
- Produce professional penetration test reports, including coverage and limitations.
- Preserve the existing manual toolchain, reproducibility, diagnostics and workspace capabilities wherever they already exist.

## Product identity

The existing environment manager is not obsolete: it becomes the reliable foundation on which the intelligence layer operates. Android specialization is the differentiator: application components, lifecycle, platform permissions, Java/Kotlin, native code, storage, cryptography, network configuration, device state and mobile security standards.

Strix is inspiration for the overall end-to-end experience, not a blueprint to copy. REA is inspiration for composable reverse engineering interfaces. DroidReaver should have its own Android-first identity. Do not assume competitor feature parity or comparative superiority without benchmarking.

## Users and use cases

Professional mobile pentesters, AppSec engineers, researchers and responsible bug bounty hunters. A primary use case is authorized black-box engagements where a client wants to see a real, demonstrated exploit chain against their own application, and security research that needs the same depth. Basic depth also serves rapid assessments; Extended serves typical authorized testing; Deep serves thorough controlled investigations including demonstrated exploitation. There are not separate AI research/assessment/pentest products or modes. Interactive investigation and manual tooling remain available within the broader platform.

## Design principles

**Dynamic agents; deterministic tools; extensible knowledge; persistent and verifiable evidence.** The model makes bounded investigative decisions. Software enforces permission, scope, accounting, isolation and state consistency. A model's assertion is not evidence.

## Non-goals

These are the boundaries exploitation must stay inside, not a ban on exploitation itself (see the accomplishments above and roadmap M9-M10):

- Unrestricted or arbitrary command execution as the agent's interface. Every capability, including exploitation, is a typed, risk-classified, approvable tool, never a raw shell handed to the model.
- Acting outside the authorized scope: no exploitation, installation or traffic against production systems, the app's real backend services, or any target not named in the session scope. Authorized lab or client-test targets only.
- Autonomous exploitation without operator authorization: consequential and exploitation actions are operator-approved per engagement or per action, and are recorded; the agent never authorizes itself.
- Hardcoded teams of specialist agents or rigid scanner pipelines.
- Claiming exhaustive coverage merely because Deep was selected.
- Replacing all existing code, requiring AI for manual tooling or tying the project to a single provider.
- Automated bounty submission and unsupported claims of impact.
- DefectDojo integration or report export.
