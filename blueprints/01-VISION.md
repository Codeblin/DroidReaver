# Product vision

DroidReaver is an open-source, AI-native Android penetration testing platform combining agentic intelligence, reverse engineering, integrated security tooling and reproducible testing environments. Its purpose is an end-to-end authorized Android penetration test, not just an LLM chat interface or automated checklist.

## What the product should accomplish

- Understand an application and its architecture using static artifacts and permitted runtime observations.
- Identify security-relevant observations and reason about potential vulnerabilities rather than simply echoing scanner output.
- Maintain a dynamic investigation that adapts to evidence, uncertainties, depth and resources.
- Support controlled validation and reproducible proof-of-concept evidence in authorized test environments, with review and approval boundaries.
- Distinguish suspected, inconclusive, rejected and confirmed findings.
- Produce professional penetration test reports, including coverage and limitations.
- Preserve the existing manual toolchain, reproducibility, diagnostics and workspace capabilities wherever they already exist.

## Product identity

The existing environment manager is not obsolete: it becomes the reliable foundation on which the intelligence layer operates. Android specialization is the differentiator: application components, lifecycle, platform permissions, Java/Kotlin, native code, storage, cryptography, network configuration, device state and mobile security standards.

Strix is inspiration for the overall end-to-end experience, not a blueprint to copy. REA is inspiration for composable reverse engineering interfaces. DroidReaver should have its own Android-first identity. Do not assume competitor feature parity or comparative superiority without benchmarking.

## Users and use cases

Professional mobile pentesters, AppSec engineers, researchers and responsible bug bounty hunters. Basic depth also serves rapid assessments; Extended serves typical authorized testing; Deep serves thorough controlled investigations. There are not separate AI research/assessment/pentest products or modes. Interactive investigation and manual tooling remain available within the broader platform.

## Design principles

**Dynamic agents; deterministic tools; extensible knowledge; persistent and verifiable evidence.** The model makes bounded investigative decisions. Software enforces permission, scope, accounting, isolation and state consistency. A model's assertion is not evidence.

## Non-goals

- General-purpose autonomous offensive platform or unrestricted execution against live services.
- Hardcoded teams of specialist agents or rigid scanner pipelines.
- Claiming exhaustive coverage merely because Deep was selected.
- Replacing all existing code, requiring AI for manual tooling or tying the project to a single provider.
- Automated bounty submission, unsupported claims of impact, or automatic exploitation of production targets.
- DefectDojo integration or report export.
