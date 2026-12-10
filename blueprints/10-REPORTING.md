# Penetration testing reports

Every depth profile should produce a useful report, including partially completed or budget-limited runs. Reporting is a first-class deliverable, not simply a final LLM conversation. Render from a stable snapshot of structured records, evidence and reviewed findings.

## Report structure

1. Cover information: application, version/hash, date, classification and assessment identity.
2. Executive summary: purpose, key outcomes and qualified risk summary.
3. Scope, assumptions, authorization boundaries and limitations.
4. Methodology, depth profile, tools and relevant versions.
5. Application architecture and relevant security context.
6. Finding summary by severity and verification status.
7. Detailed findings: affected components, evidence, reproducibility prerequisites, impact, severity rationale and remediation.
8. Reproducible PoC evidence where approved and available; distinguish actual observed results from proposed demonstrations.
9. Coverage and outstanding work, including not tested, not applicable, inconclusive and blocked checks.
10. Appendices: technical evidence references and relevant assessment metadata.

## Formats

Start with Markdown and machine-readable JSON. Add HTML and PDF once the data contract and rendering are reliable. SARIF is an optional future format for suitable static findings; it must not distort dynamic or contextual findings to fit a schema. **Do not implement DefectDojo integration or exports.**

## Accuracy and review

Calculate counts from structured data, not generated prose. Keep suspected issues distinct from confirmed vulnerabilities. Avoid false claims of exhaustive coverage, remediation effectiveness or demonstrated impact. Evidence links must resolve within the exported package or be explicitly marked as restricted. Include redaction controls and a human review stage before external delivery. Model-assisted prose is optional; deterministic rendering must remain possible when no model budget is available.

A professional report should explain what was actually tested, what was found, how confident the assessment is and what remains unresolved. It must not pretend that a failed or incomplete run was a complete pentest.
