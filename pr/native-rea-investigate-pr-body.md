## Summary

Item 4 (native RE), slice 1: the external-agent native reverse-engineering path. Adds a single consequential, approval-gated tool `native.investigate(apk, lib, objective)` that launches an external coding agent — the "brain", Claude Code by default, pointed at GLM-4.6 via Z.ai — to drive **REA** (Reverse Engineer Anything) with **Ghidra** as the engine over one native library (`.so`) extracted from the in-scope APK. REA has no model of its own, so this is the only way to "use REA with full capabilities": DroidReaver spawns the brain, which calls REA's MCP tools, and we ingest the evidence bundle + transcript as a session artifact.

Honest boundaries, surfaced in the approval disclaimer and `THREAT_MODEL.md`: the brain's spend is **outside DroidReaver's budget ledger** (not metered or capped), and it sends decompiled native code to **its own provider, outside DroidReaver's redaction**. So the tool is:

- **Off by default**, behind `engage --rea-agent` / `session init --rea-agent` (`scope.allow_rea_agent`), a switch separate from tool-install and network egress.
- **Consequential and never lab-auto**: every call is queued for per-call operator approval, the preview spelling out the cost + egress warning — the same floor as binary patch / install.
- **Read-only against the target**: the library is extracted to a scratch copy and only read; nothing is executed from the app and nothing is written back. (REA has no patch capability; patch → repackage → re-sign → install stays a separate, future, operator-gated slice.)
- **Untrusted output**: the brain's result is cited as evidence, never auto-promoted to a finding, and a result is an exploit only when proven live.

No new Python dependencies. New externals are operator-provided and **never** agent-installable: `rea-agents` (npm) and `claude-code` are registered under a new `native_re` category that is excluded from the agent-install subset, and Ghidra stays manual. The brain's key/base-URL/model are read from the environment only (`DROIDREAVER_REA_AGENT_API_KEY` / `_BASE_URL` / `_MODEL`).

Also adds a `native-investigation` skill that loads on native/managed-runtime targets and teaches when to reach for this (after `code.native` isn't enough) and how to treat its output.

### Not tested
A real end-to-end run spends money and needs Node + `rea-agents` + a brain CLI + Ghidra, so it is **not** exercised in CI or here — it is validated with a fake brain/REA (canned evidence bundle), like the `code.native` fake-binary tests. The live run (one real `.so`, Ghidra installed, brain on GLM/Z.ai) is a manual test on Windows; command templates (`claude -p ... --mcp-config`, REA MCP spawn) are centralized in `native_investigate.py` to verify against the installed versions on that run.

## Testing

- [x] `python -m pytest` — 1943 passed, 32 skipped, 78.9% coverage (gate 50%), on Linux
- [x] `droidreaver --help`
- [x] `droidreaver status --offline`

New: `tests/test_native_investigate.py` (10 tests) — offered only when allowance on; `native_re` not agent-installable; consequential call queued with the cost+egress disclaimer; approved run investigates, stores the untrusted output + evidence, and warns; handler refuses when the allowance is off; clear errors for missing Ghidra / missing API key / empty objective / non-lib path; runs with and without an evidence bundle.

## Device or Emulator Coverage

Not applicable — no device flow. The target library is read on a scratch copy; nothing touches a device.

## Supply Chain Impact

- [ ] No new downloads or network calls
- [x] New/changed downloads are documented in `THREAT_MODEL.md` (new "External Reverse-Engineering Agent" section: out-of-ledger spend and out-of-redaction code egress to the brain's provider, both opt-in and per-call approved)
- [x] Checksums/signatures were added when upstream provides them — n/a: `rea-agents`, `claude-code` and Ghidra are operator-installed (manual), never downloaded by DroidReaver

No new Python dependencies. The externals (Node + `rea-agents`, the brain CLI, Ghidra) are operator-provided and excluded from the agent-installable subset.
