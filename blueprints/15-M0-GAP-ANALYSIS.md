# M0 — Repository audit and gap analysis

Status: living document. Last updated 2026-12-21 against `master` `63eb27d` (M0–M9 built and merged through #63; the plan is reprioritised to drive findings to live-proven exploits — see §39 and doc 12). Earlier snapshot below (`ffc32bb`, 2026-12-15) retained for the M1–M8 record.

This is the M0 deliverable from `12-IMPLEMENTATION-ROADMAP.md`: what exists, what can be reused, what is missing, migration hazards, the proposed first change and the decisions needed from the maintainer. Update it as milestones land.

## 1. What DroidReaver is today

A working manual Android penetration testing toolkit and environment manager:

- **Toolchain management** — install, update, pin, lock/restore, version switching (`use`), profiles (`up`, `profile`), `doctor` / `fix` diagnostics.
- **Device management** — ADB device discovery, architecture detection, root detection, frida-server download/push/start, TCP forwarding.
- **Dynamic testing** — Frida SSL-pinning and root-detection bypasses (`bypass`, `hook`), Objection, Medusa modules.
- **Manual operation** — dynamic tool passthrough (`droidreaver jadx ...`), isolated shell (`shell`, `env`), interactive console (`console`).
- **Workspace** — project-local `.droidreaver/` with tools, caches and venvs (`init`).

Dependencies: `click`, `rich`, `requests`, `tomli`/`tomli-w`, `packaging`. Python ≥ 3.10. CI on Linux/macOS/Windows, coverage gate `fail_under = 50`.

In the target architecture this entire codebase is the **Existing DroidReaver Core**. It is the foundation, not something to replace.

## 2. Mapping to the target architecture

| Blueprint subsystem | Exists today? | Reuse point / note |
|---|---|---|
| CLI / UI | Yes (click + rich, `cmd.Cmd` console) | Add commands following existing conventions. No TUI framework yet. |
| Assessment service (session lifecycle) | No | New. |
| Scope / policy runtime | No | New. Nothing currently records authorization. |
| Tool gateway (typed contracts) | Partial | `registry.Tool` describes *installation*, not *capabilities*. Capability contracts are a new layer that references `Tool` for prerequisites. |
| Process runner | Yes | `runtime.resolve_executable`, `runtime.build_run_env`, `utils.run_cmd` (has timeout, returns 124 on timeout). Missing: output size caps, artifact capture. Do not reuse `run_invocation` (prints to the console). |
| Device access | Yes | `device.list_devices`, `list_installed_packages`, `get_device_arch`, `frida_server_status`, `device_is_rooted` are directly callable Python APIs. |
| Prerequisite checks | Yes | `doctor`, `utils.get_installed_version`, `is_binary_available`. |
| Workspace / persistence | Partial | `.droidreaver/` exists. Sessions can live under `.droidreaver/sessions/<id>/`. No database or structured state today. |
| Configuration | Yes | TOML config (`config.py`). Add an `[agent]` section; API keys must **not** go there. |
| Provider gateway | No | `requests` already available → minimal OpenAI-compatible client without a vendor SDK is possible. |
| Budget / scheduler | No | New. |
| State / evidence / findings | No | New. |
| Skills | No | New. |
| Report engine | No | New. |
| Event / audit log | No | New. |

## 3. Migration hazards and conflicts

1. **"Profile" naming collision.** `droidreaver profile` / `up --profile` already means tool bundles (`minimal`, `dynamic`, `static`, `traffic`, `scanners`, `full`). Basic/Extended/Deep must be called **depth** (`--depth`) everywhere, never "profile".
2. **Dynamic command registration.** `cli._register_tool_runners` turns registry tool names and aliases into CLI commands. New commands (`engage`, `session`, `findings`, `report`, ...) must be added to `runtime.RESERVED_COMMANDS` and must not collide with tool aliases.
3. **Tools are not importable libraries.** Tools such as Androguard are installed into separate venvs / the install dir, not the main interpreter. In-process manifest parsing needs either a new core dependency or a call out to apktool (requires Java).
4. **Unrestricted execution in the console.** `console.py` exposes `do_adb`, `do_adbshell` and `do_run`. These stay manual-only and must never be part of the agent interface.
5. **State-changing device operations.** `relax_selinux`, `try_adb_root`, `push_frida_server`, `restart_frida_server`, the console proxy setter, `force_stop_app` / `launch_app` and bypass injection change device state. They must be classified as consequential and require approval before any agent use.
6. **Installing tools changes the environment.** `install` / `update` / `fix` fetch and run third-party code. Agents must not trigger them without explicit approval (D3, revised by D16: a session may opt in to let the agent request installation of a registry-vetted, non-device-mutating tool by name, each install operator-approved).
7. **No typed validation layer.** No pydantic or similar today. Contracts will be dataclasses unless the maintainer accepts a new dependency (D1).
8. **`utils.run_cmd` accepts a string with `shell=True`.** Agent-facing adapters must always pass argv lists.
9. **Coverage gate.** New modules must ship with tests to keep `fail_under = 50` meaningful.
10. **Product description.** `pyproject.toml` still describes a "tool manager". Update identity only when agent features actually ship.
11. **`legacy/dexmachina`.** Unrelated legacy package; ignore.
12. **Uncommitted work.** Test-coverage changes on `test/increase-coverage` should land before pivot work starts on a separate branch.

## 4. Proposed first change (M1 slice)

Smallest foundation, no AI, no new dependencies (assuming D1 = dataclasses + sqlite3):

- New package `droidreaver/assessment/`:
  - `Session` and `Scope` records (target APK hash / package / version, permitted devices, network rules, operator authorization, timestamps, status).
  - SQLite store (stdlib `sqlite3`) at `.droidreaver/sessions/<id>/state.db`, plus an artifact directory.
  - Append-only event log (time, actor, action, result, correlation ID).
  - `ToolResult` contract: invocation ID, tool/version, status, timestamps, bounded summary, artifact references, warnings, error category, exit status.
- One read-only tool adapter, `apk.inventory`, using stdlib `zipfile` and `hashlib`: SHA-256, size, DEX count, native libraries by ABI, signing files, assets. Fully testable with fixture zips.
- CLI: `droidreaver session init <apk>` (explicit scope confirmation, no authorization inferred from the filename) and `droidreaver session show <id>`.
- Tests: invalid scope rejected; tool requests outside scope rejected; artifacts traceable to hash and invocation; existing test suite still passes.

M1 gate (from the roadmap): existing tests pass; invalid scope and tool requests are rejected; artifacts are traceable.

## 5. Maintainer decisions (accepted 2026-12-10)

| ID | Question | Decision |
|---|---|---|
| D1 | Persistence and validation | stdlib `sqlite3` + dataclasses; no new dependencies |
| D2 | Manifest parsing | Deferred; decide before M3. Not needed for the first slice |
| D3 | Agent installing missing tools | Not allowed in the first version. The environment must be ready (`droidreaver up`) before a session starts; missing tools are reported as unavailable |
| D4 | First real provider | Z.ai via its OpenAI-compatible API, behind a provider abstraction, with a mock provider for tests |
| D5 | Branching | Coverage work committed on `test/increase-coverage`; pivot work on `feat/assessment-foundations` |
| D6 | Model pricing source | Entered by the operator under `[agent.pricing."<model>"]`. A money limit without pricing is refused. Revised 2026-12-13: `agent setup` fills in known Z.ai prices (dated, with source) as suggestions; they are copied into the config, which stays the only source accounting reads |
| D7 | API key location | Environment only (`DROIDREAVER_ZAI_API_KEY`); a credential-looking key in `[agent]` is rejected |
| D8 | Manifest parsing (resolves D2) | Stdlib binary-XML reader in `assessment/axml.py`; no apktool/aapt dependency. Resource references stay as IDs until `resources.arsc` support is needed |
| D9 | How an agent run ends | Finishing completes the session; every other stop (steps, budget, no progress, provider error, Ctrl+C) pauses it so the operator can raise limits and resume, or end it with `session stop`. A run needs a token or money limit. Since M5 slice 2, `session pause` from another terminal pauses a running session the same way |
| D10 | Code navigation | The operator's installed JADX (registry tool `jadx`) is run as a subprocess on the session's APK copy; sources are stored as one ZIP artifact and read by bounded list/search/read tools. Never installed by the agent (D3). Tools whose prerequisites are missing are not offered to the agent |
| D11 | Validation methods (M6, 2026-12-14) | Full dynamic validation where the device allows it, no root requirement: a read-only capability probe at session start (emulator or physical, root, debuggable, allowBackup) picks the deepest method per objective, and skipped methods are recorded with the reason. Reuse the core's device tools rather than reimplementing them. Out of scope whatever the device allows: installing apps, pushing arbitrary files, proxy or certificate changes, agent-driven `relax_selinux` / `adb root`, arbitrary shell, contact with services the app references |
| D12 | Approvals (M6) | Queued, per action, single use, expire 60 minutes after approval; bound to session, exact tool, parameter hash, device and risk. `session approvals / approve / deny`; the run pauses with pending approvals and the system (not the model) runs an approved action once on resume, marked consumed before it runs |
| D13 | Severity (M6) | Qualitative (Critical, High, Medium, Low, Info) with a rationale, plus an optional CVSS 3.1 or 4.0 vector entered by the operator only. The agent may suggest a qualitative severity, labelled as a suggestion; it never writes CVSS. Confidence is a separate field |
| D14 | Finding states and who confirms (M6) | hypothesis, confirmed, inconclusive, rejected, duplicate; append-only revisions with actor, reason and resolvable evidence. The agent may confirm, reject or mark inconclusive when its evidence resolves; the report stays a draft until the operator reviews each finding |
| D15 | Lab device (M6) | No network or emulator gate; the authorized serial in scope is the only hard device check. Raw adb shell (`do_adb`, `do_adbshell`, `do_run`) is not exposed; a bounded adb adapter (argv only, timeout, captured output) reaches `dumpsys`, `pm`, `am`, `content`, `run-as` and logcat |
| D16 | Agent-triggered install (revises D3, sst 2026-12-20) | A session may opt in with `Scope.allow_tool_install` (CLI `--allow-tool-install`, off by default). The agent may then *request* installation of a tool by name through the `arsenal.install` gateway action: consequential, so every install is operator-approved per install (never lab-auto). The name must be in `droidreaver/registry.py`, not a `manual` install, and in the curated non-device-mutating subset (categories `static_analysis`, `apk_manipulation`, `data_storage`, `automated_scanners`; never `device_adb`, `dynamic_analysis`, `network`, `traffic_interception`). The agent never chooses the source, version or checksum — all fixed by the registry and run through `installer.install_tool` (TLS + SHA-256 where available + safe extraction). Install egress is a separate allowance from target-backend (`--lab-host`) egress; installs are refused when the flag is off even with a lab host in scope. The gateway enforces all of this (new `tool` param type) before the operator is asked |

## 6. Milestone status

| Milestone | Status |
|---|---|
| M0 — Audit and alignment | Done; decisions D1–D5 accepted at the start, D6–D10 added as milestones needed them (§5) |
| M1 — Contracts and assessment foundations | Merged (#9); gate met (see §7) |
| M2 — Provider and accounting | Merged (#11); gate met (see §8) |
| M3 — Single supervised agent | Merged (#12); gate met (see §9) |
| M4 — Skills and depth | Merged: slice 1 (#13, §10), gate met in a live run; slice 2 (#14, resources, network config, JADX code tools, §11), gate met in a live run on Windows |
| M5 — Dynamic flat delegation | Done. Slice 1 (sequential workers, §12, #16), slice 2 (bounded parallel workers, §14, #17) and delegation guidance (§15, #18) merged; gate met with the mock provider on Linux, macOS and Windows CI, and live: GLM-4.6 delegated to two parallel workers on a larger app (§16) |
| M6 — Findings and controlled validation | Decisions D11–D15 accepted 2026-12-14 (§5). Slice 1 (findings lifecycle, §17) merged (#19); slice 2 (review and severity, §18) merged (#22); slice 2b (attachments and PoC records, §19) merged (#24); slice 3 (approvals, §20) merged (#25); slice 4 (capability probe and read-only device tools, §21) merged (#26, #27); slice 5 (approval-gated non-root dynamic testing, §22) merged (#28); slice 6 (finding synthesis, §23) merged (#29–#32), thesis proven in live DVMA runs (static and on an emulator). Root-only methods (`root-storage`, Frida) remain open |
| M7 — Reporting and terminal UX | In progress. Slice 3 (client-grade report in DOCX and HTML, §24) merged (#33); slice 2 (#34, which also carried slice 1: live view, `session watch`, keyboard controls) merged; slice 4 (one-command PDF, §25) merged (#37); slice 5 (simple `pentest` command, lab auto mode and the agent view, §29) merged (#43); the `engage` command, agent tree and per-agent direction merged (#44); the `engage` end summary and password-locked PDF (§30) built, not yet merged. The Windows manual pass (`pr/m7-untested.md`) and a live `engage` run close it |
| M8 — External interfaces and evaluation | Done. Plan in `plans/m8-slicing.md`. Slice 1 (evaluation harness, §26) merged (#39); slices 2-3 (read-only MCP server and policy consistency, §27) merged (#40); slice 4 (providers, §28) merged (#41); slice 5 (measured DVMA runs, §34) on `feat/m8-slice5-measured-runs`. Not yet tried with a real MCP client or a non-GLM model |

## 7. M1 first slice — what landed

| Piece | Where |
|---|---|
| Records: `Scope`, `Session`, `ArtifactRef`, `Event`, `ToolResult`, status/depth/risk enums, lifecycle transitions | `droidreaver/assessment/models.py` |
| Per-session SQLite store (`state.db`) + artifact folder; append-only events enforced by triggers; compare-and-set status changes; SHA-256 verification | `droidreaver/assessment/store.py` |
| Tool gateway: typed params, scope checks for `artifact` / `device` params, read-only-only policy, prerequisite check (never installs), every attempt recorded | `droidreaver/assessment/gateway.py` |
| `apk.inventory` (stdlib only): DEX, native ABIs, v1 files + v2+ signing block, assets, nested archives, framework hints, zip anomalies | `droidreaver/assessment/adapters/apk_inventory.py` |
| CLI: `session init / list / show / tools / tool` | `droidreaver/session_cli.py` |
| Tests (48) | `tests/test_assessment.py` |

Sessions live in `<repo>/.droidreaver/sessions/` (gitignored by `droidreaver init`) or `~/.droidreaver/sessions/`.

M1 gate: existing tests pass; invalid scope, unknown tools, malformed params, foreign/tampered artifacts, out-of-scope devices, consequential tools and inactive sessions are all rejected and recorded; output artifacts link to their invocation and source hash.

### Known limitations (carry into later milestones)

- ~~`package_name` is operator-declared and not checked against the manifest~~ — `apk.manifest` now compares them and warns on mismatch (M3).
- Handler timeouts are declared but not enforced for in-process adapters; subprocess adapters must pass `timeout_s` to `utils.run_cmd`.
- ~~No approval mechanism: consequential tools are always denied~~ — queued per-action approvals (M6 slice 3, §20).
- ~~Sessions stay `initializing`~~ — the M3 runner moves them through running / paused / completed.
- No redaction layer yet; nothing is sent to a model, so not needed before M2.
- `utils.run_cmd` still accepts `shell=True` strings; the first subprocess-backed adapter should go through a wrapper that only takes argv lists and caps output size.

## 8. M2 — provider and accounting

| Piece | Where |
|---|---|
| Provider contracts: messages, tool defs/calls, usage (reported / estimated / unknown), capabilities, error kinds with retryability and "was it sent", cancel token, pricing in exact micro-USD | `droidreaver/providers/base.py` |
| Scripted mock provider | `droidreaver/providers/mock.py` |
| OpenAI-compatible provider (`requests`, non-streaming), Z.ai preset `https://api.z.ai/api/paas/v4` | `droidreaver/providers/openai_compat.py` |
| `[agent]` config loading, env-only keys, provider factory | `droidreaver/providers/factory.py` |
| Budget ledger: atomic reservations (`BEGIN IMMEDIATE`), settlement, closing reserve, fail-closed pricing, crash reconciliation, audited limit changes | `droidreaver/assessment/budget.py` |
| `AccountedModel`: the only path to a provider; session-state, cancel, capability and budget checks; finite retries | `droidreaver/assessment/llm.py` |
| CLI: `session init --budget-usd --max-tokens`, `session budget`, `session model-check` | `droidreaver/session_cli.py` |
| Tests (56 + 1 opt-in live) | `tests/test_providers.py`, `tests/test_budget.py` |

Also fixed: `save_config` dropped unknown config sections, so an `[agent]` block would have been erased by `droidreaver pin` or `config set`.

Z.ai facts used (docs.z.ai, checked 2026-12-10): Bearer auth; `tool_choice` accepts only `"auto"`; `max_tokens` up to 131072; usage in `prompt_tokens`, `completion_tokens`, `prompt_tokens_details.cached_tokens`; context window not published; GLM Coding Plan keys are separate and restricted to supported tools, so use a general API key.

### Known limitations

- Input tokens for reservations are estimated (~3 chars/token, generous); actual usage can still exceed a reservation if the provider ignores `max_tokens`. Overruns are recorded, not hidden.
- Error classification for Z.ai is by HTTP status plus message text; their error-code table was not verified.
- ~~`reconcile_interrupted` is not called~~ — the M3 runner calls it at start, under the runner lock.
- ~~No redaction or transcripts~~ — added in M3 (`assessment/redact.py`, transcript artifacts).
- Streaming is not implemented; cancellation takes effect between calls, and an in-flight call is bounded by `timeout_s`.

## 9. M3 — single supervised agent

| Piece | Where |
|---|---|
| Binary XML reader (D8): UTF-8/UTF-16 string pools, resource map (attribute IDs win over tampered name strings), bounds-checked, size-capped | `droidreaver/assessment/axml.py` |
| `apk.manifest`: package/version/SDK, debuggable/allowBackup/cleartext with explicit-vs-default source, permissions, components with exposure and the reason for it, package-vs-scope check; JSON + decoded XML artifacts | `droidreaver/assessment/adapters/apk_manifest.py` |
| `artifact.read`: bounded slices of derived text artifacts only (not the APK, not transcripts) | `droidreaver/assessment/adapters/artifact_read.py` |
| Redaction of secrets, credentials and e-mail addresses in every outgoing model message; redacted per-call transcripts stored as `transcript` artifacts | `droidreaver/assessment/redact.py`, `llm.py` |
| Observations (immutable, evidence must resolve to successful tool work) and open questions; snapshot reads | `droidreaver/assessment/store.py` (schema v3) |
| One-runner OS file lock | `droidreaver/assessment/runlock.py` |
| `SupervisedAgent`: fixed tool allowlist, step / idle / repeat limits, budget with one closing-reserve call, cancellation, crash recovery, context compaction, resume from durable state (not chat history) | `droidreaver/assessment/agent.py` |
| Deterministic Markdown/JSON report from records; counts computed, evidence resolved and hash-checked, model text labeled | `droidreaver/assessment/report.py` |
| CLI: `session run`, `session stop`, `session report`; `session show` lists observations and questions | `droidreaver/session_cli.py` |
| Tests (54): fixture APK with a real binary manifest built by `tests/axml_builder.py` | `tests/test_manifest.py`, `tests/test_agent.py` |

Gate: bounded execution (steps, budget, idle, repeat, cancel all tested); repeatable evidence references (IDs resolve to invocations/artifacts with hashes; tampering is flagged in the report); no unsupported confirmed findings (there is no finding state at all yet, and observations without resolvable evidence are rejected). The decoder was also checked read-only against two real-world aapt2-compiled manifests (decoded cleanly, no warnings).

### Known limitations

- Only three read-only static tools; no code navigation (JADX) yet, so observations stay at manifest/package level.
- Redaction is pattern-based. It catches common key/token shapes and e-mail addresses, not arbitrary high-entropy secrets or personal data in free text.
- Depth guidance is one sentence in the prompt; real Basic/Extended/Deep profiles and coverage records are M4.
- No streaming: Ctrl+C stops after the in-flight call (bounded by `timeout_s`).
- The live Z.ai provider has not been run against this agent loop; behavior is verified with the scripted mock only.
- `session stop` on a session that is running in another process sets it to stopping; the runner closes it as partial before its next step.

### After the first live run (Z.ai GLM-4.6, own test app, 16 calls, $0.03)

The agent finished on its own with 15 evidence-backed observations and two precise open questions (decompile the exported components; decode `resources.arsc`). Fixes from what the run showed:

- Repeat detection now fills in documented parameter defaults (`ParamSpec.default`), so `{}` and `{"offset": 0}` are the same call.
- `apk.manifest` returns one line per component (exported first), permissions, meta-data names and `<queries>`, so the agent rarely needs `artifact.read`. Oversized tool results shrink their longest lists instead of dropping all data; the cap is 10,000 characters.
- Transcripts store only the messages that are new since the previous call (`continues` / `prefix_messages`); `llm.load_request_messages` rebuilds the full request.
- `config show` no longer hides `[section]` headers (Rich markup).

## 10. M4 slice 1 — skills, depth profiles and coverage

No new tools and no new dependencies. Skills are TOML parsed with `tomllib` (`tomli` on 3.10, already a dependency).

| Piece | Where |
|---|---|
| Coverage-area catalog (12 areas), coverage statuses (covered / partial / not_applicable / gap), Basic ⊂ Extended ⊂ Deep profiles (4 / 9 / 12 expected areas) replacing the one-sentence depth guidance | `droidreaver/assessment/depth.py` |
| Skill format and validated loader: id, semver version, summary, when, areas, tools, references, evidence, limitations, safety, guidance; unknown keys, unknown areas, oversized text and file/id mismatches are refused | `droidreaver/assessment/skills.py` |
| Six built-in skills (triage-method, app-flags, manifest-components, package-structure, network-config, code-level-areas); references pinned to OWASP MASVS v2.1.0 and CWE IDs | `droidreaver/assessment/skills/*.toml` |
| Coverage records (schema v4): append-only, latest record per area wins; covered / partial / not_applicable need resolvable tool evidence, gap needs a reason | `droidreaver/assessment/store.py` |
| Agent: briefing lists the depth intent, expected areas with current status and a short skill index; `load_skill` returns a skill as a tool result (never in the system message) and logs `skill.loaded` with its version; `record_coverage` (also allowed in the closing step) | `droidreaver/assessment/agent.py` |
| Report format 2: coverage table for every expected area (including "not recorded"), coverage counts, skills used with versions, limitations for unrecorded areas and gaps | `droidreaver/assessment/report.py` |
| CLI: `session skills [ID]`; `session show` has a coverage table; `session run` shows the depth and expected-area count | `droidreaver/session_cli.py` |
| Tests (23) | `tests/test_skills.py` |

Gate evidence so far (mock provider only): depth changes the briefing and the expected areas, while the tool list, system message and scope stay identical across depths; a skill that names an unavailable tool gets no new tool, the call is refused and the skill result says the tool is not available; coverage claims without evidence are rejected.

### Known limitations

- Not run against a live provider. It is not yet measured whether the model loads skills and records coverage reliably, or what this costs in tokens.
- Skills are the built-in set only; there is no operator or community skill directory yet. (Operator skill folders were added later, §35.)
- Context selection is limited to the on-demand skill load plus the existing compaction; no artifact indexing.
- With the current tools, network-config can only reach partial or gap, and the code-level areas (component-code, data-storage, webviews, crypto) can only be gaps. Slice 2 (`resources.arsc`, then JADX) addresses this.
- MASVS version v2.1.0 was checked against a release mirror listing, not the OWASP repository directly.

### Live run (2026-12-13, Z.ai GLM-4.6, HTB practice app `com.example.manager`, targetSdk 31)

Run on the operator's Windows PC with the slice 1 code; token budgets, pricing not configured.

| | Basic | Extended |
|---|---|---|
| Steps / end | 3, finished | 7, finished |
| Coverage | 4/4 expected areas covered | 9/9 recorded: 6 covered, network-config partial, native-code not_applicable, component-code gap |
| Skills loaded | 3 | 6 |
| Observations / questions | 5 / 0 | 7 / 1 |
| Tokens (input / cached / output) | 14,499 (11,826 / 5,888 / 2,673) | 46,241 (42,981 / 34,304 / 3,260) |

The model used `load_skill` and `record_coverage` without prompting beyond the briefing and gave every expected area a status. Scope, tools and system message were identical across depths. **Gate met** for slice 1: depth changes thoroughness without changing scope, and budget and step limits held. One run per depth on one small app: evidence, not a benchmark. Extended's open question asked for the DEX to be decompiled, and network-config stopped at partial: the two gaps slice 2 closes. The full suite also passed on Windows (997 passed, 22 skipped).

## 11. M4 slice 2 — resources, network config and code navigation

No new Python dependencies. JADX is an existing registry tool installed by the operator (D10).

| Piece | Where |
|---|---|
| `resources.arsc` reader: string pools, packages, dense / 16-bit-offset / sparse type chunks, full and compact entries, default-config preference, reference chains; bounded and fail-closed | `droidreaver/assessment/arsc.py` |
| Binary XML text content (CDATA), needed for `<domain>` and `<pin>` | `droidreaver/assessment/axml.py` |
| `apk.manifest` v2: resolves every `@0x...` reference in the manifest (raw values kept); a broken or missing `resources.arsc` is a warning, not a failure | `adapters/apk_manifest.py`, `adapters/_apkzip.py` |
| `apk.network_config`: follows `networkSecurityConfig` to the XML, reports base / domain-config / debug-overrides with explicit, inherited or platform-default sources, user CAs, bundled CAs, pin sets and expiry, `overridePins`; platform defaults when none is set | `adapters/apk_network_config.py` |
| Bounded subprocess runner: argv only, timeout with process-tree kill, capped output | `droidreaver/assessment/proc.py` |
| `code.decompile` (JADX `--no-res`, 900 s, size caps, scratch folder removed), `code.list`, `code.search` (literal or regex, 30 s and result caps), `code.read` (by path or class name, line ranges) | `adapters/code_tools.py` |
| Gateway: large outputs stored from a file path; `available()`; prerequisite check also finds DroidReaver-managed installs | `droidreaver/assessment/gateway.py` |
| Agent: new tools in the default set; tools with missing prerequisites are not offered and are named in the briefing and run event; skill index limited to the depth's areas; rules for decompiled code as untrusted data | `droidreaver/assessment/agent.py` |
| Report: limitations for missing tools and decompiled-code caveats; the old "references not resolved" limitation removed | `droidreaver/assessment/report.py` |
| Skills: triage-method 1.1.0 and network-config 2.0.0 updated for the new tools; code-navigation, component-code, data-storage, webviews, crypto and hardcoded-secrets added (1.0.0); code-level-areas removed. A test checks that every tool a skill names is registered | `droidreaver/assessment/skills/*.toml` |
| Tests (27) with a `resources.arsc` builder and a fake JADX | `tests/test_code_and_resources.py`, `tests/arsc_builder.py` |

Checked against real APKs (public practice apps AndroGoat, InsecureBankv2, UnCrackable L1): `resources.arsc` decoded in all three; AndroGoat's network security config resolved and decoded; JADX 1.5.3 decompiled AndroGoat (1,371 files, 7 s, 3 JADX errors, exit status 1) and list, search and read worked on the result.

### Known limitations

- Skills were reviewed for accuracy against the tools, not yet exercised by a live model with code tools. The area-less skills (triage-method, code-navigation) are listed at every depth, including Basic, where code tools are rarely needed.
- ~~No live model run with the code tools yet~~: measured in the live run below (about 3x the tokens of the manifest-only run).
- On Windows, JADX runs through `jadx.bat`; the timeout kills the tree with `taskkill /T`. Decompile, search and read worked on Windows in the live run; the timeout kill path was not exercised there.
- `code.search` regexes come from the model. They are checked before compiling (no backreferences or conditionals, no nested or adjacent overlapping open-ended quantifiers, no repeated alternatives with overlapping first characters, max 200 characters) and run in a child process that stops at 30 s and is killed at 35 s, keeping the results found so far. The check is conservative and may reject some safe patterns; the model gets a hint to rewrite them. (Branch `fix/code-search-regex`, pending merge.)
- Resource values come from the default configuration (or the first one seen); per-locale or per-density variants are not listed. Bags (styles, arrays) are not expanded.
- Open gap closed: `THREAT_MODEL.md` now documents what `session run` sends to the model provider, where redaction falls short, the local transcripts, the API key environment variables (`DROIDREAVER_ZAI_API_KEY`, `DROIDREAVER_OPENAI_COMPAT_API_KEY`) and operator guidance (Model Provider Data section). Merged (#15).

### Live run (2026-12-13, Z.ai GLM-4.6, `com.example.manager`, Extended)

Run by the operator on Windows at master `c3e7dd4` (session `s-20261213T114918-a60aa3`), with USD pricing configured and a $0.50 limit. An earlier session that day (`s-20261213T113308-e64390`) ran stale pre-#13 code and is not counted.

| | M4 slice 1 run (Extended) | This run (Extended) |
|---|---|---|
| Steps / end | 7, finished | 11, finished |
| Coverage | 9/9: 6 covered, 1 partial, 1 not_applicable, 1 gap | 9/9: 8 covered, native-code not_applicable, no gaps |
| Tool runs | not recorded in §10 | 16, all ok, including `code.decompile`, `code.search`, `code.read` |
| Observations / questions | 7 / 1 | 10 (5 code-level, each citing `code.read`) / 1 |
| Tokens (input / output) | 46,241 (42,981 / 3,260) | 142,628 (135,171 / 7,457), $0.0416 |

Skills loaded: triage-method 1.1.0, app-flags, manifest-components, package-structure, component-code and code-navigation (1.0.0). **Gate met** for slice 2: the code-level areas the slice 1 run left as gaps were examined with cited code evidence, and scope, budget and step limits held. JADX worked on Windows through `jadx.bat`.

Lessons: code reading costs about three times the tokens of a manifest-only run. The model overstated two observations: logcat exposure of logged credentials (other apps cannot read logs without `READ_LOGS`, restricted to system apps since Android 4.1) and missing URL encoding described as possible SQL injection rather than parameter injection. Observations stay unverified (M6 adds review); the report labels them as such. One run on one small app: evidence, not a benchmark.

## 12. M5 slice 1 — flat delegation, sequential (merged, #16)

No new dependencies. Delegation is off unless the operator passes `session run --workers N` (0–8), so existing runs behave exactly as in M4 (same tools, same system message).

| Piece | Where |
|---|---|
| Worker statuses: queued, running, completed, incomplete (step or no-progress limit), failed, cancelled, budget-exhausted | `droidreaver/assessment/models.py` |
| `workers` table (schema v5): objective, areas, suggested skills, context references, step limit, allocation, steps, stop reason, summary, structured result; rows cannot be deleted; compare-and-set start/end; stale active workers are failed as `interrupted` at the next run | `droidreaver/assessment/store.py` |
| Allocations: `create_worker` carves a share (1–50 %, default 25 %) of the remaining work budget (closing reserve excluded) in the same transaction that inserts the worker. Until a worker ends, its unspent allocation is earmarked: no other actor can reserve it, and the worker cannot reserve beyond it or when it is not running. `session budget` summary shows earmarks | `droidreaver/assessment/budget.py` |
| `AccountedModel.for_actor`: same provider and pricing, accounted under the worker ID (ledger `by_actor`, transcripts and events) | `droidreaver/assessment/llm.py` |
| Root `delegate` tool (only when workers are allowed): validated objective, areas, skills and context references (invocations, non-transcript artifacts, observations), per-run worker limit; returns a structured result (status, observation/question/coverage IDs, follow-ups, usage) labeled as suggestions | `droidreaver/assessment/agent.py` |
| `WorkerAgent`: same loop and rules as the root, task-local briefing (objective, assigned areas, passed references; not the root's history), worker system prompt, no `delegate` tool and a runtime refusal if it calls one anyway, shared cancel token, `finish` with up to five follow-ups. Identical tool calls already made by another actor return the stored result instead of re-running the tool | `droidreaver/assessment/agent.py` |
| Root briefing lists earlier workers and their follow-ups, so a resumed run can pick them up | `droidreaver/assessment/agent.py` |
| Report format 3: workers table (status, steps, tokens, records counted per worker from the database), suggested follow-ups (labeled model-written), limitation for workers that did not complete | `droidreaver/assessment/report.py` |
| CLI: `session run --workers N`; `session show` lists workers | `droidreaver/session_cli.py` |
| Tests (23) | `tests/test_delegation.py` |

Gate (mock provider only): follow-up delegation works on fixture data (a second worker is created from the first worker's observation and follow-up); workers cannot spawn workers (no tool, refused and logged if attempted, no grandchild row); allocations cannot overlap and a worker cannot exceed its own (ledger tests and an agent run that ends a worker as budget-exhausted while the root finishes); no duplicated spend (earmarks, and reuse of identical tool calls across actors); no lost evidence (a worker that stops early keeps its observations; cancellation leaves no outstanding reservation or earmark). Full suite on Linux: 1042 passed, 27 skipped, 71.3 % coverage; not yet run on Windows.

### Known limitations

- ~~Not run against a live provider~~ — GLM-4.6 delegated in the §16 live run. What delegation costs compared with a single agent is still unmeasured.
- ~~Workers run one at a time~~ — slice 2 adds bounded parallel workers (§14).
- ~~Tool invocations are recorded with actor `system`~~ — since slice 2 the invocation row and its event name the root or worker that ran the tool (schema v6).
- Allocations are a share of what is left, so later workers get less. ~~There is no per-worker floor~~ — since slice 2 an allocation covers at least two worst-case worker calls, or the worker is refused.
- `code.decompile` is a single session-wide artifact; a worker reuses the root's decompile through call reuse only when the arguments are identical.

## 13. One-command flow (built with M5, at the maintainer's request; merged with #16)

No new dependencies. The step-by-step `session` commands are unchanged apart from the optional ID.

| Piece | Where |
|---|---|
| `droidreaver assess APK --package --authorized-by (--budget-usd \| --max-tokens) [--depth] [--workers] [--max-steps] [-o]`: checks the provider (config, API key, pricing for a money budget) before creating anything, then runs `session init`, `session run` and `session report` with their own confirmations. A run that stops early still gets a report; a refused run leaves the session for `session run` | `droidreaver/assess_cli.py` |
| `droidreaver agent setup`: writes `[agent]` (provider, model, base URL, prices: suggested for GLM-4.6 / 4.7 / 4.5 / 4.5-Air from docs.z.ai, checked 2026-12-13, or entered by the operator; D6 revised), refuses `http://` base URLs, asks before replacing an existing section, keeps other config, names the key variable with PowerShell and bash commands, never writes a key | `droidreaver/assess_cli.py` |
| `session show / run / budget / model-check / report / stop` default to the latest session (noted on stderr); `stop` without an ID needs confirmation or `--yes`. `session tool` still needs an ID | `droidreaver/session_cli.py` |
| `assess` and `agent` reserved so tool aliases cannot shadow them; listed under Assessment in help; README section | `droidreaver/runtime.py`, `droidreaver/help_fmt.py`, `README.md` |
| Tests (16) | `tests/test_assess_cli.py` |

### Known limitations

- `agent setup` rewrites `droidreaver.toml` through `save_config`, which drops comments in the file (same as `config set`).
- Not run on Windows yet; the PowerShell key instructions are printed, not tested.
- Suggested prices are a dated snapshot and go stale; existing configs are never changed by an update.
- `assess` uses only the default scope options (no devices, lab hosts or exclusions); use `session init` for those.

## 14. M5 slice 2 — bounded parallel workers (merged, #17)

No new dependencies (stdlib `threading` and `concurrent.futures`). Parallelism is off unless the operator passes `--parallel N` (1–4, default 1) together with `--workers`; with the default, workers run one after another exactly as in slice 1.

| Piece | Where |
|---|---|
| `AgentLimits.max_parallel_workers` (capped at 4 and at `max_workers`). The `delegate` calls of one root turn are created in call order (each allocation in its own `BEGIN IMMEDIATE` transaction), then run in a thread pool of that size; extra workers wait as `queued` and keep their earmark. Results go back to the root in call order once all of the turn's workers end. The briefing tells the root that several delegate calls in one turn run in parallel | `droidreaver/assessment/agent.py` |
| Each worker runs on its own SQLite connection (`SessionState` per worker, `ToolGateway.with_state`, `AccountedModel.for_actor(..., state)`), also in sequential mode | `agent.py`, `gateway.py`, `llm.py` |
| Thread-safe call log shared by the root and its workers: identical tool calls are serialized per call, so a tool runs once and other actors (also ones asking at the same moment) get the stored result | `agent.py` (`CallLog`) |
| Pause / stop / cancel reach running workers: while waiting, the root checks the session status every 0.5 s; a `session pause` or `session stop` from another terminal cancels the shared token (`worker.cancel_requested` event) so every worker stops at its next step, and the run ends as `session-inactive` (paused, or partial after stop). Ctrl+C cancels the same token. A worker that crashes cancels the others; the run then ends with the error and no worker is left active | `agent.py` |
| `session pause [ID]`: running → paused from another terminal, recorded with the reason | `droidreaver/session_cli.py` |
| Tool runs record their actor: `tool_invocations.actor` (schema v6, added in place to older session databases; old rows stay `system`) and the `tool.invoked` event actor | `droidreaver/assessment/store.py`, `gateway.py` |
| Minimum budget per worker: `create_worker` takes a token / cost floor; a smaller share is raised to the floor when that much is free, otherwise the delegation is refused with the numbers. The agent sets the floor to `worker_min_calls` (default 2) worst-case calls of a fresh worker (worker prompt, tools, a 4,000-character briefing, `max_output_tokens`), priced when pricing is configured. With the defaults that is about 17,000 tokens | `droidreaver/assessment/budget.py`, `agent.py` |
| Report format 4: tool runs per worker. CLI: `session run --parallel`, `assess --parallel` | `droidreaver/assessment/report.py`, `session_cli.py`, `assess_cli.py` |
| Tests (21), with a thread-safe routed mock provider and barriers that force workers to overlap | `tests/test_parallel_workers.py` |

Gate (mock provider only, Linux): workers really overlap (barriers that only pass when they run at the same time) on separate connections from pool threads, and never more than the limit; **no overspend**: eight workers and the root reserving at once on nine connections never pass the work budget, no worker passes its allocation, the root never touches earmarked budget, and every reservation is closed exactly once; parallel agent workers stop as budget-exhausted within their allocations; **no duplicated spend**: three workers asking for the same slow tool at the same moment run it once; **no lost evidence**: after Ctrl+C, a pause or a stop during parallel work, observations recorded before the stop are kept, nothing recorded after it, no reservation or earmark is left outstanding and no worker stays active; **no recursive spawning**: parallel workers that call `delegate` are refused and logged, no grandchild rows. Two mutation checks confirmed the tests catch a missing per-call lock and a missing status watch. Full suite on Linux (Python 3.13): 1079 passed, 27 skipped, 72.1 % coverage. Windows: the first CI run failed one test (see the WAL note below); after the fix CI passed on Windows too (1079 passed, 27 skipped).

### Known limitations

- ~~**Delegation has never run against a live provider.**~~ Since §16, GLM-4.6 has delegated live, with two `delegate` calls in one turn that ran in parallel on one Z.ai key. Still unknown: rate limits at higher parallelism, and what delegation costs compared with a single agent on the same app.
- The provider object is shared by all worker threads. The OpenAI-compatible provider uses one `requests.Session`; two concurrent workers on it worked in the §16 live run, higher parallelism has only run with the mock.
- A pause or stop reaches a worker at its next step. A model call in flight finishes (bounded by the provider timeout) and is paid for; a tool in flight finishes too (`code.decompile` can take up to 900 s). A worker waiting for an identical call that another worker is running waits for it.
- A second Ctrl+C aborts the run but still waits for the worker threads to finish their current step before the process exits.
- The root waits for all workers of a turn before its next model call; it cannot start new work while a long worker runs.
- Allocations are carved in call order, so in one turn later workers still get a share of what earlier ones left (the floor stops them from getting too little to work).
- Session databases now use SQLite WAL mode with a 30 s busy timeout (was the default rollback journal, 10 s). The first push failed on the Windows CI runner: in the nine-writer ledger test some `BEGIN IMMEDIATE` calls timed out, and the transaction helper then tried to roll back a transaction that never started, so the error read "cannot rollback - no transaction is active". The helper now only rolls back an open transaction, and in WAL mode readers no longer block writers (on Linux the longest wait for the write lock in that test fell from 0.73 s to 0.23 s). WAL needs the session folder on a local disk, not a network share, and adds `state.db-wal` / `state.db-shm` files next to `state.db` while it is open.
- The parallel tests use thread barriers with a 10 s safety timeout; they pass in under 3 s on Linux.

## 15. First live delegation check (2026-12-13) and follow-up (merged, #18)

Run by the operator on Windows at master `271ab99`: `droidreaver assess <apk> --package com.example.manager --depth extended --workers 2 --parallel 2 --budget-usd 0.50 -y` (session `s-20261213T163348-a8e6de`, Z.ai GLM-4.6).

| | Result |
|---|---|
| Steps / end | 9, finished |
| Workers | none created |
| Coverage | 12 areas recorded (9 expected): covered or not_applicable, no gaps |
| Observations / questions | 8 / 3, all by the root |
| Tool runs / cost | 14 / $0.034 |

Diagnosis: the flags reached the run. Replaying the same `assess` command with the mock provider records `max_workers: 2, max_parallel_workers: 2` in `agent.started`, offers `delegate` to the model and puts the worker and parallel lines in the briefing. The model chose not to delegate on a six-class app it could finish in nine steps. It does issue several tool calls in one turn (three observations recorded within milliseconds), so parallel delegation is possible once it delegates. Confirmed from the session on the operator's machine: `max_workers: 2, max_parallel_workers: 2`, `delegate` offered in 9 of 9 calls, called 0 times, no worker events.

What it means for the gate: the M5 gate is stated on fixture data and is met with the mock provider. Live evidence that GLM-4.6 delegates, and what delegation costs, is still missing. The report could not show whether workers had been allowed.

Follow-up (maintainer choice: stronger prompt plus report line; the root still decides, per doc 03):

| Piece | Where |
|---|---|
| With workers enabled, the root's delegation rules say the operator expects workers to be used: triage first, then split the open expected areas into non-overlapping groups (e.g. configuration vs code-level) and delegate them in one turn so they run in parallel; skip only when a few tool calls remain, and say so in the finish summary. Without workers the system message is unchanged | `droidreaver/assessment/agent.py` |
| The root briefing lists the expected areas not yet recorded as candidates for workers | `agent.py` |
| Report format 5: the agent-runs table shows workers used / allowed (and the parallel limit) or "off"; a limitation says when delegation was enabled but not used | `droidreaver/assessment/report.py` |
| Tests (4) | `tests/test_parallel_workers.py` |

~~Not tested live: whether the stronger guidance makes GLM-4.6 delegate.~~ Tested in §16: it delegates on a larger app; on the small Manager.apk it still, correctly, did not.

## 16. Live delegation run (M5 gate met)

Run by the operator on Windows with Z.ai GLM-4.6 after #18: `droidreaver assess` with `--workers 2 --parallel 2` and a $0.50 limit, on a larger app (`com.nbaimd.gametime.nba2011`, 2,774 entries, 7 DEX).

| | Result |
|---|---|
| Delegation | Report's "Workers used / allowed" column: 2/2 (parallel 2) |
| How the root split the work | After triage, the exported-component review was split into two non-overlapping worker groups, delegated in one turn and run in parallel |
| Cost | $0.29 of the $0.50 limit |
| End | Paused at the max-steps limit before the workers finished |
| Observations / coverage | None recorded; the component-code coverage area came back not_recorded |

The earlier run on the six-class Manager.apk (§15) correctly did not delegate: a few tool calls were enough there.

**Gate met** for M5: the root delegated live, chose non-overlapping tasks, ran two workers in parallel within the worker and budget limits, and the report showed the delegation. Together with the mock-provider gate evidence in §12 and §14 (no overspend, no duplicated spend, no lost evidence, no recursive spawning), M5 is complete. One run on one app: evidence, not a benchmark.

### Known limitations and tuning notes

- **Step limits on large apps.** The run used the default step limits (`--max-steps 25` for the root, at most 12 steps per worker) and paused before the workers finished, so it produced no observations. This is a tuning matter, not a delegation failure. A paused session can be resumed with `session run` and a higher `--max-steps` (D9). Defaults that scale with app size, or guidance for choosing them, are open.
- Which limit was hit first (the root's or a worker's) is not recorded here; the session's `agent.stopped` and `worker.ended` events and the workers table in `session show` on the operator's machine have it.
- Delegation cost versus a single agent on the same large app is still unmeasured.

## 17. M6 slice 1 — findings lifecycle (merged, #19)

Builds D14 without a device: the agent can turn observations into findings and move them through the lifecycle, and the report separates them by state. Review, severity and CVSS (D13) are slice 2; approvals (D12) are slice 3.

| Piece | Where |
|---|---|
| `FindingState` (hypothesis, confirmed, inconclusive, rejected, duplicate), `FINDING_TRANSITIONS`, `Confidence` (low, medium, high) | `droidreaver/assessment/models.py` |
| Schema v7: `findings` (immutable header) and `finding_revisions` (append-only full snapshots; triggers refuse UPDATE and DELETE). The latest revision is the current state. Questions gain `resolved_by` and `resolution_evidence_json` (added in place on v6 databases) | `droidreaver/assessment/store.py` |
| Rules enforced by the store, not the prompt: a finding links at least one observation of the session; every cited reference resolves to successful tool work; confirmed needs resolvable supporting evidence (its own plus its observations' evidence); rejected needs refuting evidence; duplicate needs another finding that is not itself a duplicate; a closed finding can only be reopened to hypothesis, and only with a new reference; every revision needs a reason and must change something; references accumulate and are never removed | `store.py` |
| Agent tools `propose_finding`, `update_finding`, `resolve_question` (agent resolutions must cite evidence). Workers have them too; findings count as progress and appear in worker results and `agent.stopped`. The briefing lists findings and resolved questions; `delegate` context accepts `f-...` IDs. The system prompt forbids severity and CVSS | `droidreaver/assessment/agent.py` |
| `session findings [ID] [--state S] [--history f-...] [--json]`, `session resolve q-... --resolution ... [--session ID]`; `session show` lists findings | `droidreaver/session_cli.py` |
| Report format 6: findings grouped as confirmed by the agent (not yet reviewed), hypotheses, inconclusive, rejected, duplicates, each with its claim (labelled model-written), observations, supporting and refuting evidence and whether it still resolves; counts by state; a limitation that no finding has been reviewed; resolved questions with who resolved them | `droidreaver/assessment/report.py` |
| Tests (27) | `tests/test_findings.py` |

Gate part (from the M6 brief): states are distinct and enforced, and every finding's evidence links resolve. Full suite on Linux (Python 3.13): 1110 passed, 27 skipped, 73.2 % coverage.

### Known limitations

- Only the mock provider has driven the new tools. Whether GLM-4.6 proposes findings sensibly, and confirms only on demonstrating evidence, is untested.
- No operator review yet: `reviewed` is always false and the report always says no finding was reviewed. The operator cannot change a finding's state from the CLI until slice 2 (`session review`).
- No severity, CVSS, CWE or MASVS fields yet (slice 2).
- The store checks that evidence resolves, not that it demonstrates the claim. Whether a confirmation is justified is for the operator's review.
- Duplicate detection is left to the agent (the briefing lists existing findings); the store does not compare claims.

## 18. M6 slice 2 — operator review and severity (merged, #22)

Builds D13 and the review half of D14 without a device. Manual PoC records and `session attach`, listed in the brief's slice 2, are split into slice 2b (maintainer choice, 2026-12-14); approvals (D12) are slice 3. No new dependencies.

| Piece | Where |
|---|---|
| `Review` (unreviewed, accepted, rejected), `Severity` (critical, high, medium, low, info), `OPERATOR_ACTOR`, `cvss_problem`: a syntax check of CVSS 3.1 and 4.0 vectors (prefix, mandatory base metrics in order, known optional metrics and values, no repeats). Vectors are stored as written; no score is computed | `droidreaver/assessment/models.py` |
| Schema v8: `finding_revisions` gains `review`, `severity`, `severity_rationale`, `cvss`, `suggested_severity` and `suggested_severity_rationale` (added in place on v7 databases; older revisions read as unreviewed with no severity). Revisions are inserted by column name so upgraded and new databases both work | `droidreaver/assessment/store.py` |
| `review_finding`: only actor `operator` may call it; appends a revision that copies state, claim and evidence unchanged and sets the verdict, severity (needs a rationale) and CVSS vector (needs a severity; can be cleared); needs a reason and must change something; `finding.reviewed` event with the previous values. An agent revision after a review puts the finding back to unreviewed (`review_cleared` in the `finding.revised` event) and keeps the operator's severity | `store.py` |
| Agent-suggested severity (D13, maintainer request 2026-12-14): `propose_finding` and `update_finding` take an optional `suggested_severity` with a required rationale, stored apart from the operator's severity. It never counts as a severity or a review, has no CVSS, and a change to it is an agent revision (so a review lapses). The operator can take it over (`--use-suggested-severity`, with their own rationale or the agent's, labelled), replace it (`--severity`) or remove it (`--clear-suggestion`) | `store.py`, `agent.py` |
| Agent: no tool takes a final severity, CVSS or a verdict (a test checks every tool offered). The briefing shows the operator's verdict, and the system prompt says revising a reviewed finding makes it unreviewed again | `droidreaver/assessment/agent.py` |
| `session review f-... (--accept \| --reject) [--severity S --rationale ...] [--cvss V \| --clear-cvss] --reason ... [--session ID]`; `session findings` and `session show` gain Review and Severity columns (an agent suggestion shows as `high? (agent suggestion)`) and count unreviewed findings; `--history` shows who reviewed and the vector | `droidreaver/session_cli.py` |
| Report format 7: `draft` is true until every finding is reviewed (and when there are none); the banner says how many are unreviewed. Sections: confirmed and accepted, confirmed by the agent (not yet reviewed), hypotheses, inconclusive, rejected, duplicates, and disputed (reviewer rejected the agent's conclusion; the agent's state is shown). Sorted by severity within a section. Each finding shows its review, the tester's reason, severity and rationale, and the CVSS vector labelled as entered by the tester and not scored. Agent suggestions are shown as model-written and unverified, counted separately from operator severities. Counts by review and by severity; limitations for unreviewed, suggestion-only, disputed, and reviewed-confirmed findings without severity, and that CVSS is not scored | `droidreaver/assessment/report.py` |
| Tests (62) | `tests/test_review.py` |

Gate part (from the M6 brief): human review. A finding cannot leave unreviewed without an operator revision, the agent cannot write a verdict, final severity or CVSS (store refuses any other actor; no agent tool takes them), only a suggestion labelled as such, every review is an append-only revision with a reason, and the report marks the draft and unreviewed findings. Full suite on Linux (Python 3.13): 1212 passed, 27 skipped, 74.3 % coverage.

### Known limitations

- Not run on Windows yet, and not run against a live provider. Whether GLM-4.6 suggests sensible severities, or suggests them at all, is untested.
- The operator cannot change a finding's state, only accept or reject the agent's conclusion. A rejected review keeps the agent's state for the record and lists the finding as disputed. Changing state by hand would need evidence rules for operator judgement; left for later if needed.
- The CVSS check is syntax only: it does not check that the vector matches the finding, and it does not compute a score.
- The review is recorded as actor `operator`; the CLI does not record which person ran it (the session's `authorized_by` is the closest record).
- Manual PoC records and `session attach` were split off into slice 2b (§19).

## 19. M6 slice 2b — attachments and PoC records (merged, #24)

Builds the PoC half of doc 07 without a device: the tester attaches files they made and records proofs of concept for findings, kept apart from their results. Approvals (D12) are slice 3; system-run PoCs need them and come with slice 5. No new dependencies.

| Piece | Where |
|---|---|
| `PocOutcome` (succeeded, failed, inconclusive) and `ATTACHMENT_KIND` | `droidreaver/assessment/models.py` |
| Schema v9: `attachments` (immutable), `pocs` (immutable records) and `poc_results` (append-only); triggers refuse UPDATE and DELETE. New tables only, so v8 databases upgrade by opening them | `droidreaver/assessment/store.py` |
| `attach_file`: operator only; copies the file into the session (artifact kind `attachment`, origin `operator`, SHA-256 recorded), 256 MiB limit, optional note, `attachment.added` event | `store.py` |
| `add_poc`: operator only; linked to one finding; title, purpose and expected result required, steps as text or in an attached file, optional prerequisites, environment, limitations and files. A record says nothing about whether it worked. Corrections are new records that supersede an earlier one of the same finding (once). `poc.recorded` event | `store.py` |
| `add_poc_result`: operator only; outcome and observed result required, optional environment; **succeeded needs evidence** (doc 07). Evidence and PoC files are the tester's attachments (hash must still match) or successful tool work. Results are kept in order and the latest counts; a PoC without results is "not run". `poc.result` event. PoCs and results never change a finding's state or review | `store.py` |
| Attachments are never agent evidence (`check_evidence` keeps requiring tool work), never tool input (the gateway denies them) and not listed in the agent's briefing; PoC records are not sent either. The agent has no PoC or attach tool | `gateway.py`, `agent.py` |
| `session attach FILE... [--note]`, `session poc add f-... --title --purpose --expected [--steps] [--prerequisites] [--environment] [--limitations] [--file a-...] [--attach PATH] [--supersedes p-...]`, `session poc result p-... --outcome ... --observed ... [--evidence ID] [--attach PATH] [--environment]`, `session poc list [f-...] [--json]`, `session poc show p-...`; `session findings` gains a PoC column and `session show` a PoC table | `droidreaver/session_cli.py` |
| Report format 8: each finding lists its PoC records with purpose, prerequisites, environment, steps, expected result, files (hash-checked), every result with its evidence, and a status (demonstrated by the tester, failed, inconclusive, proposed and not run). Counts of PoCs by latest result (superseded ones not counted), findings demonstrated by a PoC and attachments; an Attachments appendix. Limitations: PoC results were entered by the tester and not re-run by DroidReaver (the static-only line changes to say so once a result exists), PoCs with no result, PoC results that disagree with the finding's state (succeeded on a rejected or disputed finding, failed on a confirmed one), and files or evidence that no longer resolve or match their hash | `droidreaver/assessment/report.py` |
| Tests (41) | `tests/test_poc.py` |

Gate part (from the M6 brief): PoC kept separate from result. A PoC record has no outcome of its own; results are separate append-only rows; a success cannot be recorded without evidence that resolves; the report labels everything as entered by the tester and lists unrun PoCs as proposals. Full suite on Linux (Python 3.13): 1253 passed, 27 skipped, 75.0 % coverage.

### Known limitations

- Not run on Windows yet.
- PoCs are entered by the tester only. Whether a result is true is the tester's word plus the evidence they attach; DroidReaver checks that the evidence exists and is unchanged, not what it shows.
- Attached files are not inspected, redacted or size-checked beyond the 256 MiB limit; they stay in the session folder and are reported by name and hash.
- The agent does not see PoC results, so it cannot revise a finding because a PoC failed; the report flags the disagreement for the tester instead.
- There is no separate review of a PoC record: the tester who records it is its reviewer. System-run PoCs (slice 5) will need one.
- The actor is recorded as `operator`, not the person who ran the command (same as reviews).

## 20. M6 slice 3 — approvals (merged, #25)

Builds D12 without a device. Consequential tools are queued for the operator instead of refused, and only the system runs them, once per approval. No consequential tool ships yet: the slice is tested with a fake one, and the device tools that need it come with slices 4 and 5. No new dependencies.

| Piece | Where |
|---|---|
| `ToolStatus.PENDING`, `ApprovalStatus` (pending, approved, denied, expired, consumed; derived, never stored as a mutable field), `APPROVAL_TTL_MINUTES = 60`, `params_hash` (SHA-256 of the canonical JSON of the normalized parameters) | `droidreaver/assessment/models.py` |
| Schema v10: `approvals` (immutable request: tool, version, risk, parameters and their hash, device, preview, requesting actor and invocation), `approval_decisions` (append-only; approved with `expires_at`, or denied), `approval_consumptions` (one row per request, enforced by the primary key). Triggers refuse UPDATE and DELETE. New tables only, so v9 databases upgrade by opening them | `droidreaver/assessment/store.py` |
| `request_approval`: an identical request (tool, version, parameter hash, device) that is pending or approved is reused; when the latest identical one was denied, it is returned so the gateway refuses the call with the operator's reason; expired and consumed ones allow a new request. `decide_approval`: operator only; approve a pending request (not on a finished session), deny a pending one or revoke an approved, unused one; a denial needs a reason. `consume_approval`: only an approved, unexpired request, in its own transaction. Events `approval.requested / approved / denied / consumed / executed` | `store.py` |
| Gateway: a consequential call passes the same checks as any other (parameters, artifacts, device scope, prerequisites), then becomes a request and a `pending` invocation, which is not evidence. `run_approved` consumes each approved request before its handler starts, re-checks session, tool version, risk, parameter hash and device, records a mismatch as a denied invocation, and runs the tool as actor `system`. `ToolSpec.preview` renders the exact operation for the operator | `droidreaver/assessment/gateway.py` |
| Agent: consequential tools are described as queued; the system prompt gets approval rules only when one is offered. At the start of a run the system runs approved actions before the first model call (`approvals.resumed` event). The briefing lists what the system ran (with invocation IDs, usable as evidence), what is waiting and what was denied or expired. A run that would finish while requests are pending or approved-but-not-run pauses with stop reason `awaiting-approval`. Workers can request too; the request is recorded under the worker. The agent has no tool to approve, deny or consume | `droidreaver/assessment/agent.py` |
| `session approvals [ID] [--all] [--json]`, `session approve ap-... [--reason] [--yes] [--session ID]` (shows the request and asks for confirmation), `session deny ap-... --reason ... [--session ID]`; `session tool` on a consequential tool queues it; `session show` gains an Approval requests table; `session run` lists the approved actions it will run first and says what to do when the run ends awaiting approval | `droidreaver/session_cli.py` |
| Report format 9: an Approvals section (action, requester, status, decisions with reasons, result) and counts by status; limitations name the actions the system ran, the ones still waiting and the ones that did not run (denied, expired, or taken to run and interrupted) | `droidreaver/assessment/report.py` |
| Tests (26) | `tests/test_approvals.py` |

Gate part (from the M6 brief): approval checks and the audit log. A consequential call never runs without an operator approval; the approval covers exactly one tool version, parameter set, device and risk; it is used at most once (database constraint plus consume-before-run, a crash test included) and expires 60 minutes after it is granted; a changed tool or parameters are refused at run time; the agent cannot approve; every request, decision, consumption and execution is an event. Full suite on Linux (Python 3.13): 1279 passed, 27 skipped, 75.5 % coverage.

### Known limitations

- Not run on Windows yet, and not run against a live provider. Whether GLM-4.6 asks for approvals sensibly, and stops asking after a denial, is untested.
- No consequential tool exists yet, so the whole path is exercised only with a fake tool in the tests.
- Approved actions run only at the start of a run. An approval granted while the agent is running waits for the next `session run` (the run pauses instead of completing, so it is not lost).
- An action taken to run and then interrupted (crash or hard stop mid-handler) is not repeated and has no result; the report lists it as not run. The operator has to ask for it again through a new run.
- A denial is final for that exact call; to allow it later the agent must ask with different parameters, or the operator runs it outside DroidReaver.
- The 60-minute validity is fixed (D12); it is not configurable per session.
- As with reviews, the actor is recorded as `operator`, not the person who ran the command.

## 21. M6 slice 4 — capability probe and read-only device tools (merged, #26; follow-ups #27)

Builds the read-only device tier of D11 and the device half of D15. When the scope authorizes a device, the agent gets read-only device tools for that serial only, and the system probes each authorized device at the start of every run. Nothing changes device or app state; the approved actions and deep checks are slices 5 and 6. No new dependencies, no schema change.

| Piece | Where |
|---|---|
| `device.list` (authorized serials and their adb state; other connected devices are counted, never named), `device.probe`, `device.dumpsys` (target app only: `package`, `services` or `providers`), `device.logcat` (the running target app's process only, by PID; 1..2000 lines), `device.network` (airplane mode, default route by route lookup, global proxy, private DNS). All `read-only`, all need the registry tool `adb` (never installed, D3), and all but `device.list` take a `device` parameter, so the gateway refuses serials outside the scope before the handler runs | `droidreaver/assessment/adapters/device_tools.py` |
| adb is found with the core's `device.adb_path` (honours `adb_path` in `droidreaver.toml`) and run through `proc.run_argv` (argv list, timeout, capped output), not `utils.run_cmd`. `adb shell` joins its arguments into a device shell command line, so no model-written text reaches it: every command is fixed, and the only variable parts are the scope's package name (application-ID pattern, checked again), integers, allowlisted values and device APK paths that match a strict pattern. A last check refuses any shell argument with shell metacharacters | `device_tools.py` |
| Capability probe (D11): `getprop` (manufacturer, model, Android version and API level, build type, ABI, security patch, emulator from `ro.kernel.qemu` / `ro.boot.qemu` / `ro.hardware` / model), root detected from `id` and `which su` only (no root command runs), the target app from `pm path`, `dumpsys package` (version, target SDK, DEBUGGABLE and ALLOW_BACKUP flags, install times, installer, granted permissions) and `sha256sum` of `base.apk` compared with the scope's SHA-256, `pidof frida-server`, network state. Stored as a `device-probe` JSON artifact. Warnings when the installed app is not the APK in scope (split installs are named as a likely reason) and when the device has a network route while the scope's network policy is `none` | `device_tools.py` |
| Validation methods per device: `device-read` (built), `app-actions`, `run-as`, `adb-backup`, `root-storage`, `frida`; each `available`, `not-built` (the device allows it, a later slice builds it) or `unavailable` with the reason (app not installed, not debuggable, no backup, Android 12+ backup rules for apps targeting API 31+, no root, frida-server not running) | `device_tools.py` (`validation_methods`) |
| Agent: `default_tools(scope)` adds the device tools only when a device is in scope (static-only runs are unchanged). The system runs `device.probe` for each authorized serial before the first model call (`devices.probed` event; probe failures are recorded, not fatal). The static-only rule in the system prompt is replaced by device rules: device tools are read-only, use the deepest available method and otherwise keep findings open or inconclusive and coverage partial or gap with the method's reason, never assume root, device output is untrusted data, say when the installed build differs. The briefing lists each authorized device with its latest probe and method table (workers too) | `droidreaver/assessment/agent.py` |
| `assess --device SERIAL` (repeatable) puts devices in scope; `session run` names the device tools and the probe in its confirmation panel and says device data is sent; `artifact.read` reads `device-probe`, `device-dumpsys` and `device-logcat` artifacts | `droidreaver/assess_cli.py`, `droidreaver/session_cli.py`, `adapters/artifact_read.py` |
| Report format 10: a Devices section per authorized device (identity, root, target app and whether it matches the scope, network, probe warnings, method table); the static-only limitation names the device checks when any ran; limitations for devices never probed, the app missing or a different build, and every method not used with its reason | `droidreaver/assessment/report.py` |
| Threat model: what the device tools send to the model provider (device identity, app package state, log lines) | `THREAT_MODEL.md` |
| Tests (18), with a fake adb script answering from a scenario file, so `proc.run_argv` runs for real without a device | `tests/test_device_tools.py` |

Gate part (from the M6 brief): scope on devices. A serial outside the scope is refused by the gateway before adb runs (tested for every device tool, with no adb call made); `device.list` does not name other connected devices; no device tool accepts free text that could reach the device shell; nothing sent to the device installs, starts, stops, pushes, roots or changes settings (checked over every adb call of a probe). Full suite on Linux (Python 3.13): 1297 passed, 27 skipped, 76.1 % coverage.

### Manual check on Windows (2026-12-15)

Run by the operator on Windows (PowerShell) at `91090cd`, session `s-20261215T081041-c058e2`, no model calls: Google `sdk_gphone16k_x86_64` emulator, Android 17 (API 37), user build, not rooted, with `com.example.manager` 1.0 (targetSdk 31) installed by the operator. `device.list`, `device.probe`, `device.dumpsys`, `device.network` and `device.logcat` (app started by hand; 31 lines for its PID) all succeeded, and a serial outside the scope was denied. The probe found the emulator, no root, the app installed, allowBackup set and not debuggable, and the installed `base.apk` matching the APK in scope by SHA-256. It listed `device-read` as available, `app-actions` as not built, and `run-as` (not debuggable), `adb-backup` (Android 12+ rules for API 31+), `root-storage` and `frida` (no root) as unavailable. The report showed the Devices section and the skipped methods. Two parsing fixes came from the run: newer Android prints `appId=` instead of `userId=` (the UID was empty), and `installerPackageName=null` is now no installer rather than the text "null".

### Live run (2026-12-15, Z.ai GLM-4.6, same emulator, Basic)

`assess --device emulator-5554 --depth basic --budget-usd 0.20` at `91090cd` (session `s-20261215T081949-288c3f`): the system probed the device before the first model call, then 4 steps, finished, 33,443 tokens, $0.0141. All 4 expected areas covered, 4 observations, 2 findings proposed as hypotheses (cleartext opted in, suggested medium; allowBackup on targetSdk 31, suggested low, confidence low). The agent cited the probe (`device.probe`) as evidence that the installed app is the APK in scope, and used the probe's adb-backup reason ("unavailable on this device") in the allowBackup finding instead of claiming a backup extraction. At Basic depth it made no device tool calls of its own; whether it reaches for `device.dumpsys` or `device.logcat` at Extended is not yet measured. Its allowBackup claim leans on device-to-device transfer, which for apps targeting API 31+ does not depend on `allowBackup`; the reviewer should weigh that.

### Live run on DVMA (2026-12-15, Z.ai GLM-4.6, same emulator, Extended)

`assess dvma.apk --package com.dvma --device emulator-5554 --depth extended --budget-usd 0.50` at `91090cd` (session `s-20261215T083231-cb2c69`; targetSdk 36, Flutter + Kotlin, 17 components exported without a permission). The probe was right where Manager differed: debuggable and allowBackup set, so `run-as` and `adb-backup` showed as possible but not built (backup keeps app data because the app is debuggable), root methods unavailable. The run stopped at the 25-step limit and paused: 135 tool runs (all ok, mostly `code.search` and `code.read` several per turn), 692,166 tokens, $0.29. 8 of 9 areas covered, component-code not recorded, 6 observations, no findings yet. Apart from the system probe, no device tool was called; the agent cited the probe for identity. Lessons: on a large, deliberately vulnerable app, Extended spends its steps on code reading before it proposes findings, and the context grows fast because many tool calls are made per turn. A per-turn cap on tool calls, or delegation by default at Extended, is worth considering; neither is part of this slice.

### Known limitations

- Checked on one emulator only (above); not on a physical device, an older Android version or a rooted image. Two live runs (Basic on Manager, Extended on DVMA); the agent has not yet called a device tool other than the system's probe. Older or vendor-modified builds may give `unknown` values.
- Root is detected, not tested: an `su` binary that the root manager refuses still counts as "root looks available". Slice 6 will check it with an approved action.
- The installed APK is compared by the SHA-256 of `base.apk`. Apps installed as split APKs never match a single-file APK in scope; the warning names this, but the match stays false.
- `device.logcat` needs the app to be running (the agent cannot start it until slice 5); the operator starts it by hand. Only the main process (`pidof <package>`) is read, not `:remote` or other processes.
- Network state is a route lookup and settings, not a reachability test. A device without a default route can still reach a host through a proxy or VPN app.
- Logcat and dumpsys output can contain personal data and secrets that pattern redaction misses (see the threat model).
- The skills do not mention the device tools yet; the agent learns them from the tool descriptions, the system prompt and the briefing.


## 22. M6 slice 5 — approval-gated non-root dynamic testing (merged, #28)

Builds the "approved actions" tier of D11 on top of the slice 4 read-only device tools: the agent can now drive the target app on an authorized device, but only through consequential tools that the operator approves one by one (D12). No root is required. No new dependencies, no schema change (the approval tables from slice 3 carry these actions).

| Piece | Where |
|---|---|
| Five consequential device actions, each `Risk.CONSEQUENTIAL`, `requires=("adb",)`, taking a scoped `device`: `device.start_activity` (start an exported activity by component, or fire a VIEW intent for a deep-link URI), `device.send_broadcast` (to an exported receiver by component and/or action; no extras), `device.query_provider` (read-only `content query` of a `content://` URI), `device.run_as` (list or read a debuggable app's private files under `/data/data/<pkg>`, no root), `device.backup` (`adb backup` of the app's data, stored as a `.ab` artifact). Each ships a `preview` that renders the exact adb command for the approval prompt | `droidreaver/assessment/adapters/device_actions.py` |
| The same shell-safety model as slice 4: adb runs through `proc.run_argv` (argv list, timeout, capped output); the remote command for `adb shell` is built here from fixed verbs plus a few variable parts, each validated against a strict pattern and then single-quoted, so `?`, `&`, `#` or `=` in a URI or a path are data, never shell syntax, and a value containing a single quote is refused. Components are constrained to the target package (a relative `.Foo` or a class under the package); providers and deep links are shown in full for the operator to judge. `run-as` only lists or cats (no write); `content` only queries; nothing installs, uninstalls, pushes, roots or changes settings. `device.backup` verifies `allowBackup` and the Android 12+/API 31+ rule before it runs, bypasses `_adb` so a backup sitting on the device's confirmation screen times out with operator guidance rather than a generic error, and warns when the archive is header-only (confirmation declined or no data) | `device_actions.py` |
| The capability probe now marks `app-actions`, `run-as` and `adb-backup` as built: where the device allows them they show `available` instead of `not-built`, so the agent and report present them as usable methods. `root-storage` and `frida` stay `built=False` (slice 6) | `droidreaver/assessment/adapters/device_tools.py` (`validation_methods`) |
| Agent: `default_tools` adds the five actions whenever a device is in scope (alongside the read-only device tools; static-only runs are unchanged). Because an offered tool is now consequential, the run is approval-gated automatically (`consequential` is true), so the system prompt gains the approval rules and the device rules are rewritten to describe the approved actions, to tell the agent to prove a weakness with an action where the probe says the method is available and otherwise keep the finding a hypothesis or inconclusive, and to treat provider rows and files as untrusted data. The approval flow itself (queue → operator approves → system runs once, then `awaiting-approval` pauses a run with requests still open) is slice 3's, unchanged. A successful action is an `ok` invocation, so its ID is evidence the agent can cite in an observation or finding and the operator can cite in a PoC result (`session poc result --evidence`) | `droidreaver/assessment/agent.py` |
| CLI: `session run` and `assess` now say the device tools include approved actions that are queued for the operator, and that an approved action's output (provider rows, private file contents) is sent to the provider; `artifact.read` reads the new `device-provider` and `device-run-as` artifacts (it already reads any tool artifact). Approving and denying actions, and the Approvals report section, are slice 3's | `droidreaver/session_cli.py`, `droidreaver/assess_cli.py` |
| Threat model: what the approved device actions send to the model provider (command output, the queried provider URI and its rows, app-private file listings and contents; the backup archive stays local, only its size is sent), and that starting an activity or deep link can make the app reach its own backend | `THREAT_MODEL.md` |
| Tests (21), reusing the slice 4 fake-adb harness and adding backup handling (the fake writes the `.ab` file), exercising the full queue → approve → run path | `tests/test_device_actions.py` |

Gate part (from the M6 brief): approved device actions. Every action is refused for a serial outside the scope before adb runs and before any approval is queued; every action is queued for the operator and never runs during the agent's turn (checked: nothing reaches the device while a request is pending); a component outside the target package is refused; a URI or path with shell metacharacters is single-quoted, and one with a single quote or a `..` segment is refused; `run-as` is refused on a non-debuggable app; `device.backup` is refused when the app forbids backup and times out with operator guidance when the device is not confirmed; an approved action runs exactly once (slice 3's consume-before-run). Full suite on Linux (Python 3.13): 1318 passed, 27 skipped, 76.3 % coverage.

### Live run on a real emulator (2026-12-15)

Run on the maintainer's Windows machine against **DVMA** (a deliberately vulnerable app) on an API-37 emulator. The five actions were exercised through the real approval flow: 17 actions queued, all 17 approved, all ran on the device.

- **10 of 11 `start_activity` launches succeeded.** `.SquatGuardedActivity` errored (exit 255) because it is guarded by a normal-level permission (`ADMIN_OP`) that adb cannot hold — a correct refusal by the platform, not a tool bug. The other ten exported activities and deep links launched.
- **4 of 4 broadcasts delivered** (`am broadcast` ok).
- **`query_provider` returned 3 rows** from the exported content provider; the rows were stored as a `device-provider` artifact and `artifact.read` showed them (this is where the live run caught the missing `READABLE_KIND`, fixed in `a682656`).
- **`run_as` read 307 lines** of the debuggable app's private files.
- **`adb backup` produced a 0-byte (header-only) archive.** Either the on-device confirmation was not tapped or API 37 restricts adb backup; the header-only warning fired correctly.

So the slice-5 tooling itself is validated end to end on a real device: scope checks, the queue → approve → run-once path, shell-safety, previews, artifacts and the `artifact.read` fix all work against real `am`/`content`/`run-as` output.

- **The agent does not yet turn this evidence into findings.** A separate Deep-depth run with a steering note (80 steps, ~250 tool calls, $0.83, 2.78 M tokens) had every action's evidence available and still produced **0 observations and 0 findings**, leaving 6 of 12 coverage areas unrecorded. GLM-4.6 keeps gathering (lots of `code.read`) and never consolidates evidence into conclusions. This is a synthesis/orchestration gap in the agent layer, not a slice-5 defect — it is the subject of the proposed next slice (finding synthesis). Still unmeasured: whether a stronger model, or a prompt/loop that forces per-area consolidation, closes it.

### Known limitations

- No intent extras are sent with `start_activity` or `send_broadcast`: a receiver or activity that needs extras to reach a vulnerable path cannot be driven yet. Model-supplied extras would be free text heading for the device shell, which the slice deliberately avoids; a later slice could add typed, validated extras.
- Deep links are fired as a VIEW intent without a package constraint, so a link can resolve to another app; the operator sees the exact URI before approving.
- `device.query_provider` only queries (read). Insert, update, delete and `call` are not built; neither is provider path traversal with crafted segments beyond what a single-quoted URI allows.
- The `.ab` archive is stored as-is; DroidReaver does not unpack it (no `abe`/`android-backup-extractor` dependency). The agent sees only the size and whether data was captured.
- Root-only methods (`root-storage`, Frida) remain for a later slice; `run-as` covers only debuggable apps.

## 23. M6 slice 6 — finding synthesis, increment 1: the consolidation gate (merged, #29)

The live DVMA run (§22) proved the device tooling works but exposed the real gap: a Deep, steered run with all the evidence available produced **0 observations and 0 findings** and left 6 of 12 coverage areas unrecorded. GLM-4.6 gathers (lots of `code.read`) and never consolidates. The synthesis layer — evidence → conclusions — is what stands between DroidReaver and a pentest engine. The plan for closing it is in `plans/m6-slice6-finding-synthesis.md` (pieces A–E). This section records increment 1.

**The consolidation gate.** The root agent may no longer call `finish` while a coverage area the depth expects has no recorded status. `finish` is refused with a message listing the unrecorded areas and telling the agent to record a status (covered/partial/not_applicable with evidence, or gap with a reason) and to turn gathered evidence into observations or findings first. So a run can no longer end with silent gaps — the "0 findings, 6 areas unrecorded" outcome is structurally prevented; at worst every area is an explicit, reasoned `gap`.

| Piece | Where |
|---|---|
| `AgentLimits.max_finish_nudges` (default 0; the CLI `session run`/`assess` path sets it to 3). While it is >0 and not spent, `finish` is refused if any expected area is unrecorded. After that many refusals the gate opens, so a stubborn model cannot loop; the no-progress limit is the backstop | `droidreaver/assessment/agent.py` (`AgentLimits`, `_finish_gap`, the `finish` branch of `_dispatch`), `droidreaver/session_cli.py` |
| The loop now treats a `finish` as ending the run only when the gate accepted it (status `finishing`), not merely because a `finish` call was made | `agent.py` (`_loop`) |
| A system-prompt rule tells the agent up front to consolidate as it goes — record coverage and turn evidence into observations/findings per area — and that it cannot finish while an expected area has no status | `agent.py` (`SYSTEM_PROMPT`) |
| Workers are gated only on their own assigned areas; the root owns whole-run consolidation | `agent.py` (`WorkerAgent._finish_gap`) |
| Each refusal is logged as `agent.consolidation_nudge` with the unrecorded areas | `agent.py` |

Tests: three new tests in `tests/test_agent.py` (finish refused until every expected area is recorded; the gate opens after the nudge limit; disabled lets a bare finish through), plus the `assess` end-to-end test now records coverage before finishing, exercising the gate through the real CLI. Full suite on Linux (Python 3.13): 1321 passed, 27 skipped, 76.3 % coverage.

### Increment 2: the gather-cadence nudge (merged, #30)

The gate (increment 1) stops a run ending with blank areas, but it acts only at `finish`; in the failing run the model made ~250 mostly-`code.read` calls across the whole run before ever trying to finish. This increment addresses the cadence directly: it steers a model that keeps gathering without consolidating.

| Piece | Where |
|---|---|
| `AgentLimits.max_gather_streak` (default 0; the CLI run sets 12). The agent tracks consecutive **read-only** tool calls since its last consolidation action. A consolidation action — `record_observation`, `propose_finding`, `update_finding`, `record_coverage` or `resolve_question` — resets the streak. Consequential calls only queue an approval, so they do not count | `droidreaver/assessment/agent.py` (`AgentLimits`, `_SYNTHESIS_TOOLS`, the read-only branch of `_dispatch`), `droidreaver/session_cli.py` |
| When the streak reaches the cap, the loop appends a one-off steering message (`CADENCE_NUDGE`): stop gathering and consolidate what you have, record coverage per examined area, turn weaknesses into observations/findings. It is a reminder, not a block; the streak resets so it fires again only after another full run of read-only calls, not every turn. Logged as `agent.consolidation_cadence` | `agent.py` (`_loop`) |

Tests: two new tests in `tests/test_agent.py` (gathering past the cap is steered; a consolidation action resets the streak). Full suite on Linux: 1323 passed, 27 skipped, 76.4 % coverage.

### Increment 3: dynamic-evidence steering (merged, #31)

Plan piece C. When a device is in scope, the capability probe says which validation methods it allows (`app-actions`, `run-as`, `adb-backup`, `root-storage`, `frida`). This increment nudges the agent to spend that capability instead of leaving an area as a gap it could have proved.

| Piece | Where |
|---|---|
| A static map of which coverage areas each probe method can validate (`_METHOD_AREAS`), and two helpers: `_available_methods` (methods an in-scope device currently allows) and `_methods_for_area` (available methods that fit a given area) | `droidreaver/assessment/agent.py` |
| When `record_coverage` records an area as `gap` or `partial` and an available method fits that area, the tool result carries a `hint` naming the method(s) and telling the agent to validate with real evidence before settling. A hint, not a block: the coverage is still recorded | `agent.py` (`record_coverage` branch of `_dispatch`) |

The map is advisory steering only; it never changes scope, the capability probe, or what a tool does. The existing device rules already told the agent to prefer the deepest available method — this makes the reminder fire at the exact moment the agent is about to under-record an area it could validate. No new dependency, no schema change.

Tests: three new tests in `tests/test_device_actions.py` (a gap in a validatable area is hinted; no hint for an area the method cannot validate; no hint without a device). Full suite on Linux: 1326 passed, 27 skipped, 76.3 % coverage.

### Increment 4: the empty-handed finish gate (merged, #32)

The exact failing outcome was 0 observations and 0 findings after ~250 successful tool calls. The coverage gate (increment 1) forces a status per area, but a run could still record every area as `covered`/`gap` and finish having concluded nothing from real evidence. This increment closes that: the root may not `finish` while it has gathered evidence but recorded nothing from it.

| Piece | Where |
|---|---|
| The finish gate now has two reasons, folded into one `_finish_block`: an expected area has no coverage status (increment 1), **or** the run has `EMPTY_HANDED_MIN_EVIDENCE` (3) or more successful tool calls with zero observations and zero findings. Either refuses `finish` with guidance; both bounded by `max_finish_nudges` so the gate opens and nothing loops | `droidreaver/assessment/agent.py` (`_finish_block`, `_empty_handed`, `_unrecorded_expected_areas`) |
| The empty-handed message tells the agent to turn notable facts into observations and propose a finding for any weakness, or to say in its coverage notes that the app shows nothing noteworthy (so a genuinely clean app can still finish after the gate opens) | `agent.py` |
| Workers keep their own, narrower `_finish_block` (assigned-area coverage only); the empty-handed check is the root's, since a worker's task may legitimately produce no observation | `agent.py` (`WorkerAgent._finish_block`) |

No new dependency, no schema change; it reuses `max_finish_nudges` (the CLI sets 3). Tests: two new in `tests/test_agent.py` (finish refused when evidence was gathered but nothing recorded, then accepted once an observation exists; the gate opens after the nudge limit). Full suite on Linux: 1328 passed, 27 skipped, 76.4 % coverage.

### Live results on DVMA (2026-12-15): the synthesis thesis is proven

Both parts of `pr/m6-slice6-synthesis-experiment.md` were run by the maintainer on Windows with GLM-4.6 and the four increments merged. Same app (DVMA) as the run in §22 that produced 0 observations and 0 findings.

- **Part 1, static, Deep depth (no device).** **18 findings**, and every expected coverage area has a recorded status (full coverage). Before slice 6 the comparable run ended with 0 findings and 6 of 12 areas unrecorded.
- **Part 2, live, Deep depth on an API-37 emulator (non-root).** **26 findings and 52 observations**, all **12 of 12** coverage areas covered. The agent used the approved device actions as evidence instead of only reading code:
  - the exported `VulnerableProvider` was **confirmed dynamically**: the live `device.query_provider` call returned the `alice`, `bob` and `admin` rows;
  - the **plaintext private files** were confirmed through `device.run_as`.
- **The approval gate held.** The operator approved 2 device actions, which ran; 2 `device.run_as` reads were still **pending** at the end of the run and did not run.
- **Runs stopped on limits, not failures.** Both live runs paused on the step or budget limit; no tool or loop error ended them.

So the loop changes alone (coverage gate, gather cadence, dynamic steering, empty-handed gate) turned GLM-4.6 from "gathers but never concludes" into a run that synthesises cited findings, including dynamically confirmed ones. The stronger-model comparison (plan piece E, Part 3) was not needed to locate the gap and was not run.

**State the results leave behind.** The 26 findings are agent output: **none has been reviewed by the operator yet, and no tester severity is set**, so they carry only the agent's suggested severity and are not confirmed vulnerabilities in the report sense (§18). The 2 pending run-as approvals can be approved and the session resumed, or denied.

### Known limitations and what is next

- **Correctness is reviewed by the operator, not by the loop.** The gates make a run consolidate; they cannot judge whether each finding is right. The live findings above are unreviewed (no tester severity), so their precision is not yet measured.
- The empty-handed gate forces the agent to record *something* or explicitly say the app is clean; it cannot judge whether what it records is right.
- The cadence nudge counts read-only calls run-wide, not per coverage area (tool calls are not tagged with an area). A true **per-area** cap (plan piece B) is deferred; the live results above show it is not needed to close the synthesis gap.
- Gap reporting (piece D) already exists in the report's coverage section.
- Root-only validation methods (`root-storage`, Frida) remain open for a later M6 slice.
- Next: M7 (reporting and terminal UX).

## 24. M7 slice 3 — client-grade report, DOCX and HTML (merged, #33)

The maintainer asked for the client report as PDF or DOCX. DOCX is built with the standard library (zipfile + WordprocessingML), so no dependency; HTML shares the same layout and prints to PDF from a browser. A one-command `--format pdf` (slice 4) is still open: the plan's option 4 (drive an installed Edge/Chrome headless) keeps the core dependency-free.

| Piece | Where |
|---|---|
| One document model in the blueprint 10 order (cover, executive summary, scope/assumptions/limitations, methodology, application context, finding summary, detailed findings, PoC evidence, coverage and outstanding work, appendices), rendered by `render_html` and `render_docx`, so both formats say the same thing | `droidreaver/assessment/client_report.py` |
| `for_audience`: `client` refuses while findings are unreviewed or the session is running/stopping (human review before delivery), omits observations (unless asked), agent summary, worker notes, revision history and model cost, redacts every text with the provider redaction patterns, drops local paths and marks each evidence reference restricted. Counts are never edited | `client_report.py` |
| Tester-written `impact` and `remediation` on finding revisions (schema 11), set with `session review --impact/--remediation`, kept across agent revisions like severity, never in the agent's briefing | `store.py`, `session_cli.py` |
| Severity × status matrix in the counts; report format 11 | `report.py` |
| Report evidence re-checks the hash of every tool output it cites (once per artifact per report); a tampered or missing output makes the observation/finding/coverage evidence invalid and adds a limitation. Before, only directly cited artifacts and attachments were hash-checked | `report.py` (`_Evidence`) |
| `session report --format md|json|html|docx --audience internal|client --classification ... --include-observations`; the rendered file is stored as a session artifact and the event records format, audience and redaction counts | `session_cli.py` |

Gate tests: `tests/test_report_gate.py` (counts match records; every evidence reference resolves or is flagged; paused, stopped, cancelled, empty and budget-exhausted sessions render in all four formats) and `tests/test_client_report.py` (audiences, redaction, restricted evidence, structure order, matrix, HTML self-contained and escaped, DOCX well-formed and byte-for-byte deterministic, CLI). Full suite on Linux: 1358 passed, 27 skipped, 77.3 % coverage. A sample client DOCX was converted with LibreOffice and the HTML printed with Chromium to check the layout.

### Known limitations

- Not opened in Microsoft Word yet; checked with LibreOffice only. Word is stricter about some package details.
- No table of contents (Word can insert one; a field-based TOC would need Word to update it on open).
- Redaction is pattern-based (same patterns as provider redaction): it favours recall, and a secret in an unusual format can still pass. Review the client file before delivery.
- Description, coverage notes and open questions are agent-drafted text shown after review; the report labels them so, it does not rewrite them.
- PDF came with slice 4 (§25).

## 25. M7 slice 4 — one-command PDF (merged, #37; Windows test fix #38)

Option 4 of the M7 slice plan: print the slice 3 HTML with a browser the operator already has, so the core stays dependency-free.

| Piece | Where |
|---|---|
| `find_browser`: `--browser PATH`, then `DROIDREAVER_BROWSER`, then `msedge` / `chrome` / `google-chrome` / `chromium` on PATH, then the usual install folders (Program Files and LocalAppData on Windows, /Applications on macOS). A named browser that does not exist is an error, not a silent fallback. Never installs anything | `droidreaver/assessment/pdf.py` |
| `html_to_pdf`: writes the HTML to a private temp folder and runs the browser through `proc.run_argv` (argv list, 120 s timeout, process tree killed) with `--headless`, a throwaway `--user-data-dir`, extensions/sync/component updates/background networking off and `--print-to-pdf`; `--no-sandbox` only when running as root on Linux. The output must start with `%PDF-`, otherwise the browser's own last lines are reported | `pdf.py` |
| `session report --format pdf -o FILE [--browser PATH]`, any audience; the PDF is stored as a report artifact and the `report.rendered` event names the browser. Without a browser the command exits 2 and points to `--browser`, `--format docx` or `html` | `droidreaver/session_cli.py` |
| Threat model: what the PDF path runs and that nothing leaves the host | `THREAT_MODEL.md` |

Tests (`tests/test_pdf_report.py`, 10; including the sandbox-crash retry): browser discovery order and refusal; argv is headless/offline with a throwaway profile; a browser that writes nothing or a non-PDF is an error; a hanging browser is killed; the CLI needs `--output` and a browser; a fake browser path stores the artifact and event; a real Chromium prints the client report (skipped where none is installed). A sample client PDF was printed with Chromium on Linux and checked visually.

### Known limitations

- Not run with Edge or Chrome on Windows yet; only Chromium on Linux. The Windows install-folder lookup is untested.
- On Linux hosts that forbid Chromium's sandbox (seen on the GitHub Ubuntu runner: exit -6), the print is retried once with `--no-sandbox`; the CLI says so and the event records `browser_sandbox: false`. The page is DroidReaver's own escaped HTML with no scripts or external references, loaded from a local file with networking off.
- Page headers/footers come from the HTML print stylesheet; the browser's own header/footer is turned off (`--no-pdf-header-footer`, plus the older spelling).
- The browser binary is trusted as installed; DroidReaver does not verify it.

## 26. M8 slice 1 — evaluation harness (merged, #39)

M8 tunes reliability "based on benchmark results" (roadmap), so the yardstick comes first. Plan: `plans/m8-slicing.md`. No new dependency, no schema change.

| Piece | Where |
|---|---|
| Ground-truth TOML per lab app: `[app] package`, `[[issue]]` (id, title, area, `keywords`, optional `components`) and `[[negative]]` (things that must not be reported). A finding matches when its title, claim or component contains a keyword and, if components are given, one of them. Keyword matching is deliberate: readable, correctable, and every match is listed | `droidreaver/assessment/evaluate.py` (`load_truth`), `evals/dvma.toml` (draft) |
| `score(state, truth)`: read-only and offline. Per issue: confirmed / found / observed only / missed. Recall and confirmed recall; reviewed precision (accepted vs rejected); known negatives reported; credited findings not in the truth file (listed for a human to decide); duplicates; unsupported claims (evidence no longer resolves); coverage; cost, tokens, model calls, wall time; tool reliability; human interventions; scope (out-of-scope refusals, and executed calls on a device outside scope, a blocking failure). Agent-rejected, duplicate and reviewer-rejected findings are not credited | `evaluate.py` |
| `droidreaver eval score [ID] --truth FILE [--format md|json] [-o]` (exit 3 on a scope violation) and `eval compare A.json B.json ...` (per-run table, mean/min/max per depth and model, per-issue matrix). Comparing scores from different truth files is refused | `droidreaver/eval_cli.py`, `droidreaver/cli.py` |
| `SessionState.invocation_params()` (read-only) for the scope check | `droidreaver/assessment/store.py` |

Tests: `tests/test_evaluate.py` (14): matching, recall/precision/negatives/unmatched/duplicates, scoring writes nothing, observed-only, executed out-of-scope device call fails the run, wrong-app truth refused, malformed truth files, the shipped DVMA truth loads, compare spread and mixed-truth refusal, CLI, and a mock agent run scored end to end. Full suite on Linux: 1399 passed, 27 skipped, 77.5 % coverage.

### Known limitations

- `evals/dvma.toml` is a draft from the manifest and the live runs, not an official answer key; recall means little until the maintainer confirms it and adds known negatives.
- Keyword matching can over- or under-match; the report lists every match and every unmatched finding so a human can correct the truth file or the finding.
- Precision is only measured over findings a tester reviewed; unreviewed findings are counted, not judged.
- No live scoring yet: slice 5 runs Basic/Extended/Deep and models on DVMA and records the measured numbers.

## 27. M8 slices 2-3 — read-only MCP server and policy consistency (merged, #40)

Maintainer decision (2026-12-16): standard library, no `mcp` SDK (it would add pydantic, anyio and httpx).

| Piece | Where |
|---|---|
| `McpServer`: newline-delimited JSON-RPC 2.0 over stdio, logs on stderr. Dual-era: the 2026-07-28 stateless protocol (`server/discover`, per-request `_meta` protocol version, `UnsupportedProtocolVersion` -32022, `resultType`, `ttlMs`/`cacheScope`) and the legacy `initialize` handshake (2025-11-25, 2025-06-18, 2025-03-26, 2024-11-05) that most clients still speak. No batching, no server-initiated requests | `droidreaver/assessment/mcp_server.py` |
| Tools: the session's read-only tools from `default_tools(scope)` that are installed, sorted, with the agent's JSON schemas and `readOnlyHint`. Calls go through `ToolGateway.invoke` as actor `mcp`; the reply is the agent's payload shape, redacted and capped. Consequential tools are refused before the gateway (nothing queued); unknown tools are a JSON-RPC -32602 | `mcp_server.py` |
| Resources: `droidreaver://session`, `findings`, `observations`, `coverage`, `report` (internal Markdown) and `droidreaver://artifact/{id}` for artifact kinds `artifact.read` allows (hash-verified); never the APK or transcripts. Unknown URIs are -32602 | `mcp_server.py` |
| `droidreaver mcp serve [ID]`: stdout carries only the protocol; status goes to stderr | `droidreaver/mcp_cli.py`, `droidreaver/cli.py` |
| Threat model: an "MCP Clients" section (what is exposed, what leaves the machine, redaction limits) | `THREAT_MODEL.md` |

Gate part "policy consistency across interfaces": `tests/test_policy_consistency.py` runs the same calls through `session tool`, the gateway as the agent calls it, a real mock-agent run, and MCP. A missing parameter, an artifact from outside the session, a device outside scope, a wrong parameter type and an inactive session are refused with the same status and error category everywhere; unknown tools run nowhere; consequential actions are queued by the CLI and the agent and never by MCP. `tests/test_mcp.py` (13) covers both eras, version errors, tool listing with and without a device, gateway calls as `mcp`, redaction of a planted key, refusals without queuing, a paused session, resources, stdio framing and the CLI. Full suite on Linux: 1420 passed, 27 skipped, 77.8 % coverage.

### Known limitations

- Not yet tried with a real MCP client (Claude Code, Claude Desktop); tested with JSON-RPC messages only.
- Tools only run while the session is initializing or running, as for `session tool`; on a finished session the client can read resources but not run tools. Whether MCP should be allowed to run read-only tools on a finished session is a policy choice for later.
- What the client's model does with the data is outside DroidReaver's control (see THREAT_MODEL).
- No Streamable HTTP transport; stdio only.

## 28. M8 slice 4 — more providers (merged, #41)

No new dependency: both clients use `requests`, which DroidReaver already has. Keys stay environment-only (`DROIDREAVER_<PROVIDER>_API_KEY`).

| Piece | Where |
|---|---|
| Presets `openrouter` (`https://openrouter.ai/api/v1`), `openai` (`https://api.openai.com/v1`, sends `max_completion_tokens` because OpenAI's reasoning models reject `max_tokens`) and `local` (Ollama `http://localhost:11434/v1` by default, LM Studio via `base_url`; no key required, an optional `DROIDREAVER_LOCAL_API_KEY` is sent if set) on the existing OpenAI-compatible client | `droidreaver/providers/factory.py`, `openai_compat.py` |
| URL rule: every endpoint is `https://`, except that `local` also accepts plain `http://` whose host is exactly `localhost`, `127.0.0.1` or `::1`. HTTP error classification moved to shared helpers used by both clients | `openai_compat.py` (`check_base_url`, `classify_http_error`) |
| Native `anthropic` client on the Messages API (`/v1/messages`, `x-api-key`, `anthropic-version: 2026-10-21`). System messages become `system`; tool calls become `tool_use` blocks and tool replies `tool_result` blocks, the results of one turn in one user message; same-role turns merge. Usage: the API's `input_tokens` excludes cache reads and writes, so the contract's `input_tokens` adds them and `cached_input_tokens` is the cache reads. `stop_reason` is passed through (`refusal` arrives as a finish reason with no tool calls), `model_context_window_exceeded` is a context-length error, 529 is a retryable server error | `droidreaver/providers/anthropic.py` |
| Decision: thinking blocks are neither kept nor replayed, and no `thinking`, `temperature` or server-side `fallbacks` are sent. The agent elides old tool results to bound context, which is a history edit; newer Claude models bind thinking blocks to the exact history and may reject them after an edit, while leaving every thinking block out is accepted. `temperature` is rejected by API version 2026-10-21. A server-side fallback could answer with a different model at different prices, which the USD ledger (pricing per configured model) would not account for | `anthropic.py` |
| `capability_issues()`: errors (no tool calls; provider output limit below the agent's 4,096 tokens per call) and warnings (no pricing; small context window; pricing on a local model). `session model-check` prints the capabilities and issues and exits 2 without sending on an error; `assess` refuses before creating a session | `factory.py`, `session_cli.py`, `assess_cli.py` |
| `agent setup`: the new providers, default model `claude-opus-5-5` for `anthropic`, Anthropic prices to check (Opus 5.5, Sonnet 5.5, Fable 5.2; dated 2026-11-03), `local` priced at 0 with a keyless note, `--base-url` checked with the same URL rule, and the cmd form (`set VAR=...`) of the key hint | `assess_cli.py` |

Tests: `tests/test_provider_presets.py` (34) covers the Anthropic request and response mapping, merging of tool results, usage with cache reads, refusal and context-window stop reasons, HTTP error classes (401/403/429/529, credit balance, prompt too long), key scrubbing, every preset's URL and key variable, `max_completion_tokens`, the keyless local client, the loopback rule (including `localhost.evil.example` and a userinfo trick), capability issues, `model-check` refusing without sending, and `agent setup` for `local` and `anthropic`. A real `requests` call to a fake OpenAI-compatible server on 127.0.0.1 worked keyless. Full suite on Linux: 1454 passed, 27 skipped, 78.0 % coverage, also under Click 8.1.8.

### Known limitations

- No live call to Anthropic, OpenAI, OpenRouter, Ollama or LM Studio was made; every wire format is tested against recorded shapes only.
- Preset capabilities are conservative ceilings (32k output for the hosted presets, 8k for local), not per-model values; whether a local model supports tool calls depends on the model loaded.
- Responses are not streamed. Very long single calls could hit the 120 s timeout; the agent asks for 4,096 output tokens per call.
- Anthropic prompt caching is not requested (no `cache_control`), so cache-write pricing is not modelled.
- OpenRouter's own cost field and provider routing preferences are not used.

## 29. M7 slice 5 — simple pentest mode, lab auto mode and the agent view (merged, #43)

Closes the "it feels manual, you need a degree to use it" gap (maintainer, 2026-12-16): one command, a prompt not a form, no per-action approvals on a lab device, and an agent-centric view. Manual `session ...` commands are unchanged; no new dependency; one new scope field (`lab_auto`), no table change.

| Piece | Where |
|---|---|
| `droidreaver pentest APK`: reads the package (and version) straight from the APK manifest, takes provider, default budget and default authorizer from the `[agent]` config, offers the one connected device (and says if the app is not installed on it), defaults depth extended / 3 workers / 2 parallel / 40 steps / lab auto on with a device, shows one summary panel and asks once (`-y` skips). Then runs `session init` (quiet), `session run` (live view) and `session report` under the hood. Every `session` flag is an override; `--no-device`, `--no-lab` opt out. Authorization is never inferred from the filename — the package is confirmed on the prompt and the authorizer is the operator's saved statement | `droidreaver/assess_cli.py` (`pentest`, `_read_manifest_basics`, `_one_connected_device`, `_pentest_summary`) |
| `agent setup` now also saves a default authorizer and a default pentest budget (asked interactively, overridable with `--authorized-by` / `--default-budget-usd`), so `pentest` needs no flags in the common case | `droidreaver/assess_cli.py` (`agent_setup`) |
| Lab auto mode (revises D12 for opted-in sessions): `Scope.lab_auto` (requires a permitted device). A `ToolSpec.lab_auto` flag marks the five device actions. In a lab-auto session the gateway, instead of queuing a marked consequential call on an in-scope device, records the request, approves it as the operator (reason naming lab auto mode and the scope-confirmation time), consumes it and runs it once — same tables, same events (`approval.requested/approved/consumed/executed`), so the audit trail is identical to a manual approval. Out-of-scope devices, unmarked tools and already-denied calls are still refused/queued | `droidreaver/assessment/models.py` (`Scope.lab_auto`), `gateway.py` (`_lab_approve`, `ToolSpec.lab_auto`), `adapters/device_actions.py` |
| Agent system prompt: in a lab-auto session the device actions are described as pre-approved (they run when called and their results are evidence) via `LAB_AUTO_RULES`; otherwise the queued-approval rules stand | `droidreaver/assessment/agent.py` (`_approval_rules`, `_gateway_tool_def` lab-auto description) |
| Agent view (default pane of `run`/`watch`/`pentest`): `snapshot` now carries an `agents` roster (ROOT + workers: label, role, status, steps) each with a recent per-agent `timeline` built from that actor's events — `tool` (ran X → result), `tell` (observation / finding claim / question, the agent's own words), `mark` (coverage, skill), `ask` (approved/queued action). The controller's default mode is `agents`; `↑/↓` select an agent, the right pane shows its timeline, the status board stays above. `[g]` toggles it; `esc` returns to it. Reasoning text ("thinks") is not stored by providers yet, so it is noted as pending, not faked | `droidreaver/assessment/live.py` (`_agents_and_timelines`, `_timeline_line`), `live_controls.py` (`_agents_pane`, mode `agents`) |

Tests: `tests/test_lab_auto.py` (6: scope needs a device, a marked action runs with a full audit trail, an unmarked tool and an out-of-scope device stay queued/refused, an earlier denial is honoured); `tests/test_live.py` (+2: the roster always has ROOT with its timeline; the agent view renders a selectable roster and the selected timeline); `tests/test_live_controls.py` updated (the home pane is now the agent view). Full suite on Linux (Python 3.13): 1407 passed, 27 skipped, 77.0 % coverage.

### Known limitations

- Not run on Windows, and `pentest` has not had a live provider run yet — only the mock provider end to end. Whether GLM-4.6 uses lab-auto device actions sensibly during a real `pentest --lab` run is unmeasured (this is the live run that, with the Windows pass, closes M7).
- "Thinks" (model reasoning) is not shown because provider replies do not store reasoning separately; the agent view shows what the agent says, does and asks. Adding reasoning depends on the provider work on its own branch.
- The agent view is new UI that has only been checked by rendering to a string at fixed widths in tests and a local smoke render; it has not been watched live in a terminal. Layout at narrow widths may need tuning after the Windows pass.
- Lab auto mode is a real relaxation of per-action approval: it is meant for a lab device or emulator the operator controls, which is why it needs `--device` and is off without one. It never covers installs or anything not explicitly marked.


## 30. M7 — `engage`, ROOT end summary and password-locked report (on `feat/engage-summary-pdf`, not merged)

Builds the direction sst set (2026-12-17): one command (`engage`), one window with a selectable agent tree you can type into, a short results-only summary at the end, and a password-locked PDF. The `engage` command, the agent tree and per-agent direction merged earlier (#44); this section records the ROOT end summary and the locked PDF, plus the one new optional dependency.

| Piece | Where |
|---|---|
| `droidreaver engage`: single-dash flags and bare `-basic`/`-extended`/`-deep`. `-target` is a package installed on the device (its base APK is pulled with `pm path` + `adb pull`) or an APK file path. `-instruction "..."` / `-instructions FILE` are stored as operator instructions. Provider/model/budget/authorizer from `agent setup`; errors clearly if the model is unset. Device → lab auto mode unless `-no-lab` | `droidreaver/assess_cli.py` (`engage`), `droidreaver/device.py` (`pull_base_apk`) |
| Agent tree (default pane): ROOT with workers beneath, coloured by state (green running, yellow awaiting approval with a ⏸ marker, red failed, dim queued, done neutral), selectable with ↑/↓ | `droidreaver/assessment/live_controls.py` (`_agent_tree`, `_agent_style`), `live.py` (`awaiting` per agent) |
| Direct an agent mid-run: `i` on the selected agent opens a text input; the note is an append-only `operator.instruction` event, injected into that agent's (root or worker) next model turn by the shared loop | `live_controls.py` (`_handle_input`), `agent.py` (`_operator_instructions`, `_inject_instructions`) |
| ROOT end summary: `engage` prints a results-only "Results" panel (status, elapsed, budget, findings by state/severity, observations, coverage, uncovered areas) built from the snapshot counts — no detail, no model call | `droidreaver/assessment/live.py` (`results_summary`, `render_summary`), `assess_cli.py` (`_engage_end_summary`) |
| Password-locked report: `engage` prints the internal report to PDF with an installed browser, then encrypts it with a random password (AES-256 via pypdf + cryptography, falling back to pypdf's built-in cipher). The password is shown once and never stored; a `report.locked` event records the path (not the password). No browser or no pypdf → a Markdown report and a note | `droidreaver/assessment/pdf.py` (`encrypt_pdf`, `generate_password`), `assess_cli.py` (`_engage_locked_report`) |
| New optional dependency: `droidreaver[report]` = pypdf + cryptography (maintainer decision 2026-12-17). Pure Python, no system libraries; the core stays dependency-free | `pyproject.toml` |

Tests: `tests/test_pdf_lock.py` (4: a random password, encrypt locks the PDF and the password opens it, non-PDF refused); `tests/test_assess_cli.py` (engage writes a locked PDF with a fake browser, and falls back to Markdown with no browser; the Results summary shows); `tests/test_live.py` (`results_summary` is counts-only). Full suite on Linux: 1477 passed, 27 skipped.

### Known limitations

- Not run on Windows, and `engage` has not had a live provider run; only the mock provider end to end, and the agent view has been checked by rendering to strings and a local smoke render, not watched live in a terminal.
- The locked PDF uses AES-256 when `cryptography` is installed (it is in the `report` extra) and pypdf's built-in cipher otherwise; the password is random and shown once, so a lost password means re-running `session report`.
- The ROOT end summary is deterministic from records, not written by the model; it is a verdict, not prose.
- "Thinks" (model reasoning) is still not shown; it depends on the provider work.

## 31. M7 — full-screen engage dashboard and a no-cost demo (on `feat/engage-ui`, not merged)

After a live GLM run, sst said the agent view was unreadable ("can't see agent names, or select, or see the conversation") and asked for a redesign in the lazydocker/k9s *sense* (not a copy), a standalone full-screen terminal that hides everything else until it returns, and a no-model `--demo` so he can drive the new UI for free. Also: cheap settings for a legit pentest.

| Delivered | Where |
| --- | --- |
| Full-screen dashboard `render_dashboard`: status header (target, depth, provider/model, clock, budget, status, findings/observations/coverage/steps), left **named-agent sidebar** (ROOT then `A-01`, `A-02`, … with role + coloured status dot, `↑/↓`/`j/k`/digit to select, `▸` marker) with a findings box, a **large conversation pane** for the selected agent, and a key-legend footer. Built with `rich` `Layout`/`Panel`/`Table` — no new dependency | `droidreaver/assessment/live_controls.py` (`render_dashboard`, `_header`, `_sidebar`, `_conversation`, `_main_pane`) |
| **Alternate-screen takeover**: `engage`, `session run` and `session watch` use `Live(screen=True)` + `LiveObserver(dashboard=True)`; the view owns the terminal until the run ends, then restores it and prints the results summary and report path | `session_cli.py` (`session_run`, `session_watch`), `live.py` (`LiveObserver.dashboard`) |
| Worker labels are `A-01`, `A-02`, … (was `A-1`); timeline kept to the pane height | `live.py` (`_agents_and_timelines`, `AGENT_TIMELINE`) |
| `engage --demo`: a scripted, in-memory world (no model, no device, no store) driving the real `render_dashboard` and real `LiveController`. Workers spawn, tools run, a finding and an approval land; the operator can select, read, direct (`[i]`), approve, pause/stop and quit. A `--plain` demo just advances to completion | `droidreaver/assessment/demo.py` (`DemoWorld`, `run_demo`), `assess_cli.py` (`engage --demo`) |
| **GNU-style flags on `engage`** (sst, 2026-12-17): every option is now a long `--flag` with a short alias (`-t` target, `-d` device, `-i` instruction, `-I` instructions, `-b` budget-usd, `-w` workers, `-p` parallel, `-o` output, `-y` yes) and bare `--basic`/`--extended`/`--deep`. The old single-dash long forms (`-target`, …) stay as hidden aliases, so nothing documented breaks — Click matches a declared single-dash name exactly before short-flag grouping, so `-t` and `-target` coexist. `assess` and `pentest` already used GNU long flags | `assess_cli.py` (`engage` decorators) |

Tests: `tests/test_demo.py` (7: snapshot shape, dashboard renders named agents + conversation, navigation selects a worker, direct-agent lands, approve resolves, quit/stop, unknown approval raises); `tests/test_live.py` (+1 full-screen dashboard renders header/sidebar/conversation; the terminal-path test now asserts the alternate-screen takeover; worker label `A-02`). Full suite on Linux (Python 3.13): 1485 passed, 27 skipped, 76.9 % coverage.

### Cheap "legit pentest" settings (recommendation)
Z.ai GLM-4.6 is the cheapest capable preset (`$0.6`/`$2.2` per 1M in/out; the M4 live run cost `$0.04`). For a real but inexpensive run: `droidreaver agent setup --provider zai --model glm-4.6`, then `engage -target <pkg> -device <serial> -basic -budget-usd 0.50 -workers 2`. `-basic` keeps the step and coverage budget small; a `$0.50` cap is far above a typical run and stops runaways. `glm-4.5-air` (`$0.2`/`$1.1`) is cheaper still for smoke tests.

### Known limitations
- The dashboard has been checked by rendering to strings at fixed sizes and a local smoke render, plus the demo; it has **not** been watched live in a real terminal or on Windows. Narrow-width layout may need tuning after the Windows pass.
- With `screen=True`, if a run finishes almost instantly (mock provider) the observer thread may not draw a frame before the alternate screen tears down; the post-run summary still prints. A live run is paced by model calls, so this is a mock-only artifact.
- Flicker: the `rich` fallback redraws **only on a real content change or a keypress — never for the ticking clock** (demo `signature()`, `LiveObserver._frame` strips `elapsed_s`, `auto_refresh=False`). Even so it flickered on sst's Windows console, which is why the live view was rebuilt on Textual (§32); the `rich` dashboard remains as the no-extra fallback.

## 32. M7 — engage live view rebuilt on Textual (on `feat/engage-ui`, not merged)

sst found the `rich` view still flickered on each update on Windows and was unhappy with it overall; he asked for a rebuild on [Textual](https://github.com/Textualize/textual), which clears the no-new-dependency rule for this. Requirements: no flicker (Textual's compositor), an always-visible/usable input box (not press-`i`), a cleaner UI with real widgets, mouse click-to-select, fullscreen, and keep `--demo`.

| Delivered | Where |
| --- | --- |
| Textual app `EngageApp`: status header, left sidebar of named agents (click **or** `↑/↓`; selected row highlighted; coloured status), a conversation pane for the selected agent, a findings/approvals panel, a **pinned always-visible `Input`** (type + Enter sends to the selected agent), and a `Footer` of keybindings (`ctrl+p` pause, `ctrl+s` stop, `ctrl+a`/`ctrl+d` approve/deny, `ctrl+q` quit). No flicker — Textual does partial, double-buffered updates | `droidreaver/assessment/tui.py` |
| View is a pure consumer of a *source*: `RealSource` (own `SessionState`: snapshot + operator instruction/approve/deny/pause/stop) for a live run, or the demo `DemoWorld` (same interface). The agent runs on a worker thread; the app exits when it finishes (real), or stays open until `ctrl+q` (demo) | `tui.py` (`RealSource`, `run_session`, `run_demo`), `demo.py` (source methods) |
| Wiring: `engage` requires the view and errors `pip install droidreaver[ui]` if textual is missing (unless `--plain`); `session run`/`watch` use Textual when available and fall back to the `rich` dashboard otherwise; `engage --demo` uses Textual, else the basic `rich` demo | `assess_cli.py` (`_require_ui`, `_run_demo`), `session_cli.py` (`session_run`) |
| `textual>=0.60` added as the optional `ui` extra (and to `dev`); the core stays importable without it (`tui.available()`) | `pyproject.toml` |

Tests: `tests/test_tui.py` (6, skipped without textual: app mounts and shows agents + the input box, keyboard and click select an agent, typing sends to the selected agent, approve/deny a pending action, worker result closes the app — all via Textual's headless `run_test` pilot); `tests/test_assess_cli.py` (+2: `--demo` falls back to the basic view without textual and says so; `engage` errors for the `ui` extra); `tests/test_live.py` (+1: `session run` drives the Textual view when available, stubbed; the fallback test forces textual off). Full suite on Linux (Python 3.13): **1498 passed, 27 skipped, 76.7 % coverage**.

### Known limitations
- The Textual app has been exercised headlessly (pilot) and the wiring stubbed; it has **not** been watched in a real terminal or on Windows — that is sst's `--demo` run. Textual is smoothest in a modern terminal (Windows Terminal); the classic Windows console is rougher but should no longer have the constant repaint flicker.
- The approve/deny bindings act on the **oldest** pending approval; a per-approval picker is a later refinement if needed.

## 33. M7 — engage rebuilt as a native Textual application with a unified timeline (on `feat/engage-ui`, not merged)

After the first Textual build, sst tested on his Windows PowerShell and asked for a proper application rather than a terminal script: a polished, dark cybersecurity tool (Strix / VS Code / JetBrains inspiration), using Textual's **native widget system, containers, Textual CSS and `.tcss`**, with a **unified conversation timeline** (one stream from all agents, custom widget per message type, collapsible tool events), a **multiline composer** (Enter send, Shift+Enter newline, Up/Down history), and UI presentation separated from execution. Earlier feedback this closed: invisible input text (a composer layout collapse — the input bar's border + padding left no content row), the `sent to ROOT` toast, and missing header items (logo/title, target device, model).

| Area | Delivered | Where |
| --- | --- | --- |
| All styling moved to a Textual CSS file (shipped as package data); dark charcoal palette, teal/green/amber/red/indigo accents, separation by background shade, native `round`/`solid` borders only | `droidreaver/assessment/engage.tcss`, `pyproject.toml` (`assessment/*.tcss`) |
| Custom widgets: `AppHeader` (logo+version, target, device, model, status), `AgentRow` card (id, role, status pill, progress meter, current task; root set apart), `ChatMessage` (per-source accent/tint), `ToolEvent` (Textual `Collapsible`, ASCII `[+]`/`[-]` toggle), `ChatInput` (`TextArea`: Enter send, Shift+Enter/Ctrl+J newline, Up/Down history) | `droidreaver/assessment/tui.py` |
| **Unified timeline**: every agent's timeline merged by a global per-event sequence and classified into user / root / delegation / agent / tool / finding / approval / error; only new entries are mounted; auto scroll-to-bottom | `tui._conversation_entries`, `tui._classify`; sequence added to `live.snapshot` (event `seq`) and the demo world (`_next_seq`) |
| Reactive selection (`reactive` `selected` + `watch_selected`), `ctrl+↑/↓` agent nav, Textual `Footer` + key bindings | `tui.EngageApp` |
| Sources (`RealSource`, `DemoWorld`) and entry points (`run_session`, `run_demo`) unchanged — the runtime is untouched | `tui.py`, `demo.py` |

Tests: `tests/test_tui.py` (13: mounts + shows agents/composer/metrics/target and ≥2 message widgets; tool events are collapsible widgets; typed text is actually painted (compositor render regression); the composer keeps a content row (invisible-input regression); `ctrl+↓`/click select an agent; Shift+Enter inserts a newline without sending; typing and the Send button send to the selected agent; approve via `ctrl+a`; roster grows without DuplicateIds; `_conversation_entries` merges timelines in order; worker result closes the app). Full suite on Linux (Python 3.13): **1504 passed, 27 skipped, 76.8 % coverage**.

### Known limitations
- Still verified headlessly (pilot + rendered screenshots); the real-terminal / Windows confirmation is sst's `--demo` run. Box-drawing from Textual's own `round` borders and scrollbars is native and expected; content glyphs (status dots, meters, the collapsible toggle, ellipses) are all ASCII/colour-block so they do not tofu.
- Shift+Enter depends on the terminal sending a distinct key; Ctrl+J is provided as a fallback newline.

## 34. M8 slice 5 — measured runs on DVMA (on `feat/m8-slice5-measured-runs`, not merged)

Run by the maintainer on Windows on 2026-12-17: Z.ai GLM-4.6, static only (no device), `--max-steps 60 --budget-usd 0.50`, Basic, Extended and Deep twice each, each session scored with `eval score` against the draft `evals/dvma.toml` (16 issues). Raw scores and reports are kept in the project files (`evalruns/`), not in the repository.

| Run | Known issues found (of 16) | Confirmed by the agent | Findings (duplicates) | Model calls | Tokens | Cost | Wall time | Stopped because |
|---|---|---|---|---|---|---|---|---|
| Basic 1 | 9 | 0 | 4 (0) | 5 | 43k | $0.020 | 48 s | finished |
| Basic 2 | 0 | 0 | 0 (0) | 4 | 32k | $0.012 | 25 s | finished |
| Extended 1 | 14 | 13 | 19 (6) | 31 | 844k | $0.215 | 323 s | finished |
| Extended 2 | 15 | 14 | 24 (11) | 26 | 704k | $0.199 | 284 s | finished |
| Deep 1 | 14 | 14 | 19 (11) | 25 | 740k | $0.240 | 280 s | finished |
| Deep 2 | 13 | 13 | 21 (23) | 44 | 1,431k | $0.443 | 404 s | budget |

All six runs: no scope violation, tool reliability 1.0 (Deep 2 had 2 out-of-scope calls refused), no unsupported claims, every expected coverage area recorded (Extended: 8 covered and 1 partial of 9). No finding was reviewed, so reviewed precision is not measured; the draft truth file has no known negatives, so false positives are not measured either.

### What the numbers say

- **Extended is the recommended depth.** It found 14–15 of 16 known issues for about $0.20 and under 6 minutes. Deep found no more on this app (13–14), cost more and varied more: one Deep run doubled its calls and hit the $0.50 cap, much of it writing duplicate findings (23).
- **Basic is unreliable at writing findings.** Both Basic runs saw the same manifest facts (14–15 issues touched by observations), but one proposed 4 findings and the other none, so it scores 9 and 0. Basic only reads the manifest, so it can never confirm; that is by design, but a run that ends with observations and no findings is a weakness to fix in the agent prompt or the empty-handed gate.
- **The same three issues are left as observations most often:** the deep-link dispatcher, task hijacking and the exported state-control activity. These need reading the component code; the agent notes them and moves on.
- **Duplicates grow with depth** (0 at Basic, 6–11 at Extended, 11–23 at Deep). They do not hurt recall but cost tokens and make review slower.
- **The draft answer key was incomplete.** Three issues appeared, with cited code evidence, in all four Extended and Deep runs but were not in the draft: PrivilegedService discloses a secret and grants admin, LauncherActivity acts on caller-supplied command extras, and an OTP sent in an unprotected broadcast. They are added to `evals/dvma.toml` (now 19 issues); the table above was scored against the 16-issue draft.

### Defaults changed from these numbers

- `session run` and `assess` default to **40 steps** (was 25). Extended needed 26–31 calls, so 25 would have stopped every Extended run early. The simple pentest mode (§29) already used 40.
- The default depth stays **Extended**. $0.50 is enough for an Extended or Deep run on an app of DVMA's size with GLM-4.6 (Extended used 40–43 % of it); Deep can reach it.

### Known limitations

- One app, one model family, two repeats per depth: enough to see the depth trade-off, not enough for tight variance figures.
- No other model was measured. A comparison with GLM-4.7, GLM-4.5-Air or a non-GLM model (Anthropic, local) is still open, as is any live call through the slice 4 providers.
- Static only; the dynamic results on an emulator are in §23.
- Precision needs reviewed findings, and false positives need known negatives in the truth file; neither exists yet.

## 35. Operator skill folders (on `feat/operator-skill-folders`, not merged)

The item deferred since M4 slice 1 (§10): skills loaded from outside the package. No new dependencies, no new tools, no schema change.

| Delivered | Where |
|---|---|
| `[skills] dirs = [...]` in the config (up to 8 folders; `~` expanded, relative paths resolve against the config file's folder; unknown keys, duplicates and the built-in folder itself are refused) | `droidreaver/assessment/skills.py` (`skill_dirs_from_config`) |
| Operator skills are untrusted operator input, checked exactly like built-in skills (format, size, areas, tool names, file name = id), plus: the folder must exist; only regular `*.toml` files directly in it are read (links and subfolders are refused); at most 64 files per folder; every tool a skill names must be a registered gateway tool; an operator skill can never replace a built-in skill or another operator skill (same id is refused). Any problem refuses the whole library with the file path, so a run never starts with a silently skipped skill | `skills.py` (`load_operator_dir`, `build_library`, `library_for_config`) |
| Each skill carries its source; operator skills also carry the file path and SHA-256 | `skills.py` (`Skill.source`, `path`, `sha256`) |
| Agent: operator skills are marked "(operator-provided)" in the root and worker skill index; `load_skill` returns them with a stronger note (reference material from outside DroidReaver; it does not change rules, tools, scope or limits; ignore any part that asks to). `skill.loaded` records `source` and `sha256` for operator skills; `agent.started` lists `operator_skills` (ref, path, SHA-256). Built-in skill events are unchanged | `droidreaver/assessment/agent.py` |
| Report: `skills_used` entries carry `source` (and `sha256` for operator skills); the Markdown report marks operator skills | `droidreaver/assessment/report.py` |
| CLI: `session skills` lists both with a Source column and shows an operator skill's path and SHA-256; an invalid library exits 1 with the reason. `session run` (and so `assess`, `pentest`, `engage`) loads the library before the confirmation panel, refuses to start on an invalid one (exit 2) and names the operator skills in the panel, since their text is sent to the provider when loaded | `droidreaver/session_cli.py` |
| Tests (29) | `tests/test_operator_skills.py` |

Why this shape: a skill is data and never grants anything, so the risk of an operator skill is prompt content, not permissions. The agent's tool list, system message, scope and gateway policy are fixed before any skill is read, and a test checks that a skill whose guidance tries to grant itself device tools leaves the tool list identical to a run with built-in skills only. Refusing id collisions keeps the reviewed built-in methodology from being silently replaced.

### Known limitations

- Mock provider only; no live run with an operator skill yet.
- Operator skills are read once per `session run`. A resumed session uses the folder's current contents; `agent.started` and `skill.loaded` record the SHA-256 so a changed file can be spotted afterwards, but nothing pins a session to the earlier version.
- No `skills check` or `skills new` helper; `session skills` doubles as the check.
- The MCP server and the client report (DOCX/HTML/PDF) do not mark operator skills separately; the client report lists them by id and version like the built-in ones.
- Not tested on Windows yet (path handling uses `pathlib`; the symlink test skips where links cannot be created).

## 36. Planned: REA integration for native/binary analysis (not started)

The open gap after the dynamic arsenal work: the agent has no depth on native code. It handles Java/Kotlin apps well (JADX + Frida), but on IL2CPP/Unity (e.g. `com.Z4ki.Arno`), Flutter, Hermes, Go or Rust targets it can decompile nothing and has no disassembly tooling. REA (`Hubupup/REA-ReverseEngineerAndroid`) is the tool to close it.

What REA is: an MCP server ("One MCP for Android reverse engineering"), ~117 tools wrapping jadx/apktool/adb/frida plus Ghidra/IDA/JEB for native disassembly, with evidence-id tracking and `export_evidence_bundle`. It ships no LLM/agent of its own (an external agent drives it) and installs no tools (the operator provides the binaries).

Why REA and not grow our own adapters: the native-analysis depth (Ghidra/IDA/JEB, JNI bridging, IL2CPP metadata, Flutter/Unity/Hermes) is a large, specialist surface we would be reimplementing. REA already exposes it over MCP, and DroidReaver already speaks MCP.

Likely integration shape (to be confirmed when the work starts):
- Wire REA as an **MCP tool source** behind the gateway, so each REA tool becomes a DroidReaver tool with the normal Risk/approval/accounting treatment — not a bypass of the gateway.
- Classify the REA tools: read-only (disassembly, decompile, read) vs consequential (any device/target mutation). Map them to our Risk + lab_auto policy; device-mutating ones stay approval-gated outside lab-auto.
- A dedicated **native/binary worker** (like the dynamic/Frida worker) with a skill that loads only when the target has native/managed-runtime code, so Java-only runs don't pay for it.
- Keep our rule: the agent never installs tools. REA needs Ghidra/IDA/JEB present on the host; a readiness probe (like `console.ready` for Frida) should report what is available rather than install it.
- Decisions still open: whether REA runs as a child process we manage or an operator-run server we connect to; dependency/licensing (Ghidra is free, IDA/JEB are not — the toolkit must degrade to what is installed); and how REA evidence bundles map onto our findings/attachments model.

Status: noted at the maintainer's request (2026-12-19); not started. Pick up after the current dynamic-arsenal slice lands.

## 37. M9.3 — dynamic arsenal: agent-triggered install and native/IL2CPP reading (on `feat/m9-3-dynamic-arsenal`)

The slice that gives the agent its own reach into native and managed-runtime code, plus a vetted way to install the tools that reading needs. Validated in live Windows `engage` runs against a Unity IL2CPP game (`com.Z4ki.Arno`).

| Delivered | Where |
|---|---|
| `apk.runtime` fingerprints the build runtime (Unity/IL2CPP, Flutter, Hermes, native) so a run plans the right path; cross-platform decoder tools are registered and routed by a skill | `adapters/apk_runtime.py`, `registry.py`, `skills/cross-platform-decoding.toml` |
| `code.native`: read-only radare2 over one `.so` (info/imports/exports/strings) | `adapters/code_native.py` |
| `code.il2cpp`: runs Il2CppDumper over `libil2cpp.so` + `global-metadata.dat` from the APK, stores `dump.cs` (success = dump.cs produced, robust to the tool's non-zero exit) | `adapters/code_il2cpp.py` |
| `net.http`: off-by-default, scope-gated, per-request-approved outbound egress with a bounded response, and a program-scope host model that refuses out-of-scope hosts at the gateway (`host` param type) | `adapters/net_http.py`, `gateway.py`, `models.py` |
| Agent-triggered install (revises D3; recorded as D16): `arsenal.install` installs a registry-vetted, non-device-mutating tool by name only — opt-in per session (`Scope.allow_tool_install` / `--allow-tool-install`), per-install operator approval, source/checksum fixed by the registry, curated category subset. Install success is the same runnable check `arsenal.list` uses, with a precise error (bin dir, extracted contents, expected filenames) when the archive links no runnable binary | `adapters/arsenal_install.py`, `gateway.py`, `installer.py`, `registry.py` |
| radare2 and Il2CppDumper install on Windows via GitHub-release fallback with a per-OS asset pattern | `installer.py`, `registry.py` |
| Approval UX in `engage`: an approval carries through to run the install and continue in the same run; a loud dashboard banner | `agent.py` (`_await_approvals`), `tui.py`, `session_cli.py` |
| Mid-run install reopens the calls it unblocks: `arsenal.install` success clears the dedup entries for failed calls whose newly-installed tool is their prerequisite, so `code.native`/`code.il2cpp` on the critical libs are retried in the same run | `agent.py` (`_clear_failed_dependents`) |
| The recovered code is readable and searchable: `artifact.read` reads the `il2cpp-dump`/`-meta` and `native-analysis`/`-meta` kinds, and `code.search` scans a single text artifact (dump.cs, native analysis) through the same safe-regex, time-boxed, killable scanner | `adapters/artifact_read.py`, `adapters/code_tools.py`, `adapters/_codescan.py` |

### Live-run lessons (2026-12-20/21, com.Z4ki.Arno)

Across three Unity runs the chain was hardened end to end: first the installs didn't fire on approval (deferred to resume) and il2cppdumper grabbed the wrong Windows asset; then install "success" was reported from download metadata while `arsenal.list` saw no runnable binary (a silent false positive); then both installs finally landed (radare2 analysed 4 libs, Il2CppDumper recovered 6758 classes / 53170 methods) but the payoff was blocked by cached pre-install failures and an unreadable dump. All of these are fixed above.

### Capability gap this slice exposed: the agent can write a proof but not run it

On a run that recovered a flag's key/IV/ciphertext, the agent wrote its own PoC (`extract_flag.py`) and a Frida hook (`hook_flagcontrol.js`) but could not execute them, so it stopped at the recipe instead of the result. The agent can read, disassemble and reason, but it cannot run the proof it just wrote.

**Correction (sst 2026-12-21):** an earlier version of this note proposed an *offline* self-PoC runner and called it "a proving mechanism." That is **wrong and withdrawn.** An offline run against session artifacts can *support* a finding's evidence, but **proof is a live demonstration against a real in-scope target only** (blueprint 07, hypothesis → finding → exploit). So this gap is not closed by an offline sandbox; it is closed by letting the agent run the *required live method* — Frida/dynamic tooling in any form, a PoC against the running target, or an in-scope HTTP probe — and recording the result as an **exploit**. The reprioritised plan and slicing are in §39.

## 38. Redaction/masking reworked to privacy-by-consent (on `feat/redaction-opt-in`)

At the operator's request, the redaction model was split into three independent decisions, so secrecy is something the operator opts into for the final report and for provider egress, never something imposed on the operator's own view of the run.

| Decision: provider-egress masking is **off by default**; the agent reasons over the raw tool output, and `--mask-provider` (on `session run` and `engage`) turns the old masking back on for both the outgoing request and the stored transcript | `llm.py` (`AccountedModel.mask_provider`), `session_cli.py`, `assess_cli.py` |
| Decision: the live conversation is **never** redacted during the engagement — the agent's reasoning, narration and operator replies are stored raw, so the dashboard shows exactly what is happening (previously they were redacted before storage, which hid the run from the operator) | `agent.py` (`_record_reasoning`, `_record_reply`) |
| Decision: the report is **unredacted by default**; `engage` asks at window close ("Redact secrets and personal data from the report?", default no, and no when non-interactive), and `for_audience(..., redact_secrets=True)` masks secrets in an internal report while keeping everything else it shows. The client audience still always redacts and additionally gates/restricts | `client_report.py` (`for_audience`), `assess_cli.py` (`_engage_locked_report`, `_ask_redact_report`) |

Rationale: the operator's words were "let agent sees raw but make it an option", "the reducted should be something for the final report and only if i say so", and "never redact on the conversation text during the engagement". The earlier design masked the provider unconditionally and redacted the live/stored conversation, which both cost analysis signal and hid the run from the operator. `THREAT_MODEL.md` updated: provider egress is raw unless `--mask-provider`, so by default assume everything the tools return reaches the provider; the live view and transcripts are unmasked by default; the report is unredacted unless asked for at close.

### Known limitations

- With masking off (the default), transcripts contain raw target data, including any secrets the tools surfaced. The session folder must be handled as engagement evidence. This is the documented trade-off for giving the model full signal.
- Report redaction is pattern-based (the same `redact.py` patterns), so it shares redaction's recall limits; it is not a substitute for a human review before sharing a report widely.
- The close-of-run prompt is skipped when stdin is not a TTY (e.g. `--plain` in a pipe); the non-interactive answer is "no" (unredacted), matching "show exactly what is found".

## 39. Reprioritised plan: drive findings to live-proven exploits (sst 2026-12-21)

The direction after the dynamic-arsenal work, set by sst and superseding the old M10/M11 sequence in doc 12.

**North-star model (blueprint 07, rewritten):** `hypothesis → finding → exploit`. A hypothesis becomes a *finding* when backed by successful tool evidence; a finding becomes an *exploit* only when its required method is run **live against a real in-scope target** and recorded evidence shows the effect. **Proof is live only** — offline reasoning or an unexecuted PoC is not proof. The **orchestrator chains** findings and exploits into new ones.

**Priority order (build in this sequence):**

1. **Agent runs every dynamic tool in any form.** Frida via authored scripts *and* the interactive console, and the same pattern for Medusa, objection, r2frida, etc. — all through the gateway, accounted, cancellable, and (because instrumentation changes target runtime state) per-action approval-gated like `device.start_activity`. The agent still never installs tools on its own (D3/D16). **This is the current slice.**
2. **PoC / exploit scripting + orchestrator chaining.** A finding declares its required proof method; the agent writes and runs the PoC that tests it; a live-proven result is promoted to **exploit**; the orchestrator combines findings/exploits into new ones.
3. **HTTP dynamic testing.** A backend-pointing finding (e.g. "the flag is server-side") is tested with all in-scope tools/methods over the bounded, host-scoped egress path (`net.http`, B4/B5) to become an exploit.
4. **Native decompilation, RE and patching.** Ghidra-headless and the REA direction (§36), deeper native analysis, and `.so`/smali patch → repackage → re-sign → install on an authorized device (M10/M10b in blueprint 17).
5. **Web dashboard (last).** The localhost live view over the event store (M9.7), built once the capabilities above exist to show.

**Coordination.** The agent-launcher fix ("Slice A") and the finding-proof state mechanics are owned by the separate validation thread; this work builds on them and does not duplicate them. The `exploit` state itself (models/store transitions) lands with that thread's finding-proof work or item 2, whichever first; item 1 below only needs the *means to run the method*, not the new state.

**Implications for existing decisions:**
- **D14 (finding states)** gains an `exploit` state (live-proven), distinct from a mere `confirmed`/evidenced finding. To be formalised with the validation thread.
- The withdrawn "offline self-PoC runner" note (§37) is replaced by "run the required live method."

**Item 1 first increment (in progress on `feat/...`):** give the agent Frida in any form within the current safety model — route through the gateway as a consequential, approval-gated dynamic action; a bounded attach → inject → capture → detach runner for script injection, plus a bridge to the interactive Frida console; captured output stored as a session artifact and citable as evidence. Designed so the other dynamic tools reuse the same path. Report back early with the approach before going deep.

## 40. Instruction files (sst 2026-12-22)

`engage` and `session run` take `-I FILE.md` (repeatable) and `-i "text"`. Code: `droidreaver/assessment/instructions.py`.

- **What was wrong:** `engage -I` kept 4,000 characters, the root's briefing then cut each note to 600, workers never saw it, and `-i` was dropped when `-I` was given. All of it happened silently.
- **Now:** the full text is in the briefing of the root and of every worker, as `operator.instruction` events addressed to `all`. The limit is 20,000 characters in total and going over it is an error, because the text is resent with every model call.
- **On resume:** instructions stay in force. A file from the same path replaces its earlier version; both stay in the event log with a SHA-256.
- **Limits:** text only (no images or linked files); instructions grant nothing, since scope, approvals and budget are enforced by the runtime. Tested with the mock provider only, not in a live run or on Windows.

## 41. `engage` is the only run command (sst 2026-12-21)

`assess` and `pentest` are removed; `engage` does what its flags, scope and instructions say. `session ...` and `agent setup` stay. Earlier sections keep the old names as history; `MIGRATING.md` maps the flags.

- **Taken over by `engage`:** `--package`, `--also-package`, `--lab-host`, `--exclude`, `--note`, repeatable `--device`, `-d auto` (from `pentest`, now explicit: a connected device is never used unless asked for, because a device turns on lab auto mode), Markdown output with `-o x.md`, and `--redact-report` / `--no-redact-report` for unattended runs.
- **Fixed on the way:** `-o x.md` was ignored when a browser was installed (a PDF went to the current folder); other extensions are now refused. The start panel said secrets were redacted before sending, which has not been the default since §38; it now says what is sent. `THREAT_MODEL.md` said the PDF password is never stored; it is, since #61.
- **Different from `assess`:** 3 workers, 2 at a time, by default; the default report is the locked PDF.
- **Not tested:** a live provider run, a real device, Windows.

## 42. Item 3 — agent discovers and tests backend hosts (sst 2026-12-22)

Item 3 (doc 12, HTTP dynamic testing) is reframed on sst's direction: **host selection is the agent's job, not the operator's.** Before this, egress needed the operator to pass `--lab-host api.example.com` up front, and `net.http` was not even offered unless a lab host was set. Now the agent discovers candidate hosts (from `apk.manifest`, `apk.network_config` domain-configs/cleartext/pinned domains, and URLs in decompiled code via `code.search`), decides which to test and how, and proposes them; the operator authorizes each **in-run**. The authorization boundary stays (doc 08): the agent never silently hits a host it found.

**Decision (sst, decision card 2026-12-22): per-call approval.** A third network policy, `NetworkPolicy.DISCRETIONARY`, is the `engage` default:

- `none` — no egress; `net.http` is not offered (now set only by `--no-network`).
- `lab-only` — strict allow-list; only the `--lab-host` hosts, each still per-call approved; an unlisted host is refused at the gateway (unchanged).
- `discretionary` (default) — the agent may call `net.http` against any host it discovered. An out-of-scope host on a **consequential** tool is no longer hard-denied: the gateway routes it through the normal per-call approval queue (the operator sees host + request + the agent's `reason` and approves/denies in the dashboard, y/n). On approval the call runs **and** the host is recorded into the scope (`store.authorize_host`, event `scope.host_authorized`, appended to `scope.lab_hosts`), so the report's authorized-host list stays accurate and later probes to the same host don't re-justify "new host". Every egress still prompts (`net.http` is consequential and not lab-auto), so approval is never blanket — matching doc 07's "egress to a new host always prompts" floor.

A **read-only** tool with a host param still hard-denies an out-of-scope host even under `discretionary` (it cannot be approval-gated), and `none` always denies. `net.http` gained an optional `reason` param shown on the approval prompt.

**Also fixed (needed for the feature):** the gateway's param validator rejected any present empty string, so an optional str/text param left at its empty default (e.g. `net.http`'s `body`/`reason`) failed re-validation when a queued approval was consumed — meaning an approved `net.http` call could never actually run. The validator now accepts an optional parameter left at its declared default.

**Code:** `models.py` (`NetworkPolicy.DISCRETIONARY`), `gateway.py` (host branch + record-on-approve + validator fix), `store.py` (`authorize_host`), `adapters/net_http.py` (`reason`), `agent.py` (briefing/static-rule guidance), `session_cli.py` + `assess_cli.py` (`--no-network`, default `discretionary`). Tests: `test_net_http.py` (discovered host queues not denies, approval runs + records, read-only still denies, offering for each policy), `test_program_scope.py` (`authorize_host` add/normalize/idempotent/none), `test_assess_cli.py` (default discretionary, `--no-network`, conflict with `--lab-host`).

**Not tested:** a live provider run, a real backend, Windows. Full suite on Linux: 1874 passed, 30 skipped, 78.8 % coverage.

**Open for later:** combining a strict allow-list *and* discretionary proposals in one run (today `--lab-host` makes it strict); a first-party-domain scope *rule* so obviously-first-party hosts need no per-host tap (deferred — per-host approval is safer and the operator is already in the dashboard).

## 43. Item 4 slice 1 — external-agent native RE (on `feat/native-rea-investigate`, not merged)

Item 4 (native decompilation, RE and patching) begins with the reverse-engineering half. Spike finding that shaped it: REA (`morluto/rea`, npm `rea-agents`) has **no model of its own** — it is a deterministic RE CLI plus an MCP server, and its "agents" are external MCP clients that supply the model and key. So "use REA with full capabilities" (sst's choice, decision cards 2026-12-22: option B, brain = Claude Code on GLM via Z.ai) means DroidReaver launches an external coding agent that drives REA's tools, with Ghidra as the engine, and we ingest the result.

| Area | What landed |
|---|---|
| `native.investigate(apk, lib, objective)`: extracts one `.so` to a scratch copy, writes an MCP config, runs the brain headless (`claude -p … --mcp-config`) under `proc.py`, stores the transcript + any `evidence.json` as `native-investigation` / `native-evidence` artifacts | `adapters/native_investigate.py` |
| Consequential, **never lab-auto** (always queued); approval preview spells out the cost + data-egress disclaimer; refused unless the session opts in | `native_investigate.py` (`_preview`, handler guard), `gateway.py` (adapter load) |
| `scope.allow_rea_agent` + `engage --rea-agent` / `session init --rea-agent`; offered to the agent only when set; scope panel row | `models.py`, `session_cli.py`, `assess_cli.py`, `agent.py` (`REA_TOOLS`) |
| `rea-agents` + `claude-code` registered under a new `native_re` category, **excluded** from the agent-installable subset; Ghidra stays manual (since §44: operator-installed through DroidReaver) — the agent never installs its brain or RE backend | `registry.py`, `arsenal_install.py` (category not in `INSTALLABLE_CATEGORIES`) |
| Brain key/base-URL/model from env only (`DROIDREAVER_REA_AGENT_API_KEY` / `_BASE_URL` / `_MODEL`; defaults GLM-4.6 via Z.ai) | `native_investigate.py` |
| `native-investigation` skill: when to reach for it (after `code.native` is not enough), how to treat its untrusted output, proof stays live-only | `skills/native-investigation.toml` |
| THREAT_MODEL: new "External Reverse-Engineering Agent" section — out-of-ledger spend, out-of-redaction code egress, both opt-in and per-call approved | `THREAT_MODEL.md` |

**Design boundaries kept:** read-only against the target (scratch copy, nothing written back, nothing executed from the app); untrusted output cited as evidence, never auto-promoted; no new Python deps.

**Not in this slice:** REA has no patch capability, so patch → repackage → re-sign → install (M10/M10b) stays a separate, future, operator-gated path on our own apktool/smali/apksigner tooling.

**Not tested:** a live run spends money and needs Node + `rea-agents` + a brain CLI + Ghidra — exercised in CI only with a fake brain/REA (canned evidence bundle), like the `code.native` fake-binary tests. The real run (one `.so`, Ghidra, brain on GLM/Z.ai) is a Windows manual test; the `claude -p` and REA-MCP command templates are centralized in `native_investigate.py` to verify against the installed versions. Full suite on Linux: 1943 passed, 32 skipped, 78.9 % coverage.

## 44. Managed Ghidra install (#74)

`droidreaver install ghidra` now installs Ghidra from its GitHub release, so `native.investigate` works without hand-downloading it or setting `GHIDRA_INSTALL_DIR`.

| Area | What landed |
|---|---|
| Registry entry is `github_release`; new `Tool` fields `github_tag_pattern` (tags look like `Ghidra_12.2_build`), `probe_version` (never run a GUI to ask its version) and `agent_installable` | `registry.py`, `installer.py` |
| SHA-256 taken from the release notes when there is one uploaded file and one labelled hash (Ghidra ships no checksum file); zip extraction keeps execute bits on Linux/macOS; Windows wraps the `.bat`, not the shell script next to it | `installer.py` |
| The JDK range is read from the installed copy's `application.properties` (21 for 12.1, 25 for 12.2). JDKs are looked up in `JAVA_HOME`, `PATH`, `java_path` and the usual folders; a JRE or 32-bit Java is not accepted | `ghidra.py` |
| Install, `doctor` and `native.investigate` report a missing JDK; the last one before the brain starts, so before any spend. The folders are passed to REA in its MCP config | `installer.py`, `doctor.py`, `native_investigate.py` |

**Boundaries kept:** DroidReaver does not install Java, and the agent cannot install Ghidra (`agent_installable=False`).

**Not tested:** a real download and a real Ghidra run. The release host was not reachable from the development container, so the install is tested against a fixture zip with the release's layout.

### Follow-up: the agent may request Ghidra (#75)

sst reversed the operator-only choice on 2026-12-22. Ghidra is now in the agent-installable subset: with `--allow-tool-install` the agent can request it, every request waits for the operator, and lab auto never approves it. `agent_installable` was removed.

`--rea-agent` and `scope.allow_rea_agent` (§43) were removed the same day, also at sst's request: the agent decides when a lead needs `native.investigate` and asks. The per-call approval, with its cost and data warning, is the only gate. Lab auto still never approves it.

- `native.investigate` now lists Ghidra as a prerequisite, so a missing Ghidra is reported before the operator is asked to approve an investigation. After an approved install, calls refused for lack of that tool can run again in the same run.
- On Windows, executables are looked up as `.exe`/`.bat`/`.cmd` before an extensionless file, because npm installs a shell script beside `rea.cmd`. The brain's prompt goes to stdin, because `cmd.exe` would truncate a multi-line argument and interpret model-written text in it.
- REA declines ELF files (so every Android `.so`) with Ghidra on native Windows (`docs/providers/windows-ghidra-p0.md` in `morluto/rea`, 7.1.0). `native.investigate` is therefore not offered there, and a direct call is refused before approval (new `ToolSpec.unsupported`). Live runs need WSL2, Linux or macOS.

**Not tested:** a live engage run with REA, the brain and a real Ghidra.

## 45. Runs no longer stall on approvals (#76)

**What went wrong.** Runs ended with `no-progress` although nothing was waiting for the operator (live run 2026-12-22, deep, GLM-4.6: 18 steps, 4 approved actions never run, 2 workers incomplete). An approved action ran only at session start or when the agent called `finish`. With the JADX install approved but not run, the code tools had nothing to work with and the idle limit ended the run. The report has no error texts, so JADX as the cause in that run is inferred; the mechanism is reproduced with the mock provider.

| Area | What changed |
|---|---|
| Approved actions run between steps, by whichever agent (root or worker) gets there first, still exactly once. Every agent is told the result, a denial or an expiry before its next model call | `agent.py` (`_run_approved`, `_inject_decisions`), `gateway.py` (`run_approved`) |
| After an approved `arsenal.install`, calls that failed because that tool was missing can be made again. This holds for every agent of the run; §44 did it only for the root's wait after `finish` | `agent.py` (`_clear_failed_dependents`) |
| The idle limit is a dead end only when no request is open. In `engage` the agent waits for the operator (sst's choice, decision card 2026-12-22); without a live view the run stops as `awaiting-approval`. A denial, a message, a pause or Ctrl+C ends the wait. Three idle turns with nothing open still stop the run | `agent.py` (`_stalled`, `_await_approvals`) |
| A pause or stop leaves the remaining approvals unused instead of consuming them | `gateway.py` (`stop`) |
| Fixed: cancelling while the agent waited for an approval after `finish` crashed the run | `agent.py` (`_loop`) |
| Dashboard: approved-but-not-run actions, whether the agent is really paused on the operator, and why a run stopped, in words | `live.py`, `tui.py`, `live_controls.py`, `session_cli.py` |

**Known limits:** an approved action runs in the agent that picks it up, so a long one (`native.investigate`) holds that agent until it ends. Workers wait too, so an undecided request can hold the root while it waits for them.

Tests: `tests/test_approval_flow.py`. **Not tested:** a live model run, a real install during a run, and Windows.

## 46. Workers go deep (#79)

**What went wrong.** In a live extended run (2026-12-22, 71 root steps, $0.90) both workers stopped mid-lead at 12 of 12 steps. The limit was fixed, the workers were not warned, and they got no last turn, so the root repeated their work itself.

| Area | What changed |
|---|---|
| (Removed in §52) Worker step limit by depth: basic 20, extended 40, deep 60. A `delegate` call can still ask for fewer | `depth.py` (`worker_steps`), `session_cli.py` |
| Any agent with at least 10 steps is told once, 5 steps before the end, to conclude its lead and record what it knows | `agent.py` (`_warn_steps_left`) |
| At the step or budget limit, root and workers get up to 2 calls with recording tools only. They are not counted as steps at the step limit. A worker also lists its unfinished leads | `agent.py` (`_closing_turn`) |
| After its first call a worker keeps enough of its allocation for one more call of the same size, so the closing call can be paid for | `budget.py` (`_allocation_problem`) |
| A worker with more than 5 steps left cannot finish while it names follow-ups or has an assigned area recorded as partial, at most `max_finish_nudges` (3) times | `agent.py` (`_leads_block`) |

**Known limits:** the gate acts on leads the worker names itself; it cannot see one the worker does not mention. More steps cost more, within the same budget allocation. §47 lets the root continue a stopped worker.

Tests: `tests/test_worker_depth.py`. **Not tested:** a live model run and Windows.

## 47. The root hands deep work to workers (#81)

**What went wrong.** In the same run as §46 the root did the dynamic analysis itself after both workers stopped. It could not continue a stopped worker, and the instruction to delegate was only advice. sst chose to enforce it (decision card 2026-12-22).

| Area | What changed |
|---|---|
| The root's calls to the tools in `WORKER_TOOLS` (code reading, native investigation, consoles, Frida, component starts, HTTP) are refused while a worker can be started or continued. Triage tools, decompiling, listing code and tool installs stay with the root | `agent.py` (`_handoff_block`), `session_cli.py` (`enforce_delegation`) |
| The root may do the work itself when workers are off, the limit is used and nobody can be continued, or the budget has no room for a worker | `agent.py` (`_handoff_block`) |
| `delegate(continue_worker=...)` starts a fresh worker on the task of one that ended. Its briefing has the summary, leads, observations, findings, open questions and last 40 successful tool calls. At most 2 times per task, on top of `--workers` | `agent.py` (`_continuable`, `_handover_lines`) |
| `finish` is refused, at most 3 times, while a worker that was cut off left leads nobody took over | `agent.py` (`_unfinished_block`) |

**Known limits:** a continued worker gets references, not the earlier conversation, so it may read a file again. The first 5 refused calls in a row count as activity; after that the normal stall limit applies, so a model that never delegates ends as `no-progress`. A `--workers 3` run can start up to 9 workers in total, each within the session budget.

Tests: `tests/test_worker_handoff.py`. **Not tested:** a live model run and Windows.

## 48. Every important finding gets a live outcome (#86)

**What went wrong.** After the live run of 2026-12-22 sst could not tell whether the agent had tried to exploit a finding. The agent finished once its coverage was recorded, and only a hypothesis without an exploit record was pushed, without a way to say why it could not be tried.

| Area | What changed |
|---|---|
| Each finding has one outcome: proven, inconclusive or attempted (the best current exploit record), blocked with a reason, or not tried. Stored as `exploit.blocked` events, so the session database schema is unchanged | `store.py` (`block_exploit`, `exploit_outcomes`) |
| New agent tool `exploit_blocked`. It is refused after a real try and in the closing turn, because running out of steps is not an obstacle | `agent.py` |
| `finish` is refused, at most `max_finish_nudges` (3) times, while a medium or higher finding has no outcome. Findings confirmed from static evidence count too. A worker answers for the findings it proposed or revised, the root for all | `agent.py` (`_prove_block`) |
| The findings list and the activity stream show the outcome, and the report gives the reason (report format 13) | `live.py`, `tui.py`, `live_controls.py`, `report.py`, `client_report.py` |

**Known limits:** the reason is model-written and not checked. The gate is silent when no live method is available, and it gives way after 3 refusals, so a finding can still end as "not tried", which the dashboard and report then say. Not tested with a live model.

Tests: `tests/test_finding_outcomes.py`. **Not tested:** a live model run and Windows.

## 49. Reports a developer can act on (#87)

**What went wrong.** The PDF was plain text and tables: no figures, no code, columns too narrow to read, near-empty pages. Every finding said "Not described" and "Not provided" for impact and remediation, because only the tester could write them.

| Area | What changed |
|---|---|
| `propose_finding` and `update_finding` take `impact`, `remediation`, `reproduction` and `code_refs`. A reference must point at lines a recorded `code.read` returned; a bad one is dropped and reported, the finding is kept. Schema 13 | `store.py`, `agent.py` |
| Code excerpts and repeatable commands, built from the recorded tool runs | `report_evidence.py`, `report.py` (format 14) |
| General guidance per weakness class, used only when nobody wrote a fix | `guidance.py` |
| New layout for HTML and PDF; the same blocks go to Word, with tables for the figures | `client_report.py`, `report_html.py`, `pdf.py` |
| `render_html` and `render_docx` take `pictures`, for the screenshot evidence feature. Client and redacted reports show only pictures marked `client_ok` | `client_report.py`, `report_html.py` |

**Known limits:** the agent's impact, fix and steps are model-written and not checked. Guidance is matched on the finding's title and can pick the wrong class. Excerpts for older findings are chosen from their text and can miss the best lines. Page numbers need Chrome or Edge 131 or later.

Tests: `tests/test_report_layout.py`. **Not tested:** a live model run, Windows, and Microsoft Word (the DOCX was opened in LibreOffice).

## 50. Web dashboard, M9.7 (#88)

The browser view of a run, after sst's reference image (`design/web-dashboard-reference.png` in the project files) and blueprint 16 §3.11.

| Area | What changed |
|---|---|
| Local server on the standard library: static page, server-sent events, POST actions. One database connection behind a lock, read at most every 0.7 s however many tabs are open; a tab gets the state when it changes and only new conversation entries | `web.py` (`Dashboard`, `SessionFeed`, `build_view`) |
| Access: loopback only, per-start key in the link, `HttpOnly` cookie, `Host` and `Origin` checks, strict CSP. See `THREAT_MODEL.md` | `web.py` (`_Handler`) |
| Pages: Dashboard, Agents (each agent's messages, or the full log), Findings, Reports, Device, Settings (read-only), dark and light | `webui/` |
| Conversation entries are classified by the terminal view's own code, so both views agree | `web.py`, `tui.py` (`_classify`) |
| `--web/--no-web` and `--web-port` on `engage` and `session run`; `session dashboard`; `Ctrl+O` in the terminal view; `engage --demo` | `session_cli.py`, `assess_cli.py`, `tui.py` |
| Findings page shows the report's own finding records, so the two cannot differ. This includes the agent's write-up from §49 (`agent_impact`, `agent_remediation`, `reproduction`, `excerpts`, `live_runs`); findings from older sessions have no steps unless a proof of concept was recorded | `web.py` (`details`), `webui/app.js` (`findingBody`) |
| Reports: download, password with a copy button, list of earlier reports. Email is a draft file (`.eml`, `X-Unsent`) or the system share window; DroidReaver has no mail account and sends nothing | `web.py` (`email_draft`, `stored_report`) |
| The address in the terminal view is a line of its own; clicking it opens the page. A run does not open the browser by itself (sst's choice); `session dashboard` does, unless `--no-open` | `tui.py` (`WebLink`) |

**Differences from the reference image.** The CPU, memory and disk chart is spend over time instead, because DroidReaver does not measure those. "Execution progress" is coverage of the expected areas, the only progress the records support, and it stays meaningful for a run without a step limit. The model is shown but cannot be switched during a run. The default port is 8765 because Burp and mitmproxy use 8080.

**Known limits:** after a resume, a reloaded page shows the current run's activity only, like the terminal view. A message is read only while the run is open (see §52); after that it is stored for the next run, and the page says so. Client-audience reports, finding reviews and budget changes stay in the terminal.

Tests: `tests/test_web.py`. Also checked in Chromium with the demo and a mock-provider run. PDF, locked PDF and Markdown downloads and the email draft were made from the page there. **Not tested:** a live model run, a real device, Windows, Firefox and Safari, opening the draft in a mail program, and the share window.

## 51. Pictures as report evidence (#90)

sst asked on 2026-12-24 for agents to take pictures of the device as evidence, behind a flag.

| Area | What changed |
|---|---|
| New read-only tool `device.screenshot(device, caption)`, offered only with `Scope.screenshots` (`--screenshots`) and a device. It refuses when an app outside the scope, the lock screen or the notification shade is in front, checked before and after the capture. At most 40 pictures per session | `adapters/device_screenshot.py`, `models.py`, `agent.py` |
| The `screenshot` verb of `console.exec` is removed, so there is one way to take a picture and it is opt-in | `adapters/console_bridge.py` |
| The agent cannot see a picture (the providers are text only), so a finding cannot be confirmed by pictures alone and the report labels every caption as unseen | `store.py` (`_check_finding_rules`), `report.py` |
| Each finding in the report has `pictures`: the ones it, or an observation it links, cites. The image bytes are loaded separately and only when the file still matches its hash | `report.py` (`_pictures`, `load_pictures`) |
| Client and redacted reports leave pictures out unless the operator passes `--pictures` | `report.py` (`choose_pictures`), `session_cli.py`, `assess_cli.py`, `web.py` |

The report layout of §49 draws them. No change to the database schema.

**Known limits:** the picture can come too early or too late, and only a person can tell. A `FLAG_SECURE` window is captured as black; an almost blank picture gets a warning. Two workers that use one device at the same time can change each other's screen; the foreground activity is recorded with each picture. Markdown reports name the image file instead of showing it.

Tests: `tests/test_screenshots.py`. **Not tested:** a real device, a live model run and Windows.

## 52. Runs end when the work ends (#89)

**What went wrong.** In a live extended run (2026-12-24, GLM-4.6, $0.96 of the budget, 3 workers) the root stopped with `no-progress` after 12 steps, all 3 workers were incomplete, and no finding was tried live. Refusing `finish` counted as an idle turn, so three refusals from the gates of §46 to §48 ended the run (reproduced with the mock provider). `net.http` could not send the app's API key header, so API findings could not be tested. sst's decision: no step limits; only a budget, if one is set, and an exhausted scope end a run, and the agents can be restarted afterwards.

| Area | What changed |
|---|---|
| A refused `finish` is not an idle turn. The gates are bounded, so this cannot keep a run alive | `agent.py` (`_loop`) |
| No step limit for the root and workers, no limit on the number of workers. `--max-steps` and `-w` are opt-in | `agent.py` (`AgentLimits`), `session_cli.py`, `assess_cli.py` |
| The budget is optional. A worker has an allocation only when the session has a limit (removed in §53) | `budget.py` (`create_worker`), `session_cli.py` |
| `finish` is refused once per coverage record that is `partial` or `gap`; recording it again with the obstacle settles it | `agent.py` (`_shallow_block`) |
| Past 300,000 characters the conversation is rebuilt from the briefing, the records and the last 6 turns | `agent.py` (`_renew_context`) |
| In the terminal view and the web page the run stays open after the work ends, with the session still `running` (`agent.idle`, `agent.resumed`). A message to the root continues its conversation; one to an ended worker starts a new worker on the same task. This also lifts a pause | `agent.py` (`_standby`, `_answer_worker_notes`), `live.py`, `tui.py`, `session_cli.py` |
| `completed` sessions can move back to `running` with `session run` | `models.py`, `session_cli.py` |
| `net.http` v2 takes request headers, bound to the approval. `Host`, framing and proxy headers and control characters are refused | `net_http.py` |

**Known limits:** without a budget only the no-progress limit and the operator stop a run, so a model that keeps finding new things to read keeps spending. A message to a running agent is read as described in §53. The basic Rich live view (used when Textual is missing) and `--plain` stay open only with the web page, until Ctrl+C.

Tests: `tests/test_open_ended_runs.py`, `tests/test_net_http.py`. **Not tested:** a live model run and Windows.

## 53. Messages take effect at once (#91)

**What went wrong.** In a live run (2026-12-24) sst wrote "continue trying" to a worker that had stopped, and asked the orchestrator to start an agent; nothing happened for 20 minutes. The root was blocked until its other worker ended, and only the root restarts or starts workers. The stopped worker had ended with `no-progress` after 6 steps: its briefing did not contain the APK's artifact ID, so its APK and code tools were denied, and its last text ended mid-sentence without a tool call. Another worker was out of budget with $1.70 of the session spent, because each got 25 % of what was left. sst's decision: messages go through when they are sent, and only the session budget limits spending.

| Area | What changed |
|---|---|
| With an open dashboard `delegate` returns at once. The root goes on while its workers run and gets each result as a message; it can call `wait_for_workers`, and `finish` waits for them. Without one, the root waits for the workers of a turn as before | `agent.py` (`_collect_ended`, `_wait_for_change`, `_drain`) |
| A message interrupts the model call of the agent it is for. The provider may bill the abandoned call, so its reservation is settled when the answer arrives, or at its maximum when the agent ends first | `agent.py` (`_called_away`), `llm.py` (`_send`, `settle_interrupted`) |
| Tools run on a thread of their own. During one, a message is answered by a separate model call on a copy of the conversation, and the agent acts on it when the tool ends; the remaining tool calls of that turn are skipped | `agent.py` (`_invoke`, `_answer_now`) |
| Workers the operator asked for, and replacements for ended ones, do not queue behind `--parallel` | `agent.py` (`_launch`) |
| The replacement's answer is also filed under the agent the operator wrote to | `live.py` (`_agents_and_timelines`) |
| Workers have no allocation in CLI runs (`worker_max_share_pct=None`). They still need room for two calls to start, and the closing reserve still pays for recording results | `budget.py` (`create_worker`), `session_cli.py` |
| An answer cut off at the output limit (4,096 tokens, thinking included) is continued with four times the room, up to 32,768. Up to 3 in a row are not a lack of progress | `agent.py` (`_cut_off`) |
| The worker briefing names the APK artifact, and a denied `apk` argument names it too | `agent.py` (`WorkerAgent._briefing`), `gateway.py` |

**Known limits:** a running tool is not stopped by a message, and neither is an approved action the system runs between steps, which is also not answered during. Each interruption costs the abandoned call. More workers on one device at the same time can disturb each other. One worker can now use most of the session budget.

Tests: `tests/test_operator_replies.py`. **Not tested:** a live model run and Windows.

## 54. No cap on parallel workers (#92)

sst noticed on 2026-12-25 that the orchestrator never started more than 2 agents and asked to remove the cap. `--parallel` was 2 by default and 4 at most, and the briefing told the root so.

| Area | What changed |
|---|---|
| `max_parallel_workers=None` is no limit and the default of `engage` and `session run`; `--parallel N` is opt-in, 0 lifts the value a session inherited from its last run | `agent.py`, `session_cli.py`, `assess_cli.py` |
| The briefing asks for one worker per independent piece of work, and to keep the work on one device with one worker at a time (advice, not enforced) | `agent.py` (`_briefing`) |
| Many agents reach the provider's rate limit sooner. Such a call is retried up to 12 times, at most about 30 s apart and not in step with the others; a message or a stop ends the wait | `llm.py` (`RATE_LIMIT_RETRIES`, `_pause`) |

**Known limits:** more agents spend the budget faster and share the provider's rate limit, so beyond that limit more agents do not finish sooner.

Tests: `tests/test_parallel_workers.py`, `tests/test_budget.py`. **Not tested:** a live model run and Windows.

## 55. Proven means demonstrated, and a credit failure is named (on `feat/tighter-proven`, not merged)

From a report review (2026-12-25): an exploit was marked proven when its live evidence only reached a 403 gate, and a run the provider ended for lack of credit showed "did not stop cleanly", like a DroidReaver budget stop.

| Area | What changed |
|---|---|
| A `proven` exploit's live evidence must demonstrate the claim. A `net.http` result the server refused (`HTTP_REFUSED`: 401, 402, 403, 405, 407, 409, 423, 429, 451, 511) is a precondition; `proven` is refused unless some other live result (an accepted response, a device action or dynamic instrumentation) carries the claim out. The gate still backs `attempted` | `store.py` (`proven_evidence_problem`, `add_exploit`), `models.py` (`HTTP_REFUSED`) |
| New stop reason `provider-quota`: a `QUOTA` provider error ends the run as "out of credit or over its plan limit (not DroidReaver's budget)" instead of the generic `provider-error`. An unclean stop whose last model call failed with `quota` is named the same way in the report. Run reasons are shown in plain words | `agent.py` (`StopReason`), `live.py` (`STOP_TEXT`), `report.py` (`_runs`, `_ended_on_provider_quota`) |

**Known limits:** the proof check reads HTTP status codes; it cannot judge a device action's body, so a device action that ran is still taken as affirmative. A provider that reports a credit failure with an unrelated status is not recognised as a credit failure.

Tests: `tests/test_proven_gate.py`. **Not tested:** a live model run and Windows.
