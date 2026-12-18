# M9 — Autonomous pentest agent: design & direction

Status: **agreed design (sst confirmed 2026-12-18). No production code written yet.** Grounded on `master` @ `b6ef471` (PR #47), read directly from the code, not the stale "where we are" snapshot in the project instructions.

This doc answers sst's brief direction by direction: what exists today, what must change, how to build it, the new architecture, the safety/cost trade-offs the changes create, where they conflict with our own design rules, and a milestone slicing. §6 and §8 record the settled decisions.

---

## 1. Reality check — where the code actually is

The project instructions say "M5 slice 1 merged (#16)". That is far out of date. `master` is at **#47** and already ships M5, M6, M7 and M8. This matters because several things the brief asks for **already exist** and only need a default flip or a loosening, while others are genuinely new.

Already in the tree:

| Capability | Where | State vs. brief |
|---|---|---|
| Lab auto mode (pre-approve device actions, no per-call prompt) | `Scope.lab_auto`, `gateway._lab_approve`, models.py:328 | **Exists**, but default **off**. Brief wants **on by default**. |
| Per-action approvals / queue / resume-and-run-once | `gateway._queue`, `run_approved`, D12 | Exists. Keep as the fallback path when auto mode is off. |
| Read-only + consequential device tools (adb-backed) | `adapters/device_tools.py`, `device_actions.py` | Exists (5 + 5). These are adb wrappers, not the arsenal. |
| Multi-provider (Anthropic, OpenAI, OpenRouter, Z.ai, local) | `providers/`, #41 | Exists. |
| Budget uncapped by default at CLI | `--budget-usd default=None`; ledger allows `max_cost_micros=None` | **Mostly exists.** But workers **require** a limit (budget.py:317) — breaks under uncapped + delegation. |
| Live view of a run, session watch, live controls | M7 #35/#34 | Exists — the surface we extend for reasoning visibility. |
| Findings lifecycle, operator review, CVSS, PDF/DOCX report | M6/M7 | Exists. |

Genuinely new work the brief needs:

1. The **arsenal is not reachable by the agent at all.** The 30 tools in `registry.py` (Frida, objection, medusa, r2frida, JADX, apktool, smali/baksmali, dex2jar, Ghidra, radare2, mitmproxy, apk-mitm, adb, scrcpy, androguard, uber-apk-signer/apksigner/zipalign, MobSF, drozer, nuclei, sqlitebrowser, binwalk, trufflehog, gitleaks, nmap, tcpdump, wireshark) are only used by the **manual** CLI. The agent's whole universe is the 18 adapter tools.
2. No **agent↔core-CLI bridge.** `droidreaver console` (cli.py:642) is an interactive REPL; `droidreaver run <tool>` (`run_invocation`) is non-interactive but is not exposed to the agent and is not sandboxed/accounted.
3. **No arbitrary command / script execution** behind the gateway. There is a bounded subprocess runner (`assessment/proc.py`) but no tool lets the agent run a command, and the system prompt forbids it.
4. **Model reasoning text is dropped.** The provider `Response` keeps `content` and `reasoning_tokens` (base.py:67,77) but no reasoning/thinking string; transcripts record what was *sent*, not the model's narration of *why*.
5. Coverage **areas are a fixed catalog** (depth.py). Brief wants them expandable.
6. Scope is **single-package** (`Scope.package_name`, one string). Brief wants cross-package with permission.
7. No **binary patching** path (Ghidra/ILSpy/Hermes decompile-understand-patch `.so`). Ghidra/radare2 are in the registry as manual tools only; ILSpy (.NET) and Hermes (React Native) are **not in the registry at all**.

---

## 2. The core tension

Today's agent is a **guided static-triage** engine: a narrow read-only allowlist, every call type-checked and scope-checked, "finish" blocked until every expected area has a status, and a hard "you cannot run the app, touch the network, write scripts" rule in the system prompt. That design was chosen deliberately (blueprint 08, decisions D3/D12) to make the agent auditable and safe to point at anything.

The brief asks to turn it into an **autonomous operator**: expert user of the whole arsenal and the core CLI, free to write and run Frida/medusa/objection/JS and any engagement script, decompile and **patch binaries**, touch other packages with permission, spend to \$0, device changes auto-approved in a lab, minimal human interaction.

Both can be true, but not by deleting the gateway. The right move is to **keep the gateway as the single audited choke point and widen what passes through it**, rather than let the agent shell out directly. Everything below preserves: one audited path, full transcript/evidence trail, cooperative cancel/pause, and the manual workflows untouched.

### Core interaction principle (sst 2026-12-18)

**All console/arsenal/tool usage runs "under the hood" in the background.** The agent drives `droidreaver console`, the arsenal, scripts and the device itself without asking the operator to do anything — **the only interruption is an approval prompt when one is required** (binary-patch, out-of-scope/cross-package; everything else in-scope runs freely in lab auto mode).

**The operator's window into all of it is the thinking/chat view**, which narrates in plain language *what the agent is doing and why* — "I'm decompiling with JADX to find the login flow… that shows a hardcoded key, so I'll hook it with Frida to confirm at runtime…" — interleaved with the actions. It is a **window to watch, not a console to drive.** The operator steers only by: the one-time scope confirmation at init, the occasional approval, and the live controls that already exist (pause / stop / raise budget). This is what "minimal to no interaction" means in practice: the agent conducts the engagement end-to-end; the human observes and, rarely, approves.

Everything in §3 serves this principle — §3.7 (reasoning visibility) is the *window*; the execution plane (§3.1–3.3), lab-auto default (§3.6) and uncapped budget (§3.8) are the *under-the-hood autonomy*; §5's thin gate is the *rare approval*.

---

## 3. Direction by direction

### 3.1 Arsenal as the main toolkit; the 18 as helpers

**Today:** `DEFAULT_TOOLS` + `DEVICE_TOOLS` + `DEVICE_ACTION_TOOLS` in agent.py are the entire toolset. The arsenal is invisible to the model.

**Change:** Introduce a small set of **generic arsenal tools** that let the agent drive any installed registry tool, and reframe the 18 adapters as *fast, structured helpers* ("prefer `apk.manifest` for a parsed manifest; drop to `arsenal.run jadx …` when you need more"). Do **not** hand-write 30 bespoke adapters — that just rebuilds the cage at 30 bars instead of 18.

**Approach — new gateway tools (all `CONSEQUENTIAL` except the inspection ones):**

- `arsenal.list` (read-only): the installed arsenal with each tool's purpose and usage, generated from `registry.py`, so the model knows what it can reach. Replaces "all the agent knows" with "here is the kit; use judgement."
- `arsenal.run` (consequential): run one registry tool with args through `run_invocation`/`proc.py`, inside the session sandbox, output captured as an artifact, accounted, cancellable. This is the main new muscle. The 18 helpers stay for cheap, parsed, read-only answers.
- `console.exec` (consequential): drive the `droidreaver console` verbs (`target`, `ready`, `hook`, `bypass`, `objection`, `proxy`, `logcat`, `screenshot`, `adb`, `run`) non-interactively — see §3.2.

Risk class drives whether a call auto-runs (lab auto), queues for approval, or is refused (§5). An arsenal tool that only reads (e.g. `jadx` decompiling the in-scope APK, `nmap` of nothing) is still consequential if it can touch a device/network; a pure static decompile of an in-scope artifact can be `READ_ONLY`.

### 3.2 Expert use of the core CLI, including `droidreaver console`

**Today:** `console` is a human REPL (`console.run_console`). There is no programmatic API between the agent and it. `droidreaver run <tool>` exists (`run_invocation`) but isn't agent-exposed.

**Change / new build:** a **CLI bridge**. Refactor the console's verb dispatch out of the interactive loop into a callable `ConsoleSession` (state: target package, device, proxy/hook status) with one method per verb returning structured `(text, artifacts, exit)`. The REPL becomes a thin wrapper over it; the agent reaches the same verbs through `console.exec`. This keeps one implementation and leaves the manual REPL working unchanged. The bridge runs under `proc.py` (timeouts, cancellation, output capture) and every call is an accounted gateway invocation.

### 3.3 Writing and running scripts; binary patching

**Today:** System prompt hard-rule: *"You cannot install tools, run the app, touch devices or contact any network service"* and skills say *"the agent never writes or loads its own scripts"* (`skills/droidreaver-dynamic.toml`), *"Do not write JavaScript payloads"* (`skills/webviews.toml`). No script-authoring or patch tool exists.

**Change:** Remove those rules. Add two capabilities:

- **Script authoring + run:** `script.write` (writes a Frida/medusa/objection/JS/Python/shell script into the session's `scripts/` dir as an artifact — no execution) and `script.run` (executes an authored script via the matching arsenal tool, e.g. `frida -l <script>`, inside the sandbox). Separating write from run keeps the audit clean: the operator (and the report) sees exactly what script ran against what.
- **Binary analysis + patching:** `binary.decompile` (Ghidra headless / radare2 / JADX / **ILSpy** for .NET / **Hermes** `hermes-dec` for React Native bundles — ILSpy and Hermes are **new registry entries**), `binary.patch` (apply a patch to a `.so`/dex/smali and rebuild: smali→baksmali→apktool→apksigner/zipalign, or a byte patch), producing a **new, signed artifact** — never mutating the in-scope input. Patching is the highest-risk capability and stays operator-gated by default (§5).

This is the biggest new surface and the biggest safety jump. See §5.

### 3.4 Coverage areas — keep, make expandable

**Today:** `AREAS` is a frozen catalog in depth.py; `record_coverage` enum-restricts to it; the **consolidation gate** (#29) blocks `finish` while an expected area is unrecorded.

**Change:** Keep OWASP MASVS-style areas as the *default expectation set* (they're good scaffolding and drive the report), but:
- Let the depth profile / operator **add** ad-hoc areas at session init, and let the agent **propose a new area** (`record_coverage` accepts a free-form area id with a label when not in the catalog, flagged as agent-added).
- Turn the hard finish-gate into a **default-on soft gate**: with lab/auto autonomy it becomes advice ("you left X unexamined") rather than a refusal, so an area the agent reasonably skips doesn't trap the run. Keep the hard gate available for compliance-style runs.

### 3.5 Restrictions to remove or alter

| Current restriction | Where | New direction |
|---|---|---|
| "Only the 18 tools exist" | agent.py allowlist + system prompt | Arsenal + console + scripts become the main kit (§3.1–3.3). |
| "Touches only the target package" | `Scope.package_name` single; `permits_device` | **Scope v2:** `permitted_packages` (tuple) + a primary target. A second package is in scope only when the operator added it at init or approved it. Cross-package actions on an unlisted package are refused/queued, never silent. |
| "Can't run shell / install / network" | system prompt + absence of tools | Allow shell + network **through the gateway** (`arsenal.run`, `console.exec`, `script.run`). **Install is allowed, ungated:** installs come only from DroidReaver's curated arsenal (`droidreaver install <registry tool>`), not arbitrary packages, so the agent installs what it needs without asking. This **reverses D3** (confirmed by sst 2026-12-18). |
| "Can't finish until every area has a status" | consolidation gate #29 | Soft gate by default (§3.4). |

### 3.6 Lab auto mode on by default

**Today:** `lab_auto` defaults `False`; `assess`/`engage` require `--lab-auto`; simple pentest mode (#43) turns it on.

**Change:** Default **on** for interactive engagements where a device is in scope, with a one-time scope confirmation at init (the existing `confirmed_at` already anchors the pre-approval). Expose `--no-lab-auto` to get the per-action approval path back. Auto mode pre-approves **device actions against in-scope targets**; it should **not** silently cover binary patching or cross-package/out-of-scope actions (those stay queued) — that's the guardrail that keeps "autonomous" from meaning "unbounded." (Arsenal installs run freely.) (See §5.)

### 3.7 Reasoning visibility — show the thinking, not just tool calls

**Today:** The model's narration is lost. `Response` has no reasoning field; the live view shows events/tool calls; transcripts record the sent prompt.

**Change:**
- Add `reasoning: str` to the provider `Response` and capture it per provider: Anthropic extended-thinking blocks, OpenAI reasoning, and for providers without a native channel, a required short "plan/why" field the model writes before each tool batch. Account its tokens (`reasoning_tokens` already exists).
- Persist each turn's reasoning as a first-class event/record so it survives, redacted like everything else (`redact.py`).
- Surface it in the **live view** and the **report**: an interleaved, plain-language narrative — "I'm looking at the manifest because…", the call, "that shows…, so next I'll…" — not a bare stream of tool calls. This is a UI/record change on top of M7's live view, not a new runtime.

### 3.8 Budget uncapped by default

**Today:** CLI default is already no money limit. The gaps: (a) workers **require** a limit (budget.py:317), so uncapped + delegation currently can't run; (b) uncapped + priced provider spends real money with no stop.

**Change:** Keep uncapped as default. Fix delegation to allocate worker budget **proportionally from the remaining uncapped pool** (or run workers unbounded under an uncapped parent, with the per-worker step/no-progress limits still bounding them). Keep `session budget --usd` to cap at any time. Add a soft **spend heartbeat** (log/notify at \$ thresholds) so uncapped ≠ invisible. Honour provider/API hard limits as the real ceiling.

### 3.9 New skills grounded in DroidReaver usage (sst 2026-12-18)

**Today:** The skill library (`assessment/skills/*.toml`) is static-triage guidance (hardcoded-secrets, crypto, data-storage, network-config, webviews, component-code, code-navigation, triage-method, droidreaver-dynamic). Several actively *forbid* what we're now enabling ("never writes its own scripts", "do not write JS payloads").

**Change:** Expanding the toolkit is only half the job — the agent also has to *know how to wield it*. Author a new generation of skills grounded in **actual DroidReaver arsenal/CLI usage**, so the agent behaves like an expert operator rather than a model guessing at flags:

- **Per-tool / per-workflow skills** keyed to the arsenal: how to drive Frida (attach, spawn, common hook patterns), objection (explore, memory, keystore), medusa modules, JADX/Ghidra/radare2 for decompiling and understanding, mitmproxy/apk-mitm for traffic, drozer/MobSF, apktool+smali+apksigner for repackaging, and the `droidreaver console`/`run` verbs. Each teaches *when* to reach for the tool, the right invocation through `arsenal.run`/`console.exec`, how to read its output, and how to pivot on what it finds.
- **Script-authoring skills**: idiomatic Frida/medusa/objection script patterns the agent can adapt (replacing the old "don't write scripts" guidance).
- **Pivot/efficiency skills**: triage → dynamic → validate → report flow, and how to chain tools (e.g. static finding in JADX → Frida hook to confirm at runtime → evidence).

These are reference material loaded on demand (the existing `load_skill` mechanism, which never grants tools or permissions — skills inform, the gateway enforces). Grounding them in real usage is what turns "has access to the arsenal" into "expert user of the arsenal." Drafting them is folded into the relevant build slices (§7) and tracked as its own workstream.

### 3.10 Autonomy / minimal interaction

The pieces above already point at end-to-end autonomy: arsenal + scripts + device actions auto-approved in-lab, soft finish gate, uncapped budget, reasoning you can watch instead of babysit. The remaining autonomy work is **orchestration quality** (good triage→dynamic→validate→report flow, the M6/M7 steering already does a lot) and the **guardrail floor** in §5 so "no interaction" never means "no brakes."

---

### 3.11 Localhost web dashboard — the live engagement view (sst 2026-12-18)

**Today:** The live window is the **terminal** — `session watch` and the M7 live view (#35/#34) render budget, steps, workers, findings, coverage, pending approvals and the reasoning/event stream in the console, with keyboard controls (pause/stop/approve). The report is produced at the end as DOCX/HTML/PDF (M7).

**Change / new build:** During an engagement, serve a **localhost web-app dashboard** — the richer, primary realisation of the "window to watch" principle (§2). It shows the engagement live: the agent(s) and workers, their **plain-language reasoning and actions as they happen** (§3.7), the evidence/observations/findings as they're recorded, coverage, budget/spend, and any pending approval — with the **final report downloadable from the dashboard** when the run ends.

**Approach:**
- A small local HTTP server bound to `127.0.0.1` (loopback only, never a public interface — it exposes live engagement data), started for the duration of a run, reading the same session store/event stream the terminal view reads. **One source of truth**: the dashboard and the terminal live view are two front-ends over the *same* persisted events/records, so neither invents data and a run is watchable from either.
- **Live updates** via Server-Sent Events / websocket as new events land; the reasoning narrative streams in interleaved with actions.
- **Approvals in-browser**: a pending approval surfaces as a card the operator can approve/deny (same gateway path as the terminal keys), so the one rare interaction works from the dashboard too.
- **Report download**: the end-of-run DOCX/HTML/PDF (and the password-locked PDF from M7) offered as a download button once `finish` completes.
- **Dependency — DECIDED (sst 2026-12-18):** use whatever is easiest, **no new framework** — stdlib `http.server` + SSE, zero new dependencies. Front-end is a single static page + vanilla JS, no build step.
- **Parity requirement (sst 2026-12-18):** everything shown in the terminal view must also be visible on the web dashboard. Since both read the same event store this is natural, but it's a hard requirement: anything `session watch` surfaces (budget, steps, workers, findings, coverage, pending approvals, reasoning/event stream) the dashboard surfaces too.

**Relation to the terminal view:** the terminal `session watch` stays (headless/SSH/CI use); the web dashboard is the default rich view for an interactive engagement. Both are thin readers of the same event store — the dashboard doesn't replace the runtime, it visualises it.

## 4. Proposed architecture (new pieces)

```
model ── reasoning+tool calls ──▶ Agent runtime (loop, limits, cancel)
                                     │  (unchanged choke point)
                                     ▼
                              ToolGateway.invoke  ── audit every attempt
             ┌───────────────────────┼─────────────────────────────┐
             ▼                        ▼                             ▼
   18 structured helpers     NEW execution plane            internal tools
   (apk.*, code.*, device.*) arsenal.run / console.exec     (observation, finding,
   parsed, read-only         script.write/run               coverage, delegate, finish)
                             binary.decompile/patch
                                     │
                                     ▼
                         proc.py sandbox runner  ── timeout, cancel,
                         (cwd = session scratch)    output→artifact, accounted
                                     │
                                     ▼
                         registry.py arsenal (run_invocation / console verbs)
```

New building blocks:

1. **Execution plane** — the `arsenal.*`, `console.*`, `script.*`, `binary.*` tools, each a `ToolSpec` with a `risk`, a `preview` (so the approval prompt shows the exact argv/script), `requires=(registry tool,)`, and `lab_auto` set only where auto-run is safe. They all funnel through `proc.py` so cancellation, timeouts, and output-as-artifact come for free, and through `AccountedModel`/ledger for cost.
2. **ConsoleSession** — console verb dispatch extracted from the REPL into a callable object; REPL and agent both use it.
3. **Scope v2** — `permitted_packages: tuple[str,...]` + `primary`, migration for existing single-package sessions, `permits_package()` alongside `permits_device()`; the gateway checks package scope for arsenal/console/script calls that name a package.
4. **Reasoning channel** — `Response.reasoning`, per-provider capture, a reasoning record/event, live-view + report rendering.
5. **Expandable coverage** — area catalog becomes a base set plus session-local additions; soft finish gate.

What **does not** change: the gateway contract, the evidence/observation/finding model, the audit log, cooperative cancel/pause, the manual CLI.

---

## 5. Safety & cost trade-offs + recommended guardrails

This is authorized pentest tooling the operator points at targets they're allowed to test. The brief's autonomy is reasonable **for that use**, but each change widens blast radius. The design keeps autonomy and adds a thin, hard floor the model can't talk its way past (the gateway, not the prompt, enforces it).

| Change | New risk | Recommended guardrail (keeps autonomy) |
|---|---|---|
| Uncapped budget | Runaway spend on a priced API | Uncapped allowed; **spend heartbeat** + notify at thresholds; honour provider hard limit; one keystroke to cap mid-run (exists). |
| Lab auto ON by default | Device-changing actions with no prompt | Auto-approval for in-scope device actions after an explicit one-time scope confirmation; **binary patch and cross-package / out-of-scope actions stay queued even in auto mode.** (Arsenal installs run freely — curated, not arbitrary.) |
| Agent writes & runs scripts/shell | Arbitrary code execution | Runs **only** through `proc.py` in the session scratch dir (not the repo), with timeout/cancel; write and run are separate audited steps; every script is an artifact in the report. No network egress except via the explicit proxy/arsenal tools. |
| Binary patching | Producing/running a modified app | Patch **always** emits a new signed artifact, never mutates the input; **operator-gated by default even in lab auto** (opt-in `--auto-patch`); installing/running a patched build is a separate consequential, scope-checked action. |
| Cross-package actions | Touching apps you may not be cleared for | Allowed **only** for packages the operator listed/approved; unlisted package ⇒ refuse or queue, logged. |
| Soft finish gate | Thin, premature reports | Keep the consolidation/empty-handed steering (#29/#32) as advice; hard gate still selectable for compliance runs. |
| Arsenal install | — | **Ungated** — curated registry only, never arbitrary packages. |

The principle: **autonomy in judgement and action, within a scope the operator confirmed once, with only the irreversible/high-blast actions (binary patch, out-of-scope/cross-package) still gated.** That matches "minimal to no interaction" for a normal in-scope engagement while refusing the handful of actions that would be unrecoverable or unauthorized.

---

## 6. Conflicts with our own design rules — all resolved (sst 2026-12-18)

These are in the project's standing rules / blueprints and the brief overrides them. sst confirmed all of them:

1. **D3 "the agent never installs tools" — REVERSED.** Installs come only from DroidReaver's curated arsenal, so the agent installs freely, ungated.
2. **Blueprint 08 / system-prompt hard rule "no shell, no network, no scripts" — REMOVED.** Agents may write and run scripts and shell commands; the replacement is gateway-mediated (through `arsenal.run`/`console.exec`/`script.run` + `proc.py`), not raw shell.
3. **"Observations must cite successful tool work; never present as confirmed vulnerabilities" — KEPT.** Autonomy does not change the evidence discipline.
4. **Lab auto default ON — CONFIRMED** (with a device in scope, after the one-time scope confirmation).
5. **Binary patch gated even in lab auto — CONFIRMED.** Patch stays operator-gated by default.
6. **"No new dependencies without asking" — HONOURED.** The web dashboard uses stdlib only (§3.11). ILSpy (.NET) and Hermes (RN) are new arsenal entries and Ghidra headless may need a small helper; I'll list exact additions before adding any (they're registry/tool additions, not Python deps).

---

## 7. Milestone slicing (small, testable; one per PR, master → `feat/...`)

Each slice keeps manual workflows working, ships with tests, and is usable on its own.

- **M9.0 — Scope v2 + lab-auto default.** `permitted_packages`, migration, `permits_package`, lab-auto on-by-default with scope confirmation, `--no-lab-auto`. Pure policy/state; no new execution. *Gate: existing sessions migrate; policy tests for in/out-of-scope package + auto vs queued.*
- **M9.1 — Execution plane foundation.** `arsenal.list` (read-only) + `arsenal.run` for one safe static tool (JADX decompile) through `proc.py`, accounted, output-as-artifact, cancellable. Proves the choke point end-to-end on the mock + a real static tool. *Gate: run, cancel, timeout, artifact, audit all tested.*
- **M9.2 — Console bridge.** Extract `ConsoleSession`; `console.exec` for read-only verbs first (devices, target, logcat, screenshot), then consequential verbs. REPL unchanged. *Gate: REPL regression tests + bridge parity tests.*
- **M9.3 — Dynamic arsenal + scripts.** `arsenal.run` for Frida/objection/medusa; `script.write`/`script.run`; remove the "no scripts/JS" rules; author the new **DroidReaver-usage skills** (§3.9) — per-tool/workflow guidance and script-authoring patterns — replacing the old forbidding ones. *Gate: lab run writing+running a Frida script against a test app; audit shows the script artifact; new skills load and read cleanly.*
  - Skill authoring is a running workstream, not a single slice: each build slice that unlocks a tool (M9.1 static, M9.2 console, M9.3 dynamic, M9.5 binary) ships the skill(s) that teach it, so capability and know-how land together.
- **M9.4 — Reasoning visibility.** `Response.reasoning`, per-provider capture, reasoning record, live-view + report narrative. *Gate: a run's reasoning is persisted, redacted, and rendered as prose.*
- **M9.5 — Binary analysis + patching.** `binary.decompile` (Ghidra/radare2/ILSpy/Hermes — add registry entries), `binary.patch` emitting a signed artifact, operator-gated. *Gate: patch a sample `.so`/smali, rebuild, sign, verify; patch stays gated in lab auto.*
- **M9.6 — Expandable coverage + soft gate + uncapped delegation fix.** Session-local areas, agent-proposed areas, soft finish gate, worker budget from uncapped pool, spend heartbeat. *Gate: uncapped `assess --workers 2` runs; areas extend; soft gate advises not blocks.*
- **M9.7 — Localhost web dashboard.** Stdlib `http.server` + SSE (no new deps), static-page front-end, over the same event store; live reasoning/actions/findings/coverage/budget stream, in-browser approvals, end-of-run report download. Builds on M9.4 (reasoning must be captured first). **Parity requirement: everything in the terminal view is visible here.** *Gate: watch a full run in the browser; every terminal-view field present; approve an action from it; download the report; terminal `watch` still works.*

M9.2 and M9.3 are the heart; M9.0 is safe to land first and unblocks everything. M9.4 (reasoning capture) is a prerequisite for M9.7 (the dashboard that shows it) — worth pulling earlier if the dashboard is a priority.

---

## 8. Decisions — all settled (sst 2026-12-18)

1. **Deliverable location:** land as `blueprints/16-AUTONOMOUS-AGENT.md`.
2. **Rule conflicts (§6):** all confirmed, including script/shell freedom.
3. **Sandbox strength:** `proc.py` in a session scratch dir is enough; revisit OS-level isolation only if it hurts engagement performance.
4. **Scope v2 shape:** full packages (cross-package allowed, with the package-scope gate in §3.5 / §5).
5. **Slicing order:** as proposed (§7) — thin hard floor first (M9.0), execution plane and console bridge as the heart, reasoning before the dashboard.

Nothing here is implemented yet; this is the agreed design.
