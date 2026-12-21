# 17 — Bug-bounty platform: making DroidReaver find exploitable bugs in any Android app

Status: **proposed roadmap (sst set the goal 2026-12-19). No production code written for it yet.** Grounded on the current tree (`feat/m9-3-dynamic-arsenal` @ `040c4a8`, master @ `502626f`/#56), read from the code and the arsenal registry, not the stale "where we are" snapshot in the project instructions.

This blueprint reframes the product around one goal sst stated plainly:

> "I care about what is most efficient in finding **actual exploitable** findings … for **bug bounty**, not just a company audit. It should be able to find bug bounties in **ALL** Android apps — native, React Native, .NET, cross-platform. Everything."

It is an **overlay** on the existing roadmap (blueprint 12), not a replacement. Where M9–M11 already cover a piece, this doc says so and does not duplicate it. It adds the bug-bounty–specific capabilities, the all-runtime coverage, and a sequencing that puts payout impact first.

---

## 1. North star

Turn DroidReaver from a **guided static-triage auditor** into a **human-steered exploitation copilot** that, for a given in-scope Android app of any runtime, drives the arsenal to produce a **validated, submission-ready proof of concept**.

Three principles, in priority order, because they decide every trade-off below:

1. **Exploitable over exhaustive.** A bounty pays for one confirmed, triggerable bug — not for covering every manifest flag. Depth on one lead beats breadth across twenty.
2. **Validated over theoretical.** Triage rejects "possible." The deliverable is a working PoC (a Frida script, a crafted intent, an HTTP request, a repackaged APK) with repro steps, not an observation.
3. **Any runtime.** Java/Kotlin, React Native, Flutter, .NET (Xamarin/MAUI), Unity/native, Cordova/WebView. The tool must recover and reason about the app's real code regardless of how it was built.

Non-goals (kept from blueprint 08): never test out-of-scope or production backends without authorization, never auto-install on the host or device without explicit operator approval, never claim a finding without recorded evidence.

---

## 2. Reality check — most of the tooling already exists; the agent just can't reach it

The single most important fact for this plan: **the arsenal (`droidreaver/registry.py`) already ships the tools a bug-bounty workflow needs.** They are driven today only by the manual CLI. The agent's universe is still the ~18 read-only adapter tools.

Arsenal tools already present, grouped by bug-bounty use:

| Need | Already in the arsenal |
|---|---|
| **Traffic interception / API testing** | `mitmproxy`, `apk-mitm` (pinning bypass + repackage), `httptoolkit`, `burp-suite`, `tcpdump`, `wireshark` |
| **Secret discovery** | `trufflehog`, `gitleaks` |
| **Vuln / recon** | `nuclei`, `nmap`, `mobsf`, `drozer` |
| **Static / unpack** | `jadx`, `apktool`, `smali`/`baksmali`, `dex2jar`, `enjarify`, `androguard` |
| **Native / binary** | `ghidra`, `radare2`/`r2`, `r2frida`, `binwalk` |
| **Dynamic / instrumentation** | `frida`, `objection`, `medusa`, `r2frida`, `scrcpy`, `pidcat` |
| **Repackage / re-sign** | `apktool`, `uber-apk-signer`, `apksigner`, `zipalign` |
| **Data** | `sqlitebrowser` |

So the bug-bounty build is **mostly a bridging-and-steering problem, not a new-tooling problem** — with four genuine tool gaps (see §3) and three genuine capability gaps (see §4).

What else already exists and this plan reuses (do not rebuild):

- The **agent↔arsenal bridge** is actively being built this session (`console.ready`, `console.setup_frida`, `arsenal.run_dynamic`, time-boxed dynamic runs, dedicated dynamic worker via delegation). M10/M11 (blueprint 12) already scope exploitation, repackage/re-sign/install, and teaching the agent to drive the real `doctor → fix --bootstrap → console/bypass` flow.
- The **harness**: gateway (Risk / lab-auto / approvals), per-call USD accounting, budgets, delegation with per-worker budgets, skills + depth profiles, findings lifecycle, CVSS, live view. All of this is what keeps an autonomous run on rails and is *more* valuable for an exploitation tool, not less.

---

## 3. "Any runtime" — the coverage matrix and its gaps

To find bugs in *any* app, the agent must first recover the app's real logic. Each runtime hides it differently. This is the concrete meaning of sst's "native, React, .NET, cross-platform, everything."

| Runtime | How to detect it | Recover logic with | In arsenal? |
|---|---|---|---|
| **Java / Kotlin** (classic) | `classes*.dex`, normal manifest | `jadx`, `apktool`, `androguard` | ✅ yes — this is today's strength |
| **React Native** | `assets/index.android.bundle`, `libhermes.so` | plain JS bundle → read directly; **Hermes bytecode → needs a Hermes decompiler (`hermes-dec`/`hbctool`)** | ⚠️ **gap** — no Hermes tool |
| **Flutter** | `libflutter.so` + `libapp.so` | Dart recovery from `libapp.so` (`reFlutter`, or Ghidra + Dart analysis) | ⚠️ partial — Ghidra present; M9 scopes Dart-from-`libapp.so`; **no `reFlutter`** |
| **.NET (Xamarin / MAUI)** | `assemblies/*.dll` (often LZ4-compressed), `libmonodroid.so` | .NET IL decompile (**`ILSpy`/`ilspycmd` or `monodis`**); de-LZ4 the assembly blob first | ❌ **gap** — no .NET decompiler |
| **Unity (IL2CPP)** | `libil2cpp.so` + `global-metadata.dat` | **`Il2CppDumper`** → symbols → Ghidra/IDA | ❌ **gap** — no IL2CPP dumper (Ghidra present for the `.so`) |
| **Cordova / Ionic** | `assets/www/*` | read HTML/JS directly | ✅ yes (static read) |
| **Native NDK (C/C++)** | `lib/*/*.so`, JNI exports | `ghidra`, `radare2`, `binwalk` | ✅ yes (M9) |

**Tool gaps for all-runtime coverage (new dependencies — all need your approval):**

1. **.NET decompiler** — `ILSpy`/`ilspycmd` (free, open source) plus an LZ4 de-compressor for Xamarin assembly stores. *Required for ".NET apps."*
2. **React Native Hermes decompiler** — `hermes-dec` or `hbctool` (free). *Required for modern RN apps.*
3. **Unity IL2CPP dumper** — `Il2CppDumper` (free). *For Unity/IL2CPP targets.*
4. **Flutter Dart recovery** — `reFlutter` (free), or lean on Ghidra per M9.

A new **runtime-detection adapter** (`apk.runtime`) should fingerprint the app and tell the agent which recovery path + skill to load. Cheap, high value, unblocks everything else.

---

## 4. Bug-bounty capability gaps (beyond existing roadmap)

These are the things no milestone covers yet and that matter specifically for *payouts*.

### 4.1 The backend/API surface — the biggest payout gap
Most mobile-bounty payouts are **server-side** bugs reached *through* the app (IDOR, broken auth, injection), not bugs in the APK. Today we only analyze the APK. Needed:
- A **capture→probe loop**: run the app through `mitmproxy` (with `apk-mitm`/Frida pinning bypass), extract the endpoint inventory (hosts, paths, params, auth tokens), then let the agent probe it — tamper IDs (IDOR), drop/alter auth, replay, fuzz params, run `nuclei` templates against the API host.
- This is new agent capability built on existing tools (`mitmproxy`, `nuclei`, `frida` for pinning). It is also where **program scope** bites hardest (§4.4).

### 4.2 Secret *liveness* validation
`trufflehog`/`gitleaks` find secrets; they don't prove exploitability. Needed: a validation step that safely checks whether a found credential is **live and in-scope** — open Firebase RTDB (`/.json`), publicly listable cloud bucket, valid API key with privileges, exposed Google Maps/analytics keys billable to the target. "Found a key" is $0; "key reads other users' data" is a report.

### 4.3 Exploitation objective + methodology (the cheap, high-impact change)
**Decision (sst, 2026-12-19): there is no separate "bounty" mode.** The whole tool is for exploitation / bug bounty; the *existing* depths (`basic`/`extended`/`deep`) all aim at a validated, exploitable finding and differ only in how far they go:
- **basic** — low-hanging fruit: fast, mostly static, confirm the cheap high-probability wins.
- **extended** — go deeper: work components/deep-links/providers/storage/network at the code level and drive promising leads to a runtime PoC.
- **deep** — full exploitation with whatever technique the lead needs: deeper static, dynamic scripting, control bypasses, and reverse engineering or patch/repackage/re-sign *only when a lead calls for it*; chase the hardest, chained bugs.

This is an Android **penetration-testing** tool, not a reverse-engineering tool. The intelligence is **judgement and planning**, not brute force: it does not check everything. It forms a plan per lead (static analysis to pin down the exact question → dynamic to answer it → RE/patching only when needed), decides what matters, and is specific about what it tries. Reverse engineering is one technique among many, never the default.

Shared across all depths:
- Pursue leads to a **validated PoC**; an untriggered lead is an observation with a precise question, not a confirmed bug.
- Reason about **chaining** low-severity issues into a higher-impact one.
- Stay strictly within the authorized scope.

Implemented (B1): the three depth profiles were reoriented (`depth.py`) and an always-available **`exploitation-method` skill** carries the triage → rank → validate → PoC → chain method. Coverage recording stays (nothing silently skipped); it is not turned into a separate gate.

### 4.4 Program-scope guardrails (safety + legality)
Bug-bounty programs define strict in-scope assets. The tool must:
- Take a **program-scope manifest** (allowed packages, allowed backend hosts/domains, explicitly out-of-scope items, rate limits).
- **Refuse** any active/network action against an out-of-scope host — enforced at the **gateway**, not just the prompt. This extends `Scope` from single-package to app + backend-host scope.
- This is the one non-negotiable: active API probing against the wrong host is the difference between a report and a CFAA problem.

### 4.5 Submission packaging
Replace the audit DOCX/HTML/PDF report (M7) — for this mode — with a **bounty-submission writeup**: title, CVSS, affected component/endpoint, repro steps, the actual PoC artifact (Frida script / intent / HTTP request / repackaged APK), and impact. Map onto the existing findings/attachments/PoC-record model (M6) rather than a new store.

---

## 5. Proposed milestones (overlay on blueprint 12)

Named B-series to sit alongside the existing M-series. Each is small, tested, gated. Payout impact first.

| # | Milestone | Builds on | Gate |
|---|---|---|---|
| **B1** | **Exploitation objective (done).** No new mode: the existing `basic`/`extended`/`deep` depths reoriented toward exploitation (low-hanging → full RE/patching), plus an always-on `exploitation-method` skill (rank → validate → PoC → chain). No new tools. | existing agent/skills/depth | ✅ Depths carry the exploitation objective; skill available every run; full suite green. Live run still to confirm behaviour. |
| **B2** | **Runtime fingerprint + routing (done).** `apk.runtime` adapter classifies Java/RN/Flutter/.NET/Unity/Cordova/native from the layout, names the recovery path and the decoder each needs, and flags runtimes with no built-in decoder yet as a gap. Default tool; triage-method runs it early. | adapters, skills | ✅ Classifies all fixtures and routes; full suite green. Live run still to confirm. |
| **B3** | **All-runtime decoders.** Deps approved (sst 2026-12-19). **B3a (done):** the four decoders are registered as managed arsenal tools — `ilspy` (ilspycmd, .NET), `hermes-dec` (RN Hermes), `reflutter` (Flutter), `il2cppdumper` (Unity) — matching `apk.runtime`'s `needs`, plus a `cross-platform-decoding` skill routing each runtime to its decoder. **B3b (next):** per-runtime decode adapters that extract the inputs from the APK, run the decoder, and store the output as a code artifact (like `code.decompile` for JADX). | B2, M9 | B3a ✅ registered + routed + skill; fails clearly when a tool isn't installed; nothing auto-installs. B3b: recover readable logic from one fixture per runtime (needs the real binaries; can't be CI-tested here). |
| **B4** | **Secret liveness validation (foundation done).** Added `net.http` — the agent's only egress tool: bounded, CONSEQUENTIAL, host-scoped (B5), no redirect-follow, capped body, generic UA. Offered only when a network policy is set. New `secret-validation` skill: extract candidates (code.search / trufflehog / gitleaks) → classify (Firebase/bucket/key) → prove liveness with one in-scope `net.http` read. | arsenal bridge, B5 scope | ✅ net.http denies out-of-scope hosts, queues in-scope calls for approval, never follows redirects; full suite green. Live confirmation of a planted secret needs a real target/network (can't CI-test egress here). |
| **B5** | **Program-scope model (done).** `Scope.permits_host()` with `*.domain` wildcards and exclusions (an exclusion always wins); a new `host` gateway param type refuses an out-of-scope host at the tool layer; `assess --lab-host/--exclude` declare the program scope; the agent briefing names the in-scope hosts. | gateway/scope (bp 08) | ✅ Gateway denies an out-of-scope host (OUT_OF_SCOPE) regardless of the prompt; full suite green. |
| **B6** | **API capture→probe loop (method done).** `api-probing` skill ties it together: inventory endpoints (mitmproxy capture via arsenal, or recovered from code) → probe within scope with `net.http` (IDOR/auth/replay) and `nuclei`. Runs on the B4 `net.http` primitive + B5 scope. **Next:** an automated capture→endpoint-inventory adapter (mitmproxy) — needs a live target to verify. | B5, dynamic bridge, M10/M11 | Method + egress in place and scope-enforced; a full live capture→validate run needs an authorized lab API (can't CI-test egress/capture here). |
| **B3b** | **Native read-only execution (in progress).** `code.native` runs read-only radare2 over one `.so` extracted from the APK (info, imports, JNI exported symbols, strings); default tool, wired into the decoding skill. **Next:** Ghidra-headless and the managed decoders (ILSpy/hermes-dec/Il2CppDumper) through the same extract-and-run pattern — need the real binaries to verify. | B2/B3a, M9 | `code.native` ✅ (fake-binary tests); deeper disassembly + decoder execution need a live target. |
| **B7** | **Submission packaging.** Bounty-writeup output (CVSS + repro + PoC artifact) over the existing findings/PoC model. | M6/M7 | Produces a submission-ready report for a validated finding with its PoC attached. |
| **M10** | **Patch → repackage → re-sign → install (planned).** Consequential, approval-gated, scope-bound tools: apktool rebuild of smali/resources, apksigner/uber-apk-signer/zipalign re-sign, install on an authorized device. | arsenal, approvals (D12) | Nothing repackages/installs without an operator approval; a run altered on an authorized lab device, end to end. |
| **M10b** | **Native `.so` binary patching (planned; added at sst's request 2026-12-20).** Ghidra/radare2-assisted byte-patching of a native library (e.g. NOP a license/root/anti-cheat check in `libnative.so`/`libil2cpp.so`), put the patched lib back, then the M10 re-sign/install path. Distinct from M10's smali/apktool path. | B3b (native analysis), M10 | A targeted byte patch to a named `.so` is applied and the altered app runs on an authorized device; every step approval-gated and in scope. |

Suggested order: **B1 → B2 → B5 → B4 → B6 → B3 → B7**. Rationale: the objective shift (B1) and scope guardrail (B5) gate everything else; secret liveness (B4) is the fastest real payoff; API probing (B6) is the biggest; all-runtime decoders (B3) are high-effort and can trail unless a specific target needs them now. B3 jumps forward the moment you point it at a .NET/RN/Unity target.

---

## 6. Design-rule tensions this plan creates

Called out honestly, per the working agreement:

- **New dependencies.** B3 adds `ILSpy`, a Hermes decompiler, `Il2CppDumper`, `reFlutter`; B4/B6 lean on already-present `mitmproxy`/`nuclei`. All are free/open source, but each needs your sign-off (design rule: no new deps without asking) and the arsenal's existing "never auto-install; fail clearly if absent" contract.
- **Active testing vs. "the agent never changes target/host state unapproved."** API probing (B6) and liveness checks (B4) send real traffic. This must be bounded by the B5 scope model and gated like M10's consequential actions — never under lab-auto against a remote host.
- **Legality.** Active backend testing is only lawful inside a program's rules. The scope manifest (B5) and an explicit operator attestation that the target is in-scope are prerequisites, not nice-to-haves.
- **Handling third-party data.** Intercepted traffic may contain real user data / PII. It is evidence, stored under the session, redacted in anything sent to the provider (reuse the existing redaction path), and never left in logs/commits.
- **"Exploitable not exhaustive" vs. the audit design.** B1 deliberately relaxes the coverage-gated "finish" rule that blueprint 05/06 chose for auditability. Keep both: the audit profile stays as-is; `bounty` is a separate profile.

---

## 7. Decisions needed from you

1. **Dependency approval** for the B3 decoders (`ILSpy`, Hermes, `Il2CppDumper`, `reFlutter`) — all four, or a subset by target priority?
2. **Scope model** — confirm active backend probing (B6) is in goal, since it's the biggest payout surface and the biggest safety/legality step. If you'd rather stay APK-only for now, we drop B6 and most of B5 and the tool becomes "deep APK exploitation" rather than full bug-bounty.
3. **Sequencing** — accept B1 → B2 → B5 → B4 → B6 → B3 → B7, or reprioritise (e.g. B3 first if your immediate targets are .NET/RN/Unity)?
4. **Submission format** — is a generic CVSS + repro + PoC writeup (B7) enough, or do you want a specific platform's format (HackerOne / Bugcrowd) templated?

Once these are settled, each B-milestone follows the normal flow: new `feat/...` branch from updated master, small tested slices, PR template filled in, doc 15 updated when it lands.
