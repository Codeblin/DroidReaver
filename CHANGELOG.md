# Changelog

All notable changes to DroidReaver are documented here. This project follows Semantic Versioning while it is pre-1.0, with minor releases allowed to refine CLI behavior.

## [Unreleased]

### Added

- Pictures as evidence. With `engage --screenshots` (or `session init --screenshots`) the agent can take pictures of the target app on the device and cite them in a finding, and the report shows them under that finding. Off by default. It refuses while another app is in front. Client and redacted reports leave pictures out, because pictures cannot be redacted; `session report --pictures` includes them and `--no-pictures` leaves them out of any report.

### Changed

- `console.exec` no longer takes screenshots for the agent, so no picture is taken without the flag. The `screenshot` command of `droidreaver console` is unchanged.

### Fixed

- No limit on how many workers run at the same time. It was 2 by default and at most 4, and the orchestrator was told so, which is why it never started more. `--parallel` now sets a limit only when you give one (0 = no limit). When the provider's rate limit turns a call away, the agent waits and tries again for several minutes instead of failing, and the view says so.
- A finding is only marked proven when the live evidence actually demonstrates the claim. A `net.http` call the server refused (401, 403, 429 and other gate responses) is a precondition, not proof, so it no longer backs a `proven` exploit on its own; it still backs an `attempted` one.
- A run the model provider ends for lack of credit (insufficient balance or a plan limit) is reported as that, in place of a generic error or "did not stop cleanly", so it is not mistaken for DroidReaver's own budget running out.
- Messages take effect at once. A message interrupts an agent that is thinking, and it reads the message first (the interrupted model call is still paid for). During a tool call the agent answers straight away and acts when the tool ends. The orchestrator no longer stands still while its workers run, so it can start another agent for you, even when `-p` is used up. A message to a worker that has ended starts its replacement at once, and the answer is also shown where you wrote.
- Workers no longer get a slice of the budget each, which stopped one as `budget-exhausted` while the session had plenty left. All agents spend from the session budget until it is used up.
- Workers are told the ID of the APK. Without it their APK and code tools were denied, unless the orchestrator happened to mention it.
- An answer that hits the output limit is continued with a higher limit (up to 32,768 tokens, or the provider's limit). It used to end mid-sentence without its tool call, and three of those stopped the agent with `no-progress`.
- Parallel workers can no longer draw the same record ID in the same second, which crashed the second one.
- A worker that started just after an approved tool install could be handed the old "not installed" failure and be refused the retry, and then stop with `no-progress`. A call that failed before a tool it needs was installed can now be made again by any agent, and an agent always gets the newest result of a shared call.
- The `engage` dashboard shows everything the agents say. Messages were cut at 600 characters, and when a turn had both thinking and a spoken message only the thinking was shown. The dashboard also shows the budget limit next to the spend, labels steps as steps, scales its meters to the sidebar (one at 75 % looked full) and says why an agent ended ("Step limit", "Budget") instead of "Stopped" or "Done".
- Reports include what the agent demonstrated live. An exploit record appears under Proof-of-concept evidence (and under its finding in Markdown) with its result, technique and evidence, kept apart from the tester's PoCs. A finding that cites its exploit is no longer reported as having evidence that is missing. The scope section no longer says that nothing was changed, started or tested over the network when the run did exactly that. Report format 12.
- Runs no longer stop with `no-progress` while approved or undecided actions are open. An approved action now runs at the agent's next step instead of only when the agent finishes or the session is resumed, workers included. After an install, calls that failed for lack of that tool can be made again. When only your decision can move the run forward, `engage` waits for it; without a live view the run pauses as `awaiting-approval`. The dashboard shows approved actions that have not run and says in words why a run stopped. Cancelling while the agent waits for an approval no longer crashes the run.
- Workers go deeper. One worker may now take 20, 40 or 60 steps in a basic, extended or deep run; it was always 12. Near the limit it is told to bring its lead to a conclusion, and when its steps or budget run out it gets up to two recording-only calls to save its findings and list the leads it did not finish. While it has steps left it cannot finish with follow-ups or partly examined areas of its own, up to three reminders. The main agent gets the same warning and closing calls at its step limit.
- With workers enabled, the main agent leaves deep work to them. Its own code reading and app testing (Frida, consoles, starting components, HTTP) are refused while a worker can be started or continued and the budget allows it; otherwise it still does the work itself. It can continue a worker that ended with `delegate(continue_worker=...)`: a fresh worker takes over with the evidence, notes and unfinished leads, up to 2 times per task and without using up the `--workers` limit. It cannot finish while a worker that was cut off left leads nobody followed, up to three reminders.
- Every finding of medium or higher severity now ends with a live outcome when a device method is available: proven, tried without proof, or blocked with the reason (new agent tool `exploit_blocked`). The agent that found it makes the attempt, `finish` is refused (at most 3 times) while one is missing, and the dashboard and report show the outcome of each finding (report format 13).
- Runs no longer stop with `no-progress` when `finish` is refused because work is still open. The refusal counted as a turn without progress, so three of them ended the run before the open findings were tried.
- `net.http` can send request headers, such as an API key found in the app or a session token. They are shown to the operator with the request. `Host` and other headers that decide where a request goes are refused.
- An overlong conversation restarts from a fresh briefing built from the session records plus the latest turns, so a long run does not outgrow the model's context.

### Changed

- No step limits. The main agent and its workers run until the scope is exhausted or a budget you set is used up, and a run may start as many workers as it needs. `--max-steps` and `-w` set a limit only when you give them. The worker step limits of 20, 40 and 60 are gone.
- The budget is optional: `engage` and `session run` work without one, and `-b none` ignores the default saved by `agent setup`.
- `finish` is refused once for each coverage area that is only partly examined or was skipped, until the area is examined or its exact obstacle is recorded.
- The `engage` dashboard stays connected after the work ends. A message to the orchestrator or any worker, including one that has ended, starts the work again. The report is written when you close the dashboard. A completed session can be run again.

### Added

- Web dashboard (M9.7): `engage` and `session run` serve the run as a web page next to the terminal view (open it with the link or `Ctrl+O`; it does not open by itself), and `droidreaver session dashboard [ID]` opens any session during or after its run. It has everything the terminal view shows, a page per agent with its messages, finding details, spend over time, device facts and report downloads (password-locked PDF, PDF, Word, HTML, Markdown, JSON). You can message agents, approve or deny, pause and stop from it. It is served on 127.0.0.1 only, needs the link printed in the terminal and adds no dependency. `--no-web` turns it off, `--web-port` sets the port, and `engage --demo` shows it for free. Each finding opens to its full record: what it is, how to confirm it, proof-of-concept steps, live tests, what the agents saw, evidence and fix advice, with the agent's reproduction steps and code excerpts, as far as they were recorded. Reports download from the page, with the password shown, earlier ones too, and an Email button makes a draft with the report attached for your own mail program. The dashboard's address in the terminal view can be clicked.
- Redesigned PDF and HTML report: a dark cover with contents, an executive summary with figures (findings by severity, how certain they are, coverage), a "What to fix first" list, and one card per finding with its description, code excerpt, impact, reproduction steps, fix and evidence. Every text says who wrote it. Pages have numbers, headers and PDF bookmarks (page numbers need Chrome or Edge 131 or later). Severities the tester has not set are shown as suggested by the agent, in internal reports only. Word gets the same content, with tables in place of the figures.
- The agent writes the impact, a specific remediation, reproduction steps and code references for each finding, and is told which of these are missing. They are stored apart from the tester's `--impact` and `--remediation`, which win in the report. Code excerpts are copied from the recorded `code.read` results, never from the model. Findings from older sessions get the lines their text names, and general guidance for their weakness class, marked as such. The report also shows the exact command of each live run a finding cites; its output is left out of client reports. Report format 14, session databases move to schema 13 in place.
- Managed Ghidra: `droidreaver install ghidra` downloads the official release, checks it against the SHA-256 in the release notes and unpacks it. `native.investigate` and `droidreaver shell` then find it without `GHIDRA_INSTALL_DIR` (which still wins when set). Ghidra needs a 64-bit JDK (25 for Ghidra 12.2), which DroidReaver looks for but does not install: the install, `droidreaver doctor` and `native.investigate` all say when it is missing. Ghidra is no longer in the default ignore list, so `up --profile full` includes it. With `engage --allow-tool-install` the agent can request the install, which runs only after you approve it.
- Instruction files: `engage` and `session run` take `-I FILE.md` (repeatable) and `-i "text"`, which can be combined. The whole text reaches the agent and every worker; before, the agent saw only the first 600 characters, workers saw nothing, and `engage` ignored `-i` when `-I` was given. Up to 20,000 characters in total; anything larger, empty or not UTF-8/UTF-16 text is refused before a session is created. With `session run`, a file given again after a change replaces its earlier version. Instructions never change scope, approvals or budget.
- Operator skill folders: `[skills] dirs` in the config adds skill files from outside the package. They are checked like built-in skills (plus: registered tools only, no links, no replacing an existing skill id), marked as operator-provided to the agent, in the event log (with SHA-256) and in the report, and listed by `session skills`. An invalid skill stops `session run` before it starts.
- Assessment sessions with explicit scope, a policy gateway and read-only APK tools (`droidreaver session ...`), a provider abstraction with a session budget ledger, and a supervised analysis agent with deterministic reports (milestones M1–M3).
- Depth profiles (Basic / Extended / Deep) that set which coverage areas a run is expected to answer, without changing scope, tools or limits.
- A versioned skill library loaded on demand by the agent (`droidreaver session skills`), and coverage records shown in `session show` and in the report (report format 2).
- `resources.arsc` decoding: `apk.manifest` resolves resource references, and the new `apk.network_config` tool decodes the network security config.
- Code navigation through the installed JADX: `code.decompile`, `code.list`, `code.search` and `code.read`. Tools whose prerequisites are not installed are not offered to the agent.
- Skills for code-level review (code navigation, exported component code, data storage, WebViews, cryptography, hardcoded secrets) and updated triage and network-config skills.
- Flat delegation (`session run --workers N`, off by default): the agent can hand bounded tasks to workers that run one at a time, each with its own step limit and a share of the remaining budget, and no delegation of their own. Workers are listed in `session show` and in the report (report format 3).
- Parallel workers (`session run --parallel N` / `engage --parallel N`, 1–4, default 1 and 2): the delegate calls of one agent turn run at the same time, each worker on its own database connection, within its budget allocation. Identical tool calls run once and are shared. `session pause` pauses a running session from another terminal; pause, stop and Ctrl+C reach running workers. Tool runs record which worker ran them, and a worker's allocation covers at least two calls. Report format 4 adds tool runs per worker; format 5 shows workers used / allowed per agent run and notes when delegation was enabled but not used. With workers enabled, the agent is told to delegate the open coverage areas.
- `droidreaver engage` is the one run command: it runs init, the agent and the report, and its flags set the target, scope (`--device`, `--lab-host`, `--exclude`, `--package`, `--also-package`, `--note`), instructions, depth, budget and output. `-d auto` uses the only connected device, `-o report.md` writes Markdown instead of the locked PDF, and `--redact-report` / `--no-redact-report` answers the closing question for unattended runs. An `-o` path that ends in anything else is refused; before, it was ignored. `droidreaver agent setup` writes the `[agent]` config; `session show / run / budget / model-check / report / stop` use the latest session when no ID is given (`stop` asks first).
- Findings (M6 slice 1): the agent links observations into findings with `propose_finding` and moves them through hypothesis, confirmed, inconclusive, rejected and duplicate with `update_finding`; every revision is kept and must cite evidence that resolves. The agent never sets severity. `session findings` lists them (`--history` shows every revision), `session resolve` answers open questions, and the agent can resolve questions with evidence. Report format 6 groups findings by state and marks them all unreviewed. Session databases move to schema 7 in place.
- Finding review (M6 slice 2): `session review f-...` lets you accept or reject the agent's conclusion, set a severity (critical to info, with a rationale) and an optional CVSS 3.1 or 4.0 vector, which is syntax-checked and stored as written. Each review is a new revision with your reason; an agent revision afterwards makes the finding unreviewed again. The agent can suggest a severity, shown as model-written and unverified, which you can take over, replace or clear; only the operator sets the final severity and CVSS. Report format 7 stays a draft until every finding is reviewed, lists reviewer-rejected findings as disputed and sorts by severity. Session databases move to schema 8 in place.
- Attachments and PoC records (M6 slice 2b): `session attach` copies your files into the session with their hash; `session poc add` records a proof of concept for a finding (purpose, prerequisites, environment, steps, expected result, files) and `session poc result` records each attempt (succeeded, failed, inconclusive). A success needs evidence. Records are immutable (a corrected PoC supersedes the old one) and results are append-only. Attachments are not agent evidence or tool input and are never sent to the model provider. Report format 8 lists PoCs and results under each finding, counts them and flags unrun PoCs and results that disagree with the finding's state. Session databases move to schema 9 in place.
- Approvals (M6 slice 3): a consequential tool call is no longer refused outright. It is queued as an approval request (`ap-...`) bound to the exact tool, version, parameter hash, device and risk, and the agent carries on. `session approvals` lists the requests with the exact operation, `session approve` (asks for confirmation; `--yes` to skip) and `session deny --reason` decide them, and `deny` also revokes an approval that has not run. Approvals are single use and expire 60 minutes after they are granted. A run that would finish while requests wait pauses instead (stop reason `awaiting-approval`). On resume the system, not the model, runs each approved action once before the agent starts, marking it consumed first so a crash never repeats it, and checks the binding again. The agent sees the results, and what was denied or expired, in its briefing; it has no tool to approve anything. `session show` lists requests, and report format 9 adds an Approvals section and counts. Session databases move to schema 10 in place. No consequential tool ships yet; the device tools come with M6 slices 4 and 5.
- Capability probe and read-only device tools (M6 slice 4): when the scope authorizes a device (`session init --device`, or `engage --device`), the agent also gets `device.list`, `device.probe`, `device.dumpsys`, `device.logcat` and `device.network`. They run the operator's adb through the bounded runner, only on serials in scope, with fixed commands (no model-written text reaches the device shell), and never change the device or the app. At the start of each run the system probes every authorized device: emulator or physical, Android version, root (detected, not used), whether the target app is installed, debuggable, allows backup and matches the APK in scope, and network state. The probe lists each validation method with whether the device allows it and why not; methods that later slices build are shown as not built yet. The briefing, the system prompt and report format 10 (new Devices section, device limitations) use the probe. No schema change.
- Live view (M7 slice 1): in a terminal, `session run` and `engage` show a live panel instead of a spinner: depth, provider and model, elapsed time, budget spent and limit, steps, workers, findings by state and severity (tester and agent-suggested kept apart), coverage, pending approvals and recent activity. `session watch [ID]` shows the same view from another terminal; it only reads the session and never takes the runner lock (`--once` prints one frame). `--plain` keeps the old spinner, which is also used when output is not a terminal. Model-written text is shown as plain text, never as markup. No schema change.
- Live-view controls (M7 slice 2): keys in `session run` and `session watch`: `p` pauses, `s` stops (asks first), `a` opens pending approvals with the exact action shown, `y` approves and `n` denies the selected one (each asks first), `w` shows workers (task, areas, recent tools, summary), `f` lists findings with tester or suggested severity and review state, `q` quits watching. The keys use the same records as `session pause/stop/approve/deny`, so the runtime still decides when the agent stops and an approved action still runs once on resume. Key input is stdlib (`termios` on POSIX, `msvcrt` on Windows) and is off when stdin is not a terminal.
- Client-grade report (M7 slice 3): `session report --format docx|html` renders the blueprint 10 layout (cover with classification, deterministic executive summary, scope and limitations, methodology, application context, finding summary by severity and status, detailed findings with evidence, reproduction prerequisites, impact, severity rationale and remediation, PoC evidence marked observed or proposed, coverage and outstanding work, appendices). DOCX is written with the standard library and opens in Word, LibreOffice and Google Docs; HTML is one self-contained file with a print stylesheet, so a browser's Print to PDF gives a PDF. `--audience client` refuses while findings are unreviewed or the session is running, leaves out observations (unless `--include-observations`), agent prose and model cost, redacts secrets and personal data, and marks every evidence reference restricted. `session review --impact/--remediation` records your text for the report; the agent never sees it. Report evidence now re-checks the hashes of the tool outputs it cites, so a tampered or missing output is flagged. Report format 11 adds impact, remediation and the severity × status matrix. Session databases move to schema 11 in place.
- PDF reports (M7 slice 4): `session report --format pdf -o report.pdf` prints the client-grade HTML layout to PDF with an Edge, Chrome or Chromium that is already installed (found on PATH or in the usual install folders, or named with `--browser` / `DROIDREAVER_BROWSER`), headless, offline and with a throwaway profile. DroidReaver never installs a browser and adds no dependency; without one it says so and points to `--format docx` or `html`. Works with `--audience client`.
- Evaluation harness (M8 slice 1): `droidreaver eval score [ID] --truth FILE` scores a session against a ground-truth TOML of an app's known issues and known negatives: known-issue recall (found and confirmed), precision over reviewed findings, false positives, findings not in the truth file, unsupported claims, duplicates, coverage, cost, tokens, wall time, tool reliability, human interventions and scope violations (exit code 3). Offline and read-only: no model call, nothing in the session changes. `eval compare` puts JSON scores side by side with mean/min/max across repeats. `evals/dvma.toml` is a draft ground truth for DVMA.
- MCP server (M8 slices 2-3): `droidreaver mcp serve [ID]` serves one session to an MCP client over stdio, standard library only. Dual-era: the 2026-07-28 stateless protocol (`server/discover`, per-request `_meta`) and the `initialize` handshake of 2025-11-25 and earlier. Tools are the session's read-only gateway tools, called as actor `mcp` through the same scope, status and audit path as the CLI and the agent; consequential tools are refused without being queued. Resources: session summary, findings, observations, coverage, report and readable artifacts. Everything returned is redacted. New policy-consistency tests check that the CLI, the agent path and MCP refuse the same calls the same way.
- More model providers (M8 slice 4): `anthropic` (native Messages API, API version 2026-10-21), `openai` (sends `max_completion_tokens`), `openrouter` and `local` (Ollama by default, LM Studio with `base_url`; no key, priced at 0, plain http only on localhost). Keys stay environment-only as `DROIDREAVER_<PROVIDER>_API_KEY`. `session model-check` and `engage` now report capability mismatches (no tool calls, an output-token limit below what the agent asks for) before anything is sent; `agent setup` knows the new providers, fills in Anthropic prices to check and shows the cmd form for setting a key. No new dependency.
- Measured runs (M8 slice 5): GLM-4.6 on DVMA at three depths, twice each, recorded in blueprints/15 §30. Extended found 14–15 of 16 known issues for about $0.20; Deep found no more. `session run` and `engage` now default to 40 steps (was 25), because Extended runs needed 26–31. `evals/dvma.toml` gains three issues the runs found with evidence (19 in total).

### Removed

- `droidreaver assess` and `droidreaver pentest` (never in a release). Use `droidreaver engage`; [MIGRATING.md](MIGRATING.md) maps every flag.

## [0.2.1] - 2026-10-30

### Changed

- Rename the project and maintained package to **DroidReaver** (`droidreaver` CLI/package).
- Workspace paths, lockfile, config, env vars, and install metadata now use the `droidreaver` name.
- Point the legacy `dexmachina` transition package at `droidreaver`.

## [0.2.0] - 2026-07-17

### Changed

- Rename the project and maintained package from DexMachina to DroidReaver.
- Add a legacy `dexmachina` transition package for one final inactive PyPI release.
- Add a migration guide for old installs, scripts, config files, and workspace paths.


## [0.1.1] - 2026-07-15

### Fixed

- Resolve DroidReaver-managed adb during doctor, fix, and device flows.
- Run Frida doctor checks through DroidReaver's managed environment.
- Reload config before fix re-checks so active Frida venv changes are visible.
- Avoid false incomplete-download failures for Google platform-tools decoded responses.
- Improve GitHub API rate-limit guidance during installs.

### Documentation

- Document Kali-safe pipx installation.
- Document managed PATH usage with `droidreaver shell` and `droidreaver env`.
- Document `GITHUB_TOKEN` retry path for GitHub API rate limits.

## [0.1.0] - 2026-07-14

### Added

- Initial public alpha version marker.
- CI matrix across Ubuntu, macOS, and Windows.
- Android/ADB smoke test.
- Shell-only rooted emulator integration workflow compatible with owner-only Actions policies.
- Trust and supply-chain model documentation.
- Security policy and coordinated disclosure process.
- Contribution guide with registry extension instructions.
- Dependabot configuration for Python dependencies.
- Atomic direct downloads with incomplete-body rejection.
- Optional SHA-256 verification support for direct-download registry entries.
- GitHub Release checksum discovery for common upstream checksum assets.
- Lockfile artifact digest recording and restore-time digest enforcement.
- Safe archive extraction that rejects path traversal members.
- Release metadata validation and GitHub release workflow for `v*` tags.
- PyPI Trusted Publishing workflow using GitHub OIDC and `uv publish`.
- CODEOWNERS and branch protection checklist.
- Release process documentation.

### Known Gaps

- GitHub Release assets are checksum-verified only when upstream publishes a discoverable checksum file or a lockfile digest is available.
- Signature verification is not implemented yet.
- PyPI project Trusted Publisher configuration still must be completed in PyPI/GitHub settings before the first upload.
