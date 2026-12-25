# DroidReaver

[![CI](https://github.com/Codeblin/droidreaver/actions/workflows/ci.yml/badge.svg)](https://github.com/Codeblin/droidreaver/actions/workflows/ci.yml)
[![Version](https://img.shields.io/badge/version-0.2.1-blue)](CHANGELOG.md)
[![Security policy](https://img.shields.io/badge/security-policy-green)](SECURITY.md)

> Previously known as DexMachina. See [MIGRATING.md](MIGRATING.md) if you are
> updating old installs, scripts, or workspace config.

**Android pentest environment manager** — install, sync, diagnose, and repair your entire mobile security toolkit from one CLI.

DroidReaver is evolving from a tool manager into a full **Android penetration environment**: one command to get adb, frida, jadx, apktool, and the rest of your kit installed, version-locked, and working together. It solves dependency hell — tools like `objection`, `r2frida`, and `frida-tools` all require the exact same `frida` version, and `apktool` needs a compatible JDK.

## Why DroidReaver

Most Android pentest setups grow from shell history, old notes, and a handful of one-off install scripts. DroidReaver turns that into a repo-local, reproducible environment: curated profiles, version pins, a lockfile, Frida runtime isolation, device readiness checks, and `doctor`/`fix` when the setup drifts.

It is not a replacement for MobSF, Corellium, Burp, or manual reverse-engineering judgment. It is the glue layer that gets a consistent workstation and rooted emulator/device ready faster than rebuilding the same adb/frida/objection/jadx setup for every engagement.

## Trust and Support

- Trust model: [THREAT_MODEL.md](THREAT_MODEL.md)
- Vulnerability reporting: [SECURITY.md](SECURITY.md)
- Contributing and adding tools: [CONTRIBUTING.md](CONTRIBUTING.md)
- Rename/migration guide: [MIGRATING.md](MIGRATING.md)
- Release process: [docs/RELEASE.md](docs/RELEASE.md)
- Branch protection checklist: [.github/BRANCH_PROTECTION.md](.github/BRANCH_PROTECTION.md)
- Release history: [CHANGELOG.md](CHANGELOG.md)

### Support matrix

| Host | Status | Notes |
| --- | --- | --- |
| Ubuntu/Debian Linux | Supported in CI | Primary development target; `apt` helpers expect Debian-style systems. |
| macOS Intel/Apple Silicon | Supported in CI | Homebrew-backed tools require `brew`. |
| Windows native | Unit-tested in CI | Core CLI paths are tested; some upstream tools have limited Windows support. |
| WSL2 | Not officially supported yet | Often works for host-only commands, but USB/emulator workflows need manual validation. |

### Known good device setups

| Setup | Status |
| --- | --- |
| Stock AVD | CI smoke-tested for adb/emulator basics |
| Rooted AVD | CI integration job boots an AVD and runs `device ready` + `frida-ps -U` |
| Genymotion | Expected to work, needs published validation |
| Corellium | Expected to work, needs published validation |

## Install

### Recommended: pipx

`pipx` installs DroidReaver in an isolated environment and exposes the
`droidreaver` command on your shell `PATH`.

```bash
# Kali/Debian/Ubuntu
sudo apt update
sudo apt install -y pipx
pipx ensurepath
pipx install droidreaver
```

On other Python installs where `pipx` is not packaged by the OS:

```bash
python -m pip install --user pipx
python -m pipx ensurepath
python -m pipx install droidreaver
```

Restart your terminal, then verify:

```bash
droidreaver --help
```

### PyPI with pip

```bash
python -m pip install droidreaver
```

On Kali, Debian 12+, Ubuntu 23.04+, and other PEP 668 distributions, system
Python may reject this with `externally-managed-environment`. Use `pipx`
instead, or install inside a virtual environment:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install droidreaver
droidreaver --help
```

Avoid `--break-system-packages` unless you intentionally want to modify the OS
Python environment.

If the install succeeds but `droidreaver` is not found, your Python scripts
directory is not on `PATH`. You can still run DroidReaver as a module:

```bash
python -m droidreaver --help
```

Or add the scripts directory printed by pip to your shell `PATH`. Common fixes:

```bash
# Linux/macOS user installs
python -m pip install --user droidreaver
export PATH="$HOME/.local/bin:$PATH"

# Windows PowerShell user installs
py -m pip install --user droidreaver
$env:PATH = "$env:APPDATA\Python\Python311\Scripts;$env:PATH"
```

On Windows, the exact `Python311` part depends on your Python version. If you
use the Python launcher, this always works even when the console script is not
on `PATH`:

```powershell
py -m droidreaver --help
```

### From GitHub

Install the latest `master` directly:

```bash
python -m pip install "git+https://github.com/Codeblin/DroidReaver.git"
```

Install a specific release tag:

```bash
python -m pip install "git+https://github.com/Codeblin/DroidReaver.git@v0.1.0"
```

### Developer install

```bash
git clone https://github.com/Codeblin/droidreaver.git
cd droidreaver
python -m pip install -e ".[dev]"
```

Run via the installed entrypoint or as a module:

```bash
droidreaver --help          # full ASCII banner + commands
droidreaver status          # compact banner + tool table
python -m droidreaver doctor
```

Set `DROIDREAVER_NO_BANNER=1` or pass `--no-banner` to suppress the ASCII art (useful for scripts/CI).

## Use it as a self-contained pentest environment (recommended)

Turn any repo into a portable Android pentest kit. Tools are downloaded into
`./.droidreaver/tools/`, version-locked, and added to your `PATH` on demand —
the heavy binaries stay **gitignored**, while the config and lockfile are
committed for reproducibility.

```bash
cd my-engagement-repo

droidreaver init                 # create droidreaver.toml + .gitignore + .droidreaver/tools
droidreaver up                   # install the profile + set up frida (one command)
droidreaver console              # interactive pentest REPL (recommended)
droidreaver shell                # …or a raw subshell with every tool on PATH
```

Inside `droidreaver shell`, tools like `jadx`, `apktool`, `objection`, and
`frida` are directly on your `PATH`. Type `exit` to leave.

If `doctor` or `fix` reports that a managed tool is installed but not on your
shell `PATH`, use DroidReaver's managed environment instead of editing global
shell startup files:

```bash
droidreaver shell
# or:
eval "$(droidreaver env)"
```

## Pentest a rooted emulator — full walkthrough

Assuming a rooted emulator/device is running with USB debugging (e.g. a
Genymotion / rooted AVD / Corellium instance, visible via `adb devices`):

```bash
# 0) one-time: build the dynamic-analysis kit (adb, frida, objection, …)
droidreaver up --profile dynamic

# 1) drop into the interactive console
droidreaver console
```

Then drive the engagement from the **DroidReaver console**:

```text
droidreaver [no-device | no-target]> devices          # auto-selects a single device
droidreaver [emulator-5554 | no-target]> ready        # push + start frida-server
droidreaver [emulator-5554 | no-target]> apps owasp   # find your target (filter)
droidreaver [emulator-5554 | no-target]> target com.example.app
droidreaver [emulator-5554 | com.example.app]> status # device + frida + target summary
droidreaver [emulator-5554 | com.example.app]> proxy 10.0.2.2:8080   # route HTTPS to Burp
droidreaver [emulator-5554 | com.example.app]> hook   # SSL pinning + root bypass (spawn)
droidreaver [emulator-5554 | com.example.app]> objection             # interactive explorer
droidreaver [emulator-5554 | com.example.app]> logcat com.example.app   # watch logs
droidreaver [emulator-5554 | com.example.app]> exit
```

The console keeps **live session state** (selected device + target app), so you
don't retype serials/packages. Every verb maps to the same engines the flat
CLI uses (`device ready`, `bypass`, `objection`, …) — just faster to chain.

### Console commands

| Verb | Description |
|------|-------------|
| `devices` / `use <serial>` | List devices / select the active one |
| `apps [filter]` | List installed apps (running ones marked) |
| `target <package>` | Set the app under test (accepts substrings) |
| `status` | Device + frida runtime + frida-server + target |
| `ready` | Push & start frida-server matching local frida |
| `hook [--spawn]` / `bypass [ssl\|root\|all] [--spawn]` | Attach SSL/root bypass to a running target; optionally spawn |
| `objection [args]` | Open Objection's explorer on the target |
| `proxy <host:port>` / `proxy off` | Set/clear the device global HTTP proxy |
| `logcat [filter]` | Stream device logs |
| `screenshot [file.png]` | Capture the screen to a local PNG |
| `adb <args>` / `adbshell` | Run adb / open an interactive adb shell |
| `pull` / `push` | Copy files off/onto the device |
| `ps` / `run <tool> [args]` | List processes / run any DroidReaver tool |
| `clear` · `help` · `exit` | Housekeeping |

Reproduce the exact kit on another machine:

```bash
droidreaver lock                 # write droidreaver.lock.toml (commit this)
# … teammate clones the repo …
droidreaver restore              # install the locked tools + frida runtime
```

## Quick Start

```bash
# One-command environment (auto-inits a repo-local workspace inside a git repo)
droidreaver up --profile dynamic

# See / inspect profiles
droidreaver profile list
droidreaver profile show static

# Drive an engagement interactively
droidreaver console              # pentest REPL with live device + target state

# Put every installed tool on PATH
droidreaver shell                # subshell (easiest)
droidreaver env                  # or print the PATH snippet for your shell

# Get a single tool, downloaded + on PATH + verified
droidreaver get jadx

# Get a device frida-ready in one shot (runtime + push-server + verify)
droidreaver device ready

# Check what's installed vs latest (use --offline to skip network)
droidreaver status --offline

# Diagnose / auto-repair
droidreaver doctor
droidreaver fix --bootstrap
```

### When to run `up`

Run `droidreaver up` when creating an environment, after cloning an engagement
workspace, or after changing its profile, pins, or lockfile. It is safe to run
again: tools and Frida environments that already satisfy the configuration are
skipped. Use `droidreaver update` for upgrades and `--force` only when you
intentionally want a reinstall.

For a normal daily pentest session, you usually only need:

```bash
droidreaver device ready          # reconnect/restart the matching frida-server
droidreaver console               # resume device + target workflow
```

## Commands

### Get started

| Command | Description |
|---------|-------------|
| `droidreaver init [--profile NAME] [--force]` | Create a repo-local workspace (config + `.gitignore` + `.droidreaver/tools`) |
| `droidreaver up [--profile NAME] [--no-frida] [--yes]` | Build the environment: install a profile + set up frida + write lockfile |
| `droidreaver console [--device SERIAL]` | Interactive pentest REPL with live device + target state |
| `droidreaver shell` | Open a subshell with every installed tool on `PATH` |
| `droidreaver profile list` / `show <name>` | List profiles or inspect a profile's tools |
| `droidreaver lock` | Write `droidreaver.lock.toml` from the current kit |
| `droidreaver restore [--yes]` | Install tools/frida exactly as recorded in the lockfile |

### Environment

| Command | Description |
|---------|-------------|
| `droidreaver status [--category NAME] [--offline]` | Table of installed vs latest versions |
| `droidreaver install <tool> [--version X.Y.Z] [--force]` | Install tool + dependencies |
| `droidreaver get <tool>` | Install a tool, put it on `PATH`, and verify it's runnable |
| `droidreaver install --all` | Install entire registry (topological order) |
| `droidreaver update [tool] [--all] [--force]` | Update to latest; pin groups update atomically |
| `droidreaver pin <tool> <version>` | Lock tool/pin-group version in config |
| `droidreaver unpin <tool>` | Remove version lock |
| `droidreaver env [--frida-only]` | Print PATH setup for all tools (or just the frida venv) |
| `droidreaver doctor` | Environment health report |
| `droidreaver fix [--dry-run] [--yes] [--bootstrap] [--aggressive]` | Diagnose and auto-repair issues |

### Device & arsenal

| Command | Description |
|---------|-------------|
| `droidreaver device list` | List connected ADB devices |
| `droidreaver device ready [--device SERIAL]` | Ensure frida runtime + push frida-server + verify with `frida-ps -U` |
| `droidreaver push-server [--device SERIAL] [--no-start]` | Push frida-server matching local frida |
| `droidreaver info [tool]` | Tool catalog, or detail card for one tool |
| `droidreaver arsenal` | List runnable tool CLIs (ready / missing) |
| `droidreaver run <tool> [args…]` | Run a tool via explicit dispatch |
| `droidreaver <tool> [args…]` | Direct dispatch (e.g. `droidreaver frida -U`) |
| `droidreaver config` | Show `droidreaver.toml` |
| `droidreaver config set <key> <value>` | Update a setting |

### AI-assisted assessment (preview)

Analysis of an app you are authorized to test, by a model you configure: static by default, with device and network tools only for the devices and hosts you name. Tool results are sent to that provider as-is unless you pass `--mask-provider`; see [THREAT_MODEL.md](THREAT_MODEL.md#model-provider-data).

| Command | Description |
|---------|-------------|
| `droidreaver agent setup` | Write the `[agent]` config: provider (`zai`, `anthropic`, `openai`, `openrouter`, `local`, `openai-compatible`), model and prices (known Z.ai and Anthropic prices are filled in for you to check; `local` is priced at 0 and needs no key); names the API key environment variable |
| `droidreaver session model-check [ID]` | Show the provider's capabilities, refuse (without sending) when they would stop a run, then send one fixed prompt to check the key and pricing |
| `droidreaver engage -t <apk or package>` | The one run command: create a session, run the agent and write the report. Its flags decide the rest, see below |
| `droidreaver session show / run / budget / report / stop [ID]` | Step-by-step control; without an ID they use the latest session |
| `droidreaver session run [ID] --workers 3 --parallel 2` | Let the agent delegate tasks to up to 3 workers, at most 2 running at the same time. Without these flags the session's last settings are used |
| `droidreaver session pause [ID]` | Pause a running session from another terminal; the agent and its workers stop at their next step |
| `droidreaver session watch [ID]` | Watch a run live from another terminal: budget, steps, workers, findings, coverage, pending approvals and recent activity (`--once` prints one frame). Keys: `p` pause, `s` stop, `a` approvals (`y` approve / `n` deny, each asks first), `w` workers, `f` findings, `q` quit watching. `session run` shows the same view and keys in a terminal; `--plain` turns it off |
| `droidreaver session dashboard [ID]` | Open a session in the browser, during or after its run: activity, agents and their messages, findings, coverage, budget, approvals and report downloads. Served on 127.0.0.1 only, until Ctrl+C. `engage` and `session run` serve the same page with their live view: click the link or press `Ctrl+O` to open it (`--no-web` turns it off); `droidreaver engage --demo` shows it without a model or device |
| `droidreaver session report [ID] --format pdf -o report.pdf [--audience client]` | Client-grade PDF, printed by an Edge, Chrome or Chromium you already have (headless, offline); `--browser PATH` picks one. DroidReaver never installs a browser |
| `droidreaver eval score [ID] --truth evals/dvma.toml [--format json -o run.json]` | Score a session against a lab app's known issues: recall, reviewed precision, false positives, unsupported claims, coverage, cost, scope violations (offline, no model calls) |
| `droidreaver eval compare run1.json run2.json ...` | Compare scored runs (depths, models, repeats) with mean/min/max |
| `droidreaver mcp serve [ID]` | Read-only MCP server over stdio for one session, e.g. `claude mcp add droidreaver -- droidreaver mcp serve s-...`: the client can run the session's read-only tools and read findings, coverage and the report, through the same gateway and audit log; results are redacted, and actions that change a device are not offered |
| `droidreaver session skills [ID]` | List the skills the agent can load (built-in and your own), or show one in full |
| `droidreaver session findings [ID] [--state confirmed] [--history f-...]` | List the agent's findings and their state, or every revision of one finding |
| `droidreaver session resolve q-... --resolution "..."` | Answer an open question; the agent sees the answer on its next run |
| `droidreaver session review f-... --accept --severity high --rationale "..." --reason "..."` | Review a finding: `--accept` or `--reject` the agent's conclusion, set a severity (critical, high, medium, low, info) and optionally a CVSS 3.1 or 4.0 vector with `--cvss` |
| `droidreaver session attach FILE... --note "..."` | Attach your own files (screenshots, scripts, logs) to the session; each gets an `a-...` ID |
| `droidreaver session poc add f-... --title "..." --purpose "..." --expected "..." --steps "..." [--attach FILE]` | Record a proof of concept for a finding: what to do and what should happen |
| `droidreaver session poc result p-... --outcome succeeded --observed "..." --attach FILE` | Record what happened when you ran it (succeeded, failed, inconclusive); a success needs evidence |
| `droidreaver session poc list [f-...]` / `session poc show p-...` | List PoC records with their latest result, or show one with every result |

`engage` takes the model, budget and authorizer from `agent setup`; everything else is a flag (`droidreaver engage --help` lists all):

| Flag | Effect |
|------|--------|
| `-t app.apk` / `-t com.example.app -d SERIAL` | Target an APK file, or an app installed on the device |
| `-d SERIAL` (repeatable) / `-d auto` | Allow a device, or the only one connected. In-scope device actions then run without asking; `--no-lab` queues each for approval. Without `-d` the run is static |
| `--lab-host HOST`, `--exclude HOST`, `--also-package ID` | Widen or limit the scope (repeatable); no network by default |
| `-i "text"`, `-I rules.md` | Instructions for the agent and its workers (`-I` is repeatable) |
| `--basic`, `--extended` (default), `--deep` | Depth |
| `-b 0.50`, `-b none` or `--max-tokens N` | Budget, a hard limit. Without one (and without a default saved by `agent setup`) the run ends when the scope is exhausted; `-b none` ignores the saved default |
| `-p N`, `-w N`, `--max-steps N` | Most workers at the same time, workers in total and steps of the main agent. None has a limit unless you set one. A worker you ask for in a message starts at once, whatever `-p` says; `-w 0` turns workers off |
| `-o report.pdf` / `-o report.md` | Password-locked PDF (default) or plain Markdown |
| `--screenshots` | Let the agent take pictures of the target app as evidence (needs a `--device`; off by default) |
| `--no-web`, `--web-port N` | No web dashboard, or a fixed port for it (default 8765, or a free one). With `--plain` it is off unless you pass `--web`; the run then stays open for messages from the page until Ctrl+C |
| `--plain -y --no-redact-report` | Unattended run: no live view, no questions |

The agent links observations into findings (hypothesis, confirmed, inconclusive, rejected, duplicate). It may confirm a finding only when the cited evidence demonstrates it. It may suggest a severity, shown as an unverified suggestion, but never sets the final severity or a CVSS vector: take its suggestion over with `--use-suggested-severity`, replace it with `--severity`, or remove it with `--clear-suggestion`. Every finding stays unreviewed and the report stays a draft until a tester reviews it with `session review`. Each review is a new revision in the finding's history with your reason; if the agent revises a reviewed finding later, it is unreviewed again. CVSS vectors are syntax-checked and shown as written; DroidReaver does not compute scores.

When the work ends, the dashboard stays open. Write to the orchestrator or to any worker, in the terminal view or on the web page, to start again: the run continues with everything it already knows, and an ended worker is taken over by a new one that answers you. The report is written when you close the dashboard with Ctrl+Q. A completed session can also be continued later with `droidreaver session run <ID> -i "..."`.

Instruction files: give the agent rules of engagement, credentials to use or leads to check with `-I rules.md` (repeatable, also with `-i "text"`) on `engage` or `session run`. The whole file reaches the agent and its workers, up to 20,000 characters in total, and is sent to the provider with every model call, so keep it short. It cannot widen the scope, approve actions or raise the budget. To redirect a paused session, edit the file and run `droidreaver session run <ID> -I rules.md` again.

Your own skills: put skill files (`*.toml`, same format as `droidreaver/assessment/skills/`, file name = `id`) in a folder and list it in the config with `[skills]` / `dirs = ["~/droidreaver-skills"]`. They are checked like the built-in ones, may only name registered tools and cannot reuse a built-in skill's id; an invalid file stops `session run` before anything is sent. The agent sees them marked as operator-provided, and their text is sent to the provider when loaded. A skill is reference material only: it cannot add tools, permissions or budget.

PoC records are yours: a record says what to do and what should happen, and its results say what happened each time you ran it. A result of `succeeded` needs evidence, either an attached file or tool work from the session. Records and attached files are hash-checked and never change; to correct a PoC, add a new one with `--supersedes p-...`. The report lists each finding's PoCs and results as entered by the tester and flags PoCs that were never run or disagree with the finding's state. Attachments and PoC records are never sent to the model provider and are not tool input.

## Profiles

Profiles are curated tool bundles for one-command setup with `droidreaver up --profile NAME`:

| Profile | Tools |
|---------|-------|
| `minimal` | adb, frida, frida-tools |
| `dynamic` | frida stack, objection, r2frida, medusa |
| `static` | jadx, apktool, smali/baksmali, dex2jar, enjarify |
| `traffic` | mitmproxy, apk-mitm |
| `scanners` | MobSF, nuclei, drozer |
| `full` | everything auto-installable in the registry |

## Repo-local layout

`droidreaver init` produces a portable, reproducible workspace:

```text
my-repo/
├── droidreaver.toml         # committed — settings + profile + pins
├── droidreaver.lock.toml    # committed — exact installed versions (droidreaver lock)
├── .gitignore              # auto-updated to ignore downloaded tools
└── .droidreaver/
    ├── tools/              # downloaded CLIs/jars (gitignored)
    └── cache/              # PyPI/GitHub cache (gitignored)
```

Frida runtimes live in per-version venvs under `~/.droidreaver/venvs/` (machine-specific,
recreated by `droidreaver use` / `droidreaver restore`), so they're never committed.

## Configuration

`~/.droidreaver/droidreaver.toml` (or `./droidreaver.toml` in the project directory):

```toml
[settings]
adb_path = "adb"
java_path = "java"
install_dir = "~/.droidreaver/tools"
auto_push_frida_server = false

[pins]
frida = "16.1.4"   # pins the entire frida group

[ignored]
tools = ["burp-suite", "wireshark"]
```

### Frida pin group (important)

The **frida runtime** (pip package `frida`) uses the version you care about for device hooks — e.g. `17.11.0`.

**frida-tools** and **objection** have **their own** pip version numbers (e.g. `14.9.0`, `1.12.5`) but must be compatible with the frida runtime. DroidReaver never installs `frida-tools==17.11.0` — that was the old bug.

| Command | What it does |
|---------|----------------|
| `droidreaver use 17.11.0` | **nvm-style** — create/select isolated venv for this runtime |
| `droidreaver use latest` | Use latest frida release |
| `droidreaver sync frida` | Align global pip: exact frida + upgrade companions |
| `droidreaver pin frida 17.11.0` | Save preference in config (then `use` or `sync`) |
| `droidreaver versions frida` | Show active, pinned, installed, PyPI releases |
| `droidreaver env` | Print `PATH` snippet for active venv |

After `droidreaver use X`, run the `droidreaver env` output in your shell, then `droidreaver push-server`.

### Arsenal — run tools through DroidReaver

Tools with a CLI are registered as native commands:

```bash
droidreaver arsenal              # ready vs missing
droidreaver frida --version
droidreaver frida-ps -U
droidreaver objection explore
droidreaver jadx --help
droidreaver run mitmproxy        # explicit form
```

Resolution order: **active frida venv** → `~/.droidreaver/tools/*/bin` → system `PATH`.

## Tool Categories

- **Dynamic Analysis** — frida, objection, r2frida, medusa
- **Static Analysis** — jadx, apktool, smali, radare2, ghidra (needs a JDK)
- **Traffic Interception** — mitmproxy, apk-mitm, Burp (manual)
- **Device & ADB** — adb, scrcpy, pidcat, androguard
- **APK Manipulation** — uber-apk-signer, apksigner (manual)
- **Automated Scanners** — MobSF, drozer, nuclei
- **Data & Storage** — binwalk, trufflehog, gitleaks
- **Network** — nmap, tcpdump, wireshark (manual)

Manual-only tools appear in `status` and `doctor` with install instructions but are not auto-installed.

## `droidreaver fix`

Three-phase repair flow: **diagnose → plan → apply → re-check**.

**Safe by default** (from `doctor` findings):

| Issue | Action |
|-------|--------|
| Frida pin group mismatch | Sync or reinstall entire group (respects `[pins]`) |
| frida-server not running | `push-server` |
| adb missing | Install platform-tools |
| Broken pip/github install | Reinstall tool |

**Flags:**

| Flag | Effect |
|------|--------|
| `--dry-run` | Show plan only |
| `--yes` / `-y` | Skip confirmation |
| `--bootstrap` | Install missing core env tools: adb, frida, jadx, apktool, mitmproxy, … |
| `--aggressive` | Also update all outdated registry tools |
| `--only frida,server` | Limit to categories |

Manual steps (Python upgrade, Java, Node.js, no device connected) are listed but never auto-applied.

### Impact levels

Each fix shows an **Impact** column — how disruptive the change is, **not** a security rating.

| Level | Meaning |
|-------|---------|
| **Low impact** | One tool or device; easily reversed (install adb, push frida-server, reinstall one tool) |
| **Medium impact** | Multiple packages or version bumps together (sync frida pin group, `--aggressive` updates) |
| **High impact / manual** | DroidReaver cannot apply automatically (upgrade Python, install JDK, plug in a device) |

Every `droidreaver fix` run prints a legend panel explaining these before the plan. Use `--no-legend` to hide it.

## Roadmap: Pentest Environment

DroidReaver aims to become a batteries-included Android pentest environment:

- **Today** — tool registry, version pinning, doctor, fix, frida-server push
- **Next** — environment profiles (`minimal`, `dynamic`, `full`), PATH/setup shell hook, workspace templates
- **Future** — bundled configs (mitmproxy certs, MobSF docker compose), project scaffolds, CI-ready headless mode

## GitHub API

Release versions are fetched from the GitHub Releases API with a 1-hour cache in `~/.droidreaver/cache/`. Set `GITHUB_TOKEN` to avoid rate limits.

On Kali or shared networks you may hit unauthenticated GitHub API limits during
`droidreaver up`, `install`, or `fix --bootstrap`. Create a fine-grained GitHub
token with read-only public repository access and export it before retrying:

```bash
export GITHUB_TOKEN=ghp_xxxxxxxxxxxxxxxxxxxx
droidreaver fix --bootstrap
```

## Development

Install in editable mode with test extras, then run the suite:

```bash
python -m pip install -e ".[dev]"
python -m pytest
```

On Windows with the repo venv:

```powershell
.\.venv\Scripts\python.exe -m pytest
```

That command:

- Runs the unit tests
- Writes a **HTML coverage report** to `htmlcov/index.html` (open it in a browser)
- Fails the run if `droidreaver` coverage is **below 50%**

Use `--no-cov` only for focused subsets (for example live arsenal probes) so a partial run does not trip the 50% gate.

See [CONTRIBUTING.md](CONTRIBUTING.md) for live arsenal tests and PR expectations.

## License

MIT
