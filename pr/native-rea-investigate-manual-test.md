# native.investigate — live manual test (Windows, Ghidra + brain)

CI uses a fake brain. This is the real end-to-end run, which spends money on the brain's provider and sends decompiled code to it. Do it on an authorized target only. cmd forms; note where PowerShell differs.

## 0. Prerequisites (operator-installed — DroidReaver never installs these)

```
:: Node + REA
node --version
npm install -g rea-agents
rea --version

:: The brain (Claude Code)
claude --version

:: Ghidra (manual) — set the install dir
set GHIDRA_INSTALL_DIR=C:\tools\ghidra_11.x
```

Point the brain at GLM-4.6 via Z.ai (its key is its own env var, read from the environment only):

```
set DROIDREAVER_REA_AGENT_API_KEY=<your Z.ai key>
:: defaults are GLM-4.6 via Z.ai's Anthropic-compatible endpoint; override only if needed:
:: set DROIDREAVER_REA_AGENT_BASE_URL=https://api.z.ai/api/anthropic
:: set DROIDREAVER_REA_AGENT_MODEL=glm-4.6
```

PowerShell: use `$env:GHIDRA_INSTALL_DIR = "C:\tools\ghidra_11.x"` etc.

## 1. Check what native libs are in the target

```
.venv\Scripts\python.exe -m droidreaver engage --target <app.apk-or-package> --rea-agent --plain -y
```

In another terminal, watch the session, or first just list libs with the session tools. The agent will run `apk.inventory` / `apk.runtime`; note a `lib/<abi>/<name>.so` of interest (e.g. a root/anti-cheat/JNI library).

## 2. Drive a single investigation (fastest to verify the plumbing)

Create a session with the allowance on, then call the tool directly so you control the lib and objective:

```
.venv\Scripts\python.exe -m droidreaver session init <app.apk> --package <pkg> --authorized-by you --rea-agent -y
.venv\Scripts\python.exe -m droidreaver session tool <session-id> native.investigate ^
  -p apk=<apk-artifact-id> -p lib=lib/arm64-v8a/<name>.so ^
  -p objective="locate the root/license check and how it decides" --json
```

Expect: the call comes back **PENDING** (queued for approval) with the cost + egress disclaimer. Approve it:

```
.venv\Scripts\python.exe -m droidreaver session approve <session-id> <approval-id>
.venv\Scripts\python.exe -m droidreaver session run <session-id> --max-steps 1 -y
```

(`run` is what executes approved calls; `--max-steps 1` just drains the approval.)

## 3. What to confirm

- [ ] The approval preview shows the cost + data-egress warning before you approve.
- [ ] The brain (`claude`) launches headless, drives REA (`mcp__rea__*`), and Ghidra runs. **If the brain's flags or the REA MCP spawn are wrong for your installed versions, fix the two templates in `droidreaver/assessment/adapters/native_investigate.py` (`_brain_argv`, `_mcp_config`) — they're centralized there.**
- [ ] It finishes within the timeout and the result is **OK**.
- [ ] A `native-investigation` artifact (the transcript) and, ideally, a `native-evidence` artifact are stored:
  ```
  .venv\Scripts\python.exe -m droidreaver session artifacts <session-id>
  ```
- [ ] The result summary reminds you the output is untrusted and proof is live-only.
- [ ] With `--rea-agent` omitted, `native.investigate` is not offered and a direct call is refused.

## Notes to capture for the PR / doc 15

- REA + Claude Code versions used, and whether the default `_brain_argv` / `_mcp_config` worked unchanged.
- Rough cost of one run (it is outside DroidReaver's budget ledger).
- Whether REA wrote `evidence.json` or only the transcript carried the findings.
