# Trust and Supply Chain Model

DroidReaver manages Android pentest tools that can inspect devices, proxy traffic, and execute code. Treat it as security-sensitive workstation software.

## What DroidReaver Downloads

Sources are declared in `droidreaver/registry.py`.

| Source type | Examples | Pinning model | Verification today |
| --- | --- | --- | --- |
| PyPI packages | `frida`, `frida-tools`, `objection`, `mitmproxy`, `hermes-dec`, `reflutter` | Optional exact versions through pins and lockfiles | TLS transport and pip's normal package validation |
| GitHub Releases | `jadx`, `apktool`, `scrcpy`, `nuclei`, `il2cppdumper` | Optional release version for some tools | TLS transport, archive extraction checks, SHA-256 verification when an upstream checksum asset or lockfile digest is available |
| Direct archives | Android platform-tools | URL selected by platform | TLS transport, incomplete-download rejection, optional registry or lockfile SHA-256 verification |
| Git clones or source zips | `medusa` | Default branch today | TLS transport, no commit pin by default yet |
| System package managers | `apt`, `brew` tools | Managed by OS/package manager | Delegated to the package manager |
| Manual tools | Burp Suite, Wireshark | User-managed | Outside DroidReaver automation |

## Integrity Guarantees

DroidReaver downloads to a temporary `.part` file and only moves the archive into place after the response size matches `Content-Length`. Downloaded artifact SHA-256 digests are recorded in tool install metadata and copied into `droidreaver.lock.toml`.

For direct downloads, the registry can provide `download_sha256`; when present, DroidReaver verifies it before extraction and aborts on mismatch. For GitHub Release downloads, DroidReaver looks for common upstream checksum assets such as `SHA256SUMS`, `checksums.txt`, or `<artifact>.sha256` and verifies the selected asset when a matching checksum is found. During `droidreaver restore`, lockfile SHA-256 values are enforced for direct and GitHub Release artifacts.

Archive extraction rejects members that would write outside the target extraction directory.

Current gaps:

- GitHub Release assets are checksum-verified only when upstream publishes a discoverable checksum file or when restoring from a lockfile that already contains a digest.
- Source-zip fallbacks for GitHub repositories are not pinned to a commit.
- Android platform-tools uses Google's `latest` URL; the archive digest is recorded in the lockfile, but the first install cannot be verified against a vendor-published checksum because Google does not publish a stable checksum at that URL.

Roadmap:

- Add more per-version checksums for registry entries where upstream publishes them.
- Prefer release tags or immutable commit SHAs over default-branch source zips.
- Add signature verification for upstreams that publish signatures.

## Credentials and Network Calls

DroidReaver uses network access for:

- PyPI metadata and package installs
- GitHub Releases API calls
- GitHub clone/source downloads
- Direct vendor downloads such as Android platform-tools
- Package manager calls such as `apt`, `brew`, or `npm`
- Model provider calls made by `droidreaver session model-check` and `droidreaver session run` (see [Model Provider Data](#model-provider-data))
- Authorized target-backend HTTP requests made by the agent's `net.http` tool during `session run` / `engage`, only to hosts that are in scope (see [Agent Network Egress](#agent-network-egress))
- Calls made by an external reverse-engineering agent, only when the operator approves each one (see [External Reverse-Engineering Agent](#external-reverse-engineering-agent))

`GITHUB_TOKEN`, when set, is sent only as an Authorization header to the GitHub API/download requests made by DroidReaver's GitHub helpers. It is not written to the lockfile or config by DroidReaver.

Model provider API keys are read only from the environment, one variable per provider: `DROIDREAVER_ZAI_API_KEY` (`zai`), `DROIDREAVER_ANTHROPIC_API_KEY` (`anthropic`), `DROIDREAVER_OPENAI_API_KEY` (`openai`), `DROIDREAVER_OPENROUTER_API_KEY` (`openrouter`), `DROIDREAVER_OPENAI_COMPAT_API_KEY` (`openai-compatible`) and, optionally, `DROIDREAVER_LOCAL_API_KEY` (`local`, which needs none). DroidReaver refuses to load an `[agent]` config section that contains a credential-like key (`api_key`, `key`, `token`, `secret`, ...), sends the key only in a request header (`Authorization: Bearer`, or `x-api-key` for `anthropic`) to the configured endpoint, and does not write it to config, events or transcripts. Endpoints must be `https://`; the only exception is the `local` provider, which also accepts plain `http://` for a server on this machine (`localhost`, `127.0.0.1`, `::1`) and nothing else.

There is no telemetry or analytics phone-home behavior. Release checks and package metadata lookups happen only to resolve versions, status, installs, and updates. Use commands like `droidreaver status --offline` when you need to avoid version-check network calls.

### Agent Network Egress

During an assessment, the agent can make outbound HTTP requests to a target backend through the `net.http` tool. This is distinct from the download and model-provider traffic above: it is the agent reaching the application's own backend to validate findings (for example, checking whether a leaked key or endpoint is live).

- **The agent discovers hosts; the operator authorizes each in-run.** The session network policy is one of three (`engage`/`session init`):
  - `discretionary` (the default): the agent may discover candidate backend hosts (from the manifest, the network security config and URLs in decompiled code) and propose any of them through `net.http`. A proposed host is **not** sent automatically — the request is queued for operator approval (host, request and the agent's stated reason shown first), and only an approved request leaves the machine. An approved host is recorded into the session scope.
  - `lab-only` (set by passing `--lab-host`): a strict allow-list of pre-authorized hosts (exact or `*.domain` wildcard); a host not on the list is refused with `OUT_OF_SCOPE` and never reaches approval.
  - `none` (set by `--no-network`): no egress at all; `net.http` is not offered and every request is refused.
- **Scope-gated at the gateway.** Every request's host is checked against the session scope before the request is built. Under `lab-only`/`none` an out-of-scope host is denied with `OUT_OF_SCOPE` and no request leaves the machine. Under `discretionary` an out-of-scope host is instead queued for the operator's per-call approval (a read-only tool with a host parameter is still denied outright, since it cannot be approval-gated). An `--exclude` pattern always wins and is never proposed.
- **Consequential and approval-gated.** `net.http` is a consequential tool: every request — to a pre-authorized host or an agent-proposed one — is queued for operator approval (`session approve`, or y/n in the `engage` dashboard) and never sent automatically, with a preview of the method, URL, request headers and reason shown first. Approval is per request, never blanket.
- **Bounded.** Requests time out at 30s, do not follow redirects, read at most 256 KB of the response body, and send a generic `DroidReaver` User-Agent with no operator- or engagement-identifying headers. The agent can add request headers, for example an API key or session token found in the app. Headers that decide where or how a request is sent (`Host`, `Proxy-*`, framing headers) are refused, so they cannot be used to reach a host outside the scope.
- **The response is stored** as an artifact in the session folder; treat it as engagement evidence like any other.

Only name hosts you are authorized to send traffic to under your engagement terms. Starting a request against a target backend is a live, active test, not passive analysis.

### External Reverse-Engineering Agent

The `native.investigate` tool (item 4) performs deep native reverse engineering by launching an **external coding agent** (the "brain", Claude Code by default) that drives **REA** (Reverse Engineer Anything) with **Ghidra** as the engine, over one native library (`.so`) extracted from the in-scope APK. The agent decides when a lead needs it; there is no separate switch. It is a consequential, approval-gated tool that is **never** lab-auto-approved: every call is queued for the operator, who sees a cost + data-egress disclaimer before approving.

This path crosses two of DroidReaver's usual boundaries, on purpose and only with that approval:

- **Spend is outside DroidReaver's budget ledger.** The brain is a separate agent with its own model and key; `AccountedModel` does not see its token usage, so the session budget cannot meter or cap it. The disclaimer states this; treat its cost as unbounded by DroidReaver.
- **Egress is outside DroidReaver's redaction.** To analyse the library, the brain sends decompiled native code, strings and binary excerpts to **its own** model provider. This traffic does not go through `AccountedModel` or `--mask-provider` masking, so none of the provider-egress masking above applies to it. Scope it under your engagement terms exactly as you would any disclosure of target internals to a third party.

Controls that still hold: the library is extracted to a scratch copy and only read — nothing is executed from the app, and nothing is written back to the app or the device (REA has no patching capability; patch/repackage/re-sign is a separate, future, operator-gated path). The brain's key is read from the environment only (`DROIDREAVER_REA_AGENT_API_KEY`), never from config, events or transcripts, and its base URL and model come from `DROIDREAVER_REA_AGENT_BASE_URL` / `DROIDREAVER_REA_AGENT_MODEL` (defaulting to GLM-4.6 via Z.ai's Anthropic-compatible endpoint). REA, the brain CLI and Ghidra must be present; the agent never installs REA or the brain. Ghidra is a managed GitHub-release download (`droidreaver install ghidra`), checked against the SHA-256 in its release notes; with `--allow-tool-install` the agent can request it, and each request needs the operator's approval. The brain's output is stored as a `native-investigation` artifact and treated as untrusted data — cited as evidence, never auto-promoted to a confirmed finding.

## Privileges

DroidReaver should not require host root/admin privileges for normal repo-local use. Some system package manager actions may invoke `sudo` on Linux because `apt` requires it. Target devices may need root for Frida attach workflows; that is device-side privilege, not host privilege.

`droidreaver fix --aggressive` may update multiple registered tools. It should not delete engagement data, rewrite unrelated user files, or run privileged host commands except through explicit package-manager paths.

## Local Data Boundaries

DroidReaver stores managed tools and cache data under the configured install directory, commonly `./.droidreaver/` for repo-local workspaces or `~/.droidreaver/` for global state. Commands such as `pull`, `screenshot`, proxy setup, and logcat operate locally unless the underlying tool is explicitly configured by the user to send data elsewhere. The exception is `droidreaver session run`, which sends APK data (masked for secrets only when you pass `--mask-provider`), and read-only device data when a device is in scope, to the configured model provider (see [Model Provider Data](#model-provider-data)).

`droidreaver session report --format pdf` starts a browser that is already installed (Edge, Chrome or Chromium, or the one named with `--browser` / `DROIDREAVER_BROWSER`); DroidReaver never downloads or installs one. The browser runs headless through the bounded runner (argv list, timeout, process tree killed on expiry) with a throwaway profile in a private temporary folder, with extensions, sync, component updates and background networking turned off, and prints a self-contained HTML file that references nothing external. The report content therefore stays on the host, but the browser binary itself is trusted as installed.

`droidreaver engage` writes its report as a password-locked PDF: it prints the report as above, then encrypts it with a randomly generated password using the optional `droidreaver[report]` dependency (pypdf, with `cryptography` for AES-256). The encryption and the whole report stay on the host. The password is shown in the terminal and also saved in a `.key.txt` file next to the PDF and in the session's `report.locked` event, so a closed window cannot lock you out (`session report-key` shows it again). Delete the key file before you share the folder. This protects a PDF that is sent on its own, not one that sits next to its key or session. `engage -o report.md` writes unlocked Markdown instead.

With `--screenshots` (on `engage` and `session init`, off by default) the agent may take pictures of the authorized device's screen. A picture is refused, or dropped after the capture, when an app outside the scope, the lock screen or the notification shade is in front. When Android does not say what is in front, the picture is kept with a warning. The status bar is always part of a picture. Pictures are stored in the session folder and are not sent to the model provider; the caption is written by the agent, which cannot see them. Pictures cannot be redacted, so client reports and redacted reports leave them out. `session report --pictures` includes them after you have checked them.

Do not store client secrets, target app data, screenshots, or packet captures in a public repository. `.droidreaver/tools/` and cache directories are intended to be ignored by git.

## Model Provider Data

`droidreaver session run` sends data derived from the target APK to a third-party model provider. Everything else in the assessment flow (`session init`, `session tool`, `session report`) stays local. `session model-check` sends only a fixed "Reply with the single word OK." prompt and no target data.

### Where it goes

The provider and endpoint come from the `[agent]` section of `droidreaver.toml`:

- `zai`: Z.ai's OpenAI-compatible API (`https://api.z.ai/api/paas/v4` unless `base_url` overrides it).
- `anthropic`: Anthropic's Messages API (`https://api.anthropic.com/v1`), called natively, not through an OpenAI-compatible layer. Thinking blocks in replies are not stored or sent back.
- `openai`: OpenAI's Chat Completions API (`https://api.openai.com/v1`).
- `openrouter`: OpenRouter (`https://openrouter.ai/api/v1`), which forwards each request to the vendor that serves the model you name. Both OpenRouter's terms and that vendor's apply, and OpenRouter may route to different vendors over time unless you restrict it in your OpenRouter account.
- `openai-compatible`: whatever `base_url` you configure. Only `https://` URLs are accepted.
- `local`: an OpenAI-compatible server you run, Ollama (`http://localhost:11434/v1`) by default or LM Studio with `base_url = "http://localhost:1234/v1"`. With a loopback URL nothing leaves the machine, but the traffic is plain http, so any local process that can read loopback traffic or the server's own logs sees it. A `local` `base_url` on another machine must be `https://`, and then the data leaves this machine like any other provider's.
- `mock`: offline. Nothing leaves the machine.

The provider's own retention and training terms apply to everything it receives. DroidReaver cannot enforce or verify them.

### What is sent

Every model request in a run contains:

- The fixed system prompt, the tool definitions and the skill guidance the agent loads. This includes operator skills from the folders in `[skills] dirs`, when configured: their summaries are in the briefing's skill index and their full text is sent when the agent loads one. Do not put secrets in operator skills.
- A briefing with the session ID, the authorized package name, the APK's SHA-256, the network policy, the depth profile and coverage status, the IDs of the session's artifacts, summaries of earlier successful tool calls, the titles of recorded observations and open questions, the titles and states of findings, and resolved questions with their answers (including answers the operator typed with `session resolve`).
- The results of every tool the agent calls, as JSON clipped to about 10,000 characters per result:
  - `apk.inventory`: entry and asset counts, DEX and native library names, nested archive names, suspicious paths, framework hints and signing scheme.
  - `apk.manifest`: the decoded `AndroidManifest.xml` (components, permissions, intent filters, flags), with references resolved through `resources.arsc` where possible.
  - `apk.network_config`: the decoded network security config (domains, cleartext settings, trust anchors, pins).
  - `artifact.read`: up to 6,000 characters per call of the full inventory, manifest and network config outputs (decoded XML and JSON). It cannot read the APK, decompiled sources or transcripts.
  - `code.list`, `code.search`, `code.read`: JADX-decompiled Java class paths, matching source lines (up to 200 characters each) and up to 400 lines of source per `code.read` call. These tools run only when JADX is installed.
  - `apk.runtime`: the detected build runtime (e.g. .NET, Unity/IL2CPP, Flutter, React Native, native NDK), the evidence that led to it, and which decoder the agent would need. Derived from entry and native-library names already in the inventory; sends no new file contents.
  - `code.native`: read-only radare2 output over one native library extracted from the in-scope APK (file header, imports, exported symbols, strings). Runs only when radare2 is installed; the library is never executed and nothing is written back.
  - Device tools, offered only when the session scope authorizes a device (`session init --device` or `engage --device`): `device.probe` (device manufacturer, model, Android version, build type, ABI and security patch level; whether root looks available; the target app's version, flags, install times, installer and whether its SHA-256 matches the scope; airplane mode, default route interface, global proxy setting and private DNS mode), `device.dumpsys` (the target app's `dumpsys package`, `activity services` or `activity providers` output, up to 4,000 characters per call, more through `artifact.read`), `device.logcat` (counts and the last 60 log lines, up to 240 characters each, of the running target app's process) and `device.network`. `device.list` sends the authorized serials and how many other devices are connected, never their serials. The device serial itself is sent with every device call. App log lines often hold personal data, tokens or other secrets that redaction may miss; use a test account and test data.
  - Operator-approved device actions, offered alongside the read-only device tools and run only after you approve each one (`session approve`): `device.start_activity` and `device.send_broadcast` send the command output (a few hundred characters of `am` status lines); `device.query_provider` sends the queried `content://` URI and up to 4,000 characters of the rows the exported provider returns (more through `artifact.read`); `device.run_as` sends up to 4,000 characters of a debuggable app's private file listing or file contents (more through `artifact.read`); `device.backup` sends only the archive size, not its bytes (the `.ab` archive stays in the session folder, like other evidence). Provider rows and app-private files can hold exactly the personal data, tokens and secrets redaction may miss, so use test accounts and test data, and remember that starting an activity or firing a deep link can make the app itself reach its real backend over the device's own network.
- The model's own earlier replies and tool arguments in the same run.

Over a run the agent can read a large share of the app's decompiled code, one excerpt at a time. Within a run the full conversation is resent on every call, so the same excerpt can be sent several times.

The APK file itself, the full decompiled source tree and the raw files on disk are never uploaded as a whole.

Instructions you give with `-i` or `-I` are sent in full to the provider with every model call, stored in the session's event log and kept in the transcripts. `--mask-provider` masks them like any other message, so a credential in an instruction file may not reach the agent with masking on. They cannot widen the scope, approve an action or raise the budget: the runtime enforces those.

Files you attach with `session attach` and your PoC records and results (`session poc ...`) are never sent: the briefing leaves attachments out, `artifact.read` cannot read them and the gateway refuses them as tool input. They stay in the session folder, which you should handle like any other engagement evidence.

### Provider-egress masking and its limits

By default the agent reasons over the raw tool output, so an unmasked model request carries the target data as-is: this gives the model the most signal to find issues, at the cost of sending any secrets in that data to the provider. Pass `--mask-provider` to `session run` (or `engage`) to turn masking on.

When masking is on, `AccountedModel` (`droidreaver/assessment/llm.py`) masks every outgoing message, including tool-call arguments, with the patterns in `droidreaver/assessment/redact.py` before the request is built, and masks the stored transcript the same way. With it on there is no code path to the provider that skips it. It replaces:

- PEM private keys, JWTs, AWS access key IDs, Google API keys, GitHub tokens, Slack tokens, Stripe live keys, `Bearer` tokens
- credentials embedded in URLs (`scheme://user:pass@`)
- values assigned to names that look like secrets (`api_key`, `secret`, `password`, `access_token`, `auth_token`, `client_secret`, ...) when the value is 8 or more characters
- e-mail addresses

Masking is pattern-based. It will miss, among others:

- High-entropy secrets that are not in a known format and not assigned to a secret-like name, for example a key in a byte array, a string split across lines or concatenated at runtime, Base64 or hex blobs, or a constant with an unrevealing name.
- Secret formats not in the list (other cloud providers, payment providers, OAuth client IDs, Firebase database URLs, signing certificates).
- Personal data in free text: names, phone numbers, addresses, account numbers, and test data hardcoded in the app.
- Internal hostnames, IP addresses, endpoint paths and other infrastructure details. These are not masked on purpose, because the analysis needs them.
- Proprietary business logic in decompiled code. Masking does not try to protect it.

Treat masking, when you enable it, as a safety net, not a guarantee. With it off (the default), assume everything the tools return reaches the provider.

The live dashboard and the stored conversation (the agent's reasoning, narration and its replies to you) are never masked, whatever `--mask-provider` is set to: during the engagement you see exactly what the agent is doing. Masking applies only to what leaves for the provider, and redaction only to the final report (below).

### What is stored locally

Evidence on disk is never rewritten. Each model call's request (masked only when `--mask-provider` is on) and the provider's response are stored as a `transcript` artifact under the session's `artifacts/` folder (`.droidreaver/sessions/<session-id>/` in a repo-local workspace). Each transcript holds the messages that are new since the previous call and links to it, so the full request can be rebuilt. Prompt and response text are not written to the event log. The event log records provider, model, token usage, cost and per-kind mask counts for each call.

Transcripts show exactly what was sent. By default they contain the raw target data; treat the session folder as engagement data, like the APK and the decompiled sources beside it.

### Report redaction

The report is separate from provider egress. An internal report (what `engage` produces, and `session report --audience internal`) shows exactly what was found and is **not** redacted by default. At the end of an `engage` run, right before the report is written, you are asked whether to redact secrets and personal data from it (`--redact-report` or `--no-redact-report` answers in advance); answer no (the default, and the answer when not interactive) and the report is the full findings. A client report (`session report --audience client`) always redacts, and additionally gates on review, drops working notes and restricts evidence.

### Operator guidance

- Only run `session run` on apps whose data you are allowed to share with the configured provider under your engagement terms. `session init` confirms that you are authorized to test the target. It does not confirm that you may send its data to a third party.
- `session run` shows the provider, endpoint, the kinds of data it will send and whether masking is on, and asks for confirmation unless you pass `--yes`.
- The agent sends raw target data by default. Pass `--mask-provider` when you need secrets and personal data masked out of what leaves for the provider, accepting that the model then sees less and may find less.
- For a dry run, set `provider = "mock"` in `[agent]`. The mock answers "OK" without calling tools, so the run stops after a few steps, but the transcripts show the briefing that would be sent and nothing leaves the machine.
- Read the transcripts after a real run (and, with `--mask-provider`, check the mask counts in the events). If something sensitive got through, remove the session folder from shared storage and handle it as a disclosure under your engagement terms.
- The report is unredacted by default; at the close of an `engage` run you are asked whether to redact it. Redact when you will share it beyond the people allowed to see raw findings.
- Keep API keys in the environment, not in `droidreaver.toml` or shell history files that are synced or committed.

## Web Dashboard

`engage` and `session run` with a live view, and `session dashboard`, serve a page with live engagement data and controls (message, approve, deny, pause, stop, make a report). The server (`droidreaver/assessment/web.py`, Python standard library) is limited as follows:

- It listens on `127.0.0.1` only and has no option to listen elsewhere. It stops when the view or command closes.
- Every request needs a cookie that only the link printed in the terminal sets (a random key per start; `HttpOnly`, `SameSite=Strict`). Requests with another `Host` name are refused (DNS rebinding), and actions need a same-origin POST with a custom header.
- The page loads no outside files, and its Content-Security-Policy blocks inline and foreign scripts. Text from the model or the APK is sent as JSON and inserted as text, never as HTML.
- Actions go through the same records as the terminal keys and are logged as operator events. Approving is per request; the page shows the full request.

Limits: the traffic is plain http on the loopback interface, so an administrator or a process running as you can read it. The link gives full control of the session view, so do not share it; it ends up in the terminal scrollback and may be kept in the browser history until the server stops, after which it is useless. Reports are kept in memory for download, and like `session report` each one is also stored in the session folder. A locked PDF's password is stored in the session, as with `engage`, and the Reports page shows it, also for reports made earlier.

DroidReaver sends no email. The Email button makes a draft file with the report attached, or opens the system's share window where the browser has one; you send it from your own mail program, and the report then leaves the machine through that program. The draft never contains the password. A report without a password can be read by anyone who gets the email.

## MCP Clients

`droidreaver mcp serve [SESSION]` exposes one session to an MCP client (for example Claude Code or Claude Desktop) over stdio. It opens no network port; the client launches it as a subprocess. It is read-only by construction:

- **Tools:** only the session's read-only tools (APK, code, artifact and, when a device is in scope, read-only device tools), each called through the same gateway as `session tool` and the agent: the same scope checks, session-status checks, invocation records and audit events, recorded as actor `mcp`. Tools run only while the session accepts tool work (initializing or running).
- **Not available:** consequential actions (driving the app on a device) are not listed and are refused before the gateway, so an MCP client cannot even queue an approval. Approvals, review, budget, scope, provider configuration and any shell are not exposed.
- **Resources:** the session summary, findings, observations, coverage, the internal report and readable tool artifacts (not the APK itself, not transcripts).
- **What leaves the machine:** whatever the server returns goes to the MCP client, and from there to the model the client uses, under that client's own data policy, not DroidReaver's provider settings. Every returned text is redacted with the same patterns as provider requests (keys, tokens, credentials in URLs, e-mail addresses) and capped in size. Redaction is pattern-based; a secret in an unusual format can still pass.
- APK content in tool output is untrusted data; the server's instructions tell the client so, but the client's model decides how to treat it.

## Reproducibility

`droidreaver.lock.toml` is a reproducibility and audit feature. Two users restoring from the same lockfile should converge on the same DroidReaver-managed tool versions where upstream sources still provide the referenced artifacts. For direct and GitHub Release artifacts, recorded SHA-256 digests are enforced during restore so an upstream artifact changing under the same version fails closed instead of silently changing the environment.

For stronger chain-of-custody, keep the lockfile with engagement notes and record any manual tools, emulator image, device build, and Frida server architecture used during testing.
