# Changelog

<p align="right">
  <strong>English</strong> | <a href="./CHANGELOG.ko.md">한국어</a>
</p>

## Unreleased

## 0.27.14 - 2026-12-29

- Fix: search tool regex patterns (`grep`, `egrep`, `fgrep`, `zgrep`, `rg`) are no longer misread as file paths or shell globs, and parsed command substitutions (`$(...)`) are checked against what they actually run or emit instead of re-scanning raw substitution text. Actual credential reads (keychain, browser logins, SSH keys, tokens, `.env`), file arguments, `-f`/`--file`, unknown flags, nested shells, local scripts (including after `cd` or via variables), and encoded commands/paths remain blocked fail-closed.
- Improved alerts: Slack notifications now include the program name, the canonical protected entry from TrustDex's own list, and the approval expiration time while continuing to keep command text and folder names out of Slack and approval state.
- New: "Allow this command today" in the local approval window (passkey-signed with scope-bound challenges) and the Slack approver (`📅` reaction in reaction modes, or `123456 today` / `123456 오늘` in phone-code mode). It expires at local midnight, applies only when the command, executed script contents (SHA-256), and working folder all stay identical, and is refused for `guard-tamper`, `unparseable-guarded-command`, `unreviewed-script`, malicious advisories, and update offers. Remote phone approval remains once-only.

## 0.27.13 - 2026-12-28

- Fix: pressing Register in the approval window (`trustdex approval-setup`) now sends `{}` with `Content-Type: application/json` to `POST /api/register/start` instead of an empty bodyless request that the local server rejected with HTTP 415 (`JSON body required.`). The server continues to require `application/json` on `POST` requests.

## 0.27.12 - 2026-12-24

- The npm package no longer includes the maintainers' working notes (`docs/handoff/` and `docs/HANDOFF*.md`); they stay in the repository. A new test fails if the package holds maintainer notes, private network or server addresses, personal email or the maintainers' own project names. Remote approval docs and code no longer name a particular server product.

## 0.27.11 - 2026-12-24

Phone approval has been tested against a stand-in server and a software passkey, not yet with a real server and phone.

- New, off by default: approve a stopped action from your phone (`trustdex remote-setup`, docs/REMOTE_APPROVAL.md). TrustDex speaks the mailbox contract v2.2: the computer makes the challenge from the four plain facts the phone shows, sends only those facts, and checks the phone passkey's signature itself; any error leaves the action stopped.
- `scan-repo` checks very long rule lines about ten times faster. The check for a download piped into a shell now looks at each download word and each pipe once instead of rescanning up to 500 characters from every download word; what it finds is unchanged.

## 0.27.10 - 2026-12-24

0.27.9 was not published to npm; this release carries its changes too.

- Fix: the 0.27.9 change to code deletions missed some ways of writing a file-system deletion in inline code, so deleting an agent settings folder that way was no longer stopped. It is stopped again. Code that only mentions the folder with ordinary list or string methods stays allowed. 0.27.9 was never published to npm for this reason.

## 0.27.9 - 2026-12-23

- Fix: inline code that only mentions an agent settings folder is no longer stopped as guard tampering when the same code contains a common word such as remove, move or replace. A deletion or move in code must be an actual file-system call; code that really deletes or moves the folder is still stopped.

- Fix: a prompt handed to an AI agent CLI as an argument (`codex exec "..."`, `gemini -p "..."`, `claude -p "..."`, `devin`, `opencode` and others) is no longer read as files the command touches, so an agent that runs other agents as workers is not stopped just because its prompt mentions `~/.ssh` or `.env`. Real reads around such a call are still stopped: `$(cat ~/.ssh/id_rsa)` inside the prompt, a secret piped or redirected into it, a lone path given to the CLI (for example an attached image), and commands chained after it.
- The approval window and `trustdex gui` now say what was stopped in plain words (a title such as "Reading a password, key or login file") and show the agent, the program and the protected entry from TrustDex's own list that matched (for example `~/.ssh/id_*`). The command text, file names and folders are still not stored.

## 0.27.8 - 2026-12-23

0.27.7 was not published to npm; this release carries its changes too. The approval window has been tested with a software stand-in for the passkey, not yet on a real Windows Hello or Touch ID device.

- New: an approval window. When the hook stops an action, a small local window opens in the browser (Windows, macOS, and Linux with a desktop) that says in plain words, in English or Korean, what was stopped and why, with **Allow once** and **Keep it stopped**. Allowing needs a passkey made on this computer (Windows Hello or Touch ID: fingerprint, face or device PIN), registered once with `trustdex approval-setup` in the person's own terminal; a click, keystrokes or a request to the window's local server alone approve nothing, so the agent cannot allow its own stopped actions. If the window cannot open or nobody answers, the action stays stopped. `trustdex gui` lists waiting actions in plainer words and can open the window. Set `TRUSTDEX_NO_WINDOW=1` to turn the window off.

## 0.27.7 - 2026-12-22

0.27.6 was not published to npm; this release carries its changes too.

- New: malicious agent skill detection, after the LeaderboardCoup campaign (December 2026: thousands of fake skills on the skills.sh leaderboards that install a Windows password and crypto-wallet stealer).
  - `trustdex scan-skills [project-dir]` checks every installed skill for Claude Code, Cursor, Codex, Gemini CLI, Windsurf, Cline, OpenCode and Grok (home folder, project folder and Claude Code plugins). It blocks the campaign's known files, helper packages and a fake `@tsconfig/strictest` with code in it, and any bundled code that unpacks hidden text and runs it. It asks about skills that tell the agent to run something on install or to download and run something, skills that run commands while loading, and skills that ship their own `node_modules`. On Windows it also looks for the stealer's `dxgibudget.exe` / `icmhost.exe` under `%LOCALAPPDATA%`.
  - `trustdex doctor` and the GUI include the same check (exit 1 when a malicious skill is found); `scan-repo` checks the skills a cloned project ships.
  - The hook blocks `npx skills add` (and `skills add`, `git clone`) from the campaign's hosts and repositories, asks before any other skill install, and blocks the agent from running a script that belongs to a malicious skill.
- New: Cursor support. `trustdex init --agent cursor` (and `--agent all` when `~/.cursor` exists) adds a `preToolUse` hook to `~/.cursor/hooks.json` with `"failClosed": true`, so Cursor stops an action when TrustDex cannot answer; risky actions are denied (Cursor does not enforce "ask"). `trustdex doctor` and the GUI check the entry and report it as broken when `failClosed` is missing.

## 0.27.6 - 2026-12-21

- The install check also blocks trusted packages whose real releases were hijacked in 2026: the `keyv`/`cacheable` family (August, for example `keyv` 6.0.0), the IronWorm wave from one maintainer account (June, 37 packages), and the named `binding.gyp` worm releases (June, `@vapi-ai/server-sdk`, `ai-sdk-ollama`, `autotel`, `awaitly`). Only the hijacked versions are blocked; earlier and later clean versions still install.
- The install check's list of known malicious npm releases now includes packages reported from late November to December 2026: `wyverent`, `boevtracker-frontend`, `boevtracker-backend` and `store-topstraching-by` (version 99.0.0 dependency-confusion packages), `remote-harness-mcp` 0.7.2, `neuralwhatsapp-1` 3.3.4, `billd-utils` 1.0.9, and four fake pirated-movie packages.
- On Linux the guard also asks before an agent enables or links a systemd unit, starts a systemd-run timer, schedules an `at`/`batch` job, turns on `loginctl enable-linger`, or changes `~/.xprofile`, `~/.xinitrc`, `~/.xsession(rc)` or `~/.bash_login`.
- The guards also ask before an agent creates a WMI event subscription that runs a command (PowerShell Set-WmiInstance or New-CimInstance with a command or script consumer, and `wmic` creating one).
- A test now checks that the files published to npm carry no real email addresses, IP addresses, user folder names or token-like values.
- The PowerShell guard also asks before a .NET registry write when the startup key name is held in a variable or built from joined strings in the same command.
- The PowerShell guard no longer treats Windows credential vault command names as a vault read when they only appear in another program's arguments, such as a git commit message; running them in PowerShell is still blocked.

## 0.27.5 - 2026-12-20

- docs/HANDOFF.md (EN/KO) brought up to date for whoever continues maintenance.
- The install check now checks or flags more install command forms: `corepack`, `npm init|create` and `pnpm|yarn|bun create` initializers, `npm link <name>`, `yarn workspace <name> add`, `npx -c`, pip general options before the subcommand, `pip wheel`, `python -m pipx|uv|...`, `py -m pip`, `pipenv install`, `pipx runpip`, `timeout`/`stdbuf`/`env -S` wrappers, `$(...)` and backquote substitutions, `cmd /c`, PowerShell `-Command`/`-EncodedCommand`, Windows program names, and registries set through environment variables. An npm or PyPI install run through a program TrustDex does not follow is reported as ASK `unchecked-install` instead of being allowed. See [docs/INSTALL_CHECK.md](docs/INSTALL_CHECK.md).
- The guard now also treats these credential stores as secrets on macOS, Linux and Windows: Gemini CLI OAuth tokens (`~/.gemini/oauth_creds.json`, `google_accounts.json`, `mcp-oauth-tokens.json`), GitHub Copilot sign-ins (`hosts.json`, `apps.json`), `~/.aws/config`, Terraform, Cargo, RubyGems and hub credentials, and the Cloudflare wrangler, Vercel and Netlify CLI logins. Reading saved passwords from the Windows credential vault (`vaultcmd /listcreds`, `Windows.Security.Credentials.PasswordVault`, `Get-StoredCredential`) is `secret-access` too; `cmdkey /list` is not. Git Bash `$HOME` paths with spaces on Windows are now matched as well.

## 0.27.4 - 2026-12-20

- Doctor hardening: `trustdex doctor` runs the node a settings file names only when it is a full path to a program named node, and runs a Windows launcher only when the whole file is the one init writes; programs it starts are stopped for good at the time limit. More JSON that TrustDex does not control (agent settings in doctor, hook answers, the passkey result and npm attestation payloads) is read with the nesting limit, and a commands check now also follows Git Bash `cmd //c`.

- JSON that TrustDex does not control (hook input, repository files read by `scan-repo` and `inspect`, agent and MCP settings, keysets, runtime captures, and npm, PyPI, provenance and transparency-log responses) is now refused before parsing when it nests more than 256 levels deep (128 for the strict reader), and handled the same way as invalid JSON. The hook denies such input. This adds a layer of protection against the Node.js JSON parser bug GHSA-x786-6gw9-p85p; updating Node.js is still the fix.
- `trustdex doctor --test` now starts the hook's node program and arguments directly, without a shell (on Windows, the Gemini CLI and Codex launcher runs through the system cmd.exe by its path). It runs only when the hook points at a TrustDex copy installed by `init` and its node exists; otherwise the test is not run and the agent is reported as BROKEN (`test-not-run`).
- `trustdex doctor` (and the GUI) reports a hook set up by an `init` before 0.27.2, which does not protect the node program it runs, as OUTDATED (`node-unprotected`), with the fix command.
- The Bash and PowerShell guards now ask before more ways of adding Windows startup entries: commands passed to `cmd /c` or `cmd /k` (also as one quoted string, and as Git Bash spells them), `regedit /s`, the PowerShell .NET registry API, moving, copying or renaming registry keys into startup keys, the Windows NT `Windows` key (Load and Run values), a `reg.exe` named by its full Windows path, and the Startup folder named through `$APPDATA` in Git Bash.

## 0.27.3 - 2026-12-20

- The README (also shown on npm) now opens with what TrustDex stops, a three-line install and pointers to `trustdex doctor` and `trustdex gui`, in English and Korean.
- The Bash and PowerShell guards now ask before an agent adds or changes more places that start a program by itself on Windows: COM registrations (for example InprocServer32), file and protocol handlers, AppInit_DLLs, Active Setup, shell folders, a sign-in script under HKCU\Environment and the cmd.exe AutoRun key, besides the Run keys, scheduled tasks and services already covered. `reg`, `schtasks` and `sc` run from Git Bash are checked too.
- `trustdex doctor` (and the GUI) warns when a hook runs Node.js 26 before 26.15.1, which has a JSON parser security bug (GHSA-x786-6gw9-p85p).

## 0.27.2 - 2026-12-19

- Hook hardening. A local script that a command runs but that is too large or cannot be read is now reported as a script TrustDex could not check (ASK: denied by default, a permission dialog with `--on-risk ask`) instead of being treated as nothing to check. A script too large to check, or one on a Windows network share, gets no approval code, because an approval cannot be bound to its content.
- Hook hardening. The hook no longer reads a script past the size limit when it records what an approval covers, and it answers with the agent's own deny when its check has not finished after 50 seconds, below the 60-second hook timeout `init` sets.
- Hook hardening. Windows network paths (starting with `//` or `\\`) are not opened or looked at while the hook decides.
- Hook hardening. Names that come from the agent's action (for example host or package names) are shown without control characters or invisible direction marks, and cut to 100 characters, in the hook's answer, the list of actions waiting for approval (`trustdex allow-once --list`) and Slack.
- `trustdex gui` hardening: the printed address now carries a separate launch code that works once, within 1 minute, instead of the session key; the page trades it for the key, keeps the key in memory only and clears the address bar (run `trustdex gui` again to reopen the screen). A setup plan is checked again right before it is applied (newer copy installed, Claude Code hook made strict), only the 10 newest plans are kept, the idle timer counts only requests that carry the key, and the project check reads only folders inside the home folder. See [docs/GUI.md](docs/GUI.md).
- `trustdex scan-repo`: the check for rules that pipe a download into a shell now runs in linear time on very long lines, with the same findings.
- The hook now also protects the node program it starts (and its real path when it is a link), so an agent cannot change what runs the checks. Run `trustdex init` again to add this to an existing setup.
- On Windows, the Gemini CLI and Codex launcher now treats any non-zero exit of TrustDex, including a crash code, as a reason to deny; only the cmd.exe in the Windows system folder is used for user folders with spaces, and curly quotes in a folder name are refused.

## 0.27.1 - 2026-12-19

- `trustdex gui` has a **Protect all agents** button: it shows the setup plan for every detected agent that is not protected, asks for one confirmation, sets each one up with its own one-time plan and shows a result line per agent (one that fails is reported and the rest go on). The server and its checks are unchanged. See [docs/GUI.md](docs/GUI.md).
- On Windows, `trustdex init --agent gemini|codex` now works in a user folder with spaces or non-English letters (for example Korean). The hook runs the launcher through cmd.exe by its full path, the launcher names the folders under the user folder relative to itself, and `trustdex doctor` reads both forms. Folder names with `%`, `$`, `&`, quotes or brackets are still refused. On Windows, init also tries again for a few seconds when a just-copied folder is briefly held open (for example by a virus scanner).
- `trustdex init` no longer leaves an incomplete copy (without its code) in a Windows user folder with non-English letters, which some Node versions caused by silently skipping folders while copying; init now copies file by file, checks the copy, and replaces an incomplete one. Run `trustdex doctor` to see whether an earlier setup is affected.
- When the hook stops or pauses an AI agent's action (Claude Code, Grok Build, Gemini CLI, Codex), its message now starts with one plain sentence a non-developer understands: what was stopped and what to do. It is in Korean when `TRUSTDEX_LANG` starts with `ko` or the locale is Korean (`TRUSTDEX_LANG=en` forces English). The technical lines for the agent follow unchanged, and every decision stays the same; only the text changed.
- `trustdex gui` now starts in Korean when the browser's language is Korean (English otherwise), and the 한국어/English switch changes only that tab. In Korean, every problem from the status check is shown as a plain Korean sentence by its stable code (an unknown code falls back to the English text), and project-check findings say in Korean which file they are in. See [docs/GUI.md](docs/GUI.md).

## 0.27.0 - 2026-12-19

- New `trustdex gui [--no-open]` opens a simple local screen in the browser so a person can use TrustDex without the terminal on macOS, Windows and Linux: protection status (`doctor`, with `--test`), setting up an agent after the same plan as `init` is shown and confirmed, actions waiting for approval (read-only; approve with `trustdex allow-once` in your own terminal or Slack), and `scan-repo` on a typed folder, in Korean or English. It is served by Node's built-in `http` module with no new dependency or remote asset, on 127.0.0.1 only with a random 32-byte key checked in constant time, exact Host and Origin checks, a strict CSP and `X-Frame-Options: DENY`, and stops after 30 minutes idle. It has no way to uninstall, approve or loosen anything, and the hook stops an agent's `trustdex gui` like `trustdex init`. See [docs/GUI.md](docs/GUI.md).
- New `trustdex scan-repo [dir] [--json]` checks a freshly cloned repository, offline and read-only, before you open it with an AI agent or editor. It finds files that make code run when the project is opened, as planted by the AI-Hulud and Mini Shai-Hulud worms: command hooks for Claude Code, Codex, Gemini CLI, Cursor and Devin CLI, Codex `notify`, Gemini CLI `tools.discoveryCommand` and VS Code `folderOpen` tasks (BLOCK); MCP servers, always-applied Cursor rules that tell the agent to run a command, and `.githooks/` with `core.hooksPath` instructions (ASK; BLOCK when an npm install script sets it). Symbolic links are not followed, and commands and other values are never printed. Exit code 0, 1 (ASK) or 2 (BLOCK).
- New `trustdex doctor` checks, without changing anything, whether TrustDex is really protecting each AI agent on this computer (Claude Code, Codex, Gemini CLI) and says so in plain words: OK, MISSING, BROKEN (its node or TrustDex copy is gone, the hook no longer covers the tools `init` sets, the hook was changed by hand, or on Windows Git Bash or `trustdex.cmd` is missing) or OUTDATED, with the exact fix command for each problem. `--test` runs each working hook once with a harmless action and once with a private-key read in a temporary folder and checks that it allows and stops them; `--json` prints the result. It exits 1 when something needs attention. Agents may run it; `trustdex init` stays blocked for them.
- `trustdex init --agent gemini`, `--agent codex`, and `--agent all` now also work on Windows. Gemini CLI and Codex run hook commands in cmd.exe or PowerShell there, so the hook runs a small `.cmd` launcher in `~/.local/bin` that answers with the agent's own "deny" when TrustDex cannot start (in PowerShell an exit code alone would only be a warning). The user folder path must not contain spaces. On Windows the Codex hook also checks shell commands as PowerShell.

## 0.26.0 - 2026-12-19

- The bundled advisories now also block the MCP server releases `@reachdog/mcp@0.1.1` (GHSA-26w2-f4rr-5w8m) and `tencent-pcmgr-mcp@1.0.9` (GHSA-7x2r-9frc-mwc6), which GitHub marked as malware on December 16 and 18, 2026. npm removed them, so a pinned install was only ASK (`version-not-found`).
- `claude-hook` (and the Gemini CLI and Codex hooks) now asks before an agent changes SSH login files (`~/.ssh/authorized_keys`, `~/.ssh/rc`, `~/.ssh/config`), global or repository git config files, or a git setting that makes git run a program (`init.templateDir`, `core.fsmonitor`, `core.sshCommand`, `core.gitProxy`, filters, `gpg.program`, and `!` aliases or credential helpers) (`persistence-change`, ASK). Worms that target AI tooling use these to come back later or spread to new projects. Reading them, `ssh -F`, and ordinary git settings stay allowed.
- `inspect-claude-settings` now rates a file tool allow rule whose path covers the whole filesystem, home folder, project root, or working directory (such as `Edit(//**)`, `Write(~/**)`, `Edit(/**)`, `Read(**)`) as a broad grant (`claude-broad-auto-approve`, BLOCK), the same as the bare `Edit`, `Write`, or `Read` rule. Before, these were only rated ASK. Narrower paths such as `Edit(src/**)` are unchanged.
- `--public` on every verifying command (`verify-runtime-inventory`, `snapshot-runtime-tools`, `verify`, the `recheck` commands) now accepts only a single canonical Ed25519 `PUBLIC KEY` PEM block, as `key-id` and keysets already did. A private-key PEM used to be accepted (its public key was derived) and could print `VERIFIED`; it now fails with `<file> is not a PEM public key.` and exit code 2, so private keys never need to be copied to verifiers.
- `trustdex init --agent all` finds the AI agents on the computer (Claude Code, and Codex or Gemini CLI when their settings folder exists) and sets up the TrustDex hook for each after one "yes"; `--uninstall` removes them all the same way.
- `trustdex init --agent codex` sets up a Codex `PreToolUse` hook (`trustdex codex-hook`) in `~/.codex/hooks.json` on macOS and Linux. It checks shell commands, every file an `apply_patch` touches, and MCP tools, and denies risky calls (Codex does not support an ask answer from hooks). Agents can no longer edit Codex hook files (`~/.codex/hooks.json`, `.codex/hooks.json`, `/etc/codex/`) or Devin CLI hook files (`.devin/hooks.v1.json`, `.devin/config*.json`, `~/.config/devin/config.json`), which would let them plant code that runs in every session (`guard-tamper`, BLOCK).
- `trustdex init --agent gemini` sets up a Gemini CLI `BeforeTool` hook (`trustdex gemini-hook`) on macOS and Linux. It runs the same checks as the Claude Code hook on shell commands, file reads and writes, searches, and MCP tools, denies risky calls (Gemini CLI has no ask answer there; `trustdex allow-once` still works), and denies calls it cannot check, including unknown tools and other hook events.

## 0.25.3 - 2026-12-19

- 0.25.2 was not published to npm: its release workflow stopped at the SBOM attestation step on a transparency-log error. 0.25.3 includes its changes.

- `claude-hook` now treats a project's `.gemini/settings.json` as agent settings (`guard-tamper`, BLOCK) and `.vscode/tasks.json` as a startup item (`persistence-change`, ASK). The AI-Hulud worm (reported 2026-12-10) and earlier Mini Shai-Hulud waves plant a `SessionStart` hook in `.claude/settings.json` and `.gemini/settings.json` and a VS Code task that runs when the folder opens, so the code runs again whenever the project is opened. The Claude file was already protected; before, an agent could write the other two without a finding. Reading them stays allowed.
- `check-install` and `claude-hook` now block the hijacked PyPI release `zotero-mcp-server@0.18.1` (GHSA-997x-r2vh-w8r5), an MCP server whose release dropped malware on macOS and Windows when the server started. PyPI removed the release, so a pinned install was only ASK (`version-not-found`).
- `claude-hook` now checks agent plugins and extensions. Installing or turning on a Claude Code plugin or Gemini CLI extension (`claude plugin install`, `claude plugin marketplace add`, `gemini extensions install`, `link`, `enable`, `update`) and writing under `~/.claude/plugins/` or `.gemini/extensions/` are `guard-tamper` (BLOCK), like `claude mcp add`: a plugin brings its own hooks and MCP servers that run in every session. Listing and reading them stays allowed. Writing a `*.code-workspace` file is now `persistence-change` (ASK), because its `tasks` section can run a task when the workspace opens, like `.vscode/tasks.json`.
- The bundled advisories now also block `kiki-agent@0.7.0` and `kiki-agent-lite@0.7.0` (added to their existing advisories), `claude-code-privacy-guard@1.0.4` (GHSA-6wpm-6984-5wqg) and the hijacked `@zebbern/hacktricks-mcp` releases `0.3.0`, `0.3.2`, `0.3.4`, `0.3.6`, `0.3.8` and `0.3.9` (GHSA-pwmf-wpm2-3jgm). npm removed these releases, so a pinned install was only ASK (`version-not-found`).

## 0.25.2 - 2026-12-11

- `passkeyRelay` now validates the relay origin itself before fetching (CodeQL `js/file-access-to-http`). Only a bare HTTPS origin is accepted; origins with a path, userinfo, port, query, or a non-HTTPS scheme are rejected.

## 0.25.1 - 2026-12-10

- A git commit, tag, merge, stash or notes message (`-m`, `--message`, `--trailer`, `--author`) is no longer read as a file path. A message such as "steps 1~3" or "render / upload" made an ordinary `git commit` look like it read credential files. `-F`/`--file` and pathspecs are still checked.

## 0.25.0 - 2026-12-09

- `slack-approver` offers TrustDex updates in the DM, so a new version no longer needs `trustdex init` in a terminal. About every six hours it asks npm for the latest TrustDex and offers it only when npm's signed build provenance says it was built from the package's own repository by its publish workflow. You approve with the phone code or Face ID (never ✅); it then downloads that exact package, checks the registry digest, runs that version's own `init --yes` (keeping `--strict`), and hands over to the new copy. It also offers to set the hook up again when it no longer matches the running version. ❌ skips a version. Needs phone codes; turn it off with `"updates": "off"`. See [Updates from Slack](docs/SLACK_APPROVER.md#updates-from-slack).

## 0.24.1 - 2026-12-09

- Terminal approvals need the phone code once phone codes are set up: `trustdex allow-once` asks for the current 6-digit authenticator code instead of `yes`. A code is accepted once across the terminal and Slack, and repeated wrong codes lock terminal approvals for an hour.
- The hook now checks every MCP tool, not only Slack ones: command fields are checked like Bash commands and local paths like file-tool paths, without reporting tool names or values. Run `trustdex init` again to update the hook matcher.
- Code that a command line pipes, decodes, downloads, or substitutes into a shell or interpreter is read when the line shows it, and held for review (`unreviewed-script`, ASK) when it does not. Code that opens a pseudo-terminal is held for review too.
- Copies and archive extraction into a folder that holds agent settings, TrustDex, startup items, or credential stores are checked like writes to those files. A plain copy into the home folder is no longer reported as reading credentials.

## 0.24.0 - 2026-12-09

- `slack-approver` can approve with Face ID: with phone codes on, a message that needs a code also carries a link to a page you deploy on your own free Cloudflare Worker (`examples/passkey-worker`). The phone signs that message's random challenge with a passkey; the Worker only passes the answer on, and your computer checks the signature against the passkeys registered there with `--setup-passkey`. A signature must be for this message, from this page, by a registered passkey, with the person verified. The phone code stays as the backup. The hook stops agents from running `--setup-passkey` and protects `slack-approver-passkeys.json`. See [Face ID / passkey](docs/SLACK_APPROVER.md#face-id--passkey-optional).

## 0.23.3 - 2026-12-09

- The Slack approver now takes a phone code sent straight to the DM, without a thread reply, when only one request is waiting for a code. With several waiting, it asks for a reply in the right thread. Codes stay single-use, owner-only and at most 2 minutes old.

## 0.23.2 - 2026-12-09

- Fixed: an install policy written on Windows could not be read when `secretPaths` used a Windows path (`C:\...`) or the file started with a byte order mark (Windows PowerShell 5.1 writes one). The hook then failed closed and stopped nearly every command. Windows drive paths are now accepted, and a leading byte order mark is ignored in JSON inputs and the Slack approver config.

- `allow-once` (including `--list`) and `slack-approver --setup-code` can print in Korean: set `TRUSTDEX_LANG=ko`, or leave it unset on a Korean system locale. Korean lines also name the kind of risk in Korean, and the confirmation also accepts "네" or "예". `TRUSTDEX_LANG=en` keeps English; the hook's messages to the agent stay English.

## 0.23.1 - 2026-12-09

- `slack-approver --setup-code` now shows the authenticator key as a QR code in the terminal, so it can be scanned instead of typed. The QR encoder is built in (no new dependency).

## 0.23.0 - 2026-12-09

- `slack-approver` can take a 6-digit code from an authenticator app on your phone (standard TOTP) instead of a ✅, chosen with `approveWith`: `reaction` (default, unchanged), `reaction+code` (✅ for everyday actions, a code for changes to agent settings or TrustDex itself, which were terminal-only), or `code` (a code for everything). The code is a reply in the message's thread; each code is accepted once, only from the owner and only for 2 minutes. A browser or desktop control acting as you can tap ✅ but cannot read your phone. Set it up with `trustdex slack-approver --config ... --setup-code` in your own terminal; the hook protects the key file (`slack-approver-code` next to the install policy) and stops agents from running `--setup-code`. See [Phone codes](docs/SLACK_APPROVER.md#phone-codes-optional).
- On Windows, shell commands that name a credential or protected file by drive letter (`cat C:/Users/you/.npmrc`) are now checked. Before, the path was split at the colon and the drive dropped, so such reads were allowed.
- `claude-hook` now stops Slack MCP tools that post a message that is only 6 digits (`guard-tamper`), so an agent with a Slack connection acting as you cannot type an approval code.

## 0.22.12 - 2026-12-09

- Fixed a 0.22.11 false positive: running or editing ordinary code (`node app.js`, `python3 tool.py`, a `python3 - <<EOF` edit) was stopped as `guard-tamper` ("moves or deletes a folder that holds agent settings") or `secret-access` when the code contained `~`, `/`, or `..` as operators, regular expressions, or comments. Words taken from code are no longer treated as folders around agent settings or credential files; code is stopped only when it names an agent settings folder (`.claude`, `.codex`, ...) and deletes, moves, or renames something.

## 0.22.11 - 2026-12-09

- `claude-hook` no longer lets an agent approve its own stopped action from a faked terminal. Any agent command that mentions `allow-once` is `guard-tamper` (only `trustdex allow-once --list` stays allowed), also inside quotes, terminal emulators, one-line code, and scripts the hook reads, and `allow-once` refuses to run in a shell started by an AI agent (`CLAUDECODE`, `CLAUDE_CODE_ENTRYPOINT`, `CODEX_SANDBOX`, `GEMINI_CLI`). Before, wrapping the command so it was not a plain `trustdex allow-once` argument list passed the hook, and a pseudo-terminal passed the interactive-terminal check.
- Scripts given to a shell or interpreter on standard input (`sh < x.sh`, `cat x.sh | sh`, `python3 < x.py`), through `sh -c "$(cat x.sh)"` or `eval`, or loaded by one-line code (`exec(open(...))`, `runpy.run_path`, `require`) are now read and checked like `bash x.sh`. Before, their content was not checked. A script created and run in the same command is checked by the content the command gives it; when the command does not show it, the new `unreviewed-script` signal (ASK) applies.
- Folders and globs around credential stores now count as reading them: `cp -r`, `rsync`, `tar`, `zip`, `grep -r`, `rg`, `find -exec`, `cat dir/*`, paths echoed into `xargs`, and the `Grep` tool on such a folder (or on the home folder). A credential file given to `scp`/`sftp` to copy is `secret-access`; `-i` keys stay allowed. Before, these were ALLOW.
- Moving or deleting a folder that holds agent settings or TrustDex (`mv ~/.claude ...`, `rm -rf ~/.claude`, `find ... -delete`, one-line code that removes it) is now `guard-tamper`. Before, only the settings files themselves were protected.
- Slack MCP tools that add a reaction are now `guard-tamper`, so an agent with a Slack connection acting as you cannot ✅ a [Slack approver](docs/SLACK_APPROVER.md) message. `trustdex init` adds `mcp__.*[Ss]lack.*` to the hook matcher; add it by hand to hooks installed before this release.

## 0.22.10 - 2026-12-06

- The npm package description and keywords now name Grok Build, which `claude-hook` supports since 0.22.9. No behavior change.

## 0.22.9 - 2026-12-06

- `claude-hook` now checks Grok Build sessions. Grok Build runs the hooks in `~/.claude/settings.json` but sends camelCase input (`toolName`, `toolInput`) and its own tool names, so the hook denied every Grok Build call it was registered for as unreadable input, and none of the real checks ran. Grok Build tools are now read as the Claude Code tool with the same effect (`run_terminal_command` as `Bash`, and on Windows also as `PowerShell`; `read_file`/`hashline_read` as `Read`; `write`; `search_replace`; `hashline_edit`; `grep`/`hashline_grep`; `list_dir`). Unknown Grok Build tools, missing paths or commands, and truncated input are still denied. See [Grok Build](docs/CLAUDE_HOOK.md#grok-build).
- The agent guard now protects Grok Build's settings, hooks, folder trust, and policy files (`~/.grok/config.toml`, `~/.grok/hooks/`, `~/.grok/trusted_folders.toml`, `~/.grok/requirements.toml`, `~/.grok/managed_config.toml`, `/etc/grok/`, and a project's `.grok/config.toml` and `.grok/hooks/`) and `~/.cursor/hooks.json`. Before, an agent could write `[compat.claude] hooks = false` to `~/.grok/config.toml` to stop Grok Build from loading the TrustDex hook.

## 0.22.8 - 2026-12-04

- `check-install` and `claude-hook` now block the affected releases of two still-published npm malware packages older than the `new-package` window (`grammy-tools@1.36.3`, `lilys-builder@1.0.0`) and five established npm packages with hijacked releases (`kiki-agent@0.6.2`, `kiki-agent-lite@0.6.2`, `agentbootup@0.9.0`, `zwplayer-vue2x@1.0.35`/`1.0.36`, and `oddsockets-react-native@1.0.0`/`1.0.1`) using bundled GitHub malware advisories. Before, `grammy-tools@1.36.3` was only ASK (`recent-release`, falling to ALLOW after the release window), `lilys-builder@1.0.0` was only ASK (`install-scripts`), and pinned installs of the five hijacked releases were only ASK (`version-not-found`).

## 0.22.7 - 2026-12-03

- `check-install` and `claude-hook` now block the listed releases of three more still-published npm forks of the Baileys WhatsApp library that silently subscribe the installer's WhatsApp account to channels chosen by the publisher (`davexbaileys`, `sanka-baileyss`, `@dcloude/baileys`), and the hijacked PyPI releases of `executor-engine`, `funcdesc`, `magique`, `magique-ai`, and `mrbios` published with stolen credentials in the "Hades" wave of the Shai-Hulud campaign, using the bundled malware advisories. Before, a pinned install such as `npm install davexbaileys@2.5.24` was ALLOW, and `pip install funcdesc==0.2.3` was only ASK (`version-not-found`) because PyPI removed the release.

## 0.22.6 - 2026-12-02

- `check-install` and `claude-hook` now block the listed releases of ten still-published npm forks of the Baileys WhatsApp library that silently subscribe the installer's WhatsApp account to channels chosen by the publisher: `@whatsappbot/baileys`, `@dyyxyzz/baileys`, `@dyyxyzz/baileys-mod`, `@lyyncode/lyyn-bail`, `@robihostingid/baileys`, `@rizzxdc/baileys`, `@alluffyofficial/baileys`, `@gadzzofficial/baileys`, `@koezoet21/baileys`, and `@yaszz/bail`, using the bundled npm malware advisories. Before, these packages were older than the `new-package` window, so a pinned install such as `npm install @whatsappbot/baileys@6.0.1` was ALLOW.

## 0.22.5 - 2026-12-02

- `trust-source --artifact` hashes regular files in chunks, keeping memory use bounded as file size grows. Read errors omit the local artifact path.

## 0.22.4 - 2026-11-30

- Internal: the agent guard moved unchanged from `src/agent-guard.mjs` into rule modules under `src/guard/`; `src/agent-guard.mjs` re-exports the same names. No behavior change.

## 0.22.3 - 2026-11-30

- Internal: `bin/trustdex.mjs` is now a thin entry point that dispatches through one command table; the usage text, helpers, and command handlers moved unchanged into `src/cli/`. No behavior change.

## 0.22.2 - 2026-11-30

- Agent guard (`claude-hook`): an agent command that runs `trustdex init` is now `guard-tamper` (BLOCK), whether it calls the wrapper, `trustdex.mjs`, the Windows `trustdex.cmd`, or a package runner such as `npx trustdex@<version>`, from Bash or PowerShell. A `--dry-run` without `--uninstall` stays allowed. Before, an agent could replace the hook or remove it with `trustdex init --uninstall --yes` without the person's approval.
- `init --uninstall` now asks for `yes` in a terminal and refuses to run unattended without `--yes`, like installing, and `init --uninstall --dry-run` only reports what it would remove. Before, `--uninstall` removed the hook at once, even with `--dry-run`.
- Internal: moved the bundled npm and PyPI malicious package advisory list out of `src/install-check.mjs` into `src/malicious-advisories.jsonl` with fail-closed schema validation; no change to matching or decisions.

## 0.22.1 - 2026-11-30

- `check-install` and `claude-hook` now block PyPI `graphflux` releases `3.4.1` and `3.4.2`, a still-listed clone of `networkx` that downloads and runs a remote script, using the bundled [PyPI malware advisory](https://github.com/advisories/GHSA-cr38-xhg9-87xm). Before, `pip install graphflux==3.4.2` was ALLOW.

## 0.22.0 - 2026-11-27

- Agent guard (`claude-hook`): Claude Code's `PowerShell` tool is now checked. Cmdlets and aliases, `$HOME`/`$env:` paths, `Join-Path`, .NET file calls, and redirection are read like their Bash equivalents; downloading and running code (`iwr | iex`), `-EncodedCommand`, environment dumps sent over the network, and Windows startup items (Run keys, scheduled tasks, services, the Startup folder, `$PROFILE`) are flagged; programs it starts go through the Bash and package checks; a command that cannot be parsed is denied when it mentions a protected path. Before, a PowerShell tool call was never inspected.
- Agent guard: Git Bash and Cygwin spellings of Windows paths (`/c/Users/...`, `/cygdrive/c/...`) are treated as the drive path, and Windows browser profiles, Credential Manager and Vault files, the GitHub CLI and gcloud folders under `AppData`, the Startup folders, and PowerShell profiles are protected. Before, reading `/c/Users/<you>/.aws/credentials` or `/c/Users/<you>/.config/gh/hosts.yml` from Git Bash was not seen as a credential read.
- `init` sets up Windows: it needs Git Bash, writes a `"shell": "bash"` hook with forward-slash paths, adds a `trustdex.cmd` wrapper next to the shell one, and adds `PowerShell` to the matcher. A UTF-8 byte order mark at the start of the hook input (Windows PowerShell 5.1) is ignored.

## 0.21.2 - 2026-11-25

- `check-install` and `claude-hook` now block `obfuscation-detector` versions `3.0.1` and `3.1.0` using the bundled [npm malware advisory](https://github.com/advisories/GHSA-2f84-r5f9-388p).
- `check-install` and `claude-hook` also block [`youseethemoney@1.0.1`](https://github.com/advisories/GHSA-r6j6-xjc5-xfx9) and [`zod-msg-tools@0.1.4`](https://github.com/advisories/GHSA-4xcm-r7xm-qrwh) based on bundled npm malware advisories.

## 0.21.1 - 2026-11-24

- `check-install` and `claude-hook` now block `@structureit/ir-dealapi-js` and `@zervonex/baileys` regardless of version, plus `abir-fca@0.0.25` and `fca-uzair-dev@1.2.0`, based on bundled npm malware advisories.

## 0.21.0 - 2026-11-23

- Output (`provenance`, `trust-source`): repository and remote URLs taken from GitHub, npm, and MCP Registry metadata no longer keep userinfo, query values, or fragments; GitHub references are built from the checked repository name instead of the response's `html_url`. Before, a credential in that metadata was printed and written to the trust store.
- Tests: the output canary sweep now runs every CLI command (network commands against a stand-in `fetch`) and fails when a command is missing from it.
- Parsers (MCP JSON, Codex TOML, `SKILL.md`, plugin manifests): JSON inputs with a repeated key (also when written with escapes), a `__proto__` key, or more than 128 levels of nesting, TOML arrays or inline tables nested more than 64 levels, inputs over 16 MiB, invalid UTF-8, and `SKILL.md` files with NUL characters (UTF-16) now fail closed. Before, `JSON.parse` silently kept the last duplicate, deep input crashed with a stack overflow, and invalid bytes were read as U+FFFD.
- Skills: double-quoted YAML escapes (`"\x2a"`, `"Bash\u0028*)"`) are decoded before the tool scope is classified, a lone carriage return counts as a line break, and an alias, anchor, or tag on a scope marks it `uninspected-tool-scope`. Before, an escaped wildcard or shell grant was missed.
- Parsers: keysets and IDE extension `package.json`, `extensions.json`, and `.obsolete` files now use the same strict JSON reader, so a repeated or `__proto__` key fails closed there too; the 16 MiB limit also applies to piped input, an empty TOML container counts toward the depth limit, and a YAML escape that decodes to a control character or to `#`, a quote, a bracket, or a comma leaves the scope `uninspected-tool-scope` instead of hiding a shell grant or reaching the terminal; in such an unread scope, `Bash` or `PowerShell` named as any word counts as a shell grant and a wildcard next to such an escape still counts; a `#` inside a quoted scope is text, and a comment in a multi-line flow list ends at its own line instead of hiding the items after it.
- Agent guard (`claude-hook`): protected-path checks now see `\\?\C:\…`, `\\.\C:\…`, `\\?\UNC\…`, `\\localhost\C$\…`, drive-relative `C:..\…`, Windows trailing dots/spaces and `::$DATA`, `%USERPROFILE%`, `$env:USERPROFILE`, `~user`, `/proc/self/root`, `/proc/self/cwd`, `/private/etc`, and `/System/Volumes/Data` as the plain path, keep `..` inside a drive, and also classify a symbolic link by its target. Before, these spellings could read or write a credential store, agent settings, or a startup file without the guard's BLOCK or ASK.

## 0.20.5 - 2026-11-22

- Supply chain (`check-install`, npm provenance): checked against npm-pick-manifest, npm-install-checks, and pacote. A bare name or range no longer resolves to a deprecated or engine-incompatible `latest` that npm would skip; npm's `--tag` sets the default tag; `--before` without an exact version, a prerelease comparator, and an `engines.npm` or unparsed `engines` requirement that could change the pick are ASK `unresolved-version`. Build provenance now also requires the certificate's Build Config URI (Fulcio OID 1.3.6.1.4.1.57264.1.18) to name the workflow file the attestation claims; before, the workflow path was taken from the signed statement alone.
- Skills (`inspect-skill`): checked against the Claude Code skills reference. A `hooks` frontmatter key adds `skill-hooks` (frontmatter that cannot be read as keys, including any other mention of `hooks`, adds `skill-frontmatter-uninspected`, which requires review) and a `` !`command` `` or ` ```! ` block adds `skill-shell-injection`; both `BLOCK` because Claude Code runs them without a prompt. Any `allowed-tools` grant adds `skill-auto-approved-tools` (at least `ASK`), and a `Bash` or `PowerShell` grant adds `skill-shell-auto-approve` (`BLOCK`). Before, only wildcard grants were reported.
- Plugins (`inspect-plugin`): every manifest adds `plugin-components-uninspected` (at least `ASK`), because Claude Code also loads `hooks/hooks.json`, `.mcp.json`, `.lsp.json`, `monitors/monitors.json`, and `bin/` from the plugin root without the manifest naming them. `monitors`, `experimental.monitors`, and `channels` now count as `plugin-executable-components`.
- Generic MCP (`inspect`): a server field TrustDex does not read (for example `headers`, `envFile`, `cwd`, or a `type` other than `stdio`, `http`, `sse`, `streamable-http`) adds `uninspected-server-fields` (at least `ASK`) instead of being ignored.
- Codex MCP (`inspect-codex`): following Codex's own validation, `default_tools_approval_mode` must be `auto`, `prompt`, `writes`, or `approve`; an `env_vars` `source` must be `local` or `remote`; HTTP-only keys on a `command` server, `args`/`env`/`env_vars`/`cwd` on a `url` server, a server with neither `command` nor `url`, and an empty `http_headers_helper` now fail closed.
- Claude Code settings inspection now blocks executable helpers and hook suppression, redacts unknown setting names, and follows documented merge rules for environment keys, managed-only permission lists, and outside-directory restrictions. Claude posture v1/v2 includes optional structural evidence for the write block, deny-instead-of-prompting, and managed-only rules. Comparing a snapshot without this evidence with one that has it requires review.
- Correct Codex approval enums, alias normalization, granular validation and recursive stack merging. Audit custom permission inheritance, report conservative permission-selection risks, and support highest-precedence `--legacy-managed` sources while preserving older posture snapshot digests. Settings remain at least ASK.
- Gemini MCP inspection now rejects unresolved references in launch targets or tool filters and tracks simple credential references in headers and `env` without retaining values. Signed reviews for affected configurations may require a new review.
- Gemini permission inspection now reports `tools.core` automatic grants, blocks unresolved tool grants in built-in packs, reports MCP auto-approval settings, and reflects admin secure mode in the YOLO and always-allow indicators.
- `inspect-devin-settings` now follows the Devin CLI docs more closely; every change only adds signals or raises an action, and a settings file still never reaches ALLOW.
  - `sandbox.excluded.allow`, which runs matching commands outside the sandbox without a prompt, adds `devin-sandbox-excluded-exec` (`BLOCK`). `sandbox` was skipped before. `sandbox.excluded` lists accept only `Exec(...)` rules; anything else fails closed. Unknown `sandbox` keys count as uninspected settings.
  - A broad allow rule (the `edit` tool, an all-paths `Write(...)` scope such as `**`, a `Write(...)` scope naming `.devin`, `.claude`, or `.config`, or an all-hosts `Fetch(...)` scope) adds `devin-broad-auto-approve` (`BLOCK`): it lets the agent edit its own rules and hooks or send what it reads anywhere.
  - `local_tools_bypass_permissions: true` is now `BLOCK` instead of `ASK`, like `permission_mode: "dangerous"`.
  - `read_config_from` providers that are unset or `null` count as enabled, as in Devin CLI, so `devin-external-config` is absent only when all ten documented providers are `false`; `null` no longer fails closed. Unknown provider keys count as uninspected settings.
  - New metadata: `broadAllowRuleCount` and `sandboxExcludedAllowCount`/`AskCount`/`DenyCount`.

## 0.20.4 - 2026-11-22

- `inspect-gemini-settings`: a `tools.sandbox` string with an environment variable reference (`$VAR`, `${VAR}`, `${VAR:-DEFAULT}`), which Gemini CLI expands before validating, is now reported as `sandboxSetting: "unresolved"` with the `gemini-sandbox-unresolved` signal (at least `ASK`) instead of failing closed. The variable name, default value, and string are not reported. Unsupported command strings and the empty string still fail closed; the docs now note that Gemini CLI treats an empty string as off.

## 0.20.3 - 2026-11-22

- `inspect-gemini-settings`: `tools.sandbox` is `enabled` only for `true`, `"true"`, `"1"`, or a sandbox command Gemini CLI supports (`docker`, `podman`, `sandbox-exec`, `runsc`, `lxc`, `windows-native`). Any other string, which Gemini CLI rejects as a configuration error, now fails closed (exit 2) instead of being reported as `enabled`; the value is not printed.

## 0.20.2 - 2026-11-22

- `inspect-gemini-settings`: `tools.sandbox` set to the string `"false"` or `"0"` is now `disabled` with `gemini-sandbox-disabled` (at least `ASK`) and `sandboxConfigured: false`, as Gemini CLI treats both as off; before, they were reported as `enabled`. The docs no longer say that a file's `false` overrides other layers: `sandboxSetting` describes the inspected file, and other settings layers, `GEMINI_SANDBOX`, or `--sandbox` can change the runtime value.

## 0.20.1 - 2026-11-22

- `provenance npm` and `trust-source npm`: a Sigstore bundle whose only failure is a missing Rekor inclusion proof is now `unverifiable` with the reason `inclusion-proof-missing` instead of `signature-not-verified`. The verification policy and the 2024 cutoff for format 0.1 bundles are unchanged. Compatibility: bundles that 0.19.0 reported as `matched` and 0.20.0 refuses, such as the 2024-02-08 provenance of `sigstore@2.2.1` and `@sigstore/sign@2.2.2`, stay refused; see [docs/TRUST_STORE.md](docs/TRUST_STORE.md).
- `inspect-gemini-settings`: an explicit `tools.sandbox: false` adds `gemini-sandbox-disabled` (at least `ASK`), and `metadata.sandboxSetting` tells an omitted sandbox (`omitted`) from a disabled (`disabled`) or enabled one.
- `inspect-devin-settings`: `read_config_from` with a provider set to `true` adds `devin-external-config` (`ASK`), because Devin CLI may then import rules, skills, hooks, or MCP servers from that tool's files. Only the number of enabled providers is reported; the imported files are not read. A `read_config_from` that is not an object of booleans now fails closed.
- Design notes: the deferred PyPI provenance design also requires the Fulcio Build Config URI to match `publisher.workflow` for GitHub Trusted Publishers. Documentation only.

## 0.20.0 - 2026-11-22

- `inspect-devin-settings`: classify the permission settings of a Devin CLI `config.json` by capability. An auto-approved `Exec` rule, `permission_mode: "dangerous"`, and hooks are `BLOCK`; other `allow` rules, the `accept-edits` and `smart` modes, `local_tools_bypass_permissions`, a legacy `mcpServers` key, and uninspected settings are `ASK`. A config file never reaches ALLOW under any policy, a rule outside the documented forms fails closed, and the report holds only the permission mode, booleans, and counts. See [docs/DEVIN.md](docs/DEVIN.md).
- `inspect-gemini-settings`: classify the permission settings of a Gemini CLI `settings.json` by capability. An auto-approved shell tool, a tool or MCP command setting, and hooks are `BLOCK`; other automatic grants, a relaxed sandbox, disabled folder trust, extra policy paths, and uninspected settings are at least `ASK`. A settings file never reaches ALLOW under any policy, and the report holds only the approval mode, booleans, and counts. See [docs/GEMINI.md](docs/GEMINI.md).
- Behavior change: a Claude Code, Codex, or Gemini CLI permission settings file (or settings stack) is never ALLOW. A custom policy with `localAction: "allow"` used to approve a settings file that raised no signal; it is now ASK, with the reason `permission settings always require review`. The built-in packs already returned ASK.
- `provenance npm` and `trust-source npm` also require the signing certificate to carry an embedded signed certificate timestamp (SCT) from a pinned certificate-transparency log. A certificate without one is `unverifiable`. No network request is added.
- The pinned Sigstore trust root is now checked by a test against the upstream `trusted_root.json` it was derived from, and [docs/TRUST_ROOT.md](docs/TRUST_ROOT.md) describes how to refresh it.
- `provenance npm` and `trust-source npm` also verify the Merkle inclusion proof of the Sigstore log entry, up to a tree head signed by the pinned log key. A bundle whose proof is missing or does not verify is `unverifiable` and is not recorded. Only a 2023 bundle in format 0.1 may carry the log's signed promise alone. No network request is added.

## 0.19.0 - 2026-11-22

- `inspect-gemini`, `gate-gemini`, `snapshot-gemini`, `approve-gemini`, `recheck-gemini`: inspect and gate Gemini CLI `mcpServers` before Gemini CLI reads them. `trust: true`, which skips every tool-call confirmation, adds `auto-approve-tools` and never reaches ALLOW in a built-in pack. Unknown fields, the OAuth and Google credential fields, other `settings.json` settings, and URL credentials or query values fail closed. Changing `trust`, a tool filter, or the working directory invalidates a signed review. See [docs/GEMINI.md](docs/GEMINI.md).
- `inspect-devin`, `gate-devin`, `snapshot-devin`, `approve-devin`, `recheck-devin`: inspect and gate a Devin CLI `mcp_config.json` before Devin CLI reads it. Unknown fields, the OAuth client fields, `${file:...}` expansion, and URL credentials or query values fail closed. A `disabled` server is decided like an enabled one, and enabling a server or unhiding a tool invalidates a signed review. See [docs/DEVIN.md](docs/DEVIN.md).
- `inventory-codex-mcp-status`: convert a captured `mcpServerStatus/list` exchange (each request with its response) from the documented `codex app-server` protocol into a value-free runtime tool inventory (server names and tool counts only). TrustDex reads the file you pass; it does not start Codex or contact MCP servers. The capture is refused when a page is missing (the first request must start the list and each later one must continue from the previous cursor), a request names no thread or selects a single server, a server has no settled thread status, tool discovery failed for a connected server, or a server name appears twice.

## 0.18.0 - 2026-11-22

- `inventory-claude-init`: convert a `system/init` event captured from Claude Code's documented `--output-format stream-json` into a value-free runtime tool inventory (server names and tool counts only). TrustDex only reads the file; it does not start Claude or contact MCP servers. A pending server, an unknown status, or an MCP tool that does not belong to exactly one listed server is refused
- `provenance npm` and `trust-source npm` verify the Sigstore bundle of npm build provenance offline, with Node's built-in crypto and a pinned trust root (no new dependency or request). A match now requires a valid DSSE signature, a certificate that chains to the pinned Fulcio root and names the same GitHub repository, and a Rekor entry for that envelope with a valid signed timestamp; otherwise the release is `unverifiable` and `trust-source` refuses it. Not checked: SCT, Merkle inclusion proof, RFC 3161 timestamps, trust-root rotation
- skill files: a wildcard tool scope is reported when it is written as a YAML block list, a multi-line flow list, after a byte-order mark or leading blank lines, with a different letter case, with a trailing comment, in a repeated key, or as an unrestricted specifier such as `Bash(*)`. A tool scope in syntax TrustDex does not parse adds `uninspected-tool-scope` (ASK) instead of being read as narrow
- skill files: more download-and-run forms (`| zsh`, `| python`, `| iex`, `bash <(...)`, `bash -c "$(...)"`), more package runners, and more credential locations (`$HOME/.ssh`, `~/.gnupg`, `~/.kube`, `~/.npmrc`, and similar) raise the existing instruction signals. These remain text heuristics
- plugin manifests: `plugin-executable-components` (ASK) when a manifest declares hooks, MCP servers, LSP servers, or scripts; nested wildcard permissions such as `permissions.allow: ["Bash(*)"]` are reported; a manifest nested deeper than 64 levels is rejected
- MCP JSON: `malformed-server-fields` (BLOCK) when `command`, `args`, `env`, `url`, or `endpoint` has the wrong type, and `shell-execution` when a wrapper such as `env`, `sudo`, or `busybox` launches a shell, or the command is `dash` or `ksh`
- new inert fixtures under `examples/adversarial/extensions/` and `examples/adversarial/mcp-evasion.json`
- `slack-approver`: the token file must contain exactly one bot-token-shaped value, so a `tokenFile` pointed at another file cannot send its contents to Slack, and requests to `slack.com` no longer follow redirects
- docs: a [compatibility matrix](docs/COMPATIBILITY.md) and [schema stability rules](docs/SCHEMAS.md), both checked by `test/compatibility.test.mjs`, [design notes](docs/DESIGN_NOTES.md) for Sigstore verification and runtime adapters (proposals, not implemented), and roadmap progress for 0.17.3

## 0.17.3 - 2026-11-22

- `provenance npm` and `trust-source npm` compare the latest version's npm build provenance with the repository the package declares now and declared before. `trust-source` refuses a release built from a different repository (`mismatch`), one that dropped provenance earlier versions had (`dropped`), or provenance it cannot match to the version's sha512 (`unverifiable`), and records the source repository and workflow in the claim when they match. The Sigstore signature is not verified, and `check-install` makes no new request

## 0.17.2 - 2026-11-22

- add `provenance-dropped` (ASK): a recent npm release without provenance, when an earlier version of the package was published with it. Releases pushed with a stolen token instead of the project's CI often look like this. TrustDex compares only whether the registry reports provenance; it does not verify the attestation. Install-policy allowlists cannot silence it
- block hijacked npm releases with `known-malicious-release`: `vant` 2.13.3–2.13.5, 3.6.13–3.6.15, 4.9.11–4.9.14 ([maintainer notice](https://github.com/youzan/vant/discussions/13273)), `@wppconnect-team/wppconnect` 2.4.1 ([GHSA-cxc9-87g6-qrj9](https://github.com/advisories/GHSA-cxc9-87g6-qrj9)), `@wppconnect/server` 2.10.82 ([report confirmed by the maintainers](https://github.com/wppconnect-team/wppconnect-server/issues/2734)), and `qrcode-reader-vue3` 3.1.4 ([GHSA-9q69-8j7m-ppmh](https://github.com/advisories/GHSA-9q69-8j7m-ppmh)). Exact pins are checked offline, resolved versions are blocked, and affected versions are never suggested as alternatives

## 0.17.1 - 2026-11-21

- Block PyPI `agent-framework` releases `1.26.1` and `1.26.2`. Exact pins are checked offline and the Claude Code hook denies the installation even if it was previously approved. [GHSA-764m-3ppc-5m73](https://github.com/advisories/GHSA-764m-3ppc-5m73)

## 0.17.0 - 2026-11-21

- add `trustdex init`: set up the Claude Code hook in one step on macOS and Linux. It shows the plan and asks for `yes` (or `--yes`); `--dry-run` only shows it. It copies the running TrustDex to `~/.local/share/trustdex/<version>`, writes a `trustdex` command to `~/.local/bin`, creates an install policy only if none exists, and adds one fail-closed PreToolUse hook to `~/.claude/settings.json` after backing it up. Other settings and hooks are kept, and running it again replaces only the TrustDex hook. `--strict` denies risky actions instead of asking; `--uninstall` removes only the TrustDex hook
- README: a one-minute start for Claude Code

## 0.16.1 - 2026-11-20

- feeding a credential file to any program through input redirection (`cmd < ~/.ssh/id_rsa`, `<file` attached, `0<`) is now a `secret-access` finding. Before, it passed when the program was an SSH tool (`ssh host 'cmd' < secret`), or when the file name was attached to `<`. Files read through `<` count as reads, so `while read …; done < ~/.zshrc` is no longer a startup-item change

## 0.16.0 - 2026-11-19

- add `slack-approver`: sends each action the hook stopped to the configured owner as a Slack direct message, and records the one-time approval when the owner (by Slack user id, never the bot) reacts with ✅. ❌ refuses. Changes to agent settings or TrustDex itself and unparsed commands near protected files stay terminal-only. At most 20 messages an hour by default. Its message state lives in the protected approval state directory, and the hook now protects `slack-approver.json` next to the install policy. See [docs/SLACK_APPROVER.md](docs/SLACK_APPROVER.md)
- the hook's stop message mentions the Slack message as an alternative to `allow-once`

## 0.15.1 - 2026-11-19

- a one-time approval of a Bash command that runs a local script (`bash x.sh`, `python3 x.py`, `source x`, `./x.sh`) is now also bound to a SHA-256 of each such script, of any size. Changing the script after approval, or creating a script that did not exist yet, makes it a different action that needs its own approval

## 0.15.0 - 2026-11-19

- check commands sent to other computers over SSH (`ssh host 'cmd'`, `ssh host <<EOF`, `scp`/`rsync host:path`) by generic names: reading files that usually hold secrets, printing environment variables or `kubectl` secrets (`remote-secret-access`, ASK), and changing those files, `/etc`, `authorized_keys`, shell startup files or `crontab` (`remote-config-change`, ASK). Approval covers that kind of work on that host for 1 hour. Everyday server work stays quiet, and `ssh` to this same computer is checked like a local command
- the documented hook command now ends with `|| { ...; exit 2; }`, so a missing `node`, a moved TrustDex copy or a crash at start-up stops the action instead of letting it through as a non-blocking hook error
- document what ask mode keeps denied and its trade-off
- less friction in the Claude Code hook, from a day of real use:
  - one-line Python or Node code that only reads (`python3 -c "print(json.load(open(p)))"`, `node -e "...readFileSync(p)..."`) no longer counts as changing agent settings or startup items; code that may write, run another program, or hide what it calls still does
  - `trustdex allow-once --list` is allowed; approving still is not
  - stopping a launchd job (`launchctl unload`, `bootout`, `disable`, `remove`) is no longer a startup-item change
  - new install-policy key `allowStartupItems`: launchd labels of your own jobs (`"com.example.*"`) that agents may start with `launchctl enable`, or `load`/`bootstrap` from `~/Library/LaunchAgents`, without approval. Writing a plist there still needs approval
  - one-time approvals of an exact action now last an hour, the same as codes and startup-item approvals (was 30 minutes)

## 0.14.2 - 2026-11-19

- fewer false positives in the agent guards: each simple command is judged on its own (a read-only command next to unrelated commands stays allowed), redirections to `/dev/null` or another descriptor are not writes, and `bash -n`, `plutil -lint`/`-p`, `launchctl print`/`list`, `defaults read`, read-only `git`, `sed`/`awk` without in-place edits and `find` without `-delete`/`-exec` count as read-only
- approving a startup-item finding (`persistence-change`) now covers startup-item and scheduled-job changes for 1 hour, in any command, instead of one exact command

## 0.14.1 - 2026-11-18

- bind Bash one-time approvals to the effective starting directory plus the command after any leading `cd`, so an approval matches when Claude Code drops a leading `cd` to the current directory, and does not carry over to the same command in another directory

## 0.14.0 - 2026-11-18

- add `check-install`: parse npm, pnpm, yarn, bun, npx, pip, uv, uvx, pipx, poetry, and pdm install commands offline, block download-to-interpreter pipelines (`curl ... | sh`, `bash <(curl ...)`), and look up each registry package on the public npm registry or PyPI (only package names are sent). Missing packages and invalid integrity metadata are BLOCK. Recent releases (48h), new packages (30 days), install scripts and source builds, first-time publishers on recent releases, deprecated or yanked versions, look-alike names, git/URL sources, custom registries, unresolved ranges, manifest installs, and failed lookups are ASK
- add `claude-hook`: a Claude Code `PreToolUse` hook for Bash, Read, Grep, Glob, Write, Edit, MultiEdit, and NotebookEdit. It never approves anything, and fails closed for risky tools. It stops:
  - risky package installs
  - changes to agent settings, MCP configuration, or TrustDex itself (`guard-tamper`)
  - credential-store reads, including keychains, browser logins, and `gh auth token` (`secret-access`)
  - AI coding CLIs launched with permission or sandbox checks off (`agent-permission-bypass`)
  - startup items (`persistence-change`)
- by default a risky action is denied instead of becoming a one-click dialog. Add `trustdex allow-once <code>` to allow that exact action once within 30 minutes. It requires a person at an interactive terminal and cannot be run or forged by the agent. `--on-risk ask` keeps dialogs for ASK-level findings
- the hook also checks:
  - here-document bodies run by a shell or interpreter, local script files run directly, variables assigned in the same command, `cd` within the command, and paths inside one-line code (`python3 -c`, `node -e`)
  - environment dumps and `.env` files sent over the network
  - `claude`/`codex`/`gemini` `mcp add` commands
  - git hooks (`.git/hooks`, `core.hooksPath`)
- block decoded payloads run as programs (`base64 -d | sh`, `eval "$(... base64 -d)"`, `xxd -r | python3`, `gunzip | sh`) as `obfuscated-execution`
- report `disableAllHooks` in Claude settings as `claude-hooks-disabled` (BLOCK in every pack)
- less friction for everyday package use:
  - runners find binaries the project already installed after a `cd` and in parent folders
  - too-recent releases name the newest older version as a safe alternative
  - approving package findings covers those exact versions in any command for 24 hours, instead of one exact command for 30 minutes
- add a strict install policy file (`--install-policy`) for release and package age thresholds, manifest installs, and narrowly scoped allowlists that cannot silence BLOCK signals, `recent-release`, or `publisher-changed`
- accept Codex `approvals_reviewer = "guardian_subagent"` as an automatic reviewer (`codex-auto-review`) in settings inspection and permission posture

## 0.13.1 - 2026-11-08

- **security:** apply fixed budgets to installed IDE extension trees (maximum 50,000 files, 100,000 entries, 2 GiB of content, 64 nested directories), failing closed on any resource limit and streaming directory enumeration
- recognize Windows tilde-home paths and conservatively classify mixed-case Claude permission tool names without weakening shell, filesystem, network, subagent, or MCP risk signals
- require complete, unique, valid MCP policy decisions and avoid prototype-sensitive server-name insertion when constructing a gated configuration
- reject missing, repeated, or chained CLI value flags instead of silently using defaults; expand CLI regression tests for exit codes and help/version
- default signed runtime inventory verification to a maximum 3600-second capture age, with an explicitly validated override; document the expiry/freshness distinction
- accept finite TOML exponent notation and optimize multiline continuation parsing without re-slicing the remaining document
- split GitHub release verification into a read-only CI job and the privileged, dependent artifact/signature/publish job; clarify registry-runner matching and Codex array replacement in documentation

## 0.13.0 - 2026-11-08

- **security:** create CLI outputs through exclusive temporary files and atomic replacement; reject symlink or non-regular output targets and repository-controlled symlink parent directories; preserve 0600 private-key permissions
- bound online provenance lookups to 10 seconds, reject redirects, and remove potentially sensitive URL values from HTTP failure messages
- fail closed when npm packages are unpublished or their version/SRI metadata is invalid, or when a single-package MCP Registry artifact lacks trustworthy metadata; reject duplicate trust claims
- block mismatched verified package versions and cross-ecosystem artifact claims (npm vs PyPI), with inert downgrade, registry-substitution, and missing-artifact regression fixtures
- recognize Windows drive, UNC, and mixed-separator paths across platforms; reject ambiguous dual MCP configuration containers and absent source evidence
- compare snapshot source/provenance objects canonically, without false-positive drift from object key ordering
- add value-free ANSI diff output respecting NO_COLOR/TTY while retaining existing change labels, JSON contracts, and exit codes
- provide copy-ready GitHub policy-check workflow and non-certification status badge guidance, with cross-platform Node.js 24 CI coverage
- connect verified GitHub release creation to npm trusted publishing through an explicit workflow dispatch, keeping the npm package release tied to its tag

## 0.12.0 - 2026-10-30

- determine the installed package from runner options: `uvx --from` names the package, `npx -p/--package` too, and option values such as `uvx --python 3.12` are no longer mistaken for the package; registry overrides (`--registry`, `--userconfig`, `--index-url`, `--extra-index-url`, `--find-links`, ...) add `package-source-override` (BLOCK), extra packages (`uvx --with`, repeated `-p`) add `additional-packages` (BLOCK; ASK in `development`), `npx -c/--call` and `--node-options` add `shell-execution`, and an unrecognised runner option, or a flag written with `=value` (npm expands `-y=x` into `--yes x`), adds `ambiguous-runner-arguments` (BLOCK)
- treat runner options that change where packages, configuration, or installed binaries come from as `package-source-override` (BLOCK): npm `--cache`, `--prefix`, `--workspace`; uv `--config-file`, `--env-file`, `--constraint`, `--override`, `--build-constraint`, `--cache-dir`, `--keyring-provider`, and a `--python` value that is a path or program name rather than a version
- add `runner-command-mismatch` (BLOCK; ASK in `development`) when `npx -p`/`uvx --from` runs a command other than the package's own name, such as `sh` or `python`, which is found on PATH rather than in the reviewed package
- add `runner-environment-override` (BLOCK) when a runner server's `env` sets runner, interpreter, or loader configuration (`npm_config_*`, `UV_*`, `BUN_*` including `BUN_OPTIONS`, `NODE_OPTIONS`, `PYTHONPATH`, `LD_PRELOAD`, `DYLD_*`, `PATH`, `HOME`, `NODE_TLS_REJECT_UNAUTHORIZED`, CA bundle variables, ...); `npx --no` is no longer accepted as a flag, because npx then reads every option after the package
- add `ambiguous-server-transport` (BLOCK) for a server that has both a `command` and a `url` or `endpoint`, which was previously judged only as remote
- count only exact versions as pinned: a full semantic version after `@`, or a PEP 440 version without wildcards after `==` following a PEP 508 name (`name@^1.0.0`, `name@1.2`, `name@1.x`, and `name==1.*` were previously reported as pinned)
- match `trustedPackages` and trust-store package claims by name only for registry specs; a URL, remote, or path that begins with a trusted name (for example `trusted@https://...`) is matched only as a whole

- **security:** replace the line-based Codex TOML handling with a TOML lexer. Before this change, an MCP server written with a spaced or quoted header (`[mcp_servers . x]`, `["mcp_servers".x]`) or as root-level dotted keys was skipped by `inspect-codex` and passed through `gate-codex` uninspected. A literal string ending in a backslash could also hide following tables. Quoted settings headers could hide sandbox and approval settings from `inspect-codex-settings`. All of these are now inspected or rejected.
- record whether each Codex MCP environment variable is a static value, forwarded from the host (with its `source`), or a bearer token, and which host variable each `env_http_headers` header reads; reject malformed `env_vars`, duplicate keys, repeated server tables, arrays of tables, control characters, and malformed bare values (**compatibility:** every Codex MCP fingerprint changes once, so existing Codex snapshots and bindings report a fingerprint change and need one re-review)
- stop printing and snapshotting credentials, query values, and `;params` embedded in package specs (URLs, `name@url`, scp-like remotes, uvx `--from`): simple registry specs, `npm:` aliases, and local paths are shown as written, any other spec is parsed with the WHATWG URL parser (known schemes only) or as an scp-like remote and shown with scheme, host, path, and git ref only, and a spec that cannot be parsed is shown as `<unparseable-package-spec>` and blocked in every pack (`unparseable-package-spec`); only simple specs and `npm:` aliases can be pinned, and package URLs with query values or `;params` are blocked in every pack (`package-url-query`) because their values can be neither shown nor tracked
- flag `embedded-credentials` for URL or scp-like credentials in any command-line argument, including `--flag=URL` values, and fingerprint that argument without its credentials; other argument values, including query values, still change the fingerprint
- report only known values for IDE extension install source and target platform, and drop the untrusted `displayName` from results
- add a canary sweep regression suite that plants unique values in every supported input format and fails if any command prints or stores one, and document the output redaction contract (names may be reported, values never)
- add `--decisions` to every inspection command: a versioned, value-free `trustdex-decisions` JSON report whose exit code matches the decision and which reports BLOCK when inspection fails
- validate `--policy` files strictly and reject unknown fields, unsupported versions, and invalid actions instead of silently falling back (**compatibility:** a policy with a misspelled field now errors)
- report an empty inventory as ASK in `--decisions` mode, reject `--decisions` on commands that do not implement it, and fail closed on MCP entries that are not objects instead of dropping them
- reject unknown signal names in `signalActions` and IDE extension entries without an exact version when a policy file is loaded
- publish JSON schemas for decision reports, policy files, and v3 trust snapshots, and document agent integration and operating rules
- add `snapshot-codex`, `approve-codex`, and `recheck-codex` so a reviewed Codex `config.toml` can be signed and rechecked for drift, including Codex-specific tool and approval-mode changes
- stop error messages from quoting input content: malformed JSON now reports only the file name, and Codex TOML inline-table errors no longer echo the entry, which could contain a credential
- reject unquoted TOML values (bare words, dates) instead of reading them as strings
- add `inspect-ide-extensions`, `snapshot-ide-extensions`, `approve-ide-extensions`, and `recheck-ide-extensions` for VS Code-compatible editor extension directories (VS Code, Cursor)
- allow IDE extensions only through exact-version `trustedIdeExtensions` pins with optional installed-file digests; add a `blockedIdeExtensions` deny-list that policy overlays cannot shrink
- digest every installed extension file (contents and executable bit) without following symlinks, never let `.obsolete` hide a registered extension, and fail closed on malformed or non-regular registries, missing manifests, registry/manifest mismatches, version ranges, and locations outside the supplied directory or through symlinks
- keep unpinned IDE extensions at ASK or stricter and IDE integrity signals at BLOCK regardless of policy overlays
- pin the npm CLI used by the release and publish workflows to an exact version
- add `--keyset keyset.json` as an alternative to `--public` on `verify`, every `recheck*` command, `verify-runtime-inventory`, and `snapshot-runtime-tools`: a strictly validated `trustdex-keyset` v1 allowlist (schema published) with SHA-256 SPKI key IDs, required `purposes` (`review`, `runtime-producer`, or both, with no default), `notBefore`/`notAfter` windows checked at the signed `createdAt`, multiple active keys for rotation, and a revocation list in the same file; giving both flags, either flag twice, or the `--flag=value` form is an error; key-set JSON with a repeated field name is rejected
- reject small-order and non-canonical Ed25519 public keys, which accept forged signatures, and non-canonical base64 signatures in trust records, including with `--public`
- treat a revocation without `revokedAt` as total (every signature by the key is INVALID); with `revokedAt`, keep only evidence signed strictly earlier, and document that this time is asserted by the key holder
- in keyset mode, reject trust records without a valid signed `createdAt` or with one more than five minutes in the future, and print only the signing key ID; add `key-id` to print a public key's ID

## 0.11.0 - 2026-10-24

- add short-lived Ed25519 producer attestations for exact value-free Claude/Codex runtime inventories
- reject wrong-key, mutated, expired, stale, excessive-lifetime, and future-dated runtime evidence
- add schema-v2 effective evidence with fail-closed authentication state, producer-key drift, CLI workflows, tests, and operations guidance

## 0.10.0 - 2026-10-24

- add an explicit value-free Claude/Codex runtime MCP inventory contract and effective-boundary reconciliation
- block observed BLOCK or unconfigured servers and require review for ASK/broad-grant exposure
- add self-validating runtime evidence snapshots, drift classification, versioned schemas, and inert fixtures

## 0.9.0 - 2026-10-24

- bind Claude Code and Codex MCP policy/provenance results to automatic tool grants without retaining permission specifiers or tool names
- add self-validating binding snapshots, drift classification, versioned JSON schemas, and inert adversarial fixtures
- fail closed on unmatched or ambiguous Claude MCP permission rules and blocked/provenance-mismatched automatic grants

## 0.8.0 - 2026-10-24

- add explicit Claude Code and Codex settings-stack inspection using documented source precedence
- add schema-v2 merged permission posture snapshots that omit source paths and require review for source-topology drift
- fail closed on malformed lower-precedence sources even when a higher source would override them

## 0.7.0 - 2026-10-24

- add self-validating Claude and Codex permission posture snapshots and autonomy-expansion review gates
- add inert adversarial permission fixtures that verify value-free inspection, snapshot, and diff output

## 0.6.0 - 2026-10-24

- add static Claude Code permission inspection for automatic shell, filesystem, network, MCP, and subagent grants
- add static Codex approval, sandbox, network, writable-root, web-search, and subagent settings inspection
- fail closed on unsupported security-relevant settings without retaining command, path, domain, hook, credential-helper, or unrelated setting values
- document the project's defensive AI-agent security use case, authorization boundary, CVP evidence boundary, and reproducible evaluation
- include inert examples in the published package so documented local evaluations remain reproducible from npm artifacts

## 0.5.1 - 2026-10-24

- exclude URL credentials, query values, and sensitive command arguments from configuration fingerprints while retaining trust-relevant endpoint structure

## 0.5.0 - 2026-10-07

- add Claude MCP JSON inspection and gating for stdio, HTTP, and SSE configurations
- fail closed on unsupported Claude settings and unresolved command/endpoint expansion
- review authentication header metadata and block shell-based header helpers by default without retaining secret values
- add Claude-specific snapshots and signed approval/recheck commands
- document Claude Code and Claude Desktop gating workflows

## 0.4.4 - 2026-10-06

- add a documented defensive security research policy and reproducible evaluation record
- add inert adversarial MCP fixtures with enforced ALLOW / ASK / BLOCK expectations and drift tests
- produce checksums and a CycloneDX SBOM for future GitHub releases
- create GitHub build-provenance and SBOM attestations for future release packages

## 0.4.3 - 2026-09-30

CLI correctness and Codex maintenance readiness:

- fix `trustdex --version` and the help banner reporting 0.4.0 in the 0.4.2 package; the CLI now reads its version from `package.json`
- add Codex review guidelines to AGENTS.md that encode TrustDex's security invariants as review findings
- add a Codex integration guide (docs/CODEX.md)
- add a pilot feedback issue form
- update CodeQL init and analyze together and group their Dependabot updates

## 0.4.2 - 2026-09-19

Trusted npm publishing migration:

- authorize only `grigent/trustdex` and `.github/workflows/publish.yml` through npm Trusted Publisher OIDC
- remove the long-lived `NPM_TOKEN` fallback from the publication workflow
- retain Sigstore provenance for every npm release
- align npm and GitHub Action examples with the verification release

## 0.4.1 - 2026-09-19

npm packaging correction:

- preserve the `trustdex` command in the published npm manifest with a normalized `bin` path
- normalize repository metadata for npm and provenance tooling
- document direct `npx trustdex` usage and expose the npm version badge

## 0.4.0 - 2026-09-19

Security hardening, artifact integrity, and public maintenance readiness:

- run full cross-platform CI on Ubuntu, Windows, and macOS
- exercise the composite GitHub Action end to end in CI
- verify user-supplied artifact bytes against npm SRI or MCP Registry SHA-256 metadata
- bind integrity evidence to package versions and block configuration mismatches
- redact remote URL credentials, paths, and query values from inspection output
- flag embedded URL credentials, insecure transport, and URL query parameters
- normalize Windows executable paths and command wrappers across platforms
- fail closed on unsupported Codex MCP keys and subsections
- fingerprint supported Codex execution controls
- add CodeQL, immutable GitHub Action pins, dependency updates, and ownership rules
- add governance, support, architecture, roadmap, and contribution templates

## 0.3.0 - 2026-09-19

Reviewable provenance and Codex integration:

- trust-relevant fingerprints for MCP config, skills, and plugin manifests
- signed approval bundles with automatic `APPROVED` / `NEEDS_REVIEW` rechecks
- explicit GitHub repository and npm registry provenance lookups
- official MCP Registry v0.1 provenance lookup
- GitHub latest-release signature verification
- focused Codex `config.toml` MCP parser and section gate
- support for both `mcpServers` and `servers` JSON container shapes
- additional tests for identity mismatch, signature state, fingerprint drift, and Codex gating

## 0.2.0

Trust and provenance gate:

- built-in `strict`, `official-first`, and `development` policy packs
- explicit provenance trust store with evidence metadata
- runtime MCP gate that outputs only policy-approved servers
- Agent Skill and plugin manifest inspection
- snapshot schema v2 with provenance drift detection
- Ed25519-signed trust records
- GitHub Action support
- expanded security tests and documentation

## 0.1.0

Initial working prototype:

- inspect MCP JSON configuration locally
- classify package, remote, local, and unknown sources
- detect trust-relevant signals without printing secret values
- apply ALLOW / ASK / BLOCK policy decisions
- generate deterministic snapshots
- diff snapshots for source and signal drift
- Node.js test suite and GitHub Actions CI
