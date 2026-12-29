# Maintainer handoff

<p align="right">
  <strong>English</strong> | <a href="./HANDOFF.ko.md">한국어</a>
</p>

This page lets another coding agent (for example Codex) pick up TrustDex maintenance where the last one stopped. Read [AGENTS.md](../AGENTS.md) first: its development rules, review guidelines and "Automated maintainers" rules still apply and win over anything here.

State recorded on 2026-12-20, at release 0.27.5 (`main` at the `release: publish TrustDex v0.27.5` commit). The 0.25.0 to 0.27.x history is in the CHANGELOG and the roadmap progress lines; this page lists only what is needed to continue.

## What TrustDex is

A local-first Node.js CLI (Node 20+, no runtime dependencies) that:

- gates MCP servers, skills, plugins, IDE extensions and agent permission settings (`inspect`, `gate`, `approve`/`recheck`, posture and runtime evidence);
- checks package installs before they run (`check-install`);
- runs as a PreToolUse hook for Claude Code and Grok Build (`claude-hook`, set up by `init`) that stops risky commands, secret reads, agent-settings tampering, startup items and changes to TrustDex itself;
- lets the owner approve a stopped action once (`allow-once` in a terminal, or the optional `slack-approver` with a ✅ reaction, a phone code (TOTP) or a passkey / Face ID).

## Code map

| Path | What it holds |
| --- | --- |
| `bin/trustdex.mjs` | CLI entry point; dispatches to `src/cli/*` |
| `src/cli/` | Command handlers (`inspect`, `gate`, `hook`, `init`, `snapshot`, `runtime`, usage text, messages) |
| `src/guard/` | Hook rules by area: commands, paths, secrets, remote code, agent bypass, config and startup items, MCP tool arguments, self-protection (`trustdex-self.mjs`) |
| `src/agent-guard.mjs`, `src/powershell-guard.mjs` | Command parsing for the guard (POSIX shells and PowerShell) |
| `src/claude-hook.mjs`, `src/init.mjs` | Hook protocol and installer (writes versioned copies and the hook entry) |
| `src/install-check.mjs`, `src/install-command.mjs`, `src/malicious-advisories.*` | Install checks against npm and PyPI |
| `src/approvals.mjs` | One-time approvals bound to the exact tool call (`allow-once`) |
| `src/slack-approver.mjs` | Slack DM approver: reactions, phone codes, passkeys, update offers |
| `src/passkey.mjs` | Local WebAuthn verification for passkey approvals |
| `src/self-update.mjs` | Verified update path used by the Slack approver |
| `src/qr.mjs` | Built-in QR encoder for setup screens |
| `src/provenance*.mjs`, `src/sigstore*.mjs` | npm build provenance and offline Sigstore verification |
| `src/*-config.mjs`, `src/*-settings.mjs` | Adapters for Claude, Codex, Gemini and Devin configuration |
| `examples/passkey-worker/` | Cloudflare Worker each user deploys for the passkey page (free plan) |
| `test/` | `node --test` suites, including bypass-hardening and secret-canary sweeps |
| `docs/` | User and design docs; every page has an English and a Korean (`.ko.md`) version |

## Test and CI

```bash
npm test          # node --test, whole suite
npm run check     # node --check on every source file
```

- A new file under `src/` must also be added to the `check` script in `package.json` (a code-owner file, see below).
- Required checks on `main`: Ubuntu with Node 20, 22 and 24, Windows and macOS with Node 22, the composite Action smoke test, CodeQL (`Analyze JavaScript`) and `Commit identity`. Branches must be up to date with `main` before merging.
- `Commit identity` accepts only GitHub noreply addresses for authors, committers and `*-by` trailers.
- Windows matters: paths with drive letters and backslashes, PowerShell commands and byte order marks have all caused regressions. Run tests that touch paths with both separators in mind.
- Changes to `.github/`, `scripts/`, `package.json` and `AGENTS*.md` need code-owner review (`.github/CODEOWNERS`).

## Release procedure

Only the maintainer starts a release. An agent does not bump the version unless the maintainer asks.

1. Open a pull request titled `release: publish TrustDex vX.Y.Z` that bumps `package.json`, moves the `Unreleased` notes into a version section in both `CHANGELOG.md` and `CHANGELOG.ko.md`, adds a line to the roadmap progress in both languages, and updates version mentions in the READMEs and `examples/github-actions/trustdex.yml`. Use a fresh branch for each release pull request.
2. Merge it (squash, so the commit message starts with `release: publish TrustDex v`). `release.yml` then tests, creates the tag and GitHub release with tarball, SBOM, checksums and attestations, and dispatches `publish.yml`.
3. `publish.yml` waits for the maintainer to approve the `npm` environment (Actions run page, then Review deployments, then `npm`, then Approve). It then publishes that tag with npm trusted publishing (OIDC) and provenance.
4. Confirm the exact version on npm. If publishing failed, re-run `publish.yml` for the same tag; never re-create an existing release.

Details: [RELEASING.md](RELEASING.md).

## Recent work (0.24.0 to 0.25.0)

- **Passkey / Face ID approvals** (0.24.0): a message that needs a code also links to a page on the user's own Worker; the phone signs that message's challenge and the computer verifies the signature against passkeys registered locally with `--setup-passkey`. The phone code stays as the backup. See [SLACK_APPROVER.md](SLACK_APPROVER.md#face-id--passkey-optional).
- **Guard hardening** (0.24.1): terminal `allow-once` asks for the phone code once codes are set up; every MCP tool's arguments are checked, not only Slack ones; piped, decoded or downloaded code is read or held for review; copies and archive extraction into protected folders are checked like writes.
- **Updates from Slack** (0.25.0): the approver offers a newer TrustDex only when npm build provenance names this repository and `publish.yml`, installs it only after a phone code or passkey (never a reaction), checks the registry digest, runs that version's own `init --yes`, and hands over to the new copy. `"updates": "off"` disables it.

## Security rules for whoever continues

- Changes to TrustDex itself on a protected machine (its hook, installed copies, policy, approver config, code key or passkey file) are stopped by the hook and need the owner's phone code or passkey. Do not try to get around that; ask the owner.
- Agents never see, ask for, print or store keys, tokens, phone-code secrets, passkey data or approver config values. The owner enters them in their own terminal.
- This repository is public. Never commit or write in pull requests, issues or commit messages any personal data: names of companies or stores, server or Worker addresses, domains, Slack IDs or app names, machine paths, or links to private tools. Use placeholders such as `example.com` and `/home/user`.
- Never describe a working bypass of the guard in a public issue, commit message or pull request. Fix it with a test and describe the fix in general terms; report through [SECURITY.md](../SECURITY.md) if needed.
- Free tools and plans only; no new paid services or runtime dependencies.
- Every user-facing doc change needs both English and Korean versions.

## Open items at handoff

- **Releases.** 0.27.13 is on npm (2026-12-28; 0.27.12 on 2026-12-24; 0.27.10 and 0.27.11 were unpublished from npm); 0.27.14 fixes search-pattern false positives, adds program/protected-entry/expiry details to Slack alerts, and adds same-day exact-command approvals to the local window and Slack approver, waiting for the maintainer's approval. The repository was moved on 2026-12-24 with its commit history kept but new commit ids; the git tags and GitHub releases up to 0.27.11 are not in it yet, and PR numbers in older notes refer to the earlier repository. 0.27.10 bundles #260 (agent CLI prompts are data; clearer stops), #261 (code that only mentions a settings folder is not a deletion) and #263 (stops again the folder deletions #261 let through). 0.25.2, 0.27.0, 0.27.1, 0.27.2, 0.27.4, 0.27.5, 0.27.6, 0.27.7 and 0.27.9 exist only as GitHub releases (their npm publish was cancelled or skipped on purpose and the next version superseded them). After 0.27.10, check `Unreleased` in the CHANGELOG for fixes merged later. npm publishing waits for the maintainer's `npm` environment approval; agents never approve it or change that rule.
- **Merged after 0.27.5, not yet released:** #243 (vault words in other programs' arguments), #244 (.NET registry key held in a variable), #246 (test that published files carry no personal details), #248 (WMI event subscriptions), #249 (Linux systemd units and timers, at jobs, linger, X session files), plus HANDOFF notes #245 and #247. The next release (0.27.6) carries them once the maintainer asks for it.
- **Released in 0.27.7:** #254 (Cursor hook) and #255, the malicious-skill detection (`src/skill-scan.mjs`, `src/skill-iocs.mjs`, `src/guard/skill-run.mjs`; `trustdex scan-skills`, doctor, GUI, scan-repo, `skills add` check). When a new skill campaign is reported, add its indicators to `src/skill-iocs.mjs` only from the researchers' own reports, with a harmless fixture test; never download or run campaign files.
- **Released in 0.27.8: approval window** (`src/approval-window.mjs`, `src/approval-window-page.mjs`, `src/cli/approval-window.mjs`). The hook starts `trustdex approval-window` in the background after it records an approval code (one window at a time, lock file in the state dir, closes when nothing waits or after 30 minutes). Allowing needs a WebAuthn signature with user verification from a passkey registered with `trustdex approval-setup` (person's terminal only; the hook blocks agents from running it), checked with `verifyAssertion` against `approval-passkeys.json` in the state dir, which the guard protects. The page runs on `http://localhost:<port>` because WebAuthn does not work on an IP origin. Known limits, documented rather than solved: a program running as the same user outside the hook's checks could still tamper with TrustDex's own files, as before; registration trusts the person's terminal like `allow-once`; a passkey from a password manager counts if it signs with user verification. Tests set `TRUSTDEX_NO_WINDOW=1` or run with `CI` set so no window opens. Not yet checked on a real Windows Hello or Touch ID device.
- **Released in 0.27.10: agent CLI prompts and clearer stops.** `agentPromptIndexes` in `src/guard/command-words.mjs` skips arguments with whitespace for known agent CLIs (prompts), like git commit messages; lone paths, redirections, substitutions and chained commands are still checked. Found on a real Windows computer where Claude Code ran Codex and Gemini as workers. Stopped items now carry `detail: {program, match}` (match = the entry from TrustDex's own list, via `protectedEntry`, never command text) and the pending entry `context: {agent}` (no folder: the secret-canary test plants values in cwd); pages show a plain title per signal. Not checked yet: whether Codex and Gemini hooks behave in headless worker runs (no real CLIs in CI).
- **Agents protected:** Claude Code and Grok Build (`claude-hook`), Gemini CLI (`gemini-hook`), Codex (`codex-hook`), set up with `trustdex init --agent claude|gemini|codex|all` on macOS, Linux and Windows (Windows Gemini CLI and Codex run a `.cmd` launcher; user folders with spaces or Korean letters work). `trustdex doctor [--test]` and `trustdex gui` (localhost only, one-time launch link, no route that loosens protection) show status.
- **Not done yet:** the Devin CLI hook (its docs do not give the deny output or failure behaviour); a PowerShell .NET registry key name built in another command or read from a file; signed advisory updates between releases; the Windows folders used for wrangler, Vercel and Netlify credentials were added from knowledge, not checked against current docs.
- **Cursor hook (done, `cursor-hook`; notes kept for reference)** (from the public docs at docs.grok.com/build/agents-window/hooks.md, which cursor.com/docs/hooks now points to, read on 2026-12-20): config in `~/.cursor/hooks.json` and `<project>/.cursor/hooks.json` with `"version": 1` and `"hooks": { "<event>": [{ "command": "..." }] }`; events include `beforeShellExecution` (`command`, `cwd`), `beforeReadFile` (`file_path`), `beforeMCPExecution` (`tool_name`, `tool_input` as a JSON string, `mcp_server_name`) and `preToolUse` (`tool_name` such as `Shell`, `Read`, `Write`, `Delete`, `MCP:<tool>`; `tool_input` object). Deny by printing `{"permission":"deny","user_message":"...","agent_message":"..."}` or exiting 2. A crash, timeout or other non-zero exit lets the action run unless the entry sets `"failClosed": true`, so a TrustDex entry must set it; malformed output on permission hooks blocks. On Windows the desktop app runs the command through PowerShell. A `cursor-hook` adapter can follow `src/gemini-hook.mjs` and `src/codex-hook.mjs`.
- **Devin CLI hook notes** (docs.devin.ai/cli/extensibility/hooks/lifecycle-hooks.md, read on 2026-12-20): hooks files map events to `{"matcher", "hooks": [{"type": "command", "command", "timeout"}]}`; PreToolUse input has `tool_name` and `tool_input` (plus `session_id`, `prompt_id`). Tool names: `exec` (`command`, `shell_id`), `read`, `write`, `edit`, `apply_patch`, `notebook_read`, `notebook_edit`, and `mcp__<server>__<tool>`. The page shows exit code 2 blocking an `exec` but documents no deny JSON for PreToolUse and no behaviour on crash or timeout, and does not give file locations or field names for the file tools. Check the hooks overview page and test the failure behaviour before relying on an adapter.
- **Open pull requests:** #90 (Sponsors button), #195 (README reorganisation from an earlier session) and #198 (a codeql-action bump), all waiting on the maintainer.
- **Before every release** `test/package-contents.test.mjs` fails if a published file carries a real email address, IP address, user folder name or token-like value; keep it passing rather than widening its allow lists.
- **How the last maintainer worked:** one scoped change per pull request with tests, CI green on Linux, macOS and Windows before merging, a security review of each batch, the packed files checked for personal or internal information before every release, and every user-facing doc in English and Korean.
