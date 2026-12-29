# Roadmap

<p align="right">
  <strong>English</strong> | <a href="./ROADMAP.ko.md">한국어</a>
</p>

TrustDex is early-stage. This roadmap communicates direction and is not a release commitment.

## Progress

- TrustDex 0.6.0 added fail-closed Claude Code and Codex permission inspection.
- TrustDex 0.7.0 adds value-free, self-validating permission posture snapshots,
  autonomy-expansion review gates, versioned JSON schemas, and public adversarial
  permission fixtures.
- TrustDex 0.8.0 adds explicit merged-source inspection for documented Claude Code
  and Codex precedence, schema-v2 source topology evidence, and fail-closed stack tests.
- TrustDex 0.9.0 adds value-free Claude/Codex bindings between MCP policy/provenance
  results and automatic tool grants, versioned schemas, drift review, and inert fixtures.
- TrustDex 0.10.0 adds an explicit value-free runtime inventory contract, effective
  boundary reconciliation, exposure-drift review, versioned schemas, and fixtures.
- TrustDex 0.11.0 adds Ed25519 producer authentication for exact runtime inventories,
  bounded expiry/capture age, schema-v2 authentication state, and fail-closed tests for
  replay, wrong-key, future-time, mutation, and unauthenticated evidence.
- TrustDex 0.12.0 adds an IDE extension gate for VS Code and Cursor (exact-version pins,
  installed-file digests, signed recheck), a versioned fail-closed `--decisions` contract
  for agents, strict policy validation, signed Codex config reviews, a TOML lexer for
  Codex configs, per-runner package identity checks, `--keyset` verification-key
  allowlists with rotation and revocation, and an output canary sweep.
- TrustDex 0.13.0 adds atomic, symlink-safe CLI output, bounded provenance lookups,
  fail-closed npm unpublish/integrity checks, and cross-platform path recognition;
  0.13.1 adds resource budgets for IDE extension trees.
- TrustDex 0.14.0 adds `check-install` (offline parsing of npm, pnpm, yarn, bun, npx,
  pip, uv, uvx, pipx, poetry, and pdm installs plus registry metadata checks) and the
  `claude-hook` `PreToolUse` guard for risky installs, settings tampering, credential
  reads, permission bypasses, and startup items.
- TrustDex 0.15.0 checks commands sent over SSH; 0.15.1 binds one-time approvals of
  local scripts to their SHA-256.
- TrustDex 0.16.0 adds `slack-approver` for owner-only Slack approval of stopped
  actions; 0.16.1 treats credential files fed through input redirection as secret access.
- TrustDex 0.17.0 adds one-step `trustdex init` for the Claude Code hook; 0.17.1 blocks
  known malicious PyPI releases from a bundled advisory.
- TrustDex 0.17.2 starts the integrity work: `provenance-dropped` flags recent npm
  releases that lack the provenance earlier versions had, and bundled advisories block
  hijacked npm releases. Releases ship with checksums, an SBOM, and GitHub attestations.
- TrustDex 0.17.3 compares npm build provenance with the repository a package declares
  when a source is trusted (`provenance npm`, `trust-source npm`), and adds registry-drift
  fixtures for ownership transfer, deleted releases, and yanked releases.
- TrustDex 0.18.0 verifies the Sigstore bundle of npm build provenance offline against a
  pinned trust root when a source is trusted, adds adversarial skill, plugin, and MCP JSON
  fixtures with the parser fixes they exposed, and adds `inventory-claude-init`, which turns
  a captured Claude Code `system/init` event into a runtime inventory. It also publishes a
  [compatibility matrix](COMPATIBILITY.md) checked by tests, [schema stability
  rules](SCHEMAS.md), and [design notes](DESIGN_NOTES.md).
- After 0.18.0: `inventory-codex-mcp-status` for a captured Codex `mcpServerStatus/list`
  exchange, and MCP configuration adapters for [Devin CLI](DEVIN.md) and
  [Gemini CLI](GEMINI.md).
- Unreleased: the output canary sweep now runs every CLI command, including
  `provenance`, `trust-source`, `check-install`, `claude-hook`, `slack-approver`, `init`,
  and the runtime-evidence commands, and fails when a command is missing from it.
- Unreleased: adversarial parser fixtures in `test/fixtures/adversarial-parsers` for MCP
  JSON, Codex TOML, `SKILL.md`, and plugin manifests (duplicate and escaped keys,
  `__proto__`, deep nesting, invalid UTF-8, UTF-16, oversized files, YAML escapes and
  aliases), with each unsupported case failing closed.
- Unreleased: the agent guard's path checks treat Windows drive letters, `\\?\` and
  UNC spellings, letter case, `..`, symbolic links, kernel and firmlink aliases, and home
  notation as the same target, with tests for each platform's forms.
- TrustDex 0.21.2 extends the bundled npm malware advisories with the affected
  `obfuscation-detector` releases, `youseethemoney@1.0.1`, and `zod-msg-tools@0.1.4`.
- TrustDex 0.22.0 checks Claude Code's Windows `PowerShell` tool and Git Bash path
  spellings, and `init` sets up Windows through Git Bash.
- TrustDex 0.22.1 extends the bundled PyPI malware advisories with the affected
  `graphflux` releases.
- TrustDex 0.22.2 stops agents from running `trustdex init` to replace or remove the
  hook (requiring confirmation for `--uninstall` too) and moves the bundled malicious
  advisory list into a validated `src/malicious-advisories.jsonl` data file.
- TrustDex 0.22.3 splits the CLI entry point into per-command modules under
  `src/cli/`, with no behavior change.
- TrustDex 0.22.4 splits the agent guard into rule modules under `src/guard/`,
  with no behavior change.
- TrustDex 0.22.5 hashes regular files in chunks with `trust-source --artifact` for
  bounded-memory npm and MCP Registry artifact verification.
- TrustDex 0.22.6 extends the bundled npm malware advisories with the affected
  releases of ten Baileys WhatsApp library forks.
- TrustDex 0.22.7 extends the bundled malware advisories with three more Baileys
  WhatsApp library forks on npm and five hijacked PyPI packages from the "Hades" wave.
- TrustDex 0.22.8 extends the bundled npm malware advisories with `grammy-tools@1.36.3`,
  `lilys-builder@1.0.0`, and the hijacked releases of `kiki-agent`, `kiki-agent-lite`,
  `agentbootup`, `zwplayer-vue2x`, and `oddsockets-react-native`.
- TrustDex 0.22.9 checks Grok Build sessions with the Claude Code hook and protects
  Grok Build settings, hooks, and folder trust files from agent edits.
- TrustDex 0.22.10 names Grok Build in the npm package description and keywords.
- TrustDex 0.22.11 closes guard gaps: self-approval from a faked terminal, scripts fed through standard input, folders and globs around credential stores, moving the agent settings folder, and Slack reactions made through MCP.
- TrustDex 0.22.12 fixes a 0.22.11 false positive on ordinary code containing `~`, `/`, or `..`.
- TrustDex 0.23.0 lets the Slack approver take a one-time phone code (TOTP), so changes that were terminal-only can be approved away from the computer.
- TrustDex 0.23.1 shows the phone-code key as a QR code during setup.
- TrustDex 0.23.2 adds Korean terminal text for approvals and reads install policies written on Windows.
- TrustDex 0.23.3 takes a phone code sent straight to the Slack DM.
- TrustDex 0.24.0 lets the Slack approver approve with Face ID (a passkey) through a page you deploy on your own free Cloudflare Worker; the phone code stays as the backup.
- TrustDex 0.24.1 asks for the phone code in terminal approvals, checks every MCP tool, reads piped and downloaded code, and checks copies into protected folders.
- TrustDex 0.25.0 lets the Slack approver offer and install verified TrustDex updates after a phone code or Face ID, so a new version no longer needs `trustdex init` in a terminal.
- TrustDex 0.25.1 stops reading git commit and tag messages as file paths, so an ordinary commit whose message contains "~" or " / " is no longer stopped.
- TrustDex 0.26.0 protects Gemini CLI and Codex sessions too: `trustdex init --agent gemini`, `--agent codex`, or `--agent all` (every agent found, after one yes) adds hooks with the same checks as the Claude Code hook. It also asks before agents change SSH login files or git settings that run programs, blocks agent plugin installs and more December malware releases, and rates match-all file rules as broad. Devin CLI and Cursor are not covered yet: Devin CLI documents its hook tool names but not their inputs or deny output, and Cursor's hook reference could not be checked.
- TrustDex 0.27.0 sets up the Gemini CLI and Codex hooks on Windows too, adds `trustdex doctor` to show whether each agent is really protected, `trustdex scan-repo` to check a repository for run-on-open files before opening it, and `trustdex gui`, a local screen to check and set up protection without the terminal.
- TrustDex 0.27.1 shows the GUI and stop messages in plain Korean or English, adds a one-button "Protect all agents" in the GUI, and sets up the Gemini CLI and Codex hooks in Windows user folders with spaces or Korean letters (and no longer leaves an incomplete copy there).
- TrustDex 0.27.2 is 0.27.1 with the fixes from its security review: the hook protects the node program it runs, checks scripts it cannot read or that are too large, answers deny before the agent's time limit, and keeps agent-chosen text out of the approval screen; the GUI launch link works once; the Windows launcher denies on any failed start. 0.27.1 was not published to npm.
- TrustDex 0.27.3 adds more Windows startup places (COM registrations, file handlers and others, also from Git Bash) and a doctor warning for the Node.js 26 JSON parser bug (GHSA-x786-6gw9-p85p). 0.27.2 was not published to npm.
- TrustDex 0.27.4 refuses deeply nested JSON before reading it, covers more ways to add Windows startup entries, runs the doctor self-test without a shell and only for the copy init installed, and flags hooks set up before the node program was protected.
- TrustDex 0.27.5 protects more credential stores (agent logins, cloud and package-registry tokens, Windows vault reads) and checks or flags more package install command forms (corepack, create/init initializers, python -m tools, command wrappers, custom registries). 0.27.4 was not published to npm.
- TrustDex 0.27.6 adds malicious and hijacked npm releases reported in late 2026, more Windows and Linux startup places (WMI subscriptions, a registry key held in a variable, systemd units and timers, at jobs), and a test that keeps personal details out of the published files. 0.27.5 was not published to npm.
- TrustDex 0.27.7 adds malicious agent skill detection after the LeaderboardCoup campaign (`trustdex scan-skills`, doctor and GUI checks of installed skills, a check of `skills add` installs, and a hook check that stops scripts from malicious skills) and Cursor support. 0.27.6 was not published to npm.
- TrustDex 0.27.14 stops treating search-tool regex patterns as file globs, adds program, matched protected entry, and expiry time to Slack alerts (without command text or folders), and adds same-day exact-command approvals (expiring at local midnight) to the local approval window and Slack approver.
- TrustDex 0.27.13 fixes passkey registration in the approval window (`trustdex approval-setup`) by sending a JSON body on `POST /api/register/start`.
- TrustDex 0.27.12 leaves the maintainers' working notes out of the npm package and checks the package contents before every release.
- TrustDex 0.27.11 can allow a stopped action from your phone with its passkey (off by default; `trustdex remote-setup`).
- TrustDex 0.27.10 stops fewer false alarms: prompts handed to agent CLIs are treated as data, stops say what matched, and code that only mentions a settings folder is not a deletion. 0.27.9 was not published to npm.
- TrustDex 0.27.8 adds the approval window: when the hook stops an action, a local window explains it in plain words and can allow it once with the person's fingerprint, face or PIN (a passkey registered with `trustdex approval-setup`). 0.27.7 was not published to npm.

## Now: protect everyone by default

AI agents are multiplying, and most people who run them are not security engineers. TrustDex should keep everyone away from dangerous actions with its defaults alone, and be easy to set up and check without a terminal habit.

- one step for every agent on the computer, on macOS, Linux, and Windows (`trustdex init --agent all`; done for Claude Code, Codex, and Gemini CLI)
- `trustdex doctor`: show in plain words whether each agent is really protected, with the exact fix, and a safe self-test
- `trustdex scan-repo`: check a cloned repository for files that run code when it is opened (agent hooks, folder-open tasks, auto-applied rules) before opening it with an agent or editor
- `trustdex gui`: a local screen in the browser to check protection, set up an agent, see waiting approvals and scan a project, with no terminal needed afterwards
- Devin CLI and Cursor hooks once their official documentation specifies tool inputs and the deny answer
- faster malware advisory updates: a signed, offline-verifiable advisory file that can be refreshed between releases, without trusting the network at check time
- plain-language Korean and English messages for every stop, so a person knows what was stopped and what to do

## Now: harden the boundary

- keep expanding adversarial fixtures for MCP JSON, Codex TOML, skills, and plugin manifests
- keep expanding adversarial permission fixtures for both Claude Code and Codex
- verify that all human-readable output remains free of secret values
- improve cross-platform source and path normalization
- keep the [schema stability rules](SCHEMAS.md) current as formats change
- keep CI, CodeQL, and release automation reproducible and reviewable

## Next: strengthen effective-runtime evidence

- ship concrete opt-in adapters only where a runtime exposes an authorized stable interface (Claude Code and Codex converters exist; Gemini CLI and Devin document no machine-readable session inventory, see [runtime evidence](RUNTIME_EVIDENCE.md))
- document transport hardening around the message-level producer signature
- extend effective evidence beyond MCP visibility while retaining value-free reports
- extend the [compatibility matrix](COMPATIBILITY.md) to adapter/runtime versions once an adapter ships ([design notes](DESIGN_NOTES.md))

## Then: prove integrity

- verify immutable package artifacts when registries expose cryptographic hashes
- support the Rekor v2 log and RFC 3161 timestamps in npm build provenance when npm starts using them (the signature, certificate chain, SCT, log entry, and Merkle inclusion proof are verified offline, and the pinned trust root has a [refresh procedure](TRUST_ROOT.md))
- connect registry observations to exact package versions and repository identities
- publish checksums or stronger provenance for TrustDex releases
- add fixtures for ownership transfer, deleted releases, yanked packages, and registry drift

## Later: expand interoperability

- add adapters for additional agent runtimes and registries (Devin CLI and Gemini CLI MCP configuration and permission settings are covered; other registries are not)
- extend the test-backed compatibility matrix to new runtimes and registries
- explore organization-managed trust stores and review-key rotation

## Adoption goals

The project is seeking pilot users willing to share non-sensitive feedback about false positives, false negatives, configuration formats, and maintainer workflow. Usage claims will be documented only when they can be verified; stars, branding, and package names are never treated as security evidence.

## How to help

If you ran TrustDex on a real configuration, the **Pilot feedback** issue form is the fastest way to report results. Otherwise, open a focused issue describing the use case and redacted configuration shape. For security-sensitive proposals, include the expected trust boundary and bypass cases.
