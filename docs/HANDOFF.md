# Maintainer handoff

<p align="right">
  <strong>English</strong> | <a href="./HANDOFF.ko.md">한국어</a>
</p>

This page lets another coding agent (for example Codex) pick up TrustDex maintenance where the last one stopped. Read [AGENTS.md](../AGENTS.md) first: its development rules, review guidelines and "Automated maintainers" rules still apply and win over anything here.

State recorded on 2026-12-09, at release 0.25.0 (`main` at the `release: publish TrustDex v0.25.0` commit).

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

- **npm publish of 0.25.0 is waiting** for the maintainer's `npm` environment approval. Until it is approved, npm's latest is 0.24.1 and the Slack update offer cannot see 0.25.0. (0.24.0 exists only as a GitHub release; its npm publish was cancelled on purpose and 0.24.1 superseded it.)
- **One-time setup on each maintainer machine** after 0.25.0 is on npm: run `trustdex init` once in a terminal (the first version with Slack updates has to be installed by hand), deploy the passkey Worker if not done, and register a passkey on each computer with `--setup-passkey`. Only the owner can do these steps.
- **Cloudflare Workers Builds check.** It is not a required check and does not block merges. It comes from an optional Git integration for the passkey Worker (root directory `examples/passkey-worker`, watch paths `examples/passkey-worker/*`, so most commits do not start a build). It once failed because its build token had been deleted or rolled; that was fixed by choosing a new token. If it happens again, fix it in the Cloudflare dashboard (Worker **Settings > Build > API token**, then retry), or turn the integration off. The Worker itself is deployed from that folder with `npx wrangler deploy`.
- **Open pull requests:** #181 was closed as superseded by #182. #168 (Dependabot `actions/setup-node` v7.1.0 to v7.2.0) was reviewed: the new pinned SHA matches the upstream `v7.2.0` tag, only the `uses:` lines change, and CI passes, so it is ready for the maintainer to merge as a `.github/` change. #90 (Sponsors button) is waiting on the maintainer.
- **Roadmap:** continue from the "Now" section of [ROADMAP.md](ROADMAP.md) (adversarial fixtures, output secret-freedom, path normalization) and issue #7 (immutable registry artifacts).
