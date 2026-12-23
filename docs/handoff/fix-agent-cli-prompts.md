# Handoff: fix/agent-cli-prompts (PR #260) — for TrustDex 0.27.9

Status on 2026-12-23: code done and pushed; full suite 835 passing locally; CI green on Ubuntu (Node 20/22/24),
Windows, CodeQL and identity. macOS job was still queued (it often gets cancelled in the queue: re-run failed jobs once).

## Done
- Prompt text given to an agent CLI (codex, gemini, claude, devin, opencode, …) is data: `agentPromptIndexes`
  in `src/guard/command-words.mjs`, used in `src/guard/index.mjs`. Real reads around the call still block.
- Stopped items carry `detail {program, match}`; `match` comes from `protectedEntry` in `src/guard/paths.mjs`
  (TrustDex's own list, never command text). Pending entry has `context {agent}`; no folder (secret-canary test).
- Plain titles per signal in `src/approval-window-page.mjs`; details in `src/gui/page.mjs`, `src/gui/server.mjs`.
- Tests: `test/agent-cli-prompts.test.mjs`. CHANGELOG (EN/KO) and docs/HANDOFF (EN/KO) updated.

## Left
1. Wait for macOS CI on #260 (re-run once if cancelled), mark ready, squash-merge.
2. Release PR titled `release: publish TrustDex v0.27.9` (bump package.json version, move Unreleased in both
   CHANGELOGs). release.yml tags and dispatches publish to the `npm` environment.
3. npm publish waits for the maintainer's approval by approval server passkey. Never approve or remove the lock yourself.
4. After publish: update the maintainer's Windows laptop (was 0.27.8) and check `trustdex doctor --test`.
5. Not checked: Codex/Gemini hooks in headless worker runs (no real CLIs in CI).

## Check
`npm test` (all), or `node --test test/agent-cli-prompts.test.mjs test/claude-hook.test.mjs test/secret-canary.test.mjs`.
