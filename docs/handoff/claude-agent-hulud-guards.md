# Handoff: claude/agent-hulud-guards

Working note for this branch only; it is removed before the pull request merges.

Task: compare recent (December 2026) attacks on AI coding agents with what TrustDex blocks, and add what fits.

Done:
1. `src/malicious-advisories.jsonl`: PyPI `zotero-mcp-server` 0.18.1 (GHSA-997x-r2vh-w8r5). Test in `test/install-check.test.mjs`.
2. `src/guard/paths.mjs`: project `.gemini/settings.json` is agent config (guard-tamper); `.vscode/tasks.json` is a startup item (persistence-change). Test in `test/claude-hook.test.mjs`. Docs: `docs/CLAUDE_HOOK*.md`, both changelogs.

Next: open the pull request, wait for CI, then delete this file.

Tests run: `node --test test/install-check.test.mjs test/malicious-advisories.test.mjs test/claude-hook.test.mjs` plus the guard suites (grok-hook, bypass-hardening*, path-normalization, powershell-guard, hardening, gemini*, secret-canary, windows-policy).
