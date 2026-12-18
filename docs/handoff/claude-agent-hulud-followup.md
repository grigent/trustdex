# Handoff: claude/agent-hulud-followup

Follow-up to #199. One PR, removed before merge.

- [x] Guard: `claude plugin install|enable|update|marketplace add`, `gemini extensions install|link|enable|update` -> guard-tamper; writes under `~/.claude/plugins/`, `~/.gemini/extensions/`, project `.gemini/extensions/` -> guard-tamper; `*.code-workspace` writes -> persistence-change. Test in test/claude-hook.test.mjs.
- [ ] Advisories: kiki-agent / kiki-agent-lite 0.7.0 (same GHSA as 0.6.2), claude-code-privacy-guard 1.0.4 (GHSA-6wpm-6984-5wqg), @zebbern/hacktricks-mcp 0.3.0/0.3.2/0.3.4/0.3.6/0.3.8/0.3.9 (GHSA-pwmf-wpm2-3jgm). Tests in test/install-check.test.mjs; docs/INSTALL_CHECK(.ko).md table.
- [ ] Docs: CLAUDE_HOOK(.ko).md rows, CHANGELOG(.ko).md Unreleased.
- [ ] PR, CI, merge. Then release v0.25.3 (0.25.2 tag never made: release run failed at SBOM attest).
