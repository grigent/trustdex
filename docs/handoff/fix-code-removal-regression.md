# Handoff: fix/code-removal-regression — for TrustDex 0.27.10

2026-12-24: #261 (merged into 0.27.9) narrowed `REMOVAL_CODE_RE` in `src/guard/bulk.mjs` to stop false
positives, but it also let several real deletions of an agent settings folder through inline code. The 0.27.9
publish run (51486556015) was cancelled before the maintainer's approval, so 0.27.9 is tagged on GitHub but not on npm.

Done: the regex keeps #261's allowed cases and stops the missed ones again; tests in
`test/bypass-hardening.test.mjs` ("however the call is spelled"). Full suite 837 passing.

Left: merge this PR, release PR `release: publish TrustDex v0.27.10` (skip 0.27.9 like 0.27.6), wait for the maintainer's
approval server passkey on the publish run, then update the maintainer's Windows laptop from 0.27.8.

Check: `node --test test/bypass-hardening.test.mjs test/agent-cli-prompts.test.mjs`.
