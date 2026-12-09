# AGENTS.md

<p align="right">
  <strong>English</strong> | <a href="./AGENTS.ko.md">한국어</a>
</p>

TrustDex is a security-sensitive, local-first CLI. Changes should prefer small, auditable code over large dependency trees.

## Development rules

- Node.js 20+ only; prefer built-in Node modules.
- Do not add telemetry or network calls without an explicit design discussion.
- Never print secret values. Environment variable names may be reported; values must not be.
- Treat ALLOW as a high-confidence policy decision. When evidence is incomplete, prefer ASK or BLOCK.
- Never infer an "official" publisher from a name, logo, stars, popularity, or repository description.
- Provenance claims must include explicit evidence metadata and must state what "verified" means.
- A provenance assertion must never override a blocking capability signal.
- Security claims must describe exactly what is checked; do not imply that static inspection proves a tool is safe.
- Add tests for every new trust signal, policy rule, provenance adapter, and trust-record change.

## Review guidelines

Apply these when reviewing a TrustDex pull request, including automated `@codex review` runs. Treat a violation as a P0/P1 finding, not a style nit.

- Flag any change that can turn an ASK or BLOCK into ALLOW without new explicit evidence, or that lets missing, malformed, or unparseable input fall through to ALLOW.
- Flag any code path that can print, log, snapshot, or fingerprint a secret value (environment variable values, URL credentials, URL query values, private keys, tokens).
- Flag provenance or trust-store logic that infers publisher identity from names, branding, stars, or descriptions, or that lets a provenance claim override a blocking capability signal.
- Flag new network access outside the explicit `provenance`, `trust-source`, `check-install`, `claude-hook`, and `slack-approver` commands (`check-install` and `claude-hook` may contact only `registry.npmjs.org` and `pypi.org`, sending only parsed package names; `slack-approver` may contact only `slack.com`, sending only the stopped action's summary to the configured owner, and the configured `passkeyOrigin`, fetching only passkey answers by request id, and `registry.npmjs.org`, reading only TrustDex's own package metadata, provenance, and tarball for update offers), new runtime dependencies, and new `child_process` use in `bin/` or `src/` (the Slack approver's update runs only the verified package's own `init --yes`, and its hand-over runs only the installed copy the protected Claude Code hook names).
- Flag `slack-approver` update changes that offer or install a version without verified npm build provenance from the package's own repository and publish workflow, install one that is not newer, approve an update with a reaction instead of a phone code or passkey, take a version, URL, or command from Slack, or skip the registry digest check or the check that an existing versioned copy matches the package byte for byte.
- Flag passkey changes that accept a signature without checking the challenge, origin, relying-party hash, user-verified flag and a registered key on the computer, that trust the Worker's word instead of the signature, reuse a challenge across messages, or let an agent register a passkey or write the passkey file.
- Flag `slack-approver` changes that accept a reaction from anyone but the configured owner, let Slack approve `guard-tamper` or `unparseable-guarded-command` without a valid one-time phone code, accept a phone code that is reused, stale, edited, or not from the owner, let the code key be read, written, or created by an agent, move its state out of the protected approval state directory, or drop the hourly message limit.
- Flag install-check changes that let a missing, unparseable, or failed lookup become ALLOW, let an install-policy allowlist silence a BLOCK signal, `recent-release`, `publisher-changed`, or `provenance-dropped`, make `claude-hook` emit an `allow` decision or fail open for risky tools, let the agent obtain or forge a one-time approval (non-interactive `allow-once`, writes to the state directory, approvals not bound to the exact tool call), weaken the tamper, credential, agent-bypass, or startup-item guards without tests, or put command text, file contents, registry URLs, or credentials into output or approval state.
- Flag parser changes (MCP JSON, Codex TOML, `SKILL.md`, plugin manifests) that silently ignore unsupported syntax instead of failing closed.
- Flag IDE extension inspection that executes extension code, follows symlinks, reads outside the supplied directory, skips unregistered extension folders, accepts a trusted pin or deny entry without an exact version, lets `.obsolete` hide a registered extension, lets an unpinned extension reach ALLOW, or lets a policy overlay drop a deny-list entry or lower an IDE integrity signal below BLOCK.
- Flag any change that lets a Claude, Codex, Gemini, or Devin permission settings file or settings stack reach ALLOW under any policy; the minimum is ASK.
- Flag Claude settings inspection that retains permission specifiers, hook commands, credential-helper values, directory values, domains, or environment values. Only structural capability evidence and environment-variable names may be reported.
- Flag Codex settings inspection that retains writable-root paths or values from unrelated settings. Only the documented approval/sandbox enums, structural counts, and inspected boolean controls may be reported.
- Flag Devin settings inspection that retains rule scopes (commands, paths, URLs), MCP server or tool names, hook bodies, or the names of uninspected settings (the file path given on the command line is reported, as for the other adapters), or that accepts a permission rule or permission mode outside the documented forms instead of failing closed. Only the permission-mode enum, booleans, and counts may be reported.
- Flag Gemini settings inspection that retains tool names, commands, paths, hook bodies, or variable names from the settings, or the names of uninspected settings (the file path given on the command line is reported, as for the other adapters), or that lets a settings file reach ALLOW under any policy. Only the approval-mode enum, booleans, and counts may be reported.
- Flag permission posture snapshots that retain source paths, permission specifiers, writable paths, commands, domains, environment names or values, or unrelated setting values. Added autonomy or changed policy semantics must require review.
- Flag merged-settings logic that silently skips a supplied source, reverses documented precedence, retains source paths or values, or treats source-topology changes as unchanged.
- Flag provenance-permission bindings that retain permission specifiers or tool names, classify automatic grants to ASK/BLOCK sources as safely bound, or treat grant/provenance expansion as unchanged.
- Flag runtime-evidence code that discovers private state without explicit input, accepts raw tool lists or arbitrary fields, treats observed BLOCK/unconfigured servers as safe, or treats new exposure as unchanged.
- Flag runtime-attestation code that omits the inventory digest/runtime/capture metadata, accepts expired or stale evidence, accepts the wrong producer key, permits unverified evidence to appear matched, or prints private-key material.
- Flag signature, fingerprint, or snapshot schema changes that would let an old approval validate a changed configuration.
- Flag GitHub Actions changes that use an unpinned third-party action, widen `permissions`, or expose secrets to pull requests from forks.
- Flag a new input format, command, or output field that is not covered by the canary sweep in `test/secret-canary.test.mjs`.
- Flag decision-contract changes that add metadata, provenance evidence, environment names, or configuration values to `--decisions` output, that let a failed inspection exit without a BLOCK report, that let the exit code disagree with `decision`, or that change field meaning without a new `schemaVersion`.
- Flag policy validation changes that accept unknown fields or invalid actions instead of rejecting them.
- Flag a new trust signal, policy rule, provenance adapter, or trust-record change that has no test.
- Flag documentation that implies TrustDex proves a tool is safe or that "verified" means platform certification.

## Before opening a PR

```bash
npm test
npm run check
node ./bin/trustdex.mjs inspect ./examples/mcp.json \
  --pack strict \
  --policy ./examples/trustdex.policy.json
```

The example intentionally contains an unknown server, so the final command exits non-zero.

## Automated maintainers

These rules apply to coding agents that open or update pull requests in this repository.

- Use a GitHub noreply address as the commit author and committer. `Co-authored-by`, `Signed-off-by`, and other `*-by` trailers may name only noreply addresses; never add a personal address. The required `Commit identity` check enforces this.
- Work from [the roadmap](docs/ROADMAP.md): one focused pull request per item, with tests, and update the roadmap progress and both changelogs when the item lands.
- Open pull requests only; do not merge any pull request, including your own. The maintainer reviews and merges, and npm publishing waits for the maintainer's approval.
- Do not bump the version or open release pull requests, and do not change `.github/`, `scripts/`, `package.json`, or `AGENTS*.md` unless the task asks for it (see `.github/CODEOWNERS`).
- Never put machine-specific paths, host names, IP addresses, account or workspace IDs, email addresses, or other personal data in code, fixtures, documentation, commit messages, or pull request text. Use placeholders such as `/home/user`, `example.com`, and `203.0.113.10`.
- Do not copy content from other repositories the agent can access.
