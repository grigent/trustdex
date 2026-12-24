# Compatibility matrix

<p align="right">
  <strong>English</strong> | <a href="./COMPATIBILITY.ko.md">한국어</a>
</p>

This page lists what TrustDex is tested against. Every row is backed by a test file in this repository, and `test/compatibility.test.mjs` fails if a row names a command, test, or example that does not exist, or if the platform table differs from the CI matrix.

## Platforms

| OS | Node.js |
| --- | --- |
| Linux (`ubuntu-latest`) | 20, 22, 24 |
| Windows (`windows-latest`) | 22 |
| macOS (`macos-15-intel`) | 22 |

Node.js 20 is the minimum supported version. `trustdex init` sets up the Claude Code hook on macOS, Linux, and Windows (Windows needs Git for Windows). It sets up the Gemini CLI and Codex hooks (`--agent gemini`, `--agent codex`, `--agent all`) on macOS, Linux, and Windows; on Windows they run a `.cmd` launcher in cmd.exe or PowerShell and work in user folders with spaces or non-English letters (not with `%`, `$`, `&`, quotes or brackets in the name). The Cursor hook (`--agent cursor`) is written to `~/.cursor/hooks.json` as a `preToolUse` entry with `"failClosed": true`; on Windows Cursor runs it through PowerShell with the same `.cmd` launcher. If you use Node.js 26, use 26.15.1 or later (GHSA-x786-6gw9-p85p); `trustdex doctor` warns otherwise.

## Inputs

| Input | Commands | Tests | ID |
| --- | --- | --- | --- |
| Generic MCP JSON (`mcpServers` / `servers`) | `inspect`, `gate`, `snapshot`, `diff`, `approve`, `recheck` | `test/policy.test.mjs`, `test/hardening.test.mjs`, `test/research-fixtures.test.mjs` | `mcp-json` |
| Claude Code `.mcp.json` and Claude Desktop `mcpServers` | `inspect-claude`, `gate-claude`, `snapshot-claude`, `approve-claude`, `recheck-claude` | `test/claude.test.mjs` | `claude-mcp` |
| Devin CLI `mcp_config.json` | `inspect-devin`, `gate-devin`, `snapshot-devin`, `approve-devin`, `recheck-devin` | `test/devin.test.mjs` | `devin-mcp` |
| Gemini CLI `mcpServers` | `inspect-gemini`, `gate-gemini`, `snapshot-gemini`, `approve-gemini`, `recheck-gemini` | `test/gemini.test.mjs` | `gemini-mcp` |
| Devin CLI `config.json` permission rules | `inspect-devin-settings` | `test/devin-settings.test.mjs` | `devin-settings` |
| Gemini CLI `settings.json` permission settings | `inspect-gemini-settings` | `test/gemini-settings.test.mjs` | `gemini-settings` |
| Claude Code settings files and merged stacks | `inspect-claude-settings`, `inspect-claude-settings-stack`, `snapshot-claude-settings`, `snapshot-claude-settings-stack`, `diff-permissions` | `test/claude-settings.test.mjs`, `test/settings-stack.test.mjs`, `test/posture.test.mjs` | `claude-settings` |
| Claude Code `PreToolUse` hook | `claude-hook`, `init`, `allow-once` | `test/claude-hook.test.mjs`, `test/init.test.mjs` | `claude-hook` |
| Gemini CLI `BeforeTool` hook (`~/.gemini/settings.json`) | `gemini-hook`, `init`, `allow-once` | `test/gemini-hook.test.mjs`, `test/init-all.test.mjs` | `gemini-hook` |
| Codex `PreToolUse` hook (`~/.codex/hooks.json`) | `codex-hook`, `init`, `allow-once` | `test/codex-hook.test.mjs`, `test/init-all.test.mjs` | `codex-hook` |
| Codex `config.toml` MCP servers | `inspect-codex`, `gate-codex`, `snapshot-codex`, `approve-codex`, `recheck-codex` | `test/codex-toml.test.mjs`, `test/codex-review.test.mjs` | `codex-toml` |
| Codex approval and sandbox settings and merged stacks | `inspect-codex-settings`, `inspect-codex-settings-stack`, `snapshot-codex-settings`, `snapshot-codex-settings-stack` | `test/codex-settings.test.mjs`, `test/settings-stack.test.mjs` | `codex-settings` |
| MCP provenance bound to automatic grants (Claude, Codex) | `snapshot-claude-bindings`, `snapshot-codex-bindings`, `diff-bindings` | `test/bindings.test.mjs` | `bindings` |
| Explicit runtime tool inventory (`claude`, `codex`) | `inventory-claude-init`, `inventory-codex-mcp-status`, `snapshot-runtime-tools`, `diff-runtime-tools`, `sign-runtime-inventory`, `verify-runtime-inventory` | `test/claude-runtime-inventory.test.mjs`, `test/codex-runtime-inventory.test.mjs`, `test/runtime-evidence.test.mjs`, `test/runtime-attestation.test.mjs`, `test/keyset.test.mjs` | `runtime-evidence` |
| `SKILL.md` skill files | `inspect-skill` | `test/v02.test.mjs`, `test/research-fixtures.test.mjs` | `skill` |
| Plugin manifests (`plugin.json`) | `inspect-plugin` | `test/v02.test.mjs`, `test/research-fixtures.test.mjs` | `plugin` |
| VS Code-compatible extension directories (VS Code, Cursor, Remote) | `inspect-ide-extensions`, `snapshot-ide-extensions`, `approve-ide-extensions`, `recheck-ide-extensions` | `test/ide-extensions.test.mjs` | `ide-extensions` |
| npm and PyPI install commands (`registry.npmjs.org`, `pypi.org`) | `check-install` | `test/install-check.test.mjs` | `install-npm-pypi` |
| Online provenance: GitHub, npm, MCP Registry | `provenance`, `trust-source` | `test/integrity.test.mjs`, `test/v03.test.mjs` | `provenance` |

## What "compatible" means here

- TrustDex is tested against **configuration formats**, using the fixtures in this repository. It is not run against releases of Claude Code, Claude Desktop, Codex, Devin CLI, Gemini CLI, VS Code, or Cursor, so no runtime version is certified.
- Each adapter accepts the fields its documentation page lists. A field, transport, or syntax outside that list fails closed (an error, or an ASK/BLOCK signal). If a runtime adds a setting, TrustDex rejects or flags it until an adapter release covers it.
- The Gemini CLI and Codex hooks are tested against the documented hook input and output shapes, not against Gemini CLI or Codex releases. The Gemini CLI hook checks `run_shell_command`, `read_file`, `read_many_files`, `write_file`, `replace`, `glob`, `grep_search` (and its old name `search_file_content`), `list_directory`, and every MCP tool. The Codex hook checks shell commands (`Bash`), `apply_patch` (every file a patch adds, updates, deletes, or moves to), and every MCP tool. Neither runtime supports an "ask" answer from a hook, so both hooks only deny: a risky call is denied and a person can allow it once with `trustdex allow-once <code>`. A call the hook cannot check is denied too. Codex runs a new hook only after you trust it once with `/hooks`; that step happens inside Codex and is not tested here. Not covered: Devin CLI hooks (`.devin/hooks.v1.json`), and Cursor hooks (`~/.cursor/hooks.json`). TrustDex only stops agents from editing those hook files.
- Runtime evidence accepts the runtime names `claude` and `codex` in an inventory that an authorized integration supplies. TrustDex ships no adapter that reads a running agent. `inventory-claude-init` converts a `system/init` event that you captured from Claude Code's documented `--output-format stream-json`; it is tested against the documented event shape, not against Claude Code releases. `inventory-codex-mcp-status` converts an `mcpServerStatus/list` exchange (requests and responses) that you captured from the documented `codex app-server` protocol; it is tested against the published response schema, not against Codex releases. Gemini CLI and Devin document no machine-readable list of a session's MCP servers and tools, so no converter exists for them.
- Online adapters depend on the public response format of `api.github.com`, `registry.npmjs.org`, `pypi.org`, and the MCP Registry. They are tested with recorded-shape fixtures, not live requests.

## Reporting a mismatch

If a current runtime writes a configuration that TrustDex rejects, open an issue with the field name and the runtime version. Do not include secrets or private endpoints.
