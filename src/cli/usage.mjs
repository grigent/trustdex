import { VERSION } from './common.mjs';

export function usage() {
  console.log(`TrustDex v${VERSION}

Usage:
  trustdex inspect <mcp.json> [--pack strict|official-first|development]
      [--policy policy.json] [--trust-store trust-store.json] [--json]

  trustdex scan-repo [dir] [--json]
      Check a cloned repository before opening it with an AI agent or editor: agent hooks
      (Claude Code, Codex, Gemini CLI, Cursor, Devin CLI), MCP servers, VS Code tasks that run
      on folder open, always-applied Cursor rules that ask for a command, and shipped git
      hooks. Offline and read-only; symlinks are not followed and no values are printed.
      Exit 0 nothing found, 1 ASK, 2 BLOCK.

  trustdex scan-skills [project-dir] [--json]
      Check every skill installed for Claude Code, Cursor, Codex, Gemini CLI, Windsurf,
      Cline, OpenCode and Grok (home folder, the project folder, and Claude Code plugins)
      for known malicious skills such as the LeaderboardCoup campaign, hidden loaders, and
      instructions to run code on install. On Windows it also looks for the files that
      campaign's password stealer leaves. Offline and read-only. Exit 0 nothing found,
      1 ASK, 2 BLOCK.

  trustdex inspect-skill <SKILL.md> [--pack ...] [--policy policy.json] [--json]
  trustdex inspect-plugin <plugin.json> [--pack ...] [--policy policy.json] [--json]
  trustdex inspect-ide-extensions <extensions-dir> [--pack ...] [--policy policy.json] [--json]
  trustdex snapshot-ide-extensions <extensions-dir> --out snapshot.json [--pack ...]
  trustdex approve-ide-extensions <extensions-dir> --private key.pem --dir review [--pack ...]
  trustdex recheck-ide-extensions <extensions-dir> --review-dir review
      (--public key.pem | --keyset keyset.json) [--json]
      IDE extension commands read a VS Code-compatible extensions directory you name
      (for example ~/.vscode/extensions or ~/.cursor/extensions). Nothing is executed.
  trustdex inspect-codex <config.toml> [--pack ...] [--policy policy.json]
      [--trust-store trust-store.json] [--json]
  trustdex inspect-codex-settings <config.toml> [--pack ...] [--policy policy.json] [--json]
  trustdex snapshot-codex-settings <config.toml> --out posture.json [--pack ...]
  trustdex inspect-codex-settings-stack [--system file] [--managed file] [--user file]
      [--profile file] [--project file ...] [--cli file] [--legacy-managed file] [--json]
  trustdex snapshot-codex-settings-stack [same source flags] --out posture.json

  trustdex gate <mcp.json> --out gated.json [--pack ...] [--policy policy.json]
      [--trust-store trust-store.json] [--include-ask] [--json]
  trustdex gate-codex <config.toml> --out gated.toml [--pack ...] [--policy policy.json]
      [--trust-store trust-store.json] [--include-ask]
  trustdex snapshot-codex <config.toml> --out snapshot.json [--pack ...]
  trustdex approve-codex <config.toml> --private key.pem --dir review [--pack ...]
  trustdex recheck-codex <config.toml> --review-dir review
      (--public key.pem | --keyset keyset.json) [--json]

  trustdex inspect-claude <.mcp.json> [--pack ...] [--policy policy.json] [--json]
  trustdex inspect-claude-settings <settings.json> [--pack ...] [--policy policy.json] [--json]
  trustdex snapshot-claude-settings <settings.json> --out posture.json [--pack ...]
  trustdex inspect-claude-settings-stack [--user file] [--project file] [--local file]
      [--session file] [--managed file] [--json]
  trustdex snapshot-claude-settings-stack [same source flags] --out posture.json
  trustdex snapshot-claude-bindings <.mcp.json> --settings file --out bindings.json
      [--trust-store trust-store.json] [--pack ...]
  trustdex snapshot-claude-bindings <.mcp.json> [Claude stack source flags]
      --out bindings.json [--trust-store trust-store.json] [--pack ...]
  trustdex gate-claude <.mcp.json> --out gated.json [--pack ...] [--policy policy.json]
  trustdex snapshot-claude <.mcp.json> --out snapshot.json [--pack ...]
  trustdex approve-claude <.mcp.json> --private key.pem --dir review [--pack ...]
  trustdex recheck-claude <.mcp.json> --review-dir review
  trustdex inspect-devin <mcp_config.json> [--pack ...] [--policy policy.json] [--json]
  trustdex gate-devin <mcp_config.json> --out gated.json [--pack ...] [--policy policy.json]
  trustdex snapshot-devin <mcp_config.json> --out snapshot.json [--pack ...]
  trustdex approve-devin <mcp_config.json> --private key.pem --dir review [--pack ...]
  trustdex recheck-devin <mcp_config.json> --review-dir review
  trustdex inspect-gemini <mcpServers.json> [--pack ...] [--policy policy.json] [--json]
  trustdex inspect-gemini-settings <settings.json> [--pack ...] [--policy policy.json] [--json]
  trustdex inspect-devin-settings <config.json> [--pack ...] [--policy policy.json] [--json]
  trustdex gate-gemini <mcpServers.json> --out gated.json [--pack ...] [--policy policy.json]
  trustdex snapshot-gemini <mcpServers.json> --out snapshot.json [--pack ...]
  trustdex approve-gemini <mcpServers.json> --private key.pem --dir review [--pack ...]
  trustdex recheck-gemini <mcpServers.json> --review-dir review
      (--public key.pem | --keyset keyset.json) [--json]
  Claude MCP commands accept the same policy/trust-store flags as their generic counterparts.

  trustdex provenance github <owner/repo> [--json]
  trustdex provenance github-release <owner/repo> [--json]
  trustdex provenance npm <package> [--json]
  trustdex provenance mcp <namespace/server> [--json]
  trustdex trust-source github <owner/repo> --publisher <name> --out trust-store.json
  trustdex trust-source github-release <owner/repo> --publisher <name> --out trust-store.json
  trustdex trust-source npm <package> --publisher <name> --out trust-store.json
      [--artifact downloaded-package.tgz]
  trustdex trust-source mcp <namespace/server> --publisher <name> --out trust-store.json
      [--artifact downloaded-package]

  trustdex approve <mcp.json> --private trustdex-private.pem --dir .trustdex/review
      [--pack ...] [--policy policy.json] [--trust-store trust-store.json]
  trustdex recheck <mcp.json> --review-dir .trustdex/review
      (--public trustdex-public.pem | --keyset keyset.json) [--json]

  trustdex snapshot <mcp.json> --out snapshot.json [--pack ...]
      [--policy policy.json] [--trust-store trust-store.json]

  trustdex diff <before.json> <after.json> [--json] [--color|--no-color]
  trustdex diff-permissions <before.json> <after.json> [--json]
  trustdex snapshot-codex-bindings <config.toml> --out bindings.json
      [--trust-store trust-store.json] [--pack ...]
  trustdex diff-bindings <before.json> <after.json> [--json]
  trustdex inventory-claude-init <stream.jsonl> --out inventory.json
  trustdex inventory-codex-mcp-status <exchange.jsonl> --out inventory.json
  trustdex snapshot-runtime-tools <bindings.json> <inventory.json> --out runtime.json
      [--attestation attestation.json (--public key.pem | --keyset keyset.json)]
      [--max-age-seconds n]
      [--require-authenticated]
  trustdex diff-runtime-tools <before.json> <after.json> [--json]
  trustdex sign-runtime-inventory <inventory.json> --private key.pem --out attestation.json
      [--ttl-seconds 300]
  trustdex verify-runtime-inventory <inventory.json> --attestation attestation.json
      (--public key.pem | --keyset keyset.json) [--max-age-seconds n] [--json]
  trustdex policy <strict|official-first|development>

  trustdex check-install "<shell command>" [--install-policy policy.json] [--json]
      Parse npm/pnpm/yarn/bun/npx and pip/uv/uvx/pipx/poetry/pdm install commands and
      curl|sh pipelines, then look up each registry package on registry.npmjs.org or
      pypi.org (explicit network lookup; only package names are sent).
  trustdex init [--agent claude|codex|gemini|cursor|all] [--dry-run] [--strict] [--yes] [--uninstall]
      Set up the Claude Code hook in one step (macOS, Linux and Windows): copy this TrustDex to
      ~/.local/share/trustdex/<version>, add a trustdex command, create an install policy
      if missing, and add the hook to ~/.claude/settings.json (backed up first). Shows the
      plan and asks for "yes". --strict denies risky actions instead of asking.
      --agent gemini adds a Gemini CLI BeforeTool hook to ~/.gemini/settings.json instead
      (macOS, Linux and Windows); Gemini CLI has no ask answer, so risky actions are denied.
      --agent all sets up every agent found (Claude Code, and Codex, Gemini CLI or Cursor
      when their settings folder exists) after one yes.
      --agent codex adds a Codex PreToolUse hook to ~/.codex/hooks.json (trust it once with
      /hooks in Codex); risky actions are denied, as Codex has no ask answer either.
      --agent cursor adds a Cursor preToolUse hook, marked failClosed, to
      ~/.cursor/hooks.json; risky actions are denied, as Cursor does not enforce ask.
  trustdex doctor [--test] [--json]
      Check, without changing anything, whether TrustDex is protecting each AI agent on
      this computer (Claude Code, Codex, Gemini CLI, Cursor): OK, MISSING, BROKEN or OUTDATED, with
      the command that fixes each problem. --test also runs each hook once with a harmless
      action and once with a private-key read (nothing real is read). Exits 1 when
      something needs attention.
  trustdex gui [--no-open]
      Open a simple local screen in your browser (no terminal needed afterwards): check
      protection, set up an agent after you confirm the plan, see actions waiting for
      approval (approve them in your own terminal or Slack), and check a cloned project
      folder. Only this computer can reach it (127.0.0.1, a one-time key); it never removes
      or loosens protection, and stops after 30 minutes without use or with Ctrl+C.
  trustdex codex-hook [--install-policy policy.json] [--state-dir dir] [--protect path ...]
      Codex PreToolUse hook with the same checks as claude-hook for shell commands,
      apply_patch (each file it touches) and MCP tools. Calls it cannot check are denied.
  trustdex cursor-hook [--install-policy policy.json] [--state-dir dir] [--protect path ...]
      Cursor preToolUse hook with the same checks as claude-hook for Shell, Read, Write,
      Delete, Grep and MCP tools, answered in Cursor's JSON format. Calls it cannot check
      are denied.
  trustdex gemini-hook [--install-policy policy.json] [--state-dir dir] [--protect path ...]
      Gemini CLI BeforeTool hook with the same checks as claude-hook, answered in Gemini
      CLI's JSON format. Calls it cannot check are denied.
  trustdex claude-hook [--install-policy policy.json] [--on-risk deny|ask]
      [--state-dir dir] [--protect path ...]
      Claude Code PreToolUse hook for Bash, Read, Grep, Glob, Write, Edit, MultiEdit and
      NotebookEdit. Stops risky package installs, changes to agent settings or TrustDex
      itself, credential-store access, AI agents launched without guardrails, and startup
      items. It never approves anything; by default a stopped action can only be allowed
      once by a person with trustdex allow-once (see docs/CLAUDE_HOOK.md).
  trustdex approval-setup [--state-dir dir]
      Register this computer's fingerprint, face or PIN (Windows Hello or Touch ID) once.
      After that, the window that opens when TrustDex stops something can allow the
      action once, but only with your fingerprint, face or PIN. Run it in your own terminal.
  trustdex remote-setup --server https://computer-side.example[:port] --site https://approval-page.example [--name this-computer]
      Turn on approval from your phone (off by default): when TrustDex stops something,
      your approval server sends you a link, and you allow it once with your phone's
      passkey (Face ID, Touch ID or PIN). Run it in your own terminal. See docs/REMOTE_APPROVAL.md.
  trustdex allow-once <code> | --list [--state-dir dir]
      Allow one stopped action once within an hour. Requires an interactive terminal.
  trustdex slack-approver --config slack-approver.json [--state-dir dir] [--once]
      Send each stopped action to the owner on Slack and record the approval when the
      owner reacts with a check mark, or replies with a phone code (approveWith). Without
      codes, changes to agent settings or TrustDex itself stay terminal-only (see
      docs/SLACK_APPROVER.md).
  trustdex slack-approver --config slack-approver.json --setup-code [--replace]
      Make the authenticator-app key for phone codes. Run it in your own terminal.
  trustdex slack-approver --config slack-approver.json --setup-passkey [--name label]
      Register a phone passkey (Face ID) for one-tap approval links, using the page you
      deployed from examples/passkey-worker. Run it in your own terminal.

  trustdex keygen --private trustdex-private.pem --public trustdex-public.pem
  trustdex sign <snapshot.json> --private trustdex-private.pem --out trust-record.json
      [--policy policy.json] [--source-ref <ref>]
  trustdex verify <trust-record.json> (--public trustdex-public.pem | --keyset keyset.json)
      [--snapshot snapshot.json] [--policy policy.json]
  trustdex key-id <public.pem>
      Print the SHA-256 key ID used in trustdex-keyset files and runtime attestations.

Verifying commands accept --keyset keyset.json instead of --public: a trustdex-keyset v1
allowlist with key purposes, validity windows, rotation, and revocations
(see docs/RUNTIME_EVIDENCE.md). Giving both flags is an error.

Inspection commands (inspect, inspect-*) accept --decisions to print the versioned
trustdex-decisions JSON contract for agents and automation (see docs/AGENT_INTEGRATION.md).

Most commands are local-only. The provenance and trust-source commands perform explicit
network lookups to GitHub or npm, and check-install and claude-hook look up packages on
the public npm registry and PyPI, only when you invoke them.`);
}
