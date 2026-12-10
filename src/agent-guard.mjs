// Guards for agent tool calls beyond package installs.
//
// These checks look at a Claude Code tool call (Bash command, file read/write) and
// report signals for actions that an inattentive approval should never let
// through:
//
// - guard-tamper: changing agent settings, MCP configuration, TrustDex itself,
//   its policy or approval state (a disabled gate protects nothing)
// - secret-access: reading credential stores (SSH keys, cloud and registry
//   tokens, keychains, browser login data)
// - agent-permission-bypass: launching an AI coding CLI with its permission or
//   sandbox checks turned off, as the 2025 Nx "s1ngularity" malware did
// - persistence-change: login items, launch agents, cron, shell startup files
// - remote-secret-access / remote-config-change: over SSH, reading files that
//   look like secrets, or changing server settings, secret files, SSH keys or
//   scheduled jobs
//
// Matching is static and conservative. It cannot follow arbitrary code (for
// example a Python script that builds a path at run time), so it is one layer
// next to sandboxing and least-privilege credentials, not a replacement.

// The code lives in src/guard/; this module keeps the public entry point.

export { GUARD_SIGNAL_ACTIONS, signalItem } from './guard/signals.mjs';
export { canonicalGuardPath, classifyPath, guardPaths, toPosix, usesWindowsPaths } from './guard/paths.mjs';
export { startsAgentWithoutGuardrails } from './guard/agent-bypass.mjs';
export { sshRemote } from './guard/ssh-host.mjs';
export { guardBashCommand, guardFileTool } from './guard/index.mjs';
export { guardMcpTool, mcpToolOnlyReads } from './guard/mcp.mjs';
