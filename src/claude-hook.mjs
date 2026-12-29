// Claude Code PreToolUse hook.
//
// Combines the pre-install package checks with the agent guards and turns the
// result into a hook decision:
//
// - nothing risky: no output, so Claude Code's normal permission flow continues.
//   TrustDex never approves anything by itself.
// - risky (default "deny" mode): the call is denied with plain-language reasons.
//   Approvable calls get a one-time approval code that a person can redeem with
//   `trustdex allow-once <code>` in an interactive terminal. A permission dialog
//   is one click away from "allow"; people approve them without reading,
//   especially after turning prompts off because they are tiring. Risky
//   actions therefore never become a dialog by default.
// - "ask" mode (--on-risk ask): ASK-level findings become Claude Code's own
//   permission dialog instead; BLOCK-level findings are still denied.

import { codexDenial, normalizeCodexInput } from './codex-hook.mjs';
import { cursorDenial, normalizeCursorInput } from './cursor-hook.mjs';
import { geminiDenial, isGeminiHookInput, normalizeGeminiInput } from './gemini-hook.mjs';
import { evaluateInstallCommand, overallAction } from './install-check.mjs';
import crypto from 'node:crypto';
import nodePath from 'node:path';

import { guardBashCommand, guardFileTool, guardMcpTool, guardPaths, signalItem, toPosix } from './agent-guard.mjs';
import { actionDigest } from './approvals.mjs';
import { mentionsPackageTool } from './install-command.mjs';
import { MAX_DISPLAY_NAME, displayText, plainStopLine } from './messages.mjs';
import { guardPowerShellCommand } from './powershell-guard.mjs';
import { skillRunItems } from './guard/skill-run.mjs';

const posixPath = nodePath.posix;

export const HOOK_TOOLS = ['Bash', 'PowerShell', 'Read', 'Grep', 'Glob', 'Write', 'Edit', 'MultiEdit', 'NotebookEdit'];

// MCP tools that add an emoji reaction in Slack. The Slack approver records an
// approval when the owner's account reacts with ✅; an agent holding a Slack
// connection that acts as the owner could otherwise approve its own stopped
// action. Matched by name: mcp__<server with "slack">__<tool that adds a reaction>.
export function isSlackReactionTool(toolName) {
  const match = /^mcp__(.+?)__(.+)$/i.exec(String(toolName || ''));
  if (!match || !/slack/i.test(match[1] + match[2])) return false;
  const tool = match[2];
  return /react/i.test(tool) && !/(?:^|_)(?:get|list|read|search|remove|delete)(?:_|$)/i.test(tool);
}

export function isMcpTool(toolName) {
  return /^mcp__.+?__.+$/i.test(String(toolName || ''));
}

export function isSlackTool(toolName) {
  const match = /^mcp__(.+?)__(.+)$/i.exec(String(toolName || ''));
  return Boolean(match && /slack/i.test(match[1] + match[2]));
}

// A Slack tool posting, as the user, a message that is only a 6-digit number (optionally
// followed by "today" or "오늘"): that is how a phone code approves a stopped action in
// the Slack approver. Codes are for the person to type.
export function slackCodeMessage(toolName, toolInput) {
  if (!isSlackTool(toolName) || /(?:^|_)(?:get|list|read|search)(?:_|$)/i.test(toolName)) return false;
  const seen = new Set();
  const visit = (value, depth) => {
    if (typeof value === 'string') return /^\s*\d{3}\s?\d{3}(?:\s+(?:today|오늘))?\s*$/i.test(value);
    if (!value || typeof value !== 'object' || depth > 4 || seen.has(value)) return false;
    seen.add(value);
    return Object.values(value).some((item) => visit(item, depth + 1));
  };
  return visit(toolInput, 0);
}

// Grok Build (github.com/xai-org/grok-build) also runs the hooks in
// ~/.claude/settings.json, for Claude Code compatibility. Its hook matcher maps
// the Claude tool names above to its own tools
// (crates/codegen/xai-grok-tools/src/types/claude_alias.rs), and its stdin uses
// camelCase keys: `toolName`, `toolInput`, and a top-level `toolInputTruncated`
// (crates/codegen/xai-grok-pager/docs/user-guide/10-hooks.md). Each Grok tool is
// checked as the Claude tool with the same effect. Field names come from the
// tool input structs under crates/codegen/xai-grok-tools/src/implementations/;
// each entry lists the Grok field names to read, in order.
const GROK_TOOLS = {
  // grok_build/bash/mod.rs (BashToolInput)
  run_terminal_command: { tool: 'Bash', fields: { command: ['command'] }, required: 'command' },
  // grok_build/read_file/mod.rs (ReadFileInput: `path` is serialized as `target_file`)
  read_file: { tool: 'Read', fields: { file_path: ['target_file', 'file_path', 'path'] }, required: 'file_path' },
  // grok_build_hashline/read_file.rs
  hashline_read: { tool: 'Read', fields: { file_path: ['target_file', 'file_path', 'path'] }, required: 'file_path' },
  // opencode/write/mod.rs (WriteInput)
  write: { tool: 'Write', fields: { file_path: ['file_path'], content: ['content'] }, required: 'file_path' },
  // grok_build/search_replace/mod.rs (SearchReplaceInput)
  search_replace: {
    tool: 'Edit',
    fields: { file_path: ['file_path'], old_string: ['old_string'], new_string: ['new_string'], replace_all: ['replace_all'] },
    required: 'file_path'
  },
  // grok_build_hashline/edit/types.rs (HashlineEditInput: file_path and a list of edits)
  hashline_edit: { tool: 'MultiEdit', fields: { file_path: ['file_path'], edits: ['edits'] }, required: 'file_path' },
  // grok_build/grep/mod.rs (GrepSearchInput: path is optional, as in Claude's Grep)
  grep: { tool: 'Grep', fields: { pattern: ['pattern'], path: ['path'], glob: ['glob'] } },
  // grok_build_hashline/grep.rs
  hashline_grep: { tool: 'Grep', fields: { pattern: ['pattern'], path: ['path'], glob: ['glob'] } },
  // grok_build/list_dir/mod.rs (ListDirInput)
  list_dir: { tool: 'Glob', fields: { path: ['target_directory', 'path'] }, required: 'path' }
};

const GROK_PROBLEMS = {
  'unknown-tool': 'TrustDex does not know this Grok Build tool, so it cannot check what it reads, writes, or runs.',
  'missing-input': 'The Grok Build tool call has no readable input.',
  'truncated-input': 'Grok Build cut the tool input short before sending it to the hook, so TrustDex cannot see the whole action.',
  'missing-field': 'The Grok Build tool call is missing the path or command TrustDex needs to check it.'
};

// Claude Code input passes through unchanged. Grok Build input becomes the same
// shape, with a `grok` record of the original tool and of anything that keeps it
// from being checked. On Windows Grok's terminal tool may run the command in Git
// Bash, PowerShell, or cmd.exe, so both shell guards are applied there.
export function normalizeHookInput(input, { platform = process.platform, agent = null } = {}) {
  // Codex input has Claude Code's shape, so only the codex-hook command reads it as Codex.
  if (agent === 'codex' && input && typeof input === 'object' && typeof input.tool_name === 'string') return normalizeCodexInput(input, { platform });
  // Cursor input is read as Cursor only by the cursor-hook command.
  if (agent === 'cursor' && input && typeof input === 'object' && !Array.isArray(input)) return normalizeCursorInput(input, { platform });
  if (isGeminiHookInput(input)) return normalizeGeminiInput(input, { platform });
  if (!input || typeof input !== 'object' || typeof input.tool_name === 'string' || typeof input.toolName !== 'string') {
    return input;
  }
  const grokTool = input.toolName;
  // Grok Build MCP tools keep their mcp__server__tool name and their own input fields.
  if (/^mcp__.+?__.+$/i.test(grokTool)) {
    const raw = input.toolInput && typeof input.toolInput === 'object' && !Array.isArray(input.toolInput) ? input.toolInput : null;
    const truncated = input.toolInputTruncated !== false && input.toolInputTruncated !== undefined;
    const cwd = typeof input.cwd === 'string' ? input.cwd : typeof input.workspaceRoot === 'string' ? input.workspaceRoot : undefined;
    return {
      tool_name: grokTool,
      tool_input: raw ?? {},
      ...(cwd !== undefined ? { cwd } : {}),
      grok: { tool: grokTool, problem: !raw ? 'missing-input' : truncated ? 'truncated-input' : null, powershellToo: false }
    };
  }
  const spec = Object.hasOwn(GROK_TOOLS, grokTool) ? GROK_TOOLS[grokTool] : null;
  const raw = input.toolInput && typeof input.toolInput === 'object' && !Array.isArray(input.toolInput) ? input.toolInput : null;
  const cwd = typeof input.cwd === 'string' ? input.cwd : typeof input.workspaceRoot === 'string' ? input.workspaceRoot : undefined;
  const toolInput = {};
  if (spec && raw) {
    for (const [field, sources] of Object.entries(spec.fields)) {
      const source = sources.find((name) => raw[name] !== undefined);
      if (source !== undefined) toolInput[field] = raw[source];
    }
  }
  let problem = null;
  if (!spec) problem = 'unknown-tool';
  else if (!raw) problem = 'missing-input';
  else if (input.toolInputTruncated !== false && input.toolInputTruncated !== undefined) problem = 'truncated-input';
  else if (spec.required && (typeof toolInput[spec.required] !== 'string' || !toolInput[spec.required].trim())) problem = 'missing-field';
  return {
    tool_name: spec ? spec.tool : 'Grok',
    tool_input: toolInput,
    ...(cwd !== undefined ? { cwd } : {}),
    grok: { tool: grokTool, problem, powershellToo: spec?.tool === 'Bash' && platform === 'win32' }
  };
}

function grokDenial(grok, lang) {
  return {
    hookSpecificOutput: {
      hookEventName: 'PreToolUse',
      permissionDecision: 'deny',
      permissionDecisionReason: [
        plainStopLine({ kind: 'unchecked', next: 'update', lang }),
        `TrustDex stopped this Grok Build action (${Object.hasOwn(GROK_TOOLS, grok.tool) ? grok.tool : 'an unrecognized tool'}) because it could not check it.`,
        GROK_PROBLEMS[grok.problem],
        'Do not retry it in another form or work around this check. Tell the user; TrustDex may need an update for this Grok Build version.'
      ].join('\n')
    }
  };
}

// Package findings that an approval may cover by name for a day: they concern one
// exact package version, not the command around it.
const ITEM_SCOPED_SIGNALS = new Set([
  'recent-release', 'new-package', 'install-scripts', 'source-build', 'publisher-changed',
  'provenance-dropped', 'deprecated', 'yanked', 'similar-to-popular'
]);

// ASK-level guard findings about routine maintenance that one approval may cover
// as a kind of work for a short time, instead of one exact command.
export const SIGNAL_SCOPED = new Set(['persistence-change', 'remote-secret-access', 'remote-config-change']);

export function itemApprovalKeys(items) {
  const risky = items.filter((item) => item.action !== 'allow');
  if (!risky.length) return null;
  const keys = [];
  for (const item of risky) {
    if (item.action === 'block') return null;
    if (item.signals.length && item.signals.every((signal) => SIGNAL_SCOPED.has(signal))) {
      // Remote findings are scoped to their host.
      for (const signal of item.signals) keys.push(`signal:${signal}${item.scope ? `@${item.scope}` : ''}`);
      continue;
    }
    if (!/^(?:npm|pypi):[^:\s]+@[^\s]+$/.test(item.name)) return null;
    for (const signal of item.signals) {
      if (!ITEM_SCOPED_SIGNALS.has(signal) && signal !== 'install-scripts-disabled') return null;
      if (ITEM_SCOPED_SIGNALS.has(signal)) keys.push(`${item.name}#${signal}`);
    }
  }
  return keys.length ? [...new Set(keys)] : null;
}

function scopeText(keys) {
  const parts = [];
  if (keys.some((key) => !key.startsWith('signal:'))) parts.push('these exact package versions for 24 hours');
  if (keys.includes('signal:persistence-change')) parts.push('changes to startup items and scheduled jobs for 1 hour');
  const hosts = (prefix) => [...new Set(keys.filter((key) => key.startsWith(prefix)).map((key) => displayText(key.slice(prefix.length), MAX_DISPLAY_NAME)))].join(', ');
  if (hosts('signal:remote-secret-access@')) parts.push(`reading secret files on ${hosts('signal:remote-secret-access@')} over SSH for 1 hour`);
  if (hosts('signal:remote-config-change@')) parts.push(`changing settings and secret files on ${hosts('signal:remote-config-change@')} over SSH for 1 hour`);
  return `That allows ${parts.join(' and ')}, in any command.`;
}

function reasonText(items, code, itemKeys, { paused = false, lang, windowOpen = false } = {}) {
  const itemScoped = Array.isArray(itemKeys) && itemKeys.length > 0;
  const packageScoped = itemScoped && itemKeys.some((key) => !key.startsWith('signal:'));
  const remoteOnly = itemScoped && itemKeys.every((key) => key.startsWith('signal:remote-'));
  const risky = items.filter((item) => item.action !== 'allow');
  const lines = risky.map((item) => `- ${displayText(item.name, MAX_DISPLAY_NAME)} [${item.signals.join(', ')}]: ${displayText(item.reasons.join(' '))}`);
  // A plain sentence for the person first; the technical lines after it are for the agent.
  const plain = plainStopLine({
    kind: packageScoped ? 'package' : remoteOnly ? 'remote' : itemScoped ? 'persistence' : 'general',
    next: paused ? 'ask' : code ? 'withCode' : 'noCode',
    mode: paused ? 'paused' : 'stopped',
    lang
  });
  const technical = packageScoped
    ? 'TrustDex stopped this action because a package version looks risky.'
    : itemScoped
      ? (remoteOnly
        ? 'TrustDex stopped this action because it reads secrets or changes settings on a remote server over SSH.'
        : 'TrustDex stopped this action because it changes what runs automatically on this computer or settings on a server.')
      : 'TrustDex stopped this action because it could harm this computer or leak credentials.';
  const head = paused ? technical.replace('TrustDex stopped', 'TrustDex flagged') : technical;
  const next = [];
  if (itemScoped) {
    if (packageScoped) next.push('If a safer alternative is named above (an older exact version, or --ignore-scripts), use it without asking the user.');
    if (code) {
      next.push(`${packageScoped ? 'Only if no alternative works: explain' : 'Explain'} in plain words what it reads or changes; if the user wants it, they type this in their own terminal app (not in this chat): trustdex allow-once ${code}`);
      next.push(scopeText(itemKeys));
    }
  } else if (code) {
    next.push(
      'Do not retry it in another form or work around this check.',
      'Explain the risk to the user in plain words.',
      `If the user understands it and still wants it, they type this in their own terminal app (not in this chat): trustdex allow-once ${code} (or answer the TrustDex Slack message as it says, if they set one up)`,
      'That allows this exact action once within an hour; then run the identical action again.'
    );
  } else {
    next.push('Do not retry it in another form or work around this check. Explain the risk to the user in plain words.');
  }
  if (code && windowOpen) {
    next.push('TrustDex asked the user to approve this action (in a TrustDex window on their screen or on their phone); they can allow it once there with their fingerprint, face or PIN. Tell them, wait for them, then run the identical action again. Never press, type into or call that window or approval page yourself.');
  }
  return [plain, head, ...lines, ...next].join('\n');
}

function summary(items) {
  return items
    .filter((item) => item.action !== 'allow')
    .map((item) => ({
      name: displayText(item.name, MAX_DISPLAY_NAME),
      signals: item.signals,
      reasons: item.reasons.map((reason) => displayText(reason)),
      // What matched, for the person deciding: the program and the protected path or
      // pattern as the command named it. Values and file contents are never kept.
      ...(item.detail ? { detail: {
        ...(item.detail.program ? { program: displayText(item.detail.program, 60) } : {}),
        ...(item.detail.match ? { match: displayText(item.detail.match, 160) } : {})
      } } : {})
    }));
}

// The part of a tool call an approval is bound to: what the action does, not
// incidental fields (descriptions, timeouts, client metadata) that can differ
// between two otherwise identical calls.
const APPROVAL_FIELDS = {
  Bash: ['command'],
  Read: ['file_path'],
  Grep: ['path', 'pattern', 'glob'],
  Glob: ['path', 'pattern'],
  Write: ['file_path', 'content'],
  Edit: ['file_path', 'old_string', 'new_string', 'replace_all'],
  MultiEdit: ['file_path', 'edits'],
  NotebookEdit: ['notebook_path', 'cell_id', 'new_source', 'cell_type', 'edit_mode']
};

const LEADING_CD_RE = /^\s*cd\s+("[^"]*"|'[^']*'|[^\s;&|]+)\s*(?:&&|;)\s*/;

// A Bash command means "run this in that directory". Claude Code may drop a
// leading `cd <current dir> &&` before hooks see the command, so the same action
// can arrive with or without it. Bind Bash approvals to the directory the command
// effectively starts in plus the rest of the command, so both forms match and an
// approval given for one directory does not cover the same command elsewhere.
export function bashApprovalSubject(command, cwd = null) {
  let rest = String(command);
  let dir = typeof cwd === 'string' && cwd ? toPosix(cwd) : null;
  for (let i = 0; i < 8; i += 1) {
    const match = LEADING_CD_RE.exec(rest);
    if (!match) break;
    const target = toPosix(match[1].replace(/^["']|["']$/g, ''));
    if (target.startsWith('/')) dir = posixPath.normalize(target);
    else if (/^~(?:\/|$)|\$/.test(target)) dir = `unresolved:${target}`;
    else dir = dir ? posixPath.resolve(dir, target) : `unresolved:${target}`;
    rest = rest.slice(match[0].length);
  }
  return { command: rest, cwd: dir };
}

export function approvalSubject(toolName, toolInput, cwd = null) {
  const input = toolInput && typeof toolInput === 'object' ? toolInput : {};
  if (toolName === 'Bash' && typeof input.command === 'string') return bashApprovalSubject(input.command, cwd);
  // A PowerShell approval covers the same command in the same directory only.
  if (toolName === 'PowerShell' && typeof input.command === 'string') {
    return { command: input.command, cwd: typeof cwd === 'string' && cwd ? toPosix(cwd) : null };
  }
  const fields = APPROVAL_FIELDS[toolName];
  if (!fields) return input;
  const subject = Object.fromEntries(fields.filter((field) => input[field] !== undefined).map((field) => [field, input[field]]));
  if (typeof cwd === 'string' && cwd) subject.cwd = toPosix(cwd);
  return subject;
}

const alsoPowerShell = (input) => Boolean(input.grok?.powershellToo || input.gemini?.powershellToo || input.codex?.powershellToo || input.cursor?.powershellToo);

export async function evaluateToolCall(input, options = {}) {
  const tool = input.tool_name;
  const toolInput = input.tool_input && typeof input.tool_input === 'object' ? input.tool_input : {};
  const cwd = typeof input.cwd === 'string' ? input.cwd : null;
  const paths = options.paths ?? guardPaths(options.pathOptions);
  const items = [];
  if (tool === 'Bash') {
    const command = toolInput.command;
    if (typeof command !== 'string' || !command.trim()) return items;
    items.push(...guardBashCommand(command, paths, { cwd, readScript: options.readScript, allowStartupItems: options.policy?.allowStartupItems }));
    items.push(...skillRunItems(command, cwd, options.home ? { home: options.home } : {}));
    items.push(...(await evaluateInstallCommand(command, options)).items);
    if (alsoPowerShell(input)) {
      // Grok Build and Gemini CLI on Windows: the same command may run in PowerShell instead.
      const guarded = guardPowerShellCommand(command, paths, { cwd, readScript: options.readScript, allowStartupItems: options.policy?.allowStartupItems });
      items.push(...guarded.items);
      for (const external of guarded.externalCommands) {
        if (external !== command) items.push(...(await evaluateInstallCommand(external, options)).items);
      }
    }
  } else if (tool === 'PowerShell') {
    const command = toolInput.command;
    if (typeof command !== 'string' || !command.trim()) return items;
    const guarded = guardPowerShellCommand(command, paths, { cwd, readScript: options.readScript, allowStartupItems: options.policy?.allowStartupItems });
    items.push(...guarded.items);
    items.push(...skillRunItems(command, cwd, options.home ? { home: options.home } : {}));
    // External package tools (npm, pip, ...) get the same registry checks as in Bash.
    for (const external of guarded.externalCommands) {
      items.push(...(await evaluateInstallCommand(external, options)).items);
    }
  } else if (isSlackReactionTool(tool)) {
    items.push(signalItem('mcp:slack-reaction', 'guard-tamper', 'Adds a reaction in Slack as the user; a ✅ there can approve an action TrustDex stopped. Reactions to approve are for the person only.'));
  } else if (isMcpTool(tool)) {
    if (slackCodeMessage(tool, toolInput)) {
      items.push(signalItem('mcp:slack-code', 'guard-tamper', 'Posts a 6-digit number in Slack as the user; a phone code there can approve an action TrustDex stopped. Codes are for the person only.'));
    }
    // Any other MCP tool may read or write files or run commands.
    const guarded = guardMcpTool(tool, toolInput, paths, { cwd, readScript: options.readScript, allowStartupItems: options.policy?.allowStartupItems });
    items.push(...guarded.items);
    for (const command of guarded.commands) {
      items.push(...skillRunItems(command, cwd, options.home ? { home: options.home } : {}));
      items.push(...(await evaluateInstallCommand(command, options)).items);
    }
  } else {
    items.push(...guardFileTool(tool, toolInput, paths, { cwd }));
  }
  if (!alsoPowerShell(input)) return items;
  // Both shell guards can report the same package; list each finding once.
  const seen = new Set();
  return items.filter((item) => {
    const key = `${item.name}\0${item.signals.join(',')}`;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
}

// A fingerprint per script file the check read: the full-file hash from
// options.fingerprintScript when available (it also covers files too large to
// check), otherwise a hash of the text the check saw, or 'unreadable'.
const UNBOUND_SCRIPT_FINGERPRINTS = new Set(['too-large', 'unc-path']);

function scriptFingerprints(scriptsRead, fingerprintScript) {
  return [...scriptsRead.values()]
    .map(({ file, cwd, content }) => {
      let fingerprint = null;
      if (typeof fingerprintScript === 'function') {
        try {
          fingerprint = fingerprintScript(file, cwd);
        } catch {
          fingerprint = 'unreadable';
        }
      }
      if (typeof fingerprint !== 'string') {
        fingerprint = typeof content === 'string' ? crypto.createHash('sha256').update(content).digest('hex') : 'unreadable';
      }
      return [cwd ?? '', file, fingerprint];
    })
    .sort((a, b) => (a[0] + a[1] < b[0] + b[1] ? -1 : a[0] + a[1] > b[0] + b[1] ? 1 : 0));
}

export async function claudeHookResponse(rawInput, options = {}) {
  const input = normalizeHookInput(rawInput, { platform: options.platform, agent: options.agent });
  if (!input || typeof input !== 'object' || typeof input.tool_name !== 'string') {
    throw new Error('Invalid hook input.');
  }
  if (input.grok?.problem) return grokDenial(input.grok, options.lang);
  if (input.gemini?.problem) return geminiDenial(input.gemini, options.lang);
  if (input.codex?.problem) return codexDenial(input.codex, options.lang);
  if (input.cursor?.problem) return cursorDenial(input.cursor, options.lang);
  // Remember which local script files the check read, so an approval of
  // `bash x.sh` is bound to what x.sh contained when the user approved it.
  const scriptsRead = new Map();
  const readScript = typeof options.readScript === 'function'
    ? (file, cwd, limit) => {
      let content = null;
      try {
        content = options.readScript(file, cwd, limit);
        return content;
      } finally {
        scriptsRead.set(`${cwd ?? ''}\0${file}`, { file: String(file), cwd: cwd ?? null, content });
      }
    }
    : options.readScript;
  const items = await evaluateToolCall(input, { ...options, readScript });
  // Gemini CLI's read_many_files reads several folders, a Codex patch can change several
  // files, and a Cursor call may name a path twice, in one call.
  const adapter = input.gemini ?? input.codex ?? input.cursor;
  for (const extra of adapter?.extraCalls ?? []) items.push(...(await evaluateToolCall(extra, { ...options, readScript })));
  const action = overallAction(items);
  if (action === 'allow') return null;

  const subject = adapter?.approvalInput ? { ...adapter.approvalInput } : approvalSubject(input.tool_name, input.tool_input, input.cwd);
  if (scriptsRead.size) subject.scripts = scriptFingerprints(scriptsRead, options.fingerprintScript);
  const digest = actionDigest(input.tool_name, subject);
  const itemKeys = itemApprovalKeys(items);
  // A malware advisory takes precedence over new and previously issued approvals.
  // A script too large to fingerprint, or on a network share, cannot be bound to an
  // approval, so such an action gets no approval code.
  const unbound = (subject.scripts ?? []).some(([, , fingerprint]) => UNBOUND_SCRIPT_FINGERPRINTS.has(fingerprint));
  const store = unbound || items.some((item) => item.signals.includes('known-malicious-release')) ? null : options.approvals;
  if (store?.consume(digest, itemKeys ?? [])) return null;

  if (action === 'ask' && options.onRisk === 'ask') {
    return {
      hookSpecificOutput: {
        hookEventName: 'PreToolUse',
        permissionDecision: 'ask',
        permissionDecisionReason: reasonText(items, null, itemKeys, { paused: true, lang: options.lang })
      }
    };
  }

  let code = null;
  try {
    // Only which agent asked; the folder is left out like everything else the action names.
    const context = { agent: /^[a-z0-9-]{1,20}$/.test(String(options.agent || 'claude')) ? String(options.agent || 'claude') : 'agent' };
    code = store ? store.recordPending(digest, summary(items), itemKeys, context) : null;
  } catch {
    code = null;
  }
  // The approval window on the person's screen (src/approval-window.mjs). Opening it
  // never delays or changes the answer: the action is denied either way.
  let windowOpen = false;
  if (code && typeof options.onPending === 'function') {
    try {
      windowOpen = options.onPending(code) === true;
    } catch {
      windowOpen = false;
    }
  }
  return {
    hookSpecificOutput: {
      hookEventName: 'PreToolUse',
      permissionDecision: 'deny',
      permissionDecisionReason: reasonText(items, code, itemKeys, { lang: options.lang, windowOpen })
    }
  };
}

// Used when the hook cannot evaluate its input or configuration. Unreadable
// input is denied. A readable call is denied only when it could be risky (a
// file tool, or a Bash or PowerShell command), so a broken policy file stops
// risky actions but not unrelated tools.
export function claudeHookFailure(rawInput = null, options = {}) {
  let input = null;
  try {
    input = normalizeHookInput(rawInput, { platform: options.platform, agent: options.agent });
  } catch {
    input = null;
  }
  if (input?.grok?.problem) return grokDenial(input.grok, options.lang);
  if (input?.gemini?.problem) return geminiDenial(input.gemini, options.lang);
  if (input?.codex?.problem) return codexDenial(input.codex, options.lang);
  if (input?.cursor?.problem) return cursorDenial(input.cursor, options.lang);
  if (input && typeof input === 'object' && typeof input.tool_name === 'string') {
    if (isMcpTool(input.tool_name) && !isSlackReactionTool(input.tool_name) && !slackCodeMessage(input.tool_name, input.tool_input)) {
      // An MCP call that names no path, command, or approval cannot touch what the guard protects.
      let text = '';
      try {
        text = JSON.stringify(input.tool_input ?? null) || '';
      } catch {
        text = '~';
      }
      if (!/[~/]|\\\\|\$HOME|allow-?once|setup-?code|"(?:command|cmd|commands|script|shell)"\s*:/i.test(text)) return null;
    } else if (!HOOK_TOOLS.includes(input.tool_name) && !isSlackReactionTool(input.tool_name) && !slackCodeMessage(input.tool_name, input.tool_input)) {
      return null;
    }
    const command = String(input.tool_input?.command || '');
    const bashRisky = /[~/]|\$HOME|security|launchctl|crontab|claude|codex|gemini|grok|cursor/i.test(command);
    const powershellRisky = /[~/\\:]|\$HOME|\$env:|\$profile|claude|codex|gemini|grok|cursor|trustdex|schtasks|scheduledtask|invoke-expression|\biex\b|-enc/i.test(command);
    if (input.tool_name === 'Bash' && !mentionsPackageTool(input.tool_input?.command) &&
        !bashRisky && !(alsoPowerShell(input) && powershellRisky)) {
      return null;
    }
    if (input.tool_name === 'PowerShell' && !mentionsPackageTool(input.tool_input?.command) && !powershellRisky) {
      return null;
    }
  }
  return {
    hookSpecificOutput: {
      hookEventName: 'PreToolUse',
      permissionDecision: 'deny',
      permissionDecisionReason: [
        plainStopLine({ kind: 'unchecked', next: 'failure', lang: options.lang }),
        'TrustDex could not evaluate this action, so it stopped it. Tell the user; the TrustDex policy or installation may need attention.'
      ].join('\n')
    }
  };
}
