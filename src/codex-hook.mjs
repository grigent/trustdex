// Codex CLI `PreToolUse` hook support.
//
// Codex (developers.openai.com/codex/hooks) runs the command hooks in
// ~/.codex/hooks.json before a tool runs, with Claude Code's input and output
// shape: stdin has `hook_event_name` ("PreToolUse"), `tool_name`, and
// `tool_input`; a hook denies with `hookSpecificOutput.permissionDecision`
// "deny" or by exiting 2. Codex does not support the "ask" answer (a hook that
// gives it is marked failed and the tool runs), so the Codex hook always denies.
//
// Shell commands arrive as `Bash` with `tool_input.command`, MCP tools as
// `mcp__<server>__<tool>`. `apply_patch` sends the whole patch as
// `tool_input.command`; each file it adds, updates, deletes, or moves to is
// checked as a write.

import nodePath from 'node:path';

import { plainStopLine } from './messages.mjs';

export const CODEX_HOOK_MATCHER = '^(?:Bash|apply_patch|mcp__.+)$';

const CODEX_PROBLEMS = {
  'unknown-tool': 'TrustDex does not know this Codex tool, so it cannot check what it reads, writes, or runs.',
  'missing-input': 'The Codex tool call has no readable input.',
  'missing-field': 'The Codex tool call is missing the patch, path, or command TrustDex needs to check it.',
  'wrong-event': 'TrustDex was called for a Codex event other than PreToolUse, so it cannot check the action.'
};

// Header matching is looser than Codex's own parser (any case and spacing), so
// a header Codex accepts is never missed; a looser match only adds checks.
const PATCH_FILE = /^\*\*\*\s*(?:(?:Add|Update|Delete)\s+File|Move\s+to)\s*:\s*(.+)$/i;
// Codex trims patch lines with Rust's Unicode trim, which also removes U+0085.
const PATCH_SPACE = /^[\s\u0085]+|[\s\u0085]+$/g;

export function patchFiles(patch) {
  const files = [];
  // Split on every line break a parser might honor (lone CR included), so no
  // header can hide at the end of another line.
  for (const line of String(patch).split(/\r\n?|[\n\u0085\u2028\u2029]/)) {
    const match = PATCH_FILE.exec(line.replace(PATCH_SPACE, ''));
    if (match) files.push(match[1].replace(PATCH_SPACE, ''));
  }
  return [...new Set(files.filter(Boolean))];
}

// Single-quotes a folder for a shell `cd`.
function cdCommand(dir, command) {
  return `cd '${dir.replace(/'/g, `'\\''`)}' && ${command}`;
}

// A shell command may arrive as one string or as an argv list such as
// ["bash", "-lc", "<script>"].
function shellText(command) {
  if (typeof command === 'string') return command;
  if (!Array.isArray(command) || !command.every((part) => typeof part === 'string')) return null;
  if (command.length >= 3 && /(?:^|[\\/])(?:ba|z|da)?sh$/.test(command[0]) && /^-l?c$/.test(command[1])) return command.slice(2).join(' ');
  return command.map((part) => (/^[\w./:=@%+-]+$/.test(part) ? part : `'${part.replace(/'/g, `'\\''`)}'`)).join(' ');
}

// Turns Codex hook input into the Claude Code shape, with a `codex` record of
// the original tool and of anything that keeps it from being checked.
export function normalizeCodexInput(input, { platform = process.platform } = {}) {
  const tool = String(input.tool_name);
  const cwd = typeof input.cwd === 'string' ? input.cwd : undefined;
  const raw = input.tool_input && typeof input.tool_input === 'object' && !Array.isArray(input.tool_input) ? input.tool_input : null;
  const base = (toolName, toolInput, problem, extra = {}) => ({
    tool_name: toolName, tool_input: toolInput, ...(cwd !== undefined ? { cwd } : {}), codex: { tool, problem, ...extra }
  });
  if (input.hook_event_name !== 'PreToolUse') return base('Codex', {}, 'wrong-event');
  if (/^mcp__.+?__.+$/i.test(tool)) return base(tool, raw ?? {}, raw ? null : 'missing-input');
  // A command or patch may run in another folder (`workdir`); it must be a string.
  const badWorkdir = Boolean(raw && raw.workdir !== undefined && typeof raw.workdir !== 'string');
  const workdir = raw && typeof raw.workdir === 'string' && raw.workdir.trim()
    ? (nodePath.posix.isAbsolute(raw.workdir) || cwd === undefined ? raw.workdir : nodePath.posix.join(cwd, raw.workdir)) : null;
  const runIn = workdir ?? cwd;
  const writes = (files) => files.map((file) => ({ tool_name: 'Write', tool_input: { file_path: file }, ...(runIn !== undefined ? { cwd: runIn } : {}) }));
  if (tool === 'Bash') {
    const command = raw ? shellText(raw.command) : null;
    const problem = !raw ? 'missing-input' : !command || !command.trim() || badWorkdir ? 'missing-field' : null;
    const extraCalls = [];
    if (!problem) {
      // Codex also applies a patch given to the shell (`apply_patch <<'EOF' ...`
      // or ["apply_patch", patch]) itself, so its files are checked as writes.
      if (/\*\*\*\s*Begin\s+Patch/i.test(command)) extraCalls.push(...writes(patchFiles(command)));
      // The shell guard reads relative paths against `cd`, so a command run in
      // another folder is also checked as `cd <folder> && <command>`.
      if (workdir && workdir !== cwd) extraCalls.push({ tool_name: 'Bash', tool_input: { command: cdCommand(workdir, command) }, ...(cwd !== undefined ? { cwd } : {}) });
    }
    return base('Bash', command ? { command } : {}, problem, { extraCalls, powershellToo: platform === 'win32' });
  }
  if (tool === 'apply_patch') {
    const patch = raw && typeof raw.command === 'string' ? raw.command : raw && typeof raw.patch === 'string' ? raw.patch : null;
    const files = patch ? patchFiles(patch) : [];
    const calls = writes(files);
    const out = base('Write', calls[0]?.tool_input ?? {}, !raw ? 'missing-input' : !files.length || badWorkdir ? 'missing-field' : null, {
      extraCalls: calls.slice(1), approvalInput: { tool, patch }
    });
    // Relative patch paths are relative to the folder the patch is applied in.
    return runIn !== undefined ? { ...out, cwd: runIn } : out;
  }
  return base('Codex', {}, 'unknown-tool');
}

export function codexDenial(codex, lang) {
  const name = codex.tool === 'Bash' || codex.tool === 'apply_patch' ? codex.tool : /^mcp__/.test(codex.tool) ? 'an MCP tool' : 'an unrecognized tool';
  return {
    hookSpecificOutput: {
      hookEventName: 'PreToolUse',
      permissionDecision: 'deny',
      permissionDecisionReason: [
        plainStopLine({ kind: 'unchecked', next: 'update', lang }),
        `TrustDex stopped this Codex action (${name}) because it could not check it.`,
        CODEX_PROBLEMS[codex.problem],
        'Do not retry it in another form or work around this check. Tell the user; TrustDex may need an update for this Codex version.'
      ].join('\n')
    }
  };
}
