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

export const CODEX_HOOK_MATCHER = '^(?:Bash|apply_patch|mcp__.+)$';

const CODEX_PROBLEMS = {
  'unknown-tool': 'TrustDex does not know this Codex tool, so it cannot check what it reads, writes, or runs.',
  'missing-input': 'The Codex tool call has no readable input.',
  'missing-field': 'The Codex tool call is missing the patch, path, or command TrustDex needs to check it.',
  'wrong-event': 'TrustDex was called for a Codex event other than PreToolUse, so it cannot check the action.'
};

const PATCH_FILE = /^\*\*\* (?:Add|Update|Delete) File: (.+)$|^\*\*\* Move to: (.+)$/;

export function patchFiles(patch) {
  const files = [];
  for (const line of String(patch).split(/\r?\n/)) {
    const match = PATCH_FILE.exec(line.trim());
    if (match) files.push((match[1] ?? match[2]).trim());
  }
  return [...new Set(files.filter(Boolean))];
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
export function normalizeCodexInput(input) {
  const tool = String(input.tool_name);
  const cwd = typeof input.cwd === 'string' ? input.cwd : undefined;
  const raw = input.tool_input && typeof input.tool_input === 'object' && !Array.isArray(input.tool_input) ? input.tool_input : null;
  const base = (toolName, toolInput, problem, extra = {}) => ({
    tool_name: toolName, tool_input: toolInput, ...(cwd !== undefined ? { cwd } : {}), codex: { tool, problem, ...extra }
  });
  if (input.hook_event_name !== 'PreToolUse') return base('Codex', {}, 'wrong-event');
  if (/^mcp__.+?__.+$/i.test(tool)) return base(tool, raw ?? {}, raw ? null : 'missing-input');
  if (tool === 'Bash') {
    const command = raw ? shellText(raw.command) : null;
    return base('Bash', command ? { command } : {}, !raw ? 'missing-input' : !command || !command.trim() ? 'missing-field' : null);
  }
  if (tool === 'apply_patch') {
    const patch = raw && typeof raw.command === 'string' ? raw.command : raw && typeof raw.patch === 'string' ? raw.patch : null;
    const files = patch ? patchFiles(patch) : [];
    const calls = files.map((file) => ({ tool_name: 'Write', tool_input: { file_path: file }, ...(cwd !== undefined ? { cwd } : {}) }));
    return base('Write', calls[0]?.tool_input ?? {}, !raw ? 'missing-input' : !files.length ? 'missing-field' : null, {
      extraCalls: calls.slice(1), approvalInput: { tool, patch }
    });
  }
  return base('Codex', {}, 'unknown-tool');
}

export function codexDenial(codex) {
  const name = codex.tool === 'Bash' || codex.tool === 'apply_patch' ? codex.tool : /^mcp__/.test(codex.tool) ? 'an MCP tool' : 'an unrecognized tool';
  return {
    hookSpecificOutput: {
      hookEventName: 'PreToolUse',
      permissionDecision: 'deny',
      permissionDecisionReason: [
        `TrustDex stopped this Codex action (${name}) because it could not check it.`,
        CODEX_PROBLEMS[codex.problem],
        'Do not retry it in another form or work around this check. Tell the user; TrustDex may need an update for this Codex version.'
      ].join('\n')
    }
  };
}
