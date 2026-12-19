// Gemini CLI `BeforeTool` hook support.
//
// Gemini CLI (github.com/google-gemini/gemini-cli, docs/hooks/reference.md) runs
// the command hooks in the `hooks.BeforeTool` list of its settings.json before a
// tool runs. The hook reads one JSON object on stdin with `hook_event_name`
// ("BeforeTool"), `tool_name`, `tool_input`, and `cwd`. It blocks the tool by
// printing `{"decision": "deny", "reason": "..."}` and exiting 0, or by exiting 2.
// Any other non-zero exit is only a warning and lets the tool run, so the hook
// command `trustdex init --agent gemini` writes ends in `|| exit 2`.
//
// Each Gemini tool is checked as the Claude Code tool with the same effect. The
// argument names come from the "Tool argument keys" table in
// docs/reference/tools.md; older names are listed after the current ones.

import nodePath from 'node:path';

export const GEMINI_HOOK_EVENT = 'BeforeTool';

const GEMINI_TOOLS = {
  run_shell_command: { tool: 'Bash', fields: { command: ['command'] }, required: 'command' },
  read_file: { tool: 'Read', fields: { file_path: ['file_path', 'absolute_path', 'path'] }, required: 'file_path' },
  write_file: { tool: 'Write', fields: { file_path: ['file_path'], content: ['content'] }, required: 'file_path' },
  replace: {
    tool: 'Edit',
    fields: { file_path: ['file_path'], old_string: ['old_string'], new_string: ['new_string'], replace_all: ['allow_multiple'] },
    required: 'file_path'
  },
  glob: { tool: 'Glob', fields: { pattern: ['pattern'], path: ['dir_path', 'path'] } },
  grep_search: { tool: 'Grep', fields: { pattern: ['pattern'], path: ['dir_path', 'path'], glob: ['include_pattern', 'include'] } },
  // Legacy name of grep_search.
  search_file_content: { tool: 'Grep', fields: { pattern: ['pattern'], path: ['dir_path', 'path'], glob: ['include_pattern', 'include'] } },
  list_directory: { tool: 'Glob', fields: { path: ['dir_path', 'path'] }, required: 'path' }
};

// The hook entry init writes sends only these tools (and MCP tools) to TrustDex;
// the other built-in tools (web search, to-do lists, plan mode) touch no files.
export const GEMINI_HOOK_MATCHER = `^(?:${[...Object.keys(GEMINI_TOOLS), 'read_many_files'].join('|')}|mcp_.+)$`;

const GEMINI_PROBLEMS = {
  'unknown-tool': 'TrustDex does not know this Gemini CLI tool, so it cannot check what it reads, writes, or runs.',
  'missing-input': 'The Gemini CLI tool call has no readable input.',
  'missing-field': 'The Gemini CLI tool call is missing the path or command TrustDex needs to check it.',
  'wrong-event': 'TrustDex was called for a Gemini CLI event other than BeforeTool, so it cannot check the action.'
};

export function isGeminiHookInput(input) {
  return Boolean(input && typeof input === 'object' && typeof input.hook_event_name === 'string' && typeof input.tool_name === 'string' &&
    input.hook_event_name !== 'PreToolUse');
}

// The literal folder in front of the first wildcard of a read_many_files entry.
function literalPrefix(entry) {
  const text = String(entry);
  const index = text.search(/[*?[{]/);
  const head = index < 0 ? text : text.slice(0, index);
  return head.replace(/[^/\\]*$/, '') || (index < 0 ? text : '.');
}

function within(cwd, target) {
  if (typeof target !== 'string' || !target) return cwd;
  if (/^(?:~|\$HOME|\$\{HOME\})(?:[\\/]|$)/.test(target) || nodePath.posix.isAbsolute(target) || /^[A-Za-z]:[\\/]/.test(target) || /^\\\\/.test(target)) return target;
  if (typeof cwd !== 'string' || !cwd) return target;
  return /^[A-Za-z]:[\\/]/.test(cwd) ? nodePath.win32.join(cwd, target) : nodePath.posix.join(cwd, target);
}

// Turns a Gemini CLI BeforeTool input into the Claude Code shape the guard reads,
// with a `gemini` record of the original tool and of anything that keeps it from
// being checked. read_many_files becomes one folder read per entry.
export function normalizeGeminiInput(input, { platform = process.platform } = {}) {
  const geminiTool = String(input.tool_name);
  const cwd = typeof input.cwd === 'string' ? input.cwd : undefined;
  const raw = input.tool_input && typeof input.tool_input === 'object' && !Array.isArray(input.tool_input) ? input.tool_input : null;
  const record = (problem, extra = {}) => ({ tool: geminiTool, problem, powershellToo: false, ...extra });
  if (input.hook_event_name !== GEMINI_HOOK_EVENT) {
    return { tool_name: 'Gemini', tool_input: {}, ...(cwd !== undefined ? { cwd } : {}), gemini: record('wrong-event') };
  }
  // MCP tools are named mcp_<server>_<tool>; the guard reads them as mcp__<server>__<tool>.
  const mcp = /^mcp_([^_]+)_(.+)$/i.exec(geminiTool);
  if (mcp) {
    return {
      tool_name: `mcp__${mcp[1]}__${mcp[2]}`,
      tool_input: raw ?? {},
      ...(cwd !== undefined ? { cwd } : {}),
      gemini: record(raw ? null : 'missing-input')
    };
  }
  if (geminiTool === 'read_many_files') {
    const entries = raw ? [raw.include, raw.paths].flat().filter((entry) => typeof entry === 'string' && entry.trim()) : [];
    const problem = !raw ? 'missing-input' : !entries.length ? 'missing-field' : null;
    const calls = entries.map((entry) => ({ tool_name: 'Grep', tool_input: { path: within(cwd, literalPrefix(entry)) }, ...(cwd !== undefined ? { cwd } : {}) }));
    return {
      tool_name: 'Grep',
      tool_input: calls[0]?.tool_input ?? {},
      ...(cwd !== undefined ? { cwd } : {}),
      gemini: record(problem, { extraCalls: calls.slice(1), approvalInput: { tool: geminiTool, include: entries } })
    };
  }
  const spec = Object.hasOwn(GEMINI_TOOLS, geminiTool) ? GEMINI_TOOLS[geminiTool] : null;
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
  else if (spec.required && (typeof toolInput[spec.required] !== 'string' || !toolInput[spec.required].trim())) problem = 'missing-field';
  // A shell command runs in dir_path when it is given.
  const runIn = spec?.tool === 'Bash' && raw && typeof raw.dir_path === 'string' && raw.dir_path.trim() ? within(cwd, raw.dir_path) : cwd;
  // A relative file path is relative to the project folder Gemini CLI runs in.
  for (const field of ['file_path', 'path']) {
    if (typeof toolInput[field] === 'string') toolInput[field] = within(cwd, toolInput[field]);
  }
  return {
    tool_name: spec ? spec.tool : 'Gemini',
    tool_input: toolInput,
    ...(runIn !== undefined ? { cwd: runIn } : {}),
    // On Windows Gemini CLI runs shell commands in PowerShell.
    gemini: record(problem, { powershellToo: spec?.tool === 'Bash' && platform === 'win32' })
  };
}

export function geminiDenial(gemini) {
  return {
    decision: 'deny',
    reason: [
      `TrustDex stopped this Gemini CLI action (${Object.hasOwn(GEMINI_TOOLS, gemini.tool) || gemini.tool === 'read_many_files' ? gemini.tool : 'an unrecognized tool'}) because it could not check it.`,
      GEMINI_PROBLEMS[gemini.problem],
      'Do not retry it in another form or work around this check. Tell the user; TrustDex may need an update for this Gemini CLI version.'
    ].join('\n')
  };
}

// Gemini CLI has no "ask" answer for BeforeTool, so anything that is not an
// allow is a deny. An allowed call gets an empty object, which leaves Gemini
// CLI's own confirmation prompts in place.
export function geminiOutput(response) {
  if (response && typeof response.decision === 'string') return response;
  const out = response?.hookSpecificOutput;
  if (!out || out.permissionDecision === 'allow') return {};
  return { decision: 'deny', reason: String(out.permissionDecisionReason || 'TrustDex stopped this action.') };
}
