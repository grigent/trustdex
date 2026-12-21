// Cursor `preToolUse` hook support.
//
// Cursor (docs.grok.com/build/agents-window/hooks, which cursor.com/docs/hooks
// points to) runs the command hooks in ~/.cursor/hooks.json before the agent uses
// a tool. The hook reads one JSON object on stdin with `hook_event_name`
// ("preToolUse"), `tool_name` (`Shell`, `Read`, `Write`, `Grep`, `Delete`, `Task`,
// or `MCP:<tool>`), `tool_input`, and `cwd`. It answers with
// `{"permission": "allow" | "deny", "user_message", "agent_message"}`; exit code 2
// also blocks. A crash, a timeout, a missing answer or any other exit code lets the
// tool run unless the hook entry sets `"failClosed": true`, which
// `trustdex init --agent cursor` always writes. Cursor accepts "ask" but does not
// enforce it for preToolUse, so risky calls are denied, as for Gemini CLI and Codex.
//
// Each Cursor tool is checked as the Claude Code tool with the same effect. The docs
// do not list the file tools' argument names, so each tool accepts the names
// Cursor's agents have used, and a path given under more than one name is checked
// under each. Unknown tools are denied. The adapter also reads the older
// beforeShellExecution, beforeReadFile and beforeMCPExecution events, though init
// registers preToolUse only.

import nodePath from 'node:path';

import { plainStopLine } from './messages.mjs';
import { parseJsonLimited } from './safe-json.mjs';

export const CURSOR_HOOK_EVENT = 'preToolUse';

const PATH_FIELDS = ['file_path', 'path', 'target_file', 'filePath'];

const CURSOR_TOOLS = {
  Shell: { tool: 'Bash', fields: { command: ['command'] }, required: 'command' },
  Read: { tool: 'Read', fields: { file_path: PATH_FIELDS }, required: 'file_path' },
  Write: { tool: 'Write', fields: { file_path: PATH_FIELDS, content: ['content', 'contents'] }, required: 'file_path' },
  // Deleting a file changes it like a write: a deleted hook file or startup item counts.
  Delete: { tool: 'Write', fields: { file_path: PATH_FIELDS }, required: 'file_path' },
  // Grep without a path searches the folder the agent runs in, as in Claude Code.
  Grep: { tool: 'Grep', fields: { pattern: ['pattern', 'query'], path: ['path', 'file_path', 'target_directory', 'directory'], glob: ['glob', 'include'] } },
  // Task starts a subagent; it touches no file itself, and the subagent's own tool
  // calls go through the hooks again.
  Task: { tool: 'CursorTask', fields: {} }
};

// The tool names a Cursor denial may show; anything else is never echoed back.
const KNOWN_NAMES = new Set(Object.keys(CURSOR_TOOLS));

const CURSOR_PROBLEMS = {
  'unknown-tool': 'TrustDex does not know this Cursor tool, so it cannot check what it reads, writes, or runs.',
  'missing-input': 'The Cursor tool call has no readable input.',
  'missing-field': 'The Cursor tool call is missing the path or command TrustDex needs to check it.',
  'wrong-event': 'TrustDex was called for a Cursor event other than preToolUse, so it cannot check the action.'
};

// Fields that name what a tool reads, writes, or runs. Each must be a string.
const CHECKED_FIELDS = new Set(['file_path', 'path', 'command']);

const HOME_PREFIX = /^(?:~|\$HOME|\$\{HOME\})(?=[\\/]|$)/;

function isAbsoluteAny(target) {
  return HOME_PREFIX.test(target) || nodePath.posix.isAbsolute(target) || /^[A-Za-z]:[\\/]/.test(target) || /^\\\\/.test(target);
}

function within(cwd, target) {
  if (typeof target !== 'string' || !target) return cwd;
  if (isAbsoluteAny(target)) return target;
  if (typeof cwd !== 'string' || !cwd) return target;
  return /^[A-Za-z]:[\\/]/.test(cwd) ? nodePath.win32.join(cwd, target) : nodePath.posix.join(cwd, target);
}

// Single-quotes a folder for a shell `cd`, leaving a leading ~ or $HOME unquoted.
function cdCommand(dir, command) {
  const home = HOME_PREFIX.exec(dir)?.[0] ?? '';
  const rest = dir.slice(home.length);
  return `cd ${home}${rest ? `'${rest.replace(/'/g, `'\\''`)}'` : ''} && ${command}`;
}

function objectOf(value) {
  if (value && typeof value === 'object' && !Array.isArray(value)) return value;
  // beforeMCPExecution sends the tool input as a JSON string.
  if (typeof value === 'string') {
    try {
      const parsed = parseJsonLimited(value);
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) return parsed;
    } catch {
      return null;
    }
  }
  return null;
}

// A server name usable in mcp__<server>__<tool>; Cursor's preToolUse does not say
// which server an MCP tool belongs to, so it is "cursor" then.
function serverName(value) {
  return typeof value === 'string' && /^[\w.-]{1,100}$/.test(value) ? value : 'cursor';
}

// Turns a Cursor hook input into the Claude Code shape the guard reads, with a
// `cursor` record of the original tool and of anything that keeps it from being
// checked.
export function normalizeCursorInput(input, { platform = process.platform } = {}) {
  const event = input.hook_event_name === undefined ? CURSOR_HOOK_EVENT : input.hook_event_name;
  const cwd = typeof input.cwd === 'string' ? input.cwd : undefined;
  const record = (tool, problem, extra = {}) => ({ tool, problem, powershellToo: false, ...extra });
  const result = (toolName, toolInput, cursor, runIn = cwd) => ({
    tool_name: toolName, tool_input: toolInput, ...(runIn !== undefined ? { cwd: runIn } : {}), cursor
  });

  if (event === 'beforeShellExecution') {
    const command = input.command;
    const ok = typeof command === 'string' && command.trim();
    return result('Bash', ok ? { command } : {}, record('Shell', ok ? null : 'missing-field', { powershellToo: platform === 'win32' }));
  }
  if (event === 'beforeReadFile') {
    const file = input.file_path;
    const ok = typeof file === 'string' && file.trim();
    // The file's content, which Cursor also sends, is not kept.
    return result('Read', ok ? { file_path: within(cwd, file) } : {}, record('Read', ok ? null : 'missing-field'));
  }
  if (event === 'beforeMCPExecution') {
    const tool = typeof input.tool_name === 'string' ? input.tool_name.replace(/^MCP:/, '') : '';
    const raw = objectOf(input.tool_input);
    if (!tool) return result('Cursor', {}, record('MCP', 'missing-field'));
    return result(`mcp__${serverName(input.mcp_server_name)}__${tool}`, raw ?? {}, record('MCP', raw ? null : 'missing-input'));
  }
  if (event !== CURSOR_HOOK_EVENT) return result('Cursor', {}, record('', 'wrong-event'));

  const cursorTool = typeof input.tool_name === 'string' ? input.tool_name : '';
  const raw = objectOf(input.tool_input);
  // MCP tools are named MCP:<tool>; the guard reads them as mcp__<server>__<tool>.
  const mcp = /^MCP:(.+)$/i.exec(cursorTool);
  if (mcp) {
    return result(`mcp__${serverName(input.mcp_server_name ?? input.server_name)}__${mcp[1]}`, raw ?? {}, record('MCP', raw ? null : 'missing-input'));
  }
  const spec = Object.hasOwn(CURSOR_TOOLS, cursorTool) ? CURSOR_TOOLS[cursorTool] : null;
  if (!spec) return result('Cursor', {}, record(cursorTool, 'unknown-tool'));
  if (!raw) return result(spec.tool, {}, record(cursorTool, 'missing-input'));

  const toolInput = {};
  // A path given under more than one name: each one is checked.
  const alternates = [];
  let badField = false;
  for (const [field, sources] of Object.entries(spec.fields)) {
    const values = sources.filter((name) => raw[name] !== undefined).map((name) => raw[name]);
    if (!values.length) continue;
    toolInput[field] = values[0];
    if (!CHECKED_FIELDS.has(field)) continue;
    if (values.some((value) => typeof value !== 'string')) badField = true;
    for (const value of new Set(values.slice(1))) if (value !== values[0]) alternates.push([field, value]);
  }
  // A shell command runs in working_directory when it is given.
  const dirs = spec.tool === 'Bash' ? ['working_directory', 'cwd'].filter((name) => raw[name] !== undefined).map((name) => raw[name]) : [];
  if (dirs.some((dir) => typeof dir !== 'string')) badField = true;
  let problem = null;
  if (spec.required && (typeof toolInput[spec.required] !== 'string' || !toolInput[spec.required].trim())) problem = 'missing-field';
  else if (badField) problem = 'missing-field';
  const runDirs = [...new Set(dirs.filter((dir) => typeof dir === 'string' && dir.trim()).map((dir) => within(cwd, dir)))];
  const runIn = runDirs[0] ?? cwd;
  // A relative file path is relative to the folder Cursor runs in.
  for (const field of ['file_path', 'path']) {
    if (typeof toolInput[field] === 'string') toolInput[field] = within(cwd, toolInput[field]);
  }
  const extraCalls = problem ? [] : alternates.map(([field, value]) => ({
    tool_name: spec.tool, tool_input: { ...toolInput, [field]: field === 'command' ? value : within(cwd, value) }, ...(runIn !== undefined ? { cwd: runIn } : {})
  }));
  // The shell guard reads relative paths against `cd`, not against the folder the
  // hook reports, so a command run in another folder is also checked as
  // `cd <folder> && <command>`.
  if (!problem && typeof toolInput.command === 'string') {
    for (const dir of runDirs) {
      if (dir !== cwd) extraCalls.push({ tool_name: 'Bash', tool_input: { command: cdCommand(dir, toolInput.command) }, ...(cwd !== undefined ? { cwd } : {}) });
    }
  }
  return result(spec.tool, toolInput, record(cursorTool, problem, {
    // On Windows Cursor runs shell commands in PowerShell.
    powershellToo: spec.tool === 'Bash' && platform === 'win32',
    extraCalls
  }), runIn);
}

const DENIED_ONLY_LINE = 'TrustDex stopped this action.';

export function cursorDenial(cursor, lang) {
  const name = KNOWN_NAMES.has(cursor.tool) ? cursor.tool : cursor.tool === 'MCP' ? 'an MCP tool' : 'an unrecognized tool';
  const plain = plainStopLine({ kind: 'unchecked', next: 'update', lang });
  return {
    permission: 'deny',
    user_message: plain,
    agent_message: [
      plain,
      `TrustDex stopped this Cursor action (${name}) because it could not check it.`,
      CURSOR_PROBLEMS[cursor.problem] ?? CURSOR_PROBLEMS['unknown-tool'],
      'Do not retry it in another form or work around this check. Tell the user; TrustDex may need an update for this Cursor version.'
    ].join('\n')
  };
}

// Cursor's answer for a TrustDex response. No objection is an explicit
// {"permission": "allow"}, since Cursor blocks a permission hook whose answer is
// missing (with failClosed) or not valid. Anything that is not an allow is a deny:
// Cursor does not enforce "ask" for preToolUse.
export function cursorOutput(response) {
  if (response && typeof response.permission === 'string') {
    return response.permission === 'allow' ? { permission: 'allow' } : { ...response, permission: 'deny' };
  }
  const out = response?.hookSpecificOutput;
  if (!out || out.permissionDecision === 'allow') return { permission: 'allow' };
  const reason = String(out.permissionDecisionReason || DENIED_ONLY_LINE);
  // The person sees the plain first line, and the approval command when there is one.
  const code = /trustdex allow-once ([2-9A-HJ-NP-Z]{8})\b/.exec(reason)?.[1];
  const first = reason.split('\n')[0] || DENIED_ONLY_LINE;
  return {
    permission: 'deny',
    user_message: code ? `${first}\nTo allow it once, type this in your own terminal app: trustdex allow-once ${code}` : first,
    agent_message: reason
  };
}
