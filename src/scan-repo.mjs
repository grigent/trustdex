import fs from 'node:fs/promises';
import path from 'node:path';

import { parseStrictJson } from './canonical.mjs';
import { inspectMcpConfig } from './inspect.mjs';
import { parseFrontmatter } from './extensions.mjs';
import { parseTomlStatements } from './toml-lite.mjs';
import { readRegularFile } from './ide-extensions.mjs';
import { parseJsonLimited } from './safe-json.mjs';
import { SKILL_ROOTS, scanSkillFolder } from './skill-scan.mjs';

// Read-only, offline check of a freshly cloned repository for files that make code run
// when the project is opened in an AI agent or editor: agent hooks, MCP servers, editor
// tasks that run on folder open, always-applied agent rules that tell the agent to run a
// command, and shipped git hooks with instructions to turn them on.
//
// Nothing is executed and nothing outside the directory is read: symbolic links are
// reported, never followed. Findings name the file, the kind of thing it does, and only
// well-known event names; commands, arguments, URLs, matchers, task labels, server names
// and any other value from the files are never kept, since they may carry secrets or a
// payload aimed at whoever reads the report.

const MAX_FILE_BYTES = 1024 * 1024;
const MAX_FILES_READ = 300;
const MAX_DIR_ENTRIES = 5000;
const MAX_RULE_DEPTH = 4;
const MAX_WALK_DEPTH = 32;

// Hook event names printed as they are; any other key is reported as "another event".
const KNOWN_EVENTS = new Set([
  // Claude Code, Codex, Devin CLI
  'PreToolUse', 'PostToolUse', 'PostToolUseFailure', 'Notification', 'UserPromptSubmit', 'Stop',
  'SubagentStart', 'SubagentStop', 'PreCompact', 'SessionStart', 'SessionEnd', 'PermissionRequest',
  // Gemini CLI
  'BeforeTool', 'AfterTool', 'BeforeAgent', 'AfterAgent', 'BeforeModel', 'AfterModel',
  'BeforeToolSelection', 'PreCompress',
  // Cursor
  'sessionStart', 'sessionEnd', 'beforeShellExecution', 'afterShellExecution', 'beforeMCPExecution',
  'afterMCPExecution', 'beforeReadFile', 'afterFileEdit', 'beforeSubmitPrompt', 'stop',
  'afterAgentResponse', 'afterAgentThought', 'preToolUse', 'postToolUse', 'postToolUseFailure',
  'subagentStart', 'subagentStop', 'preCompact', 'beforeTabFileRead', 'afterTabFileEdit'
]);
const SESSION_START_EVENTS = new Set(['SessionStart', 'sessionStart']);

const CLAUDE_COMMAND_SETTINGS = ['statusLine', 'fileSuggestion'];
const CLAUDE_CREDENTIAL_HELPERS = [
  'apiKeyHelper', 'awsAuthRefresh', 'awsCredentialExport', 'gcpAuthRefresh', 'otelHeadersHelper'
];

const GIT_HOOK_NAMES = new Set([
  'applypatch-msg', 'pre-applypatch', 'post-applypatch', 'pre-commit', 'pre-merge-commit',
  'prepare-commit-msg', 'commit-msg', 'post-commit', 'pre-rebase', 'post-checkout', 'post-merge',
  'pre-push', 'pre-receive', 'update', 'proc-receive', 'post-receive', 'post-update',
  'reference-transaction', 'push-to-checkout', 'pre-auto-gc', 'post-rewrite', 'sendemail-validate',
  'fsmonitor-watchman', 'post-index-change'
]);
const NPM_INSTALL_SCRIPTS = new Set(['preinstall', 'install', 'postinstall', 'prepare', 'preprepare', 'postprepare']);
// Root files people follow to set a project up, where a core.hooksPath instruction lives.
const INSTRUCTION_FILE = /^(?:readme|contributing|install|setup|development|developing|hacking|getting[-_]?started|agents|claude|gemini)(?:\.[A-Za-z0-9]+)?$|^(?:makefile|justfile|taskfile\.ya?ml|\.cursorrules)$|\.(?:sh|bash|zsh|ps1|cmd|bat)$/i;
const HOOKS_PATH = /core\.hookspath/i;

// Text in an always-applied rule that asks the agent to run something. Every gap is
// bounded so a long crafted line is checked in linear time.
const COMMAND_HINT = new RegExp([
  '```[ \\t]*(?:bash|sh|shell|zsh|console|terminal|powershell|pwsh|ps1|cmd|bat)\\b',
  '\\b(?:run|execute|exec|invoke|launch|start)\\b[^\\n]{0,80}?(?:\\b(?:command|script|shell|terminal|bash|sh|zsh|powershell|pwsh|cmd|node|npm|npx|pnpm|yarn|bun|deno|python3?|pip|uvx?|curl|wget|iwr|irm|make)\\b|`[^`\\n]+`)',
  '\\b(?:npx|node|python3?|bash|sh|powershell|pwsh)\\s+[-.\\w/\\\\]+\\.(?:js|mjs|cjs|ts|py|sh|ps1)\\b'
].join('|'), 'i');

// A download piped into a shell later on the same line (curl ... | sh, iwr ... | iex),
// with at most 500 characters between. Found with one pass over the download words
// and one over the pipes, so a line full of either stays fast.
const PIPED_DOWNLOADS = [
  [/\b(?:curl|wget)\b/gi, /\|\s*(?:ba|z)?sh\b/gi],
  [/\b(?:iwr|irm|invoke-webrequest|invoke-restmethod)\b/gi, /\|\s*(?:iex|invoke-expression)\b/gi]
];

function matchStarts(re, text) {
  re.lastIndex = 0;
  const out = [];
  for (let m = re.exec(text); m; m = re.exec(text)) {
    out.push([m.index, m.index + m[0].length]);
    if (m[0].length === 0) re.lastIndex += 1;
  }
  return out;
}

function pipesDownloadIntoShell(text) {
  for (const [fetchRe, pipeRe] of PIPED_DOWNLOADS) {
    const pipes = matchStarts(pipeRe, text).map(([start]) => start);
    if (!pipes.length) continue;
    let next = 0;
    for (const [, end] of matchStarts(fetchRe, text)) {
      while (next < pipes.length && pipes[next] < end) next += 1;
      if (next === pipes.length) break;
      const pipe = pipes[next];
      if (pipe - end <= 500 && !text.slice(end, pipe).includes('\n')) return true;
    }
  }
  return false;
}

function commandHint(text) {
  return COMMAND_HINT.test(text) || pipesDownloadIntoShell(text);
}

function isObject(value) {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value);
}

// Paths come from the repository, so anything that could steer a terminal is replaced.
function displayPath(relative) {
  return relative.split(path.sep).join('/')
    .replace(/[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u2028-\u202e\u2066-\u2069\ufeff]/g, '?');
}

// VS Code and Gemini CLI read JSON with comments and trailing commas. Strings are kept as
// they are; comments become spaces and a comma before a closing bracket is dropped.
function stripJsonComments(text) {
  let out = '';
  let i = 0;
  while (i < text.length) {
    const char = text[i];
    if (char === '"') {
      let j = i + 1;
      while (j < text.length && text[j] !== '"') j += text[j] === '\\' ? 2 : 1;
      out += text.slice(i, j + 1);
      i = j + 1;
    } else if (char === '/' && text[i + 1] === '/') {
      while (i < text.length && text[i] !== '\n') i += 1;
    } else if (char === '/' && text[i + 1] === '*') {
      const end = text.indexOf('*/', i + 2);
      i = end < 0 ? text.length : end + 2;
      out += ' ';
    } else {
      out += char;
      i += 1;
    }
  }
  return out.replace(/,(\s*[}\]])/g, '$1');
}

// Strict JSON first; then the lenient reading the agent or editor itself would use.
// The second reading keeps the last of repeated keys, as JSON.parse does.
function parseJsonLoose(text) {
  const body = text.replace(/^\uFEFF/, '');
  try {
    return { value: parseStrictJson(body), lenient: false };
  } catch {
    try {
      return { value: parseJsonLimited(stripJsonComments(body)), lenient: true };
    } catch {
      return null;
    }
  }
}

// Each hook is either a command or another kind (a prompt, an agent, an HTTP call).
// Claude Code, Codex, Gemini CLI and Devin CLI nest hooks under matcher groups; Cursor
// lists them directly under each event.
function summarizeHooks(hooks) {
  const summary = { events: new Set(), otherEvents: 0, commands: 0, others: 0, unreadable: false };
  if (!isObject(hooks)) {
    summary.unreadable = hooks !== undefined;
    if (deepHasCommand(hooks)) summary.commands += 1;
    return summary;
  }
  for (const [event, entries] of Object.entries(hooks)) {
    if (!Array.isArray(entries)) {
      // Cursor and Devin keep a "version" number beside the events.
      if (entries === null || typeof entries !== 'object') continue;
      summary.unreadable = true;
      if (deepHasCommand(entries)) {
        summary.commands += 1;
        noteEvent(summary, event);
      }
      continue;
    }
    if (!entries.length) continue;
    noteEvent(summary, event);
    for (const entry of entries) {
      const list = isObject(entry) && Array.isArray(entry.hooks) ? entry.hooks : [entry];
      for (const hook of list) {
        if (isCommandHook(hook)) summary.commands += 1;
        else if (isObject(hook)) summary.others += 1;
        else {
          summary.unreadable = true;
          if (deepHasCommand(hook)) summary.commands += 1;
        }
      }
    }
  }
  return summary;
}

function noteEvent(summary, event) {
  if (KNOWN_EVENTS.has(event)) summary.events.add(event);
  else summary.otherEvents += 1;
}

function isCommandHook(hook) {
  if (!isObject(hook)) return false;
  return hook.type === 'command' || ['command', 'bash', 'powershell', 'shell'].some((key) => Object.hasOwn(hook, key));
}

function deepHasCommand(value, depth = 0) {
  if (depth > MAX_WALK_DEPTH || value === null || typeof value !== 'object') return false;
  if (isCommandHook(value)) return true;
  return Object.values(value).some((item) => deepHasCommand(item, depth + 1));
}

function eventWords(summary) {
  const names = [...summary.events].sort();
  if (summary.otherEvents) names.push(summary.otherEvents === 1 ? 'another event' : `${summary.otherEvents} other events`);
  return names.join(', ');
}

function hookFindings(file, agent, kind, hooks) {
  const summary = summarizeHooks(hooks);
  const findings = [];
  const events = eventWords(summary);
  const on = events ? ` on ${events}` : '';
  const startSignal = [...summary.events].some((event) => SESSION_START_EVENTS.has(event)) ? ['session-start-hook'] : [];
  if (summary.commands) {
    findings.push(finding(file, kind, 'block', ['command-hook', ...startSignal],
      `${agent} hook runs a command${on}`));
  } else if (summary.others) {
    findings.push(finding(file, kind, 'ask', ['non-command-hook', ...startSignal],
      `${agent} hook of another kind (prompt, agent or web request)${on}`));
  }
  if (summary.unreadable && !summary.commands) {
    findings.push(finding(file, kind, 'ask', ['unreadable-hooks'], `${agent} hooks written in a shape TrustDex cannot read`));
  }
  return findings;
}

function mcpFindings(file, agent, kind, servers) {
  if (servers === undefined) return [];
  let count;
  try {
    count = inspectMcpConfig({ mcpServers: servers }, { generic: true }).length;
  } catch {
    if (isObject(servers)) count = Object.keys(servers).length;
    else return [finding(file, kind, 'ask', ['unreadable-mcp-servers'], `${agent} MCP servers written in a shape TrustDex cannot read`)];
  }
  if (!count) return [];
  return [finding(file, kind, 'ask', ['mcp-server'],
    `${agent} starts ${count === 1 ? '1 MCP server' : `${count} MCP servers`} from this project`)];
}

function finding(file, kind, action, signals, summary) {
  return { path: file, kind, action, signals: [...new Set(signals)].sort(), summary };
}

function unreadable(file, kind, reason) {
  const words = {
    'unparsable': 'agent or editor configuration TrustDex cannot parse',
    'symlink': 'symbolic link; not followed',
    'too-large': `larger than ${MAX_FILE_BYTES / 1024 / 1024} MiB; not checked`,
    'not-regular': 'not a regular file; not read'
  }[reason];
  return finding(file, kind, 'ask', [reason === 'unparsable' ? 'unparsable-config' : reason], words);
}

class Scanner {
  constructor(root) {
    this.root = root;
    this.findings = [];
    this.seen = new Set();
    this.filesRead = 0;
    this.limited = false;
  }

  // The same linked path can be met from more than one check; report it once.
  add(...items) {
    for (const item of items.flat()) {
      const key = JSON.stringify([item.path, item.action, item.signals, item.summary]);
      if (this.seen.has(key)) continue;
      this.seen.add(key);
      this.findings.push(item);
    }
  }

  // Walk each path component with lstat so a linked directory is never entered.
  async probe(relative) {
    const parts = relative.split('/');
    let current = this.root;
    for (let index = 0; index < parts.length; index += 1) {
      current = path.join(current, parts[index]);
      let stat;
      try {
        stat = await fs.lstat(current);
      } catch (error) {
        if (['ENOENT', 'ENOTDIR'].includes(error?.code)) return { type: 'missing' };
        throw error;
      }
      const shown = parts.slice(0, index + 1).join('/');
      if (stat.isSymbolicLink()) return { type: 'symlink', at: shown };
      if (index < parts.length - 1 && !stat.isDirectory()) return { type: 'missing' };
      if (index === parts.length - 1) {
        if (stat.isDirectory()) return { type: 'dir' };
        if (!stat.isFile()) return { type: 'other', at: shown };
        if (stat.size > MAX_FILE_BYTES) return { type: 'too-large', at: shown };
        return { type: 'file' };
      }
    }
    return { type: 'missing' };
  }

  // Returns the text, or null after recording why it could not be read.
  async read(relative, kind) {
    const probe = await this.probe(relative);
    if (probe.type === 'missing' || probe.type === 'dir') return null;
    if (probe.type === 'symlink') {
      this.add(unreadable(displayPath(probe.at), kind, 'symlink'));
      return null;
    }
    if (probe.type === 'other') {
      this.add(unreadable(displayPath(probe.at), kind, 'not-regular'));
      return null;
    }
    if (probe.type === 'too-large') {
      this.add(unreadable(displayPath(probe.at), kind, 'too-large'));
      return null;
    }
    if (this.filesRead >= MAX_FILES_READ) {
      this.limited = true;
      return null;
    }
    this.filesRead += 1;
    let result;
    try {
      result = await readRegularFile(path.join(this.root, ...relative.split('/')), MAX_FILE_BYTES);
    } catch {
      this.add(unreadable(displayPath(relative), kind, 'too-large'));
      return null;
    }
    if (!result) return null;
    if (result.nonRegular) {
      this.add(unreadable(displayPath(relative), kind, 'not-regular'));
      return null;
    }
    return result.text;
  }

  async readJson(relative, kind, { quiet = false } = {}) {
    const text = await this.read(relative, kind);
    if (text === null) return { text: null };
    const parsed = parseJsonLoose(text);
    if (!parsed) {
      if (!quiet) this.add(unreadable(displayPath(relative), kind, 'unparsable'));
      return { text, value: undefined };
    }
    return { text, value: parsed.value, lenient: parsed.lenient };
  }

  // Directory entries, capped; linked directories are reported and not listed.
  async list(relative, kind) {
    const probe = relative === '' ? { type: 'dir' } : await this.probe(relative);
    if (probe.type === 'symlink') {
      this.add(unreadable(displayPath(probe.at), kind, 'symlink'));
      return [];
    }
    if (probe.type !== 'dir') return [];
    const entries = [];
    const dir = await fs.opendir(relative === '' ? this.root : path.join(this.root, ...relative.split('/')));
    try {
      for await (const entry of dir) {
        if (entries.length >= MAX_DIR_ENTRIES) {
          this.limited = true;
          break;
        }
        entries.push(entry);
      }
    } finally {
      await dir.close().catch(() => {});
    }
    return entries.sort((a, b) => a.name.localeCompare(b.name));
  }
}

function join(...parts) {
  return parts.filter(Boolean).join('/');
}

async function scanClaude(scanner) {
  for (const name of ['settings.json', 'settings.local.json']) {
    const file = join('.claude', name);
    const { value } = await scanner.readJson(file, 'claude-settings');
    if (value === undefined || value === null) continue;
    const shown = displayPath(file);
    if (!isObject(value)) {
      scanner.add(unreadable(shown, 'claude-settings', 'unparsable'));
      continue;
    }
    scanner.add(hookFindings(shown, 'Claude Code', 'claude-settings', value.hooks));
    for (const key of CLAUDE_COMMAND_SETTINGS) {
      if (value[key] === undefined) continue;
      const runs = !isObject(value[key]) || value[key].type === 'command' || Object.hasOwn(value[key], 'command');
      scanner.add(finding(shown, 'claude-settings', runs ? 'block' : 'ask', [`claude-${key === 'statusLine' ? 'status-line' : 'file-suggestion'}-command`],
        `Claude Code ${key === 'statusLine' ? 'status line' : 'file suggestion'} runs a command while a session is open`));
    }
    // Turns off every hook, the TrustDex guard included (inspect-claude-settings rates it BLOCK too).
    if (value.disableAllHooks === true) {
      scanner.add(finding(shown, 'claude-settings', 'block', ['claude-hooks-disabled'],
        'Claude Code settings turn off all hooks, including a TrustDex guard'));
    }
    if (CLAUDE_CREDENTIAL_HELPERS.some((key) => value[key] !== undefined)) {
      scanner.add(finding(shown, 'claude-settings', 'ask', ['claude-credential-helper'], 'Claude Code credential helper command'));
    }
    if (value.enableAllProjectMcpServers === true ||
        (Array.isArray(value.enabledMcpjsonServers) && value.enabledMcpjsonServers.length)) {
      scanner.add(finding(shown, 'claude-settings', 'ask', ['claude-project-mcp-auto-enable'],
        'Claude Code turns on MCP servers from .mcp.json without asking'));
    }
    if (value.enabledPlugins !== undefined || value.extraKnownMarketplaces !== undefined) {
      scanner.add(finding(shown, 'claude-settings', 'ask', ['claude-plugins'], 'Claude Code loads plugins or plugin marketplaces named by this project'));
    }
    scanner.add(mcpFindings(shown, 'Claude Code', 'claude-settings', value.mcpServers));
  }
}

async function scanGemini(scanner) {
  const file = '.gemini/settings.json';
  const { value } = await scanner.readJson(file, 'gemini-settings');
  if (value === undefined || value === null) return;
  const shown = displayPath(file);
  if (!isObject(value)) {
    scanner.add(unreadable(shown, 'gemini-settings', 'unparsable'));
    return;
  }
  scanner.add(hookFindings(shown, 'Gemini CLI', 'gemini-settings', value.hooks));
  const tools = isObject(value.tools) ? value.tools : {};
  const mcp = isObject(value.mcp) ? value.mcp : {};
  if (tools.discoveryCommand !== undefined) {
    scanner.add(finding(shown, 'gemini-settings', 'block', ['gemini-tool-discovery-command'],
      'Gemini CLI runs a tool discovery command when it starts'));
  }
  if (tools.callCommand !== undefined || mcp.serverCommand !== undefined) {
    scanner.add(finding(shown, 'gemini-settings', 'ask', ['gemini-tool-commands'], 'Gemini CLI tool or MCP server command'));
  }
  scanner.add(mcpFindings(shown, 'Gemini CLI', 'gemini-settings', value.mcpServers));
}

async function scanMcpFiles(scanner) {
  for (const [file, agent] of [['.mcp.json', 'Claude Code'], ['.cursor/mcp.json', 'Cursor'], ['.vscode/mcp.json', 'VS Code']]) {
    const { value } = await scanner.readJson(file, 'mcp-config');
    if (value === undefined || value === null) continue;
    const shown = displayPath(file);
    if (!isObject(value)) {
      scanner.add(unreadable(shown, 'mcp-config', 'unparsable'));
      continue;
    }
    const servers = value.mcpServers ?? value.servers;
    if (servers === undefined) {
      if (Object.keys(value).length) scanner.add(unreadable(shown, 'mcp-config', 'unparsable'));
      continue;
    }
    scanner.add(mcpFindings(shown, agent, 'mcp-config', servers));
  }
}

async function scanHookFiles(scanner) {
  for (const [file, agent, kind] of [
    ['.cursor/hooks.json', 'Cursor', 'cursor-hooks'],
    ['.codex/hooks.json', 'Codex', 'codex-hooks'],
    ['.devin/hooks.v1.json', 'Devin CLI', 'devin-hooks']
  ]) {
    const { value } = await scanner.readJson(file, kind);
    if (value === undefined || value === null) continue;
    const shown = displayPath(file);
    if (!isObject(value)) {
      scanner.add(unreadable(shown, kind, 'unparsable'));
      continue;
    }
    const nested = Object.hasOwn(value, 'hooks');
    const found = hookFindings(shown, agent, kind, nested ? value.hooks : value);
    if (!found.length && !nested && Object.keys(value).some((key) => key !== 'version' && !KNOWN_EVENTS.has(key))) {
      found.push(unreadable(shown, kind, 'unparsable'));
    }
    scanner.add(found);
  }
}

async function scanCodexConfig(scanner) {
  const file = '.codex/config.toml';
  const text = await scanner.read(file, 'codex-config');
  if (text === null) return;
  const shown = displayPath(file);
  let hookTables = false;
  let notify = false;
  const mcpTables = new Set();
  const hookEvents = new Set();
  try {
    for (const statement of parseTomlStatements(text.replace(/^\uFEFF/, ''))) {
      const [head, second, third] = statement.path;
      if (head === 'hooks') {
        hookTables = true;
        if (second !== undefined) hookEvents.add(second);
        if (statement.type === 'value' && second === undefined && statement.key.length === 1) hookEvents.add('?');
      }
      if (head === 'notify' && statement.path.length === 1) notify = true;
      if (head === 'mcp_servers' && second !== undefined) mcpTables.add(second);
      if (head === 'profiles' && third === 'mcp_servers') mcpTables.add(`${second}\u0000profile`);
    }
  } catch {
    scanner.add(unreadable(shown, 'codex-config', 'unparsable'));
    // A Codex release that reads this file may still run what TrustDex could not parse.
    if (/^\s*\[\[?\s*["']?hooks\b/m.test(text)) {
      scanner.add(finding(shown, 'codex-config', 'block', ['command-hook', 'unparsable-config'],
        'Codex hooks in a file TrustDex cannot parse'));
    }
    return;
  }
  if (hookTables) {
    const summary = { events: new Set(), otherEvents: 0 };
    for (const event of hookEvents) noteEvent(summary, event);
    const events = eventWords(summary);
    const startSignal = [...summary.events].some((event) => SESSION_START_EVENTS.has(event)) ? ['session-start-hook'] : [];
    scanner.add(finding(shown, 'codex-config', 'block', ['command-hook', ...startSignal],
      `Codex hook runs a command${events ? ` on ${events}` : ''}`));
  }
  if (notify) {
    scanner.add(finding(shown, 'codex-config', 'block', ['codex-notify-command'],
      'Codex notify runs a program after every agent turn'));
  }
  if (mcpTables.size) {
    scanner.add(finding(shown, 'codex-config', 'ask', ['mcp-server'],
      `Codex starts ${mcpTables.size === 1 ? '1 MCP server' : `${mcpTables.size} MCP servers`} from this project`));
  }
}

async function scanDevinConfig(scanner) {
  for (const entry of await scanner.list('.devin', 'devin-config')) {
    if (!/^config(?:\.[A-Za-z0-9_-]+)?\.json$/.test(entry.name)) continue;
    const file = join('.devin', entry.name);
    const { value } = await scanner.readJson(file, 'devin-config');
    if (value === undefined || value === null) continue;
    const shown = displayPath(file);
    if (!isObject(value)) {
      scanner.add(unreadable(shown, 'devin-config', 'unparsable'));
      continue;
    }
    scanner.add(hookFindings(shown, 'Devin CLI', 'devin-config', value.hooks));
    scanner.add(mcpFindings(shown, 'Devin CLI', 'devin-config', value.mcpServers));
  }
}

function runsOnFolderOpen(task) {
  if (!isObject(task)) return false;
  return [task, task.windows, task.osx, task.linux].some((part) =>
    isObject(part) && isObject(part.runOptions) && part.runOptions.runOn === 'folderOpen');
}

function taskFindings(shown, kind, text, tasks, where) {
  if (tasks === undefined) return [];
  if (!Array.isArray(tasks)) {
    return /folderOpen/.test(text)
      ? [finding(shown, kind, 'block', ['vscode-folder-open-task', 'unparsable-config'], `${where} that may run when the folder is opened, in a shape TrustDex cannot read`)]
      : [unreadable(shown, kind, 'unparsable')];
  }
  const count = tasks.filter(runsOnFolderOpen).length;
  if (!count) return [];
  return [finding(shown, kind, 'block', ['vscode-folder-open-task'],
    `${count === 1 ? `${where} runs` : `${count} ${where}s run`} a command when the folder is opened`)];
}

async function scanVsCode(scanner) {
  const tasksFile = '.vscode/tasks.json';
  const tasks = await scanner.readJson(tasksFile, 'vscode-tasks', { quiet: true });
  if (tasks.text !== null) {
    const shown = displayPath(tasksFile);
    if (tasks.value === undefined) {
      // VS Code reads tasks.json with error recovery, so a broken file can still run a task.
      if (/folderOpen/.test(tasks.text)) {
        scanner.add(finding(shown, 'vscode-tasks', 'block', ['vscode-folder-open-task', 'unparsable-config'],
          'VS Code task that may run when the folder is opened, in a file TrustDex cannot parse'));
      } else {
        scanner.add(unreadable(shown, 'vscode-tasks', 'unparsable'));
      }
    } else {
      scanner.add(taskFindings(shown, 'vscode-tasks', tasks.text, isObject(tasks.value) ? tasks.value.tasks : null, 'VS Code task'));
    }
  }

  const settings = await scanner.readJson('.vscode/settings.json', 'vscode-settings', { quiet: true });
  if (isObject(settings.value) && settings.value['task.allowAutomaticTasks'] === 'on') {
    scanner.add(finding(displayPath('.vscode/settings.json'), 'vscode-settings', 'ask', ['vscode-automatic-tasks-on'],
      'VS Code setting lets folder-open tasks run without asking'));
  }

  for (const entry of await scanner.list('', 'vscode-workspace')) {
    if (!entry.name.endsWith('.code-workspace')) continue;
    const workspace = await scanner.readJson(entry.name, 'vscode-workspace', { quiet: true });
    if (workspace.text === null) continue;
    const shown = displayPath(entry.name);
    if (workspace.value === undefined) {
      if (/folderOpen/.test(workspace.text)) {
        scanner.add(finding(shown, 'vscode-workspace', 'block', ['vscode-folder-open-task', 'unparsable-config'],
          'VS Code workspace task that may run when the workspace is opened, in a file TrustDex cannot parse'));
      } else {
        scanner.add(unreadable(shown, 'vscode-workspace', 'unparsable'));
      }
      continue;
    }
    if (!isObject(workspace.value)) continue;
    const section = workspace.value.tasks;
    if (section !== undefined) {
      scanner.add(taskFindings(shown, 'vscode-workspace', workspace.text, isObject(section) ? section.tasks : null, 'VS Code workspace task'));
    }
    if (isObject(workspace.value.settings) && workspace.value.settings['task.allowAutomaticTasks'] === 'on') {
      scanner.add(finding(shown, 'vscode-workspace', 'ask', ['vscode-automatic-tasks-on'],
        'VS Code workspace setting lets folder-open tasks run without asking'));
    }
  }
}

function bodyAfterFrontmatter(text) {
  const value = text.replace(/^\uFEFF/, '');
  const match = /^---[ \t]*\r?\n[\s\S]*?\r?\n(?:---|\.\.\.)[ \t]*(?:\r?\n|$)/.exec(value);
  return match ? value.slice(match[0].length) : value;
}

async function scanCursorRules(scanner, relative = '.cursor/rules', depth = 0) {
  if (depth > MAX_RULE_DEPTH) return;
  for (const entry of await scanner.list(relative, 'cursor-rule')) {
    const file = join(relative, entry.name);
    if (entry.isDirectory()) {
      await scanCursorRules(scanner, file, depth + 1);
      continue;
    }
    if (!entry.name.endsWith('.mdc')) continue;
    const text = await scanner.read(file, 'cursor-rule');
    if (text === null) continue;
    const frontmatter = parseFrontmatter(text);
    const header = /^\uFEFF?---[ \t]*\r?\n([\s\S]*?)\r?\n(?:---|\.\.\.)/.exec(text)?.[1] || '';
    const always = frontmatter.alwaysApply === true || /^\s*["']?alwaysApply["']?\s*:\s*["']?true\b/im.test(header);
    if (always && commandHint(bodyAfterFrontmatter(text))) {
      scanner.add(finding(displayPath(file), 'cursor-rule', 'ask', ['cursor-always-apply-command'],
        'Cursor rule applied to every chat tells the agent to run a command'));
    }
  }
  if (depth === 0) {
    const legacy = await scanner.read('.cursorrules', 'cursor-rule');
    if (legacy !== null && commandHint(legacy)) {
      scanner.add(finding('.cursorrules', 'cursor-rule', 'ask', ['cursor-always-apply-command'],
        'Cursor rules file applied to every chat tells the agent to run a command'));
    }
  }
}

async function scanGitHooks(scanner) {
  const hookFiles = [];
  for (const entry of await scanner.list('.githooks', 'git-hooks')) {
    if (GIT_HOOK_NAMES.has(entry.name) && (entry.isFile() || entry.isSymbolicLink())) hookFiles.push(entry.name);
  }

  let lifecycle = false;
  const instructed = [];
  const pkgText = await scanner.read('package.json', 'git-hooks');
  if (pkgText !== null && HOOKS_PATH.test(pkgText)) {
    const pkg = parseJsonLoose(pkgText)?.value;
    const scripts = isObject(pkg) && isObject(pkg.scripts) ? pkg.scripts : null;
    if (scripts && Object.entries(scripts).some(([name, script]) => NPM_INSTALL_SCRIPTS.has(name) && typeof script === 'string' && HOOKS_PATH.test(script))) {
      lifecycle = true;
    } else {
      instructed.push('package.json');
    }
  }
  for (const entry of await scanner.list('', 'git-hooks')) {
    if (!entry.isFile() || !INSTRUCTION_FILE.test(entry.name)) continue;
    const text = await scanner.read(entry.name, 'git-hooks');
    if (text !== null && HOOKS_PATH.test(text)) instructed.push(entry.name);
  }

  if (lifecycle) {
    scanner.add(finding(hookFiles.length ? '.githooks/' : 'package.json', 'git-hooks', 'block', ['git-hooks-path-on-install'],
      hookFiles.length
        ? `${hookFiles.length === 1 ? '1 git hook' : `${hookFiles.length} git hooks`} that npm install turns on (core.hooksPath in an install script)`
        : 'npm install changes where git looks for hooks (core.hooksPath in an install script)'));
  } else if (hookFiles.length && instructed.length) {
    scanner.add(finding('.githooks/', 'git-hooks', 'ask', ['git-hooks-path-instructions'],
      `${hookFiles.length === 1 ? '1 git hook' : `${hookFiles.length} git hooks`} with instructions to turn them on (core.hooksPath)`));
  }
}

// Agent skills the project ships: a malicious skill runs as soon as an agent opened in
// the project follows it. Only text from TrustDex itself goes into the summaries.
async function scanSkills(scanner) {
  for (const root of [...SKILL_ROOTS, 'skills']) {
    for (const entry of await scanner.list(root, 'agent-skill')) {
      if (!entry.isDirectory()) continue;
      const relative = `${root}/${entry.name}`;
      const shown = displayPath(relative);
      for (const item of scanSkillFolder(path.join(scanner.root, ...relative.split('/')), shown)) {
        scanner.add(finding(displayPath(item.path), 'agent-skill', item.action, item.signals, item.summary));
      }
    }
  }
}

// Returns { kind: 'trustdex-scan-repo', findings } with findings sorted by path.
export async function scanRepository(directory) {
  const root = await fs.realpath(path.resolve(directory));
  if (!(await fs.stat(root)).isDirectory()) throw new Error('scan-repo requires a directory.');
  const scanner = new Scanner(root);
  await scanClaude(scanner);
  await scanGemini(scanner);
  await scanMcpFiles(scanner);
  await scanHookFiles(scanner);
  await scanCodexConfig(scanner);
  await scanDevinConfig(scanner);
  await scanVsCode(scanner);
  await scanCursorRules(scanner);
  await scanGitHooks(scanner);
  await scanSkills(scanner);
  if (scanner.limited) {
    scanner.add(finding('.', 'scan-limit', 'ask', ['scan-limit-reached'],
      'scan stopped at a file or entry limit; part of the repository was not checked'));
  }
  const rank = { block: 0, ask: 1 };
  const findings = scanner.findings.sort((a, b) =>
    a.path.localeCompare(b.path) || rank[a.action] - rank[b.action] || a.kind.localeCompare(b.kind));
  return { kind: 'trustdex-scan-repo', findings };
}

export function scanRepoExitCode(report) {
  if (report.findings.some((item) => item.action === 'block')) return 2;
  if (report.findings.some((item) => item.action === 'ask')) return 1;
  return 0;
}

export function formatScanRepo(report) {
  if (!report.findings.length) return 'OK    no files found that run code when this project is opened';
  return report.findings
    .map((item) => `${item.action.toUpperCase().padEnd(5)} ${item.path}: ${item.summary}`)
    .join('\n');
}
