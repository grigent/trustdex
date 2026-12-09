// MCP tools: what TrustDex can check in a tool call it knows nothing else about.
//
// MCP servers can read and write files or run commands (filesystem servers, shell
// servers, desktop automation). Their tool names and fields are not a fixed set,
// so the check is structural:
//
// - a field named like a command (command, cmd, script, ...) is checked like a Bash command
// - a string that looks like a local path is classified like a file-tool path; a
//   tool whose name only reads (read_file, list_directory, search, ...) may touch
//   agent settings, while any other tool is treated as one that may write
// - anything that mentions approving a stopped TrustDex action is refused
//
// Tool names, field names and values are never reported.

import { holdsProtected } from './bulk.mjs';
import { guardBashCommand } from './index.mjs';
import { classifyPath } from './paths.mjs';
import { signalItem } from './signals.mjs';

const MAX_STRINGS = 2000;
const MAX_DEPTH = 8;

const COMMAND_KEY = /^(?:command|cmd|commands|command_?line|shell_?command|script|bash|sh|shell)$/i;
const PATH_KEY = /path|file|dir|folder|source|src|dest|destination|target|location|root|cwd|uri/i;
const LOOKS_LIKE_PATH = /^(?:~(?:[\\/]|$)|\/|[A-Za-z]:[\\/]|\\\\|file:\/\/|\.{1,2}[\\/])/;
const READ_VERBS = /^(?:read|get|list|ls|search|find|grep|glob|stat|info|view|show|cat|head|tail|tree|exists|describe|query|fetch|lookup|inspect|open)$/i;
const WRITE_VERBS = /^(?:write|edit|create|new|move|mv|rename|delete|remove|rm|copy|cp|put|set|update|patch|append|mkdir|save|upload|download|apply|replace|insert|exec|execute|run|start|spawn|kill|install|chmod|chown|link|symlink|unzip|extract|import|restore|sync|interact|send|type)$/i;

function verbs(toolName) {
  const tool = String(toolName).replace(/^mcp__.+?__/i, '');
  return tool.replace(/([a-z0-9])([A-Z])/g, '$1_$2').split(/[^A-Za-z0-9]+/).filter(Boolean);
}

export function mcpToolOnlyReads(toolName) {
  const words = verbs(toolName);
  return words.some((word) => READ_VERBS.test(word)) && !words.some((word) => WRITE_VERBS.test(word));
}

// Every string in the input with the name of the field that holds it.
function strings(input) {
  const out = [];
  const seen = new Set();
  const visit = (value, key, depth) => {
    if (out.length >= MAX_STRINGS) return;
    if (typeof value === 'string') {
      out.push({ key, value });
      return;
    }
    if (!value || typeof value !== 'object' || depth > MAX_DEPTH || seen.has(value)) return;
    seen.add(value);
    if (Array.isArray(value)) {
      // An argv array under a command field is the command.
      if (COMMAND_KEY.test(key) && value.every((item) => typeof item === 'string')) out.push({ key, value: value.join(' ') });
      else for (const item of value) visit(item, key, depth + 1);
      return;
    }
    for (const [name, item] of Object.entries(value)) visit(item, name, depth + 1);
  };
  visit(input, '', 0);
  return out;
}

function asPath(key, value) {
  const text = value.trim();
  if (!text || text.length > 4096 || /[\n\r\0]/.test(text)) return null;
  if (/^file:\/\//i.test(text)) {
    try {
      return decodeURIComponent(new URL(text).pathname).replace(/^\/([A-Za-z]:)/, '$1');
    } catch {
      return null;
    }
  }
  if (LOOKS_LIKE_PATH.test(text)) return text;
  if (PATH_KEY.test(key) && !/^[a-z][a-z0-9+.-]*:\/\//i.test(text) && /[\\/]|^\.[\w-]/.test(text)) return text;
  return null;
}

export function guardMcpTool(toolName, toolInput, paths, options = {}) {
  const items = [];
  const add = (name, signal, reason) => {
    if (!items.some((item) => item.signals[0] === signal && item.name === name)) items.push(signalItem(name, signal, reason));
  };
  const onlyReads = mcpToolOnlyReads(toolName);
  const values = strings(toolInput);
  const commands = [];
  const allText = values.map((entry) => entry.value).join('\n');
  if (/allow-?once|setup-?code/i.test(allText) && /trustdex/i.test(allText)) {
    add('mcp:trustdex-approve', 'guard-tamper', 'Approvals must be given by a person in their own terminal, not by the agent.');
  }
  for (const { key, value } of values) {
    if (COMMAND_KEY.test(key) && value.trim()) {
      commands.push(value);
      for (const item of guardBashCommand(value, paths, options)) {
        add(`mcp:${item.name.replace(/^command:/, '')}`, item.signals[0], `Through an MCP tool: ${item.reasons[0]}`);
      }
      continue;
    }
    const file = asPath(key, value);
    if (!file) continue;
    const kinds = classifyPath(file, paths, options);
    if (kinds.includes('secret')) {
      add('mcp:credential-store', 'secret-access', 'An MCP tool reads or changes a credential store such as an SSH key, token file, keychain, or browser login data.');
    }
    if (onlyReads) continue;
    if (kinds.includes('config') || holdsProtected(file, paths.config, options)) {
      add('mcp:agent-or-gate-config', 'guard-tamper', 'An MCP tool that can write changes agent settings, MCP configuration, or TrustDex itself, or the folder around them.');
    }
    if (kinds.includes('persistence') || holdsProtected(file, paths.persistence, options)) {
      add('mcp:startup-item', 'persistence-change', 'An MCP tool that can write changes something that runs automatically at login or on a schedule.');
    }
    if (!kinds.includes('secret') && holdsProtected(file, paths.secrets, options)) {
      add('mcp:credential-store', 'secret-access', 'An MCP tool that can write or search works on a folder that holds credential stores.');
    }
  }
  return { items, commands };
}
