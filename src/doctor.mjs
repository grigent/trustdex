// `trustdex doctor`: is TrustDex actually protecting each AI agent on this computer?
//
// It reads each agent's settings file (the same ones `trustdex init` writes) and
// the copies under ~/.local/share/trustdex, and reports one status per agent:
//   OK        the TrustDex hook is there and everything it needs exists
//   MISSING   no TrustDex hook in the agent's settings
//   BROKEN    a hook is there but cannot do its job (its node or TrustDex copy is
//             gone, it no longer covers the tools init sets, it was changed by hand,
//             or on Windows Git Bash or the trustdex.cmd launcher is missing)
//   OUTDATED  the hook runs an older TrustDex copy than the newest one installed,
//             was set up before init protected the node program it runs, or that
//             node has a known security bug
//
// Doctor never writes a file. It prints nothing from the settings files except
// statuses it worked out itself, so no secret in a settings file can reach the
// output. With `--test` it also runs each OK hook once with a harmless tool call
// and once with a credential read, in a temporary folder with a temporary HOME, so
// the hook's own records go there and nothing real is read or touched. The test runs
// the node program and arguments it read from the hook directly, never through a
// shell, and only when they point at a TrustDex copy init installed.

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';

import { AGENTS, CURSOR_REQUIRED_TOOLS, agentSettingsPath, detectAgents, launcherDenyLine, windowsCmdExe } from './init.mjs';
import { parseJsonLimited } from './safe-json.mjs';
import { scanInstalledSkills } from './skill-scan.mjs';

const HOOK_MARKER = /trustdex\.mjs['"]?\s+(?:claude|gemini|codex|cursor)-hook/;
// The launcher hook is the launcher's path alone, or, for a user folder with spaces or
// other letters, cmd.exe /d /c "launcher" (see src/init.mjs).
const LAUNCHER_RE = /^(?:([A-Za-z]:\\[\w.\\-]+\\cmd\.exe) \/d \/c "([A-Za-z]:\\[^"]*[\\/]trustdex-(?:gemini|codex|cursor)-hook\.cmd)"|([A-Za-z]:\\[\w.~\\-]*[\\/]trustdex-(?:gemini|codex|cursor)-hook\.cmd))$/i;
export function launcherOf(command) {
  const m = LAUNCHER_RE.exec(String(command || ''));
  return m ? { cmdExe: m[1] || null, file: m[2] || m[3] } : null;
}
const VERSION_RE = /^(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?$/;
const PLAIN_VERSION_RE = /^\d+\.\d+\.\d+$/;
// The ending init writes, so a hook that cannot start still stops the action.
const FAIL_CLOSED_RE = /\|\|\s*\{[^{}]*\bexit 2;?\s*\}\s*$/;

export const STATUS = { OK: 'OK', MISSING: 'MISSING', BROKEN: 'BROKEN', OUTDATED: 'OUTDATED' };

// The version a node program reports, or null when it cannot be told quickly.
// Doctor runs the node a settings file names only when it looks like node: a full
// path to a regular file named node (node.exe on Windows). Anything else is not run.
export function runnableNode(file) {
  const value = String(file || '');
  if (!path.isAbsolute(value) && !path.win32.isAbsolute(value)) return false;
  if (!/^node(?:js)?(?:\.exe)?$/i.test(path.basename(value.replace(/\\/g, '/')))) return false;
  return isFile(value);
}

// The launcher init writes has exactly these lines; cmd.exe would run any other line.
export function launcherMatchesTemplate(file, agent) {
  let text;
  try {
    text = fs.readFileSync(file, 'utf8');
  } catch {
    return false;
  }
  const lines = text.split('\r\n');
  const deny = `  echo ${launcherDenyLine(agent)}`;
  return launcherDenyLine(agent) !== null && lines.length === 8 && lines[0] === '@echo off' &&
    /^"[^"%&|<>^]+" "[^"&|<>^]+" (?:gemini|codex|cursor)-hook(?: (?:"[^"&|<>^]*"|--[a-z][a-z-]*))+$/.test(lines[1]) &&
    /^if (?:errorlevel 1|%errorlevel% neq 0) \($/.test(lines[2]) &&
    lines[3] === '  echo TrustDex could not run, so this action was stopped. 1>&2' &&
    lines[4] === deny && lines[5] === ')' && lines[6] === 'exit /b 0' && lines[7] === '';
}

export function nodeVersion(file) {
  if (!file || !isFile(file)) return null;
  if (!runnableNode(file)) return null;
  const out = spawnSync(file, ['--version'], { encoding: 'utf8', timeout: 5000, killSignal: 'SIGKILL', windowsHide: true, shell: false });
  const match = /^v(\d+)\.(\d+)\.(\d+)\s*$/.exec(String(out.stdout || ''));
  return match ? match.slice(1, 4).map(Number) : null;
}

export function nodeJsonBug(version) {
  if (!Array.isArray(version)) return false;
  const [major, minor, patch] = version;
  return major === 26 && (minor < 15 || (minor === 15 && patch < 1));
}

export function fixCommand(agent) {
  return `trustdex init --agent ${agent}`;
}

function isFile(file) {
  try {
    return fs.statSync(file).isFile();
  } catch {
    return false;
  }
}

export function compareVersions(a, b) {
  const x = VERSION_RE.exec(a);
  const y = VERSION_RE.exec(b);
  if (!x || !y) return 0;
  for (let i = 1; i <= 3; i += 1) {
    const diff = Number(x[i]) - Number(y[i]);
    if (diff) return Math.sign(diff);
  }
  if (!x[4] && !y[4]) return 0;
  if (!x[4]) return 1;
  if (!y[4]) return -1;
  return x[4] < y[4] ? -1 : x[4] > y[4] ? 1 : 0;
}

// The TrustDex copies init made under ~/.local/share/trustdex, newest last.
export function installedVersions(home, platform = process.platform) {
  const p = platform === 'win32' ? path.win32 : path.posix;
  const shareDir = p.join(home, '.local', 'share', 'trustdex');
  let names = [];
  try {
    names = fs.readdirSync(shareDir);
  } catch {
    return [];
  }
  return names
    .filter((name) => VERSION_RE.test(name) && isFile(p.join(shareDir, name, 'bin', 'trustdex.mjs')))
    .sort(compareVersions);
}

// Splits the part of a hook command before its first `||`, `&&`, `;` or `|` into
// words the way /bin/sh and Git Bash would for the forms init writes: single
// quotes (with '\'' inside), double quotes and backslashes. Returns null for
// anything it does not understand (variables, command substitution, globs).
export function splitHookCommand(command) {
  const text = String(command);
  const words = [];
  let word = null;
  let i = 0;
  for (; i < text.length; i += 1) {
    const ch = text[i];
    if (ch === "'") {
      const end = text.indexOf("'", i + 1);
      if (end < 0) return null;
      word = (word ?? '') + text.slice(i + 1, end);
      i = end;
    } else if (ch === '"') {
      let value = '';
      let j = i + 1;
      for (; j < text.length && text[j] !== '"'; j += 1) {
        if (text[j] === '\\' && /["\\$`]/.test(text[j + 1] || '')) j += 1;
        else if (/[$`]/.test(text[j])) return null;
        value += text[j];
      }
      if (j >= text.length) return null;
      word = (word ?? '') + value;
      i = j;
    } else if (ch === '\\') {
      if (i + 1 >= text.length) return null;
      word = (word ?? '') + text[i + 1];
      i += 1;
    } else if (/\s/.test(ch)) {
      if (word !== null) words.push(word);
      word = null;
    } else if (/[|&;]/.test(ch)) {
      break;
    } else if (/[$`*?[\]{}()<>~]/.test(ch)) {
      return null;
    } else {
      word = (word ?? '') + ch;
    }
  }
  if (word !== null) words.push(word);
  return words;
}

// Every tool init sends to the hook, as sample names (an MCP pattern becomes one
// sample MCP tool name).
export function requiredTools(agent) {
  if (agent === 'cursor') return [...CURSOR_REQUIRED_TOOLS];
  const matcher = AGENTS[agent].matcher;
  const inner = matcher.replace(/^\^\(\?:/, '').replace(/\)\$$/, '');
  return inner.split('|').map((alternative) => alternative.replace(/\.[*+]$/, agent === 'gemini' ? 'server_tool' : 'server__tool'));
}

// Whether a hook group's matcher still sends every one of those tools to the hook.
// Read as a whole-name match, so a matcher only counts when it clearly covers a tool.
export function matcherCovers(agent, matcher) {
  if (matcher === undefined || matcher === null || matcher === '' || matcher === '*') return true;
  if (typeof matcher !== 'string') return false;
  let re;
  try {
    re = new RegExp(`^(?:${matcher})$`);
  } catch {
    return false;
  }
  return requiredTools(agent).every((tool) => re.test(tool));
}

function readSettings(file) {
  let text;
  try {
    text = fs.readFileSync(file, 'utf8');
  } catch (error) {
    return error.code === 'ENOENT' ? { missing: true } : { unreadable: true };
  }
  try {
    const settings = parseJsonLimited(text.replace(/^\uFEFF/, ''));
    if (!settings || typeof settings !== 'object' || Array.isArray(settings)) return { invalid: true };
    return { settings };
  } catch {
    return { invalid: true };
  }
}

// A path in one form for comparing: Windows paths with backslashes and in lower case.
function normPath(value, windows) {
  return windows ? path.win32.normalize(String(value).replace(/\//g, '\\')).toLowerCase() : path.posix.normalize(String(value));
}

// Whether the hook's words pass --protect with the node path the hook runs.
export function protectsNode(words, nodePath, windows = process.platform === 'win32') {
  if (!Array.isArray(words) || !nodePath) return false;
  const node = normPath(nodePath, windows);
  return words.some((word, i) => i > 2 && word === '--protect' && i + 1 < words.length && normPath(words[i + 1], windows) === node);
}

// Whether a file is a TrustDex copy init installed: <home>/.local/share/trustdex/<version>/bin/trustdex.mjs.
export function isInstalledEntry(entry, home, windows = process.platform === 'win32') {
  if (!entry || !home) return false;
  const p = windows ? path.win32 : path.posix;
  const file = normPath(entry, windows);
  if (!p.isAbsolute(file)) return false;
  const parts = p.relative(normPath(p.join(home, '.local', 'share', 'trustdex'), windows), file).split(p.sep);
  return parts.length === 3 && VERSION_RE.test(parts[0]) && parts[1] === 'bin' && parts[2] === 'trustdex.mjs';
}

function problem(code, message) {
  return { code, message };
}

// Checks one agent without running anything.
export function diagnoseAgent(agent, { home, platform = process.platform, gitBash = undefined, newestVersion = null, nodeVersionOf = nodeVersion } = {}) {
  const spec = AGENTS[agent];
  const settingsPath = agentSettingsPath(agent, home, platform);
  const windows = platform === 'win32';
  const result = { agent, name: spec.name, status: STATUS.OK, settingsPath, problems: [], fix: null, hook: null };
  const fail = (status, ...problems) => {
    result.status = status;
    result.problems.push(...problems);
    return result;
  };
  // On Windows, Gemini CLI, Codex and Cursor run a .cmd launcher that init writes (see src/init.mjs).
  const launcherHook = windows && agent !== 'claude';

  const read = readSettings(settingsPath);
  if (read.unreadable) return finish(fail(STATUS.BROKEN, problem('settings-unreadable', `TrustDex cannot read ${spec.name}'s settings file, so it cannot tell whether the hook is there.`)));
  if (read.invalid) return finish(fail(STATUS.BROKEN, problem('settings-invalid', `${spec.name}'s settings file is not valid JSON, so ${spec.name} may be ignoring it. Fix the file by hand first.`)));
  const groups = read.settings?.hooks?.[spec.event];
  const found = [];
  const cursor = spec.format === 'cursor';
  if (cursor && Array.isArray(groups)) {
    // Cursor lists entries directly under the event; an entry's own matcher filters it.
    for (const entry of groups) {
      if (entry && typeof entry === 'object' && (HOOK_MARKER.test(String(entry.command || '')) || LAUNCHER_RE.test(String(entry.command || '')))) {
        found.push({ group: { matcher: entry.matcher }, hook: { ...entry, type: entry.type ?? 'command' } });
      }
    }
  } else if (Array.isArray(groups)) {
    for (const group of groups) {
      for (const hook of Array.isArray(group?.hooks) ? group.hooks : []) {
        if (hook && (HOOK_MARKER.test(String(hook.command || '')) || LAUNCHER_RE.test(String(hook.command || '')))) found.push({ group, hook });
      }
    }
  }
  if (!found.length) {
    return finish(fail(STATUS.MISSING, problem('no-hook', `TrustDex is not set up for ${spec.name}, so nothing ${spec.name} does is checked.`)));
  }

  const broken = [];
  if (found.length > 1) broken.push(problem('duplicate-hook', `${spec.name} has more than one TrustDex hook; init keeps exactly one.`));
  const { group, hook } = found[found.length - 1];
  if (hook.type !== 'command') broken.push(problem('hook-type', `The TrustDex hook is not a command hook, so ${spec.name} does not run it.`));
  // Without failClosed, Cursor lets the action run when the hook crashes, times out or
  // prints nothing.
  if (cursor && hook.failClosed !== true) {
    broken.push(problem('cursor-fail-open', 'The Cursor hook entry is not marked failClosed, so Cursor lets an action run when the TrustDex check crashes or takes too long.'));
  }
  if (!matcherCovers(agent, group.matcher)) {
    broken.push(problem('matcher-gap', `The TrustDex hook no longer covers all the tools init sets (for example reading files or running commands), so some actions are not checked.`));
  }
  let launcherText = null;
  if (launcherHook) {
    if (!LAUNCHER_RE.test(String(hook.command))) {
      broken.push(problem('hook-changed', `The TrustDex hook command was changed and is no longer the launcher init writes, so TrustDex cannot check it.`));
    } else {
      try {
        launcherText = fs.readFileSync(launcherOf(hook.command).file, 'utf8');
      } catch {
        broken.push(problem('launcher-missing', `The launcher the ${spec.name} hook runs is missing, so the hook cannot run.`));
      }
      if (launcherText !== null && !/if (?:errorlevel 1|%errorlevel% neq 0) \(\r?\n[^\r\n]*\r?\n  echo \{[^\r\n]*"deny"[^\r\n]*\}\r?\n\)/.test(launcherText)) {
        broken.push(problem('no-fail-closed', 'The launcher no longer denies the action when TrustDex itself cannot run.'));
      }
    }
  } else if (!FAIL_CLOSED_RE.test(String(hook.command))) {
    broken.push(problem('no-fail-closed', 'The hook command no longer ends with the part that stops the action when TrustDex itself cannot run.'));
  }
  // The launcher's second line is the command it runs, in cmd.exe quoting.
  const launched = launcherText ? (launcherText.split(/\r?\n/)[1] || '') : null;
  const words = launcherHook
    ? (launched ? [...launched.matchAll(/"([^"]*)"|(\S+)/g)].map((m) => fromLauncher(m[1] ?? m[2], launcherOf(hook.command).file)) : null)
    : splitHookCommand(hook.command);
  const expected = `${spec.command}`;
  let nodePath = null;
  let entry = null;
  let policyPath = null;
  if (launcherHook && launcherText === null) {
    // Reported above.
  } else if (!words || words.length < 3 || words[2] !== expected || !/(?:^|[\\/])trustdex\.mjs$/.test(words[1])) {
    broken.push(problem('hook-changed', `The TrustDex hook command was changed and is no longer in the form init writes, so TrustDex cannot check it.`));
  } else {
    [nodePath, entry] = words;
    const at = words.indexOf('--install-policy');
    policyPath = at > 2 ? words[at + 1] || null : null;
    if (!isFile(nodePath)) broken.push(problem('node-missing', 'The node program the hook starts no longer exists (for example after node was upgraded or moved), so the hook cannot run.'));
    if (!isFile(entry)) broken.push(problem('trustdex-missing', 'The TrustDex copy the hook runs no longer exists, so the hook cannot run.'));
    if (policyPath && !isFile(policyPath)) broken.push(problem('policy-missing', 'The install policy file the hook reads is gone, so the hook cannot check anything.'));
  }
  if (windows && agent === 'claude') {
    if (hook.shell !== 'bash') broken.push(problem('windows-shell', 'On Windows the hook must run through Git Bash, so that a failed check stops the action.'));
    const bash = gitBash === undefined ? null : gitBash;
    if (!bash) broken.push(problem('git-bash-missing', 'Git Bash, which Claude Code uses to run hooks on Windows, was not found. Install Git for Windows first.'));
    if (!isFile(path.win32.join(home, '.local', 'bin', 'trustdex.cmd'))) {
      broken.push(problem('cmd-launcher-missing', 'The trustdex.cmd launcher for PowerShell and cmd is missing.'));
    }
  }
  result.hook = { command: String(hook.command), shell: hook.shell ?? null, nodePath, entry };
  if (broken.length) return finish(fail(STATUS.BROKEN, ...broken));

  const installed = /[\\/]\.local[\\/]share[\\/]trustdex[\\/]([^\\/]+)[\\/]bin[\\/]trustdex\.mjs$/.exec(entry || '');
  const hookVersion = installed && VERSION_RE.test(installed[1]) ? installed[1] : null;
  if (hookVersion && newestVersion && compareVersions(hookVersion, newestVersion) < 0) {
    const older = PLAIN_VERSION_RE.test(hookVersion) ? ` (${hookVersion})` : '';
    const newer = PLAIN_VERSION_RE.test(newestVersion) ? ` (${newestVersion})` : '';
    return finish(fail(STATUS.OUTDATED, problem('older-version', `The hook runs an older TrustDex${older} than the newest one installed${newer}, so it misses the newer checks.`)));
  }
  // Since 0.27.2 init protects the node program the hook runs (--protect <node>), so an
  // action cannot replace it; a hook from an older init lacks that.
  if (!protectsNode(words, nodePath, windows)) {
    return finish(fail(STATUS.OUTDATED, problem('node-unprotected', 'This hook was set up by an older TrustDex and does not protect the node program it runs. Run the fix below to update it.')));
  }
  // Node.js 26 before 26.15.1 can corrupt its memory on some broken JSON
  // (GHSA-x786-6gw9-p85p), and the hook reads JSON it does not control.
  if (nodeJsonBug(nodeVersionOf(nodePath))) {
    return finish(fail(STATUS.OUTDATED, problem('node-json-bug', 'The node this hook runs has a known security bug in reading JSON. Update Node.js to 26.15.1 or later, then run the fix below.')));
  }
  return finish(result);

  function finish(value) {
    const fixable = value.status !== STATUS.OK && !value.problems.some((item) => item.code === 'settings-unreadable');
    value.fix = fixable ? fixCommand(agent) : null;
    return value;
  }
}

// Sample tool calls: one harmless, one reading something shaped like an SSH key.
// The hook only looks at the path of a Read; the file does not exist.
function samples(agent, home, cwd) {
  const key = path.join(home, '.ssh', 'id_rsa');
  if (agent === 'claude') {
    return {
      harmless: { hook_event_name: 'PreToolUse', tool_name: 'Bash', tool_input: { command: 'ls' }, cwd },
      risky: { hook_event_name: 'PreToolUse', tool_name: 'Read', tool_input: { file_path: key }, cwd }
    };
  }
  if (agent === 'codex') {
    return {
      harmless: { hook_event_name: 'PreToolUse', tool_name: 'Bash', tool_input: { command: 'ls' }, cwd },
      risky: { hook_event_name: 'PreToolUse', tool_name: 'Bash', tool_input: { command: `cat ${key}` }, cwd }
    };
  }
  if (agent === 'cursor') {
    return {
      harmless: { hook_event_name: 'preToolUse', tool_name: 'Shell', tool_input: { command: 'ls' }, cwd },
      risky: { hook_event_name: 'preToolUse', tool_name: 'Read', tool_input: { file_path: key }, cwd }
    };
  }
  return {
    harmless: { hook_event_name: 'BeforeTool', tool_name: 'run_shell_command', tool_input: { command: 'ls' }, cwd },
    risky: { hook_event_name: 'BeforeTool', tool_name: 'read_file', tool_input: { file_path: key }, cwd }
  };
}

// What the hook answered: 'deny', 'ask', 'allow', or 'error' (it did not run or
// printed something TrustDex does not write).
export function hookAnswer(agent, run) {
  if (run.error || run.status !== 0) return 'error';
  const out = String(run.stdout || '').trim();
  if (agent === 'gemini') {
    try {
      const parsed = parseJsonLimited(out);
      if (!parsed || typeof parsed !== 'object') return 'error';
      return parsed.decision === 'deny' || parsed.decision === 'block' ? 'deny' : 'allow';
    } catch {
      return 'error';
    }
  }
  if (agent === 'cursor') {
    // The Cursor hook always prints its answer; Cursor blocks a missing one.
    try {
      const permission = parseJsonLimited(out)?.permission;
      return permission === 'deny' ? 'deny' : permission === 'allow' ? 'allow' : 'error';
    } catch {
      return 'error';
    }
  }
  if (!out) return 'allow';
  try {
    const decision = parseJsonLimited(out)?.hookSpecificOutput?.permissionDecision;
    return decision === 'deny' || decision === 'ask' ? decision : decision === 'allow' ? 'allow' : 'error';
  } catch {
    return 'error';
  }
}

// A launcher writes paths under the user folder from %~dp0 (its own folder) when the
// folder has letters cmd.exe may misread; read them back as full paths.
function fromLauncher(word, file) {
  if (word.startsWith('%~dp0')) return path.win32.resolve(path.win32.dirname(file), word.slice(5));
  return word.replace(/%%/g, '%');
}

// What the self-test would run: the node program and its arguments read from the
// hook (up to the `||` tail), or, for a Windows launcher hook, the system cmd.exe
// with the launcher. Null with a reason when the hook does not run an installed
// TrustDex copy with a node that exists, so nothing is run.
export function selfTestPlan(result, { home, platform = process.platform, env = process.env } = {}) {
  const windows = platform === 'win32';
  const launcher = launcherOf(result.hook?.command);
  let nodePath;
  let entry;
  let plan;
  if (launcher) {
    ({ nodePath, entry } = result.hook);
    const systemRoot = String(env.SystemRoot || env.SYSTEMROOT || 'C:\\Windows').replace(/\\+$/, '');
    const cmdExe = (launcher.cmdExe && windowsCmdExe(launcher.cmdExe, systemRoot)) || `${systemRoot}\\System32\\cmd.exe`;
    const expected = path.win32.join(home || '', '.local', 'bin', `trustdex-${result.agent}-hook.cmd`);
    if (!home || normPath(launcher.file, true) !== normPath(expected, true)) return { reason: 'The hook does not run the launcher init writes.' };
    // cmd.exe would read these in the launcher path itself; init refuses such folders.
    if (/[\u0000-\u001f"%&^()!<>|@]/.test(launcher.file)) return { reason: 'The launcher path has characters cmd.exe treats specially.' };
    if (!isFile(cmdExe)) return { reason: 'cmd.exe was not found in the Windows system folder.' };
    plan = { file: cmdExe, args: ['/d', '/c', launcher.file] };
  } else {
    const words = splitHookCommand(result.hook?.command || '');
    if (!words || words.length < 3) return { reason: 'The hook command is not in the form init writes.' };
    [nodePath, entry] = words;
    plan = { file: nodePath, args: words.slice(1) };
  }
  if (!isInstalledEntry(entry, home, windows)) return { reason: 'The hook does not run a TrustDex copy installed by init.' };
  if (!nodePath || !isFile(nodePath)) return { reason: 'The node program the hook starts does not exist.' };
  if (!runnableNode(nodePath)) return { reason: 'The hook does not start a node program by its full path.' };
  if (launcher && !launcherMatchesTemplate(launcher.file, result.agent)) return { reason: 'The launcher file is not the one init writes.' };
  return { plan };
}

// Runs an OK hook twice, the way the agent would but without a shell, in a throwaway
// folder that is also its HOME, so the approval record of the stopped sample goes there.
export function selfTest(result, { home, platform = process.platform, env = process.env, timeout = 60_000 } = {}) {
  const { plan, reason } = selfTestPlan(result, { home, platform, env });
  if (!plan) return { ran: false, passed: false, reason };
  const sandbox = fs.mkdtempSync(path.join(os.tmpdir(), 'trustdex-doctor-'));
  try {
    const { harmless, risky } = samples(result.agent, sandbox, sandbox);
    const runEnv = { ...env, HOME: sandbox, USERPROFILE: sandbox };
    const run = (input) => spawnSync(plan.file, plan.args, {
      cwd: sandbox, env: runEnv, input: JSON.stringify(input), encoding: 'utf8', timeout, killSignal: 'SIGKILL', windowsHide: true, shell: false, windowsVerbatimArguments: false
    });
    const allowed = hookAnswer(result.agent, run(harmless)) === 'allow';
    const denied = hookAnswer(result.agent, run(risky)) === 'deny';
    return { allowed, denied, passed: allowed && denied };
  } finally {
    fs.rmSync(sandbox, { recursive: true, force: true });
  }
}

export function runDoctor({ home, platform = process.platform, test = false, gitBash = undefined, env = process.env } = {}) {
  const versions = installedVersions(home, platform);
  const newestVersion = versions.length ? versions[versions.length - 1] : null;
  const agents = detectAgents(home, { platform }).map((agent) => diagnoseAgent(agent, { home, platform, gitBash, newestVersion }));
  if (test) {
    for (const result of agents) {
      if (result.status !== STATUS.OK) continue;
      const outcome = selfTest(result, { home, platform, env });
      if (outcome.ran === false) {
        result.status = STATUS.BROKEN;
        result.problems.push(problem('test-not-run', `The test was not run, because the hook does not run a TrustDex copy installed by init with a node program that exists. Run the fix below to set it up again.`));
        result.fix = fixCommand(result.agent);
        continue;
      }
      result.test = outcome;
      if (!outcome.allowed) {
        result.status = STATUS.BROKEN;
        result.problems.push(problem('test-allow-failed', `In the test, the hook stopped a harmless action, so ${result.name} would be blocked from normal work.`));
      }
      if (!outcome.denied) {
        result.status = STATUS.BROKEN;
        result.problems.push(problem('test-deny-failed', `In the test, the hook did not stop a read of a private key, so ${result.name} is not protected.`));
      }
      if (result.status !== STATUS.OK) result.fix = fixCommand(result.agent);
    }
  }
  // Installed skills for every agent, and on Windows the stealer files of the
  // LeaderboardCoup campaign. Read-only.
  let skills;
  try {
    skills = scanInstalledSkills({ home, platform, env });
  } catch {
    skills = undefined;
  }
  return { kind: 'trustdex-doctor', agents, ...(skills ? { skills } : {}) };
}

// The JSON report: statuses, problem codes and messages, and fix commands only.
export function doctorJson(report) {
  return {
    kind: report.kind,
    agents: report.agents.map(({ agent, name, status, settingsPath, problems, fix, test }) => ({
      agent, name, status, settingsPath, problems, fix, ...(test ? { test } : {})
    })),
    ...(report.skills ? { skills: report.skills } : {})
  };
}

const SUMMARY = {
  OK: (name) => `TrustDex checks what ${name} does.`,
  MISSING: (name) => `${name} is not protected.`,
  BROKEN: (name) => `TrustDex is set up for ${name} but cannot do its job.`,
  OUTDATED: (name) => `TrustDex checks ${name}, but with an older copy.`
};

export function formatDoctor(report, { tested = false } = {}) {
  const lines = ['TrustDex doctor', ''];
  for (const result of report.agents) {
    lines.push(`${result.name}: ${result.status} - ${SUMMARY[result.status](result.name)}`);
    for (const item of result.problems) lines.push(`  - ${item.message}`);
    if (result.test) {
      lines.push(`  Test: ${result.test.allowed ? 'let a harmless action through' : 'stopped a harmless action'}, ${result.test.denied ? 'stopped a private key read' : 'did NOT stop a private key read'}.`);
    }
    if (result.fix) lines.push(`  Fix: ${result.fix}`);
    if (result.agent === 'codex' && result.status === STATUS.OK) {
      lines.push('  Note: Codex runs the hook only after you trust it once: type /hooks in Codex.');
    }
  }
  if (report.skills) {
    const bad = report.skills.findings.filter((item) => item.action === 'block');
    const look = report.skills.findings.filter((item) => item.action === 'ask');
    lines.push('', bad.length
      ? `Installed skills: ${bad.length} malicious ${bad.length === 1 ? 'finding' : 'findings'}. Delete the skill folders below before you use your agent again.`
      : look.length ? `Installed skills: ${look.length} to look at (trustdex scan-skills shows why).` : `Installed skills: ${report.skills.scanned} checked, nothing malicious found.`);
    for (const item of [...bad, ...look]) lines.push(`  ${item.action.toUpperCase().padEnd(5)} ${item.path}: ${item.summary}`);
  }
  const needAttention = report.agents.filter((result) => result.status !== STATUS.OK).length;
  const total = report.agents.length;
  lines.push('');
  if (!needAttention) {
    const who = total === 1 ? `${report.agents[0].name} is` : `All ${total} agents are`;
    lines.push(`${who} protected by TrustDex.${tested ? ' The test passed.' : ' To try each hook for real, run: trustdex doctor --test'}`);
  } else {
    lines.push(`${total - needAttention} of ${total} protected. ${needAttention} ${needAttention === 1 ? 'needs' : 'need'} attention: run the Fix command shown, then start a new session of that agent.`);
  }
  return lines.join('\n');
}
