// `trustdex init`: set up the Claude Code hook in one step.
//
// It copies the running TrustDex into a stable, versioned folder (so the hook
// never downloads code at run time), writes a small `trustdex` wrapper, creates
// an install policy only if none exists, and adds one PreToolUse hook to
// ~/.claude/settings.json. Existing settings and other hooks are kept, the
// settings file is backed up first, and running it again replaces only the
// TrustDex hook. `--uninstall` removes only the TrustDex hook.
//
// On Windows the files go under %USERPROFILE% and the hook runs through Git
// Bash, which Claude Code uses for hooks there; Git Bash is required so that a
// missing node or TrustDex copy still stops the action (exit 2). A `trustdex.cmd`
// wrapper is written next to the `trustdex` one for PowerShell and cmd.

import fs from 'node:fs';
import path from 'node:path';

import { CODEX_HOOK_MATCHER } from './codex-hook.mjs';
import { CURSOR_HOOK_EVENT } from './cursor-hook.mjs';
import { GEMINI_HOOK_EVENT, GEMINI_HOOK_MATCHER } from './gemini-hook.mjs';
import { parseJsonLimited } from './safe-json.mjs';

// mcp__.* sends every MCP tool call to the hook: servers can read and write files or
// run commands (see guardMcpTool), and a Slack connection acting as the user could
// approve a stopped action (see isSlackReactionTool in claude-hook.mjs).
export const HOOK_MATCHER = 'Bash|PowerShell|Read|Grep|Glob|Write|Edit|MultiEdit|NotebookEdit|mcp__.*';
// Matches our hook with or without quoted paths.
const HOOK_MARKER = /trustdex\.mjs['"]?\s+(?:claude|gemini|codex|cursor)-hook/;

// Where each agent keeps its hooks. `--agent gemini` adds a Gemini CLI BeforeTool
// hook to ~/.gemini/settings.json (Gemini CLI's hook timeout is in milliseconds).
export const AGENTS = {
  claude: { name: 'Claude Code', settings: ['.claude', 'settings.json'], event: 'PreToolUse', matcher: HOOK_MATCHER, command: 'claude-hook', timeout: 60 },
  // Codex reads ~/.codex/hooks.json; a person trusts the new hook once with /hooks.
  codex: { name: 'Codex', settings: ['.codex', 'hooks.json'], event: 'PreToolUse', matcher: CODEX_HOOK_MATCHER, command: 'codex-hook', timeout: 60 },
  gemini: { name: 'Gemini CLI', settings: ['.gemini', 'settings.json'], event: GEMINI_HOOK_EVENT, matcher: GEMINI_HOOK_MATCHER, command: 'gemini-hook', timeout: 60000 },
  // Cursor reads ~/.cursor/hooks.json, a flat list of entries per event (no matcher
  // groups). The entry has no matcher, so every tool goes to the hook, and sets
  // failClosed, without which Cursor lets an action run when the hook crashes or
  // times out. Its timeout is in seconds.
  cursor: { name: 'Cursor', settings: ['.cursor', 'hooks.json'], event: CURSOR_HOOK_EVENT, matcher: null, command: 'cursor-hook', timeout: 60, format: 'cursor' }
};

// The tools a Cursor hook must receive; doctor checks a hand-added matcher against them.
export const CURSOR_REQUIRED_TOOLS = ['Shell', 'Read', 'Write', 'Grep', 'Delete', 'Task', 'MCP:server_tool'];

// The answer the Windows launcher prints when TrustDex cannot start, per agent.
const LAUNCHER_DENY = {
  gemini: '{"decision":"deny","reason":"TrustDex could not run, so this action was stopped."}',
  codex: '{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"TrustDex could not run, so this action was stopped."}}',
  cursor: '{"permission":"deny","user_message":"TrustDex could not run, so this action was stopped.","agent_message":"TrustDex could not run, so this action was stopped."}'
};
export function launcherDenyLine(agent) {
  return LAUNCHER_DENY[agent] ?? null;
}

// The agents whose settings folder exists in the home folder, in a fixed order.
// Claude Code is always included: init creates its settings when missing.
export function detectAgents(home, { platform = process.platform, exists = fs.existsSync } = {}) {
  const p = platform === 'win32' ? path.win32 : path.posix;
  return Object.keys(AGENTS).filter((agent) => agent === 'claude' || exists(p.join(home, AGENTS[agent].settings[0])));
}

export function agentSettingsPath(agent, home, platform = process.platform) {
  const spec = AGENTS[agent];
  if (!spec) throw new Error(`Unknown agent "${agent}"; use claude, codex, gemini, or cursor.`);
  return (platform === 'win32' ? path.win32 : path.posix).join(home, ...spec.settings);
}
const LAUNCHER_MARKER = /[\\/]trustdex-(?:gemini|codex|cursor)-hook\.cmd"?$/i;
const isTrustdexHook = (hook) => HOOK_MARKER.test(String(hook.command || '')) || LAUNCHER_MARKER.test(String(hook.command || ''));
const COPIED = ['bin', 'src', 'package.json', 'LICENSE'];

// A Windows path the launcher command can be written as is, unquoted.
const PLAIN_WINDOWS_PATH = /^[A-Za-z]:\\[\w.~\\-]+$/;
// A Windows path that is safe inside double quotes in both cmd.exe and PowerShell:
// no quotes, variables (% $), escapes (^ `), command separators or redirections.
// PowerShell also reads the curly quotes U+2018-U+201F as quotes.
const QUOTABLE_WINDOWS_PATH = /^[A-Za-z]:\\[^"%$`'&^()!;,=<>|@\u0000-\u001f\u007f\u2018-\u201f\/:*?]+$/;
const ASCII = /^[\x20-\x7e]*$/;
// Only the cmd.exe in the Windows system folder, never another one that ComSpec or
// PATH may name.
export function windowsCmdExe(comSpec, systemRoot = process.env.SystemRoot || 'C:\\Windows') {
  const value = String(comSpec || '');
  const expected = `${String(systemRoot).replace(/\\+$/, '')}\\System32\\cmd.exe`;
  return /^[A-Za-z]:\\[\w.\\-]+\\cmd\.exe$/i.test(value) && value.toLowerCase() === expected.toLowerCase() ? value : null;
}
// The node program the hook starts, and its real path when it is a link: an action
// that replaced it would decide every later check.
function nodeFiles(nodePath, platform) {
  const files = [String(nodePath)];
  if (platform !== process.platform) return files;
  try {
    const real = fs.realpathSync(String(nodePath));
    if (real !== files[0]) files.push(real);
  } catch {
    // A node that is missing now is reported by doctor.
  }
  return files;
}

const quote = (value) => `'${String(value).replace(/'/g, `'\\''`)}'`;

export function planInit({ home, sourceRoot, version, nodePath, onRisk = 'ask', platform = process.platform, gitBash = null, agent = 'claude', comSpec = `${process.env.SystemRoot || 'C:\\Windows'}\\System32\\cmd.exe`, systemRoot = process.env.SystemRoot || 'C:\\Windows' }) {
  const spec = AGENTS[agent];
  if (!spec) throw new Error(`Unknown agent "${agent}"; use claude, codex, gemini, or cursor.`);
  if (!['ask', 'deny'].includes(onRisk)) throw new Error('onRisk must be "ask" or "deny".');
  if (!/^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$/.test(String(version))) throw new Error('Unexpected TrustDex version.');
  const windows = platform === 'win32';
  if (windows && agent === 'claude' && !gitBash) {
    throw new Error('On Windows, Claude Code runs hooks with Git Bash, and the TrustDex hook needs it to stop an action when the check itself cannot run. Install Git for Windows (or set CLAUDE_CODE_GIT_BASH_PATH), then run init again. Nothing was changed.');
  }
  const p = windows ? path.win32 : path.posix;
  const installDir = p.join(home, '.local', 'share', 'trustdex', version);
  const wrapper = p.join(home, '.local', 'bin', 'trustdex');
  const wrapperCmd = windows ? `${wrapper}.cmd` : null;
  const policyPath = p.join(home, '.config', 'trustdex', 'install-policy.json');
  const settingsPath = p.join(home, ...spec.settings);
  const entry = p.join(installDir, 'bin', 'trustdex.mjs');
  // On Windows, Gemini CLI, Codex and Cursor run a hook command in cmd.exe or PowerShell,
  // not Git Bash. The hook runs a small .cmd launcher that, when TrustDex cannot start
  // (node or the copy missing), prints the agent's own "deny" answer and exits 0.
  // An exit code alone is not enough: PowerShell reports a failed .cmd as exit 1,
  // which both agents treat as a warning and let the action run. The launcher's
  // path is the whole command, unquoted, so it runs the same in cmd.exe and PowerShell.
  // A user folder with spaces or non-English letters (C:\\Users\\Your Name) runs the
  // launcher through cmd.exe by its full path instead: cmd.exe /d /c "launcher" reads
  // the same in both shells. Paths with characters either shell treats specially are
  // refused, and inside the launcher the folders under the user folder are written
  // relative to the launcher itself (%~dp0), because cmd.exe reads a .cmd file in the
  // console's code page, not UTF-8.
  const launcher = windows && agent !== 'claude' ? p.join(home, '.local', 'bin', `trustdex-${agent}-hook.cmd`) : null;
  const plainLauncher = launcher && PLAIN_WINDOWS_PATH.test(launcher);
  if (launcher && !plainLauncher && !QUOTABLE_WINDOWS_PATH.test(launcher)) {
    throw new Error(`Setting up the ${spec.name} hook on Windows cannot use this user folder path, because it has characters that cmd.exe or PowerShell treat specially (${launcher}). Nothing was changed.`);
  }
  const cmdExe = launcher && !plainLauncher ? windowsCmdExe(comSpec, systemRoot) : null;
  if (launcher && !plainLauncher && !cmdExe) {
    throw new Error(`Setting up the ${spec.name} hook on Windows with this user folder path needs cmd.exe in the Windows system folder at a plain path (found ${comSpec || 'none'}). Nothing was changed.`);
  }
  const relativeInLauncher = launcher && !ASCII.test(home);
  if (relativeInLauncher && !ASCII.test(nodePath)) {
    throw new Error(`Setting up the ${spec.name} hook on Windows needs node at a path with only English letters (${nodePath}), because cmd.exe cannot read other letters from the launcher. Nothing was changed.`);
  }
  // Git Bash accepts C:/x paths; backslashes would need escaping.
  const forShell = (value) => (windows ? String(value).replace(/\\/g, '/') : String(value));
  const hookCommand = [
    quote(forShell(nodePath)), quote(forShell(entry)), spec.command,
    '--install-policy', quote(forShell(policyPath)),
    '--protect', quote(forShell(wrapper)),
    ...(wrapperCmd ? ['--protect', quote(forShell(wrapperCmd))] : []),
    ...nodeFiles(nodePath, platform).flatMap((file) => ['--protect', quote(forShell(file))]),
    // Gemini CLI and Codex have no "ask" answer here; their hooks always deny.
    ...(agent === 'claude' ? ['--on-risk', onRisk] : [])
  ].join(' ') + " || { echo 'TrustDex could not run, so this action was stopped.' >&2; exit 2; }";
  const cmdQuote = (value) => `"${String(value).replace(/%/g, '%%')}"`;
  // Inside the launcher, a path under the launcher's own folder tree is written from
  // %~dp0 (the launcher's folder, with a trailing backslash) when the user folder has
  // letters cmd.exe may misread; the hook resolves the ".." parts.
  const binDir = launcher ? p.dirname(launcher) : null;
  const inLauncher = (value) => (relativeInLauncher
    ? `"%~dp0${p.relative(binDir, value)}"`
    : cmdQuote(value));
  const launcherText = launcher ? [
    '@echo off',
    [cmdQuote(nodePath), inLauncher(entry), spec.command, '--install-policy', inLauncher(policyPath),
      '--protect', inLauncher(wrapper), '--protect', inLauncher(wrapperCmd), '--protect', inLauncher(launcher),
      ...nodeFiles(nodePath, platform).flatMap((file) => ['--protect', cmdQuote(file)])].join(' '),
    // Any non-zero exit, including a crash code (which Windows reports as a negative number).
    'if %errorlevel% neq 0 (',
    '  echo TrustDex could not run, so this action was stopped. 1>&2',
    `  echo ${launcherDenyLine(agent)}`,
    ')',
    'exit /b 0',
    ''
  ].join('\r\n') : null;
  return {
    launcher, launcherText,
    agent, agentName: spec.name, event: spec.event, matcher: spec.matcher, timeout: spec.timeout, format: spec.format ?? 'claude',
    home, sourceRoot, version, nodePath, onRisk: agent === 'claude' ? onRisk : 'deny', platform, installDir, wrapper, wrapperCmd, policyPath, settingsPath, entry,
    hookCommand: launcher ? (plainLauncher ? launcher : `${cmdExe} /d /c "${launcher}"`) : hookCommand,
    gitBash: windows && agent === 'claude' ? gitBash : null,
    hookShell: windows && agent === 'claude' ? 'bash' : null
  };
}

export function describePlan(plan) {
  return [
    'TrustDex will:',
    `  1. copy TrustDex ${plan.version} to ${plan.installDir}`,
    plan.wrapperCmd
      ? `  2. write small "trustdex" commands to ${plan.wrapper} (Git Bash) and ${plan.wrapperCmd} (PowerShell, cmd)`
      : `  2. write a small "trustdex" command to ${plan.wrapper}`,
    `  3. create ${plan.policyPath} if it does not exist (an existing policy is kept)`,
    `  4. add one ${plan.event ?? 'PreToolUse'} hook to ${plan.settingsPath} (backed up first; other settings and hooks are kept)`,
    ...(plan.launcher ? [`     It runs ${plan.launcher}, which denies the action if TrustDex cannot start.`] : []),
    ...(plan.format === 'cursor' ? ['     The hook is marked failClosed, so Cursor stops the action if the hook crashes or takes too long.'] : []),
    ...(plan.gitBash ? [`The hook runs through Git Bash (${plan.gitBash}) and also checks the PowerShell tool.`] : []),
    `Risky actions are ${plan.onRisk === 'ask' ? `shown as a ${plan.agentName ?? 'Claude Code'} dialog when they are ASK level, and denied when they are BLOCK level` : 'denied; you allow one with trustdex allow-once in your own terminal'}.`,
    'If node or this copy goes missing later, the hook stops actions instead of letting them through.'
  ].join('\n');
}

function readSettings(settingsPath) {
  let text;
  try {
    text = fs.readFileSync(settingsPath, 'utf8');
  } catch (error) {
    if (error.code === 'ENOENT') return { settings: {}, existed: false };
    throw error;
  }
  let settings;
  try {
    settings = parseJsonLimited(text);
  } catch {
    throw new Error(`${settingsPath} is not valid JSON; fix it first, nothing was changed.`);
  }
  if (!settings || typeof settings !== 'object' || Array.isArray(settings)) throw new Error(`${settingsPath} must hold a JSON object; nothing was changed.`);
  return { settings, existed: true };
}

// On Windows a folder that was just written can be held open for a moment (for
// example by a virus scanner), so renaming it fails with EPERM, EACCES or EBUSY.
// Try again for a few seconds, as npm does, before giving up.
function renameWithRetry(from, to, { tries = 12 } = {}) {
  for (let attempt = 1; ; attempt += 1) {
    try {
      fs.renameSync(from, to);
      return;
    } catch (error) {
      if (!['EPERM', 'EACCES', 'EBUSY'].includes(error.code) || attempt >= tries) throw error;
      Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, Math.min(100 * attempt, 1000));
    }
  }
}

// fs.cpSync is not used: on Windows some Node versions silently skip folders whose
// path has non-English letters (a Korean user folder), leaving a copy without code.
function copyTree(from, to) {
  const stat = fs.lstatSync(from);
  if (stat.isSymbolicLink()) return;
  if (stat.isDirectory()) {
    fs.mkdirSync(to, { recursive: true });
    for (const name of fs.readdirSync(from)) copyTree(path.join(from, name), path.join(to, name));
  } else if (stat.isFile()) {
    fs.copyFileSync(from, to);
  }
}

function writeAtomic(file, text, mode) {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  const temporary = `${file}.${process.pid}.tmp`;
  fs.writeFileSync(temporary, text, { mode });
  fs.renameSync(temporary, file);
}

function backup(file, now) {
  const stamp = new Date(now).toISOString().replace(/[-:]/g, '').replace(/\..*/, '');
  const target = `${file}.bak-trustdex-${stamp}`;
  fs.copyFileSync(file, target);
  return target;
}

// Cursor lists hook entries directly under each event, with no matcher groups.
function withoutTrustdexEntries(entries) {
  return (Array.isArray(entries) ? entries : []).filter((entry) => !(entry && typeof entry === 'object' && isTrustdexHook(entry)));
}

function withoutTrustdexHooks(groups) {
  return (Array.isArray(groups) ? groups : [])
    .map((group) => ({ ...group, hooks: (group.hooks || []).filter((hook) => !isTrustdexHook(hook)) }))
    .filter((group) => group.hooks.length > 0);
}

export function applyInit(plan, { now = Date.now() } = {}) {
  // Read and check the settings before touching anything else.
  const { settings, existed } = readSettings(plan.settingsPath);
  if (settings.hooks !== undefined && (typeof settings.hooks !== 'object' || Array.isArray(settings.hooks))) {
    throw new Error(`"hooks" in ${plan.settingsPath} is not an object; nothing was changed.`);
  }

  // 1. A versioned copy of the running TrustDex.
  if (!fs.existsSync(path.join(plan.installDir, 'bin', 'trustdex.mjs'))) {
    const staging = `${plan.installDir}.${process.pid}.tmp`;
    fs.rmSync(staging, { recursive: true, force: true });
    fs.mkdirSync(staging, { recursive: true });
    for (const item of COPIED) {
      const from = path.join(plan.sourceRoot, item);
      if (fs.existsSync(from)) copyTree(from, path.join(staging, item));
    }
    if (!fs.existsSync(path.join(staging, 'bin', 'trustdex.mjs'))) {
      fs.rmSync(staging, { recursive: true, force: true });
      throw new Error(`Copying TrustDex to ${plan.installDir} did not work. Nothing was changed.`);
    }
    fs.mkdirSync(path.dirname(plan.installDir), { recursive: true });
    // A copy left incomplete by an earlier version of init (no entry file) is replaced.
    if (fs.existsSync(plan.installDir)) fs.rmSync(plan.installDir, { recursive: true, force: true });
    renameWithRetry(staging, plan.installDir);
  }

  // 2. The wrapper (and on Windows a .cmd one; % is doubled so cmd keeps it literal).
  const shellPath = (value) => (plan.wrapperCmd ? String(value).replace(/\\/g, '/') : value);
  writeAtomic(plan.wrapper, `#!/bin/sh\nexec ${quote(shellPath(plan.nodePath))} ${quote(shellPath(plan.entry))} "$@"\n`, 0o755);
  if (plan.wrapperCmd) {
    const cmdPath = (value) => `"${String(value).replace(/%/g, '%%')}"`;
    writeAtomic(plan.wrapperCmd, `@echo off\r\n${cmdPath(plan.nodePath)} ${cmdPath(plan.entry)} %*\r\n`, 0o755);
  }

  // The Windows launcher for the Gemini CLI or Codex hook.
  if (plan.launcher) writeAtomic(plan.launcher, plan.launcherText, 0o755);

  // 3. A policy only if none exists.
  let policyCreated = false;
  if (!fs.existsSync(plan.policyPath)) {
    writeAtomic(plan.policyPath, `${JSON.stringify({ version: 1 }, null, 2)}\n`, 0o600);
    policyCreated = true;
  }

  // 4. Exactly one TrustDex hook, everything else kept.
  const backupPath = existed ? backup(plan.settingsPath, now) : null;
  const hooks = { ...(settings.hooks || {}) };
  const event = plan.event ?? 'PreToolUse';
  if (plan.format === 'cursor') {
    // Cursor's own format: { "version": 1, "hooks": { "<event>": [{ "command", ... }] } }.
    hooks[event] = [
      ...withoutTrustdexEntries(hooks[event]),
      { command: plan.hookCommand, failClosed: true, timeout: plan.timeout ?? 60 }
    ];
    writeAtomic(plan.settingsPath, `${JSON.stringify({ version: 1, ...settings, hooks }, null, 2)}\n`, 0o600);
    return { backupPath, policyCreated };
  }
  hooks[event] = [
    ...withoutTrustdexHooks(hooks[event]),
    {
      matcher: plan.matcher ?? HOOK_MATCHER,
      hooks: [{
        type: 'command', ...(plan.agent === 'gemini' ? { name: 'trustdex' } : {}), ...(plan.agent === 'codex' ? { statusMessage: 'TrustDex check' } : {}), ...(plan.hookShell ? { shell: plan.hookShell } : {}),
        command: plan.hookCommand, timeout: plan.timeout ?? 60
      }]
    }
  ];
  writeAtomic(plan.settingsPath, `${JSON.stringify({ ...settings, hooks }, null, 2)}\n`, 0o600);
  return { backupPath, policyCreated };
}

// With dryRun it only counts the TrustDex hooks it would remove and writes nothing.
// `format: 'cursor'` reads Cursor's flat hook lists.
export function applyUninstall({ settingsPath, now = Date.now(), dryRun = false, event = 'PreToolUse', format = 'claude' }) {
  const { settings, existed } = readSettings(settingsPath);
  if (!existed) return { removed: 0, backupPath: null };
  const cursor = format === 'cursor';
  const current = Array.isArray(settings.hooks?.[event]) ? settings.hooks[event] : [];
  const before = cursor
    ? current.length - withoutTrustdexEntries(current).length
    : current.flatMap((group) => group?.hooks || []).filter(isTrustdexHook).length;
  if (!before || dryRun) return { removed: before, backupPath: null };
  const backupPath = backup(settingsPath, now);
  const hooks = { ...settings.hooks, [event]: cursor ? withoutTrustdexEntries(current) : withoutTrustdexHooks(settings.hooks[event]) };
  if (!hooks[event].length) delete hooks[event];
  writeAtomic(settingsPath, `${JSON.stringify({ ...settings, hooks }, null, 2)}\n`, 0o600);
  return { removed: before, backupPath };
}
