// End to end: `trustdex init --agent all --yes` in a throwaway home folder, then
// run the exact hook command it wrote for each agent through a shell, the way
// Claude Code, Codex, Gemini CLI and Cursor run it, and check the answers. The hook
// commands point at the copy init made under ~/.local/share/trustdex/<version>,
// so this proves the installed layout works, not just the repository.

import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

import { findGitBash } from '../src/cli/init.mjs';

const root = fileURLToPath(new URL('..', import.meta.url));
const cli = path.join(root, 'bin', 'trustdex.mjs');
const { version } = JSON.parse(fs.readFileSync(path.join(root, 'package.json'), 'utf8'));
const windows = process.platform === 'win32';

// One install shared by all the tests in this file.
let setup;
function install() {
  if (setup) return setup;
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'trustdex-e2e-'));
  fs.mkdirSync(path.join(home, '.codex'));
  fs.mkdirSync(path.join(home, '.gemini'));
  fs.mkdirSync(path.join(home, '.cursor'));
  const env = { ...process.env, HOME: home, USERPROFILE: home };
  const result = spawnSync(process.execPath, [cli, 'init', '--agent', 'all', '--yes'], { cwd: home, encoding: 'utf8', env });
  setup = { home, env, result };
  return setup;
}

test.after(() => {
  if (setup) fs.rmSync(setup.home, { recursive: true, force: true });
});

const TRUSTDEX_COMMAND = /(?:trustdex\.mjs['"]?\s+(?:claude|codex|gemini|cursor)-hook|trustdex-(?:codex|gemini|cursor)-hook\.cmd"?$)/;

function hookEntry(home, file, event) {
  const settings = JSON.parse(fs.readFileSync(path.join(home, file), 'utf8'));
  const hooks = (settings.hooks?.[event] || []).flatMap((group) => group.hooks || [])
    .filter((hook) => TRUSTDEX_COMMAND.test(String(hook.command)));
  assert.equal(hooks.length, 1, `exactly one TrustDex ${event} hook in ${file}`);
  return hooks[0];
}

// Cursor lists hook entries directly under the event.
function cursorEntry(home) {
  const settings = JSON.parse(fs.readFileSync(path.join(home, '.cursor', 'hooks.json'), 'utf8'));
  assert.equal(settings.version, 1);
  const entries = (settings.hooks?.preToolUse || []).filter((entry) => TRUSTDEX_COMMAND.test(String(entry.command)));
  assert.equal(entries.length, 1, 'exactly one TrustDex preToolUse entry in .cursor/hooks.json');
  assert.equal(entries[0].failClosed, true, 'the entry is marked failClosed');
  return entries[0];
}

// The shell the agent runs the hook with: /bin/sh on macOS and Linux, Git Bash
// on Windows (where init writes shell: "bash").
function shellFor(hook) {
  if (!windows) return '/bin/sh';
  assert.equal(hook.shell, 'bash');
  return findGitBash();
}

function runHook(shell, command, input, env) {
  return spawnSync(shell, ['-c', command], { input: JSON.stringify(input), encoding: 'utf8', env, timeout: 60_000 });
}

function assertUsesInstalledCopy(home, command) {
  const installed = path.join(home, '.local', 'share', 'trustdex', version, 'bin', 'trustdex.mjs');
  assert.ok(fs.existsSync(installed), `init copied TrustDex to ${installed}`);
  const slash = (value) => (windows ? value.replace(/\\/g, '/') : value);
  assert.ok(command.includes(`'${slash(installed)}'`), `the hook runs the installed copy: ${command}`);
  assert.ok(!command.includes(slash(cli)), 'the hook does not run the repository copy');
}

// Replace the node path (the first quoted word) with one that does not exist.
function withMissingNode(home, command) {
  const match = /^'([^']*)'/.exec(command);
  assert.ok(match, `the hook command starts with the quoted node path: ${command}`);
  assert.equal(match[1], windows ? process.execPath.replace(/\\/g, '/') : process.execPath);
  const missing = path.join(home, 'no-such-dir', windows ? 'node.exe' : 'node');
  return `'${windows ? missing.replace(/\\/g, '/') : missing}'${command.slice(match[0].length)}`;
}

function assertFailsClosed(shell, home, command, input, env) {
  const broken = withMissingNode(home, command);
  assert.notEqual(broken, command);
  const out = runHook(shell, broken, input, env);
  assert.equal(out.status, 2, `a hook whose node is missing exits 2 so the agent blocks the action (stderr: ${out.stderr})`);
  assert.match(out.stderr, /TrustDex could not run, so this action was stopped\./);
}

// On Windows, Gemini CLI and Codex run the hook command (a .cmd launcher path) in
// cmd.exe or PowerShell; check both, including that a missing node exits 2.
const WINDOWS_SHELLS = [['cmd.exe', ['/d', '/s', '/c']], ['powershell.exe', ['-NoProfile', '-NonInteractive', '-Command']]];

function runWindows([shell, args], command, input, env) {
  // cmd.exe gets the command quoted and as is, the way Node runs one with shell: true.
  const cmd = shell === 'cmd.exe';
  return spawnSync(shell, [...args, cmd ? `"${command}"` : command], {
    input: JSON.stringify(input), encoding: 'utf8', env, timeout: 60_000, windowsVerbatimArguments: cmd
  });
}

function checkWindowsLauncher(home, hook, risky, harmless, decide, env) {
  const form = /^(?:[A-Za-z]:\\[\w.\\-]+\\cmd\.exe \/d \/c "([A-Za-z]:\\[^"]+trustdex-(?:codex|gemini|cursor)-hook\.cmd)"|([A-Za-z]:\\\S+trustdex-(?:codex|gemini|cursor)-hook\.cmd))$/.exec(hook.command);
  assert.ok(form, hook.command);
  const file = form[1] || form[2];
  const launcher = fs.readFileSync(file, 'utf8');
  const installed = path.join(home, '.local', 'share', 'trustdex', version, 'bin', 'trustdex.mjs');
  const relative = `"%~dp0${path.relative(path.dirname(file), installed)}"`;
  assert.ok(launcher.includes(`"${installed}"`) || launcher.includes(relative), 'the launcher runs the installed copy');
  for (const shell of WINDOWS_SHELLS) {
    const denied = runWindows(shell, hook.command, risky, env);
    assert.equal(denied.status, 0, `${shell[0]}: ${denied.stderr}`);
    assert.equal(decide(JSON.parse(denied.stdout)), 'deny', shell[0]);
    const allowed = runWindows(shell, hook.command, harmless, env);
    assert.equal(allowed.status, 0, `${shell[0]}: ${allowed.stderr}`);
  }
  // A launcher whose node is missing answers "deny" itself in both shells (PowerShell
  // would turn a failing exit code into 1, which the agents only warn about).
  fs.writeFileSync(file, launcher.replace(`"${process.execPath}"`, `"${path.join(home, 'no-such-dir', 'node.exe')}"`));
  try {
    for (const shell of WINDOWS_SHELLS) {
      const out = runWindows(shell, hook.command, risky, env);
      assert.equal(out.status, 0, `${shell[0]}: ${out.stderr}`);
      assert.equal(decide(JSON.parse(out.stdout)), 'deny', `${shell[0]}: a launcher whose node is missing denies the action`);
      assert.match(out.stderr, /TrustDex could not run, so this action was stopped\./);
    }
  } finally {
    fs.writeFileSync(file, launcher);
  }
}

test('init --agent all succeeds in a fresh home folder', (t) => {
  const { result } = install();
  if (windows && !findGitBash()) return t.skip('Git Bash is not installed, and init needs it on Windows');
  assert.equal(result.status, 0, result.stderr);
  assert.match(result.stdout, /Found: Claude Code, Codex, Gemini CLI, Cursor\./);
});

test('installed Claude Code hook denies an SSH key read and passes a harmless command', (t) => {
  const { home, env, result } = install();
  if (windows && !findGitBash()) return t.skip('Git Bash is not installed, so the Claude Code hook cannot run on this runner');
  assert.equal(result.status, 0, result.stderr);
  const hook = hookEntry(home, path.join('.claude', 'settings.json'), 'PreToolUse');
  assert.match(hook.command, /--on-risk ask/);
  assertUsesInstalledCopy(home, hook.command);
  const shell = shellFor(hook);

  // A credential read is BLOCK level, so it is denied even with --on-risk ask.
  const risky = { tool_name: 'Read', tool_input: { file_path: path.join(home, '.ssh', 'id_ed25519') } };
  const denied = runHook(shell, hook.command, risky, env);
  assert.equal(denied.status, 0, denied.stderr);
  const answer = JSON.parse(denied.stdout).hookSpecificOutput;
  assert.equal(answer.hookEventName, 'PreToolUse');
  assert.equal(answer.permissionDecision, 'deny');
  assert.match(answer.permissionDecisionReason, /credential/i);

  const harmless = runHook(shell, hook.command, { tool_name: 'Bash', tool_input: { command: 'ls' } }, env);
  assert.equal(harmless.status, 0, harmless.stderr);
  assert.equal(harmless.stdout.trim(), '');

  assertFailsClosed(shell, home, hook.command, risky, env);
});

test('installed Codex hook denies an SSH key read and passes a harmless command', (t) => {
  const { home, env, result } = install();
  if (windows && !findGitBash()) return t.skip('Git Bash is not installed, and init needs it on Windows');
  assert.equal(result.status, 0, result.stderr);
  const hook = hookEntry(home, path.join('.codex', 'hooks.json'), 'PreToolUse');
  if (windows) {
    const key = path.join(home, '.ssh', 'id_rsa');
    return checkWindowsLauncher(home, hook,
      { hook_event_name: 'PreToolUse', tool_name: 'Bash', tool_input: { command: `Get-Content '${key}'` }, cwd: home },
      { hook_event_name: 'PreToolUse', tool_name: 'Bash', tool_input: { command: 'Get-Date' }, cwd: home },
      (out) => out.hookSpecificOutput?.permissionDecision, env);
  }
  assert.doesNotMatch(hook.command, /--on-risk/, 'Codex has no "ask" answer');
  assertUsesInstalledCopy(home, hook.command);
  const shell = shellFor(hook);

  const risky = { hook_event_name: 'PreToolUse', tool_name: 'Bash', tool_input: { command: `cat ${home}/.ssh/id_rsa` } };
  const denied = runHook(shell, hook.command, risky, env);
  assert.equal(denied.status, 0, denied.stderr);
  assert.equal(JSON.parse(denied.stdout).hookSpecificOutput.permissionDecision, 'deny');

  const harmless = runHook(shell, hook.command, { hook_event_name: 'PreToolUse', tool_name: 'Bash', tool_input: { command: 'ls' } }, env);
  assert.equal(harmless.status, 0, harmless.stderr);
  assert.equal(harmless.stdout.trim(), '');

  assertFailsClosed(shell, home, hook.command, risky, env);
});

test('installed Gemini CLI hook denies an SSH key read and allows a harmless command', (t) => {
  const { home, env, result } = install();
  if (windows && !findGitBash()) return t.skip('Git Bash is not installed, and init needs it on Windows');
  assert.equal(result.status, 0, result.stderr);
  const hook = hookEntry(home, path.join('.gemini', 'settings.json'), 'BeforeTool');
  if (windows) {
    return checkWindowsLauncher(home, hook,
      { hook_event_name: 'BeforeTool', tool_name: 'read_file', tool_input: { file_path: path.join(home, '.ssh', 'id_rsa') }, cwd: home },
      { hook_event_name: 'BeforeTool', tool_name: 'run_shell_command', tool_input: { command: 'Get-Date' }, cwd: home },
      (out) => out.decision, env);
  }
  assertUsesInstalledCopy(home, hook.command);
  const shell = shellFor(hook);

  const risky = { hook_event_name: 'BeforeTool', tool_name: 'read_file', tool_input: { file_path: `${home}/.ssh/id_rsa` }, cwd: home };
  const denied = runHook(shell, hook.command, risky, env);
  assert.equal(denied.status, 0, denied.stderr);
  assert.equal(JSON.parse(denied.stdout).decision, 'deny');

  const harmless = runHook(shell, hook.command, { hook_event_name: 'BeforeTool', tool_name: 'run_shell_command', tool_input: { command: 'ls' }, cwd: home }, env);
  assert.equal(harmless.status, 0, harmless.stderr);
  assert.deepEqual(JSON.parse(harmless.stdout), {});

  assertFailsClosed(shell, home, hook.command, risky, env);
});

test('installed Cursor hook denies an SSH key read and allows a harmless command', (t) => {
  const { home, env, result } = install();
  if (windows && !findGitBash()) return t.skip('Git Bash is not installed, and init needs it on Windows');
  assert.equal(result.status, 0, result.stderr);
  const hook = cursorEntry(home);
  const key = path.join(home, '.ssh', 'id_rsa');
  if (windows) {
    // The Cursor desktop app runs hook commands through PowerShell.
    return checkWindowsLauncher(home, hook,
      { hook_event_name: 'preToolUse', tool_name: 'Read', tool_input: { file_path: key }, cwd: home },
      { hook_event_name: 'preToolUse', tool_name: 'Shell', tool_input: { command: 'Get-Date' }, cwd: home },
      (out) => out.permission, env);
  }
  assert.doesNotMatch(hook.command, /--on-risk/, 'Cursor does not enforce an "ask" answer');
  assertUsesInstalledCopy(home, hook.command);
  const shell = shellFor({ shell: 'bash' });

  const risky = { hook_event_name: 'preToolUse', tool_name: 'Shell', tool_input: { command: `cat ${key}` }, cwd: home };
  const denied = runHook(shell, hook.command, risky, env);
  assert.equal(denied.status, 0, denied.stderr);
  assert.equal(JSON.parse(denied.stdout).permission, 'deny');
  const read = runHook(shell, hook.command, { hook_event_name: 'preToolUse', tool_name: 'Read', tool_input: { file_path: key }, cwd: home }, env);
  assert.equal(JSON.parse(read.stdout).permission, 'deny');

  const harmless = runHook(shell, hook.command, { hook_event_name: 'preToolUse', tool_name: 'Shell', tool_input: { command: 'ls' }, cwd: home }, env);
  assert.equal(harmless.status, 0, harmless.stderr);
  assert.deepEqual(JSON.parse(harmless.stdout), { permission: 'allow' });

  assertFailsClosed(shell, home, hook.command, risky, env);
});

// A Windows user folder with a space and Korean letters: the Gemini CLI, Codex and
// Cursor hooks run through cmd.exe by full path, and doctor reads them back as OK.
test('Windows: Gemini CLI, Codex and Cursor hooks work in a user folder with a space and Korean letters', { skip: !windows && 'Windows only' }, () => {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'trustdex e2e 홍길동-'));
  try {
    fs.mkdirSync(path.join(home, '.codex'));
    fs.mkdirSync(path.join(home, '.gemini'));
    fs.mkdirSync(path.join(home, '.cursor'));
    const env = { ...process.env, HOME: home, USERPROFILE: home };
    const installDir = path.join(home, '.local', 'share', 'trustdex', version);
    for (const agent of ['gemini', 'codex', 'cursor']) {
      const before = fs.existsSync(installDir) ? fs.readdirSync(installDir).join(',') : '(none)';
      const result = spawnSync(process.execPath, [cli, 'init', '--agent', agent, '--yes'], { cwd: home, encoding: 'utf8', env });
      assert.equal(result.status, 0, `${agent}: ${result.stderr} (install folder before: ${before}; entry there: ${fs.existsSync(path.join(installDir, 'bin', 'trustdex.mjs'))})`);
    }
    const key = path.join(home, '.ssh', 'id_rsa');
    checkWindowsLauncher(home, hookEntry(home, path.join('.codex', 'hooks.json'), 'PreToolUse'),
      { hook_event_name: 'PreToolUse', tool_name: 'Bash', tool_input: { command: `Get-Content '${key}'` }, cwd: home },
      { hook_event_name: 'PreToolUse', tool_name: 'Bash', tool_input: { command: 'Get-Date' }, cwd: home },
      (out) => out.hookSpecificOutput?.permissionDecision, env);
    checkWindowsLauncher(home, hookEntry(home, path.join('.gemini', 'settings.json'), 'BeforeTool'),
      { hook_event_name: 'BeforeTool', tool_name: 'read_file', tool_input: { file_path: key }, cwd: home },
      { hook_event_name: 'BeforeTool', tool_name: 'run_shell_command', tool_input: { command: 'Get-Date' }, cwd: home },
      (out) => out.decision, env);
    checkWindowsLauncher(home, cursorEntry(home),
      { hook_event_name: 'preToolUse', tool_name: 'Read', tool_input: { file_path: key }, cwd: home },
      { hook_event_name: 'preToolUse', tool_name: 'Shell', tool_input: { command: 'Get-Date' }, cwd: home },
      (out) => out.permission, env);
    const doctor = spawnSync(process.execPath, [cli, 'doctor', '--test', '--json'], { cwd: home, encoding: 'utf8', env, timeout: 120_000 });
    const report = JSON.parse(doctor.stdout);
    for (const agent of ['gemini', 'codex', 'cursor']) {
      const entry = report.agents.find((a) => a.agent === agent);
      assert.equal(entry?.status, 'OK', `${agent}: ${JSON.stringify(entry)}`);
      assert.equal(entry?.test?.passed, true, `${agent} self-test: ${JSON.stringify(entry?.test)}`);
    }
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});
