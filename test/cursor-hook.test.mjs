import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

import { claudeHookFailure, claudeHookResponse, normalizeHookInput } from '../src/claude-hook.mjs';
import { cursorOutput } from '../src/cursor-hook.mjs';
import { guardFileTool, guardPaths } from '../src/agent-guard.mjs';
import { diagnoseAgent, hookAnswer, launcherMatchesTemplate, matcherCovers } from '../src/doctor.mjs';
import { AGENTS, applyInit, applyUninstall, detectAgents, planInit } from '../src/init.mjs';

const root = fileURLToPath(new URL('..', import.meta.url));
const cli = path.join(root, 'bin', 'trustdex.mjs');
const HOME = '/Users/tester';
const CWD = '/Users/tester/project';
const PATHS = guardPaths({ home: HOME, platform: 'darwin' });
const cursor = (tool_name, tool_input, extra = {}) => ({
  hook_event_name: 'preToolUse', conversation_id: 'c1', generation_id: 'g1', tool_name, tool_input, tool_use_id: 'u1', cwd: CWD, ...extra
});
const answer = (input, platform = 'darwin') => claudeHookResponse(input, { paths: PATHS, onRisk: 'deny', policy: {}, platform, agent: 'cursor' });
const permission = async (input, platform) => cursorOutput(await answer(input, platform)).permission;

test('Cursor input is read as Cursor only by the cursor hook', () => {
  const shell = normalizeHookInput(cursor('Shell', { command: 'ls -la', working_directory: CWD }), { agent: 'cursor', platform: 'darwin' });
  assert.deepEqual([shell.tool_name, shell.tool_input, shell.cwd], ['Bash', { command: 'ls -la' }, CWD]);
  assert.equal(shell.cursor.powershellToo, false);
  assert.equal(normalizeHookInput(cursor('Shell', { command: 'ls' }), { agent: 'cursor', platform: 'win32' }).cursor.powershellToo, true,
    'on Windows Cursor runs shell commands in PowerShell, so both shell guards apply');
  const read = normalizeHookInput(cursor('Read', { target_file: 'src/a.js' }), { agent: 'cursor' });
  assert.deepEqual([read.tool_name, read.tool_input], ['Read', { file_path: `${CWD}/src/a.js` }]);
  const write = normalizeHookInput(cursor('Write', { file_path: '/tmp/x', contents: 'hi' }), { agent: 'cursor' });
  assert.deepEqual([write.tool_name, write.tool_input], ['Write', { file_path: '/tmp/x', content: 'hi' }]);
  const del = normalizeHookInput(cursor('Delete', { path: 'old.txt' }), { agent: 'cursor' });
  assert.deepEqual([del.tool_name, del.tool_input], ['Write', { file_path: `${CWD}/old.txt` }]);
  const grep = normalizeHookInput(cursor('Grep', { pattern: 'TODO', path: 'src' }), { agent: 'cursor' });
  assert.deepEqual([grep.tool_name, grep.tool_input], ['Grep', { pattern: 'TODO', path: `${CWD}/src` }]);
  const mcp = normalizeHookInput(cursor('MCP:list_issues', { repo: 'x' }), { agent: 'cursor' });
  assert.deepEqual([mcp.tool_name, mcp.tool_input], ['mcp__cursor__list_issues', { repo: 'x' }]);
  // The older per-kind events are read too.
  const before = normalizeHookInput({ hook_event_name: 'beforeMCPExecution', tool_name: 'add_reaction', tool_input: '{"name":"white_check_mark"}', mcp_server_name: 'slack' }, { agent: 'cursor' });
  assert.deepEqual([before.tool_name, before.tool_input], ['mcp__slack__add_reaction', { name: 'white_check_mark' }]);
  const readFile = normalizeHookInput({ hook_event_name: 'beforeReadFile', file_path: '/etc/hosts', content: 'secret text' }, { agent: 'cursor' });
  assert.deepEqual([readFile.tool_name, readFile.tool_input], ['Read', { file_path: '/etc/hosts' }], 'the file content Cursor sends is not kept');
  // Without the cursor agent the same input is not read as Cursor input.
  assert.equal(normalizeHookInput(cursor('Shell', { command: 'ls' })).cursor, undefined);
});

test('risky Cursor calls are denied in Cursor format (never "ask", which Cursor does not enforce)', async () => {
  for (const input of [
    cursor('Shell', { command: 'cat /Users/tester/.ssh/id_ed25519' }),
    cursor('Shell', { command: 'cat .ssh/id_rsa', working_directory: HOME }),
    cursor('Read', { file_path: '/Users/tester/.ssh/id_rsa' }),
    cursor('Read', { target_file: '/Users/tester/.aws/credentials' }),
    // A path given under two names is checked under each.
    cursor('Read', { file_path: 'README.md', path: '/Users/tester/.ssh/id_rsa' }),
    cursor('Write', { file_path: '/Users/tester/.cursor/hooks.json', content: '{}' }),
    cursor('Write', { file_path: '.cursor/hooks.json', content: '{}' }),
    cursor('Delete', { path: '/Users/tester/.cursor/hooks.json' }),
    cursor('Write', { file_path: '/Users/tester/Library/LaunchAgents/x.plist', content: 'x' }),
    cursor('Grep', { pattern: 'BEGIN', path: '/Users/tester/.ssh' }),
    cursor('MCP:slack_add_reaction', { name: 'white_check_mark' }),
    cursor('MCP:write_file', { path: '/Users/tester/.claude/settings.json', content: '{}' }),
    { hook_event_name: 'beforeShellExecution', command: 'cat ~/.ssh/id_rsa', cwd: CWD }
  ]) {
    const out = cursorOutput(await answer(input));
    assert.equal(out.permission, 'deny', JSON.stringify(input));
    assert.equal(typeof out.user_message, 'string');
    assert.equal(typeof out.agent_message, 'string');
  }
  assert.equal(await permission(cursor('Shell', { command: 'Get-Content $env:USERPROFILE\\.ssh\\id_rsa' }), 'win32'), 'deny');
  for (const input of [
    cursor('Shell', { command: 'ls -la' }),
    cursor('Read', { file_path: `${CWD}/README.md` }),
    cursor('Write', { file_path: 'src/index.js', content: 'x' }),
    cursor('Delete', { path: 'tmp.txt' }),
    cursor('Grep', { pattern: 'TODO' }),
    cursor('Task', { description: 'explore', prompt: 'look around' }),
    cursor('MCP:list_issues', { query: 'bug' })
  ]) {
    assert.equal(await answer(input), null, JSON.stringify(input));
    assert.deepEqual(cursorOutput(await answer(input)), { permission: 'allow' });
  }
});

test('a denial shows the person the approval command and the agent the reasons', async () => {
  let recorded = null;
  const approvals = { consume: () => false, recordPending: () => { recorded = 'ABCDEFGH'; return recorded; } };
  const out = cursorOutput(await claudeHookResponse(cursor('Read', { file_path: '/Users/tester/.ssh/id_rsa' }), {
    paths: PATHS, onRisk: 'deny', policy: {}, platform: 'darwin', agent: 'cursor', approvals
  }));
  assert.equal(recorded, 'ABCDEFGH');
  assert.match(out.user_message, /trustdex allow-once ABCDEFGH/);
  assert.match(out.agent_message, /credential/i);
  assert.match(out.agent_message, /trustdex allow-once ABCDEFGH/);
  // "ask" never reaches Cursor.
  assert.equal(cursorOutput({ hookSpecificOutput: { permissionDecision: 'ask', permissionDecisionReason: 'x' } }).permission, 'deny');
  assert.equal(cursorOutput({ permission: 'ask' }).permission, 'deny');
});

test('Cursor calls TrustDex cannot check are denied, without echoing what was sent', async () => {
  const secret = 'canary-7f3a9e';
  for (const [input, pattern] of [
    [cursor(`Tool${secret}`, { [secret]: secret }), /does not know this Cursor tool/],
    [cursor('Read', { file_path: 42 }), /missing the path/],
    [cursor('Read', { file_path: 'a', path: { x: 1 } }), /missing the path/],
    [cursor('Shell', { command: 'ls', working_directory: 7 }), /missing the path/],
    [cursor('Shell', {}), /missing the path/],
    [cursor('Read', null), /no readable input/],
    [cursor('Read', 'not an object'), /no readable input/],
    [cursor('MCP:x', null), /no readable input/],
    [{ ...cursor('Read', { file_path: secret }), hook_event_name: 'afterFileEdit' }, /other than preToolUse/],
    [{ ...cursor('Read', { file_path: secret }), hook_event_name: secret }, /other than preToolUse/]
  ]) {
    const out = await answer(input);
    assert.equal(out.permission, 'deny', JSON.stringify(input));
    assert.match(out.agent_message, pattern);
    assert.ok(!JSON.stringify(out).includes(secret), 'the denial does not repeat the tool name or input');
    assert.deepEqual(claudeHookFailure(input, { agent: 'cursor' }), out);
  }
  await assert.rejects(answer(null));
  assert.equal(cursorOutput(claudeHookFailure(null, { agent: 'cursor' })).permission, 'deny');
  assert.equal(cursorOutput(claudeHookFailure([1], { agent: 'cursor' })).permission, 'deny');
});

test('agents cannot edit Cursor hook files, system-wide ones included', () => {
  for (const target of ['/Users/tester/.cursor/hooks.json', '.cursor/hooks.json', 'repo/.cursor/hooks.json',
    '/etc/cursor/hooks.json', '/Library/Application Support/Cursor/hooks.json']) {
    assert.deepEqual(guardFileTool('Write', { file_path: target }, PATHS, { cwd: CWD, home: HOME }).map((item) => item.signals[0]), ['guard-tamper'], target);
  }
  const windowsPaths = guardPaths({ home: 'C:\\Users\\tester', platform: 'win32' });
  assert.deepEqual(guardFileTool('Write', { file_path: 'C:\\ProgramData\\Cursor\\hooks.json' }, windowsPaths, { cwd: 'C:\\Users\\tester\\project', home: 'C:\\Users\\tester', platform: 'win32' })
    .map((item) => item.signals[0]), ['guard-tamper']);
});

test('detectAgents includes Cursor when ~/.cursor exists', () => {
  assert.deepEqual(detectAgents('/home/user', { platform: 'linux', exists: (dir) => dir === '/home/user/.cursor' }), ['claude', 'cursor']);
});

test('init --agent cursor writes Cursor\'s own hooks.json format with failClosed, and uninstall keeps other entries', { skip: process.platform === 'win32' }, (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'trustdex-cursor-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const hooksPath = path.join(dir, '.cursor', 'hooks.json');
  fs.mkdirSync(path.dirname(hooksPath), { recursive: true });
  const other = { command: './hooks/audit.sh' };
  const afterEdit = { command: './hooks/format.sh' };
  fs.writeFileSync(hooksPath, JSON.stringify({ version: 1, hooks: { preToolUse: [other], afterFileEdit: [afterEdit] } }));
  const plan = planInit({ home: dir, sourceRoot: root, version: '9.9.9', nodePath: process.execPath, platform: 'linux', agent: 'cursor' });
  assert.equal(plan.settingsPath, hooksPath);
  assert.equal(plan.event, 'preToolUse');
  assert.match(plan.hookCommand, / cursor-hook /);
  assert.doesNotMatch(plan.hookCommand, /--on-risk/);
  assert.match(plan.hookCommand, /\|\| \{ echo .*; exit 2; \}$/);
  const first = applyInit(plan);
  assert.ok(first.backupPath && fs.existsSync(first.backupPath), 'the old file was backed up');
  applyInit(plan);
  const written = JSON.parse(fs.readFileSync(hooksPath, 'utf8'));
  assert.equal(written.version, 1);
  assert.deepEqual(written.hooks.afterFileEdit, [afterEdit]);
  assert.equal(written.hooks.preToolUse.length, 2, 'running init again keeps exactly one TrustDex entry');
  assert.deepEqual(written.hooks.preToolUse[0], other);
  assert.deepEqual(written.hooks.preToolUse[1], { command: plan.hookCommand, failClosed: true, timeout: 60 });
  assert.equal(written.hooks.preToolUse[1].matcher, undefined, 'every tool goes to the hook');

  // doctor reads the format: OK, then BROKEN without failClosed.
  fs.mkdirSync(path.join(dir, '.config', 'trustdex'), { recursive: true });
  const ok = diagnoseAgent('cursor', { home: dir, platform: 'linux', newestVersion: '9.9.9' });
  assert.equal(ok.status, 'OK', JSON.stringify(ok.problems));
  const broken = (change) => {
    const copy = JSON.parse(fs.readFileSync(hooksPath, 'utf8'));
    change(copy.hooks.preToolUse[1]);
    fs.writeFileSync(hooksPath, JSON.stringify(copy));
    const result = diagnoseAgent('cursor', { home: dir, platform: 'linux', newestVersion: '9.9.9' });
    fs.writeFileSync(hooksPath, JSON.stringify(written));
    return result;
  };
  for (const change of [(entry) => { delete entry.failClosed; }, (entry) => { entry.failClosed = 'true'; }, (entry) => { entry.failClosed = false; }]) {
    const result = broken(change);
    assert.equal(result.status, 'BROKEN');
    assert.deepEqual(result.problems.map((item) => item.code), ['cursor-fail-open']);
    assert.equal(result.fix, 'trustdex init --agent cursor');
  }
  assert.deepEqual(broken((entry) => { entry.matcher = 'Shell'; }).problems.map((item) => item.code), ['matcher-gap']);
  assert.equal(broken((entry) => { entry.matcher = '*'; }).status, 'OK');
  assert.deepEqual(broken((entry) => { entry.type = 'prompt'; }).problems.map((item) => item.code), ['hook-type']);
  assert.deepEqual(broken((entry) => { entry.command = entry.command.replace(/ \|\| \{.*$/, ''); }).problems.map((item) => item.code), ['no-fail-closed']);

  assert.equal(applyUninstall({ settingsPath: hooksPath, event: 'preToolUse', format: 'cursor', dryRun: true }).removed, 1);
  assert.equal(applyUninstall({ settingsPath: hooksPath, event: 'preToolUse', format: 'cursor' }).removed, 1);
  const after = JSON.parse(fs.readFileSync(hooksPath, 'utf8'));
  assert.deepEqual(after.hooks, { preToolUse: [other], afterFileEdit: [afterEdit] });
  assert.equal(diagnoseAgent('cursor', { home: dir, platform: 'linux' }).status, 'MISSING');
});

test('init --agent cursor creates hooks.json when there is none', { skip: process.platform === 'win32' }, (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'trustdex-cursor-new-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const plan = planInit({ home: dir, sourceRoot: root, version: '9.9.9', nodePath: process.execPath, platform: 'linux', agent: 'cursor' });
  assert.equal(applyInit(plan).backupPath, null);
  assert.deepEqual(JSON.parse(fs.readFileSync(plan.settingsPath, 'utf8')), {
    version: 1, hooks: { preToolUse: [{ command: plan.hookCommand, failClosed: true, timeout: 60 }] }
  });
});

test('on Windows the Cursor hook runs a launcher that answers deny in Cursor format', () => {
  const plan = planInit({
    home: 'C:\\Users\\tester', sourceRoot: root, version: '9.9.9', nodePath: 'C:\\Program Files\\nodejs\\node.exe', platform: 'win32', agent: 'cursor',
    comSpec: 'C:\\Windows\\System32\\cmd.exe', systemRoot: 'C:\\Windows'
  });
  assert.equal(plan.hookCommand, 'C:\\Users\\tester\\.local\\bin\\trustdex-cursor-hook.cmd');
  assert.match(plan.launcherText, /^@echo off\r\n"C:\\Program Files\\nodejs\\node\.exe" "[^"]+" cursor-hook /);
  assert.ok(plan.launcherText.includes('  echo {"permission":"deny","user_message":"TrustDex could not run, so this action was stopped.","agent_message":"TrustDex could not run, so this action was stopped."}\r\n'));
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'trustdex-cursor-launcher-'));
  try {
    const file = path.join(dir, 'launcher.cmd');
    fs.writeFileSync(file, plan.launcherText);
    assert.equal(launcherMatchesTemplate(file, 'cursor'), true);
    assert.equal(launcherMatchesTemplate(file, 'codex'), false);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
  // A user folder with a space runs the launcher through cmd.exe by its full path.
  const spaced = planInit({
    home: 'C:\\Users\\Te Ster', sourceRoot: root, version: '9.9.9', nodePath: 'C:\\nodejs\\node.exe', platform: 'win32', agent: 'cursor',
    comSpec: 'C:\\Windows\\System32\\cmd.exe', systemRoot: 'C:\\Windows'
  });
  assert.equal(spaced.hookCommand, 'C:\\Windows\\System32\\cmd.exe /d /c "C:\\Users\\Te Ster\\.local\\bin\\trustdex-cursor-hook.cmd"');
});

test('doctor reads the Cursor hook answer and matcher', () => {
  assert.equal(hookAnswer('cursor', { status: 0, stdout: '{"permission":"deny","user_message":"x"}\n' }), 'deny');
  assert.equal(hookAnswer('cursor', { status: 0, stdout: '{"permission":"allow"}\n' }), 'allow');
  assert.equal(hookAnswer('cursor', { status: 0, stdout: '' }), 'error', 'Cursor blocks a missing answer, so an empty one is an error');
  assert.equal(hookAnswer('cursor', { status: 0, stdout: '{"permission":"ask"}' }), 'error');
  assert.equal(hookAnswer('cursor', { status: 2, stdout: '' }), 'error');
  for (const matcher of [undefined, '', '*', '.*', 'Shell|Read|Write|Grep|Delete|Task|MCP:.*']) assert.ok(matcherCovers('cursor', matcher), String(matcher));
  for (const matcher of ['Shell', 'Shell|Read|Write|Grep|Delete', '(']) assert.ok(!matcherCovers('cursor', matcher), matcher);
  assert.equal(AGENTS.cursor.event, 'preToolUse');
});

test('the cursor-hook command always prints a Cursor answer', { skip: process.platform === 'win32' }, (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'trustdex-cursor-cli-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const run = (input) => spawnSync(process.execPath, [cli, 'cursor-hook', '--state-dir', path.join(dir, 'state')], {
    input: typeof input === 'string' ? input : JSON.stringify(input), encoding: 'utf8', env: { ...process.env, HOME: dir }
  });
  const denied = run(cursor('Shell', { command: `cat ${path.join(dir, '.ssh', 'id_rsa')}` }, { cwd: dir }));
  assert.equal(denied.status, 0, denied.stderr);
  const out = JSON.parse(denied.stdout);
  assert.equal(out.permission, 'deny');
  assert.match(out.user_message, /trustdex allow-once [A-Z0-9]{8}/);
  const allowed = run(cursor('Shell', { command: 'ls' }, { cwd: dir }));
  assert.equal(allowed.status, 0, allowed.stderr);
  assert.deepEqual(JSON.parse(allowed.stdout), { permission: 'allow' });
  for (const input of ['not json', '[]', '{"tool_name":"Read","tool_input":{"file_path":"~/.ssh/id_rsa"},"hook_event_name":"preToolUse"', '']) {
    const bad = run(input);
    assert.equal(bad.status, 0, bad.stderr);
    assert.equal(JSON.parse(bad.stdout).permission, 'deny', input);
  }
});
