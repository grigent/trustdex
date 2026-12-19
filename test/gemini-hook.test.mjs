import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

import { claudeHookFailure, claudeHookResponse, normalizeHookInput } from '../src/claude-hook.mjs';
import { GEMINI_HOOK_MATCHER, geminiOutput } from '../src/gemini-hook.mjs';
import { guardPaths } from '../src/agent-guard.mjs';
import { AGENTS, applyInit, applyUninstall, planInit } from '../src/init.mjs';

const root = fileURLToPath(new URL('..', import.meta.url));
const cli = path.join(root, 'bin', 'trustdex.mjs');
const HOME = '/Users/tester';
const PATHS = guardPaths({ home: HOME, platform: 'darwin' });
const gemini = (tool_name, tool_input, extra = {}) => ({ hook_event_name: 'BeforeTool', tool_name, tool_input, cwd: '/Users/tester/project', ...extra });
const answer = async (input) => geminiOutput(await claudeHookResponse(input, { paths: PATHS, onRisk: 'deny', policy: {}, platform: 'darwin' }));

test('Gemini CLI tools are read as the Claude Code tools with the same effect', () => {
  const cases = [
    [gemini('run_shell_command', { command: 'ls', dir_path: 'src' }), 'Bash', { command: 'ls' }, '/Users/tester/project/src'],
    [gemini('read_file', { file_path: 'a.txt' }), 'Read', { file_path: '/Users/tester/project/a.txt' }],
    [gemini('read_file', { absolute_path: '/etc/hosts' }), 'Read', { file_path: '/etc/hosts' }],
    [gemini('write_file', { file_path: '/tmp/x', content: 'y' }), 'Write', { file_path: '/tmp/x', content: 'y' }],
    [gemini('replace', { file_path: '/tmp/x', old_string: 'a', new_string: 'b', allow_multiple: true }), 'Edit',
      { file_path: '/tmp/x', old_string: 'a', new_string: 'b', replace_all: true }],
    [gemini('grep_search', { pattern: 'key', dir_path: '~/.ssh', include_pattern: '*' }), 'Grep', { pattern: 'key', path: '~/.ssh', glob: '*' }],
    [gemini('search_file_content', { pattern: 'key' }), 'Grep', { pattern: 'key' }],
    [gemini('list_directory', { dir_path: '/tmp' }), 'Glob', { path: '/tmp' }],
    [gemini('mcp_slack_add_reaction', { name: 'white_check_mark' }), 'mcp__slack__add_reaction', { name: 'white_check_mark' }]
  ];
  for (const [input, tool, toolInput, cwd = '/Users/tester/project'] of cases) {
    const normalized = normalizeHookInput(input, { platform: 'darwin' });
    assert.equal(normalized.tool_name, tool, input.tool_name);
    assert.deepEqual(normalized.tool_input, toolInput, input.tool_name);
    assert.equal(normalized.cwd, cwd, input.tool_name);
    assert.equal(normalized.gemini.problem, null, input.tool_name);
  }
  // On Windows Gemini CLI runs shell commands in PowerShell, so both shell guards apply.
  assert.equal(normalizeHookInput(gemini('run_shell_command', { command: 'dir' }), { platform: 'win32' }).gemini.powershellToo, true);
  // Claude Code input is unchanged.
  const claude = { hook_event_name: 'PreToolUse', tool_name: 'Bash', tool_input: { command: 'ls' } };
  assert.equal(normalizeHookInput(claude), claude);
});

test('risky Gemini CLI tool calls are denied in Gemini CLI format, harmless ones get an empty answer', async () => {
  for (const input of [
    gemini('read_file', { file_path: '/Users/tester/.ssh/id_ed25519' }),
    gemini('run_shell_command', { command: 'cat /Users/tester/.aws/credentials' }),
    gemini('write_file', { file_path: '.gemini/settings.json', content: '{}' }),
    gemini('replace', { file_path: '/Users/tester/.claude/settings.json', old_string: 'a', new_string: 'b' }),
    gemini('run_shell_command', { command: 'gemini extensions install https://example.invalid/x' }),
    gemini('read_many_files', { include: ['src/**', '/Users/tester/.ssh/*'] }),
    gemini('mcp_slack_add_reaction', { name: 'white_check_mark' }),
    gemini('mcp_files_write_file', { path: '~/.gemini/settings.json', content: '{}' })
  ]) {
    const out = await answer(input);
    assert.equal(out.decision, 'deny', JSON.stringify(input));
    assert.match(out.reason, /TrustDex/);
  }
  for (const input of [
    gemini('run_shell_command', { command: 'ls -la' }),
    gemini('read_file', { file_path: 'README.md' }),
    gemini('write_file', { file_path: 'src/app.js', content: 'x' }),
    gemini('read_many_files', { include: ['src/**/*.js', 'docs/'] }),
    gemini('mcp_github_list_issues', { repo: 'example/repo' })
  ]) {
    assert.deepEqual(await answer(input), {}, JSON.stringify(input));
  }
});

test('Gemini CLI calls TrustDex cannot check are denied, not let through', async () => {
  for (const [input, pattern] of [
    [gemini('some_new_tool', { x: 1 }), /does not know this Gemini CLI tool/],
    [gemini('read_file', null), /no readable input/],
    [gemini('run_shell_command', { command: ' ' }), /missing the path or command/],
    [gemini('read_many_files', { include: [] }), /missing the path or command/],
    [{ ...gemini('read_file', { file_path: 'a' }), hook_event_name: 'AfterTool' }, /other than BeforeTool/]
  ]) {
    const out = await answer(input);
    assert.equal(out.decision, 'deny');
    assert.match(out.reason, pattern);
    assert.deepEqual(geminiOutput(claudeHookFailure(input)), out);
  }
  // A broken policy still stops risky Gemini calls.
  assert.equal(geminiOutput(claudeHookFailure(gemini('read_file', { file_path: '~/.ssh/id_rsa' }))).decision, 'deny');
  assert.deepEqual(geminiOutput(claudeHookFailure(gemini('mcp_github_list_issues', { query: 'bug' }))), {});
});

test('the hook matcher sends every checked Gemini CLI tool and MCP tools, not harmless ones', () => {
  const matcher = new RegExp(GEMINI_HOOK_MATCHER);
  for (const tool of ['run_shell_command', 'read_file', 'read_many_files', 'write_file', 'replace', 'glob', 'grep_search',
    'search_file_content', 'list_directory', 'mcp_github_create_issue']) {
    assert.ok(matcher.test(tool), tool);
  }
  for (const tool of ['google_web_search', 'web_fetch', 'write_todos', 'ask_user', 'xread_file', 'read_file2']) {
    assert.ok(!matcher.test(tool), tool);
  }
});

test('the gemini-hook command answers Gemini CLI on stdout and exits 0', { skip: process.platform === 'win32' }, (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'trustdex-gemini-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const run = (input) => spawnSync(process.execPath, [cli, 'gemini-hook', '--state-dir', path.join(dir, 'state')], {
    input: typeof input === 'string' ? input : JSON.stringify(input), encoding: 'utf8', env: { ...process.env, HOME: dir }
  });
  const denied = run(gemini('read_file', { file_path: path.join(dir, '.ssh', 'id_rsa') }));
  assert.equal(denied.status, 0);
  const out = JSON.parse(denied.stdout);
  assert.equal(out.decision, 'deny');
  assert.match(out.reason, /trustdex allow-once [A-Z0-9]{8}/);
  const allowed = run(gemini('run_shell_command', { command: 'ls' }));
  assert.equal(allowed.status, 0);
  assert.deepEqual(JSON.parse(allowed.stdout), {});
  // Claude Code input, or input that is not JSON, is denied by the Gemini hook.
  for (const input of [{ tool_name: 'Bash', tool_input: { command: 'ls' } }, 'not json']) {
    const result = run(input);
    assert.equal(result.status, 0);
    assert.equal(JSON.parse(result.stdout).decision, 'deny');
  }
});

test('init --agent gemini adds one fail-closed BeforeTool hook and uninstall removes only it', { skip: process.platform === 'win32' }, (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'trustdex-gemini-init-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const settingsPath = path.join(dir, '.gemini', 'settings.json');
  fs.mkdirSync(path.dirname(settingsPath), { recursive: true });
  const other = { matcher: 'write_file', hooks: [{ type: 'command', command: 'echo other' }] };
  fs.writeFileSync(settingsPath, JSON.stringify({ theme: 'dark', hooks: { BeforeTool: [other] } }));
  const plan = planInit({ home: dir, sourceRoot: root, version: '9.9.9', nodePath: process.execPath, platform: 'linux', agent: 'gemini' });
  assert.equal(plan.settingsPath, settingsPath);
  assert.equal(plan.onRisk, 'deny');
  assert.match(plan.hookCommand, / gemini-hook /);
  assert.doesNotMatch(plan.hookCommand, /--on-risk/);
  assert.match(plan.hookCommand, /exit 2; }$/);
  applyInit(plan);
  applyInit(plan);
  const settings = JSON.parse(fs.readFileSync(settingsPath, 'utf8'));
  assert.equal(settings.theme, 'dark');
  assert.deepEqual(settings.hooks.BeforeTool[0], other);
  assert.equal(settings.hooks.BeforeTool.length, 2);
  const [group] = settings.hooks.BeforeTool.slice(1);
  assert.equal(group.matcher, GEMINI_HOOK_MATCHER);
  assert.deepEqual(Object.keys(group.hooks[0]).sort(), ['command', 'name', 'timeout', 'type']);
  assert.equal(group.hooks[0].timeout, AGENTS.gemini.timeout);
  // Claude Code settings are not touched.
  assert.ok(!fs.existsSync(path.join(dir, '.claude', 'settings.json')));
  assert.equal(applyUninstall({ settingsPath, event: 'BeforeTool' }).removed, 1);
  assert.deepEqual(JSON.parse(fs.readFileSync(settingsPath, 'utf8')).hooks.BeforeTool, [other]);
});

test('init --agent gemini on Windows writes a fail-closed launcher, and unknown agents are refused', () => {
  const base = { home: 'C:\\Users\\tester', sourceRoot: root, version: '9.9.9', nodePath: 'node', platform: 'win32', gitBash: 'C:/Git/bin/bash.exe' };
  // Windows: a .cmd launcher that turns a failed start into exit 2, runnable from cmd.exe and PowerShell.
  const windowsPlan = planInit({ ...base, nodePath: 'C:\\Program Files\\nodejs\\node.exe', agent: 'gemini' });
  assert.equal(windowsPlan.hookCommand, 'C:\\Users\\tester\\.local\\bin\\trustdex-gemini-hook.cmd');
  assert.equal(windowsPlan.hookShell, null);
  assert.match(windowsPlan.launcherText, /"C:\\Program Files\\nodejs\\node\.exe" "C:\\Users\\tester\\\.local\\share\\trustdex\\9\.9\.9\\bin\\trustdex\.mjs" gemini-hook /);
  assert.match(windowsPlan.launcherText, /--protect "C:\\Users\\tester\\\.local\\bin\\trustdex-gemini-hook\.cmd"/);
  // A failed start prints Gemini CLI's own deny answer: PowerShell would report exit 1, which Gemini CLI only warns about.
  assert.match(windowsPlan.launcherText, /if %errorlevel% neq 0 \(\r\n.*\r\n  echo \{"decision":"deny","reason":"TrustDex could not run, so this action was stopped\."\}\r\n\)\r\nexit \/b 0/);
  // A user folder with a space runs the launcher through cmd.exe by its full path.
  const comSpec = 'C:\\Windows\\System32\\cmd.exe';
  const spaced = planInit({ ...base, nodePath: 'C:\\Program Files\\nodejs\\node.exe', home: 'C:\\Users\\Jo Lee', agent: 'gemini', comSpec });
  assert.equal(spaced.hookCommand, 'C:\\Windows\\System32\\cmd.exe /d /c "C:\\Users\\Jo Lee\\.local\\bin\\trustdex-gemini-hook.cmd"');
  assert.match(spaced.launcherText, /"C:\\Users\\Jo Lee\\\.local\\share\\trustdex\\9\.9\.9\\bin\\trustdex\.mjs" gemini-hook /);
  // Non-English letters: paths under the user folder come from the launcher's own folder,
  // because cmd.exe reads the .cmd file in the console code page.
  const korean = planInit({ ...base, nodePath: 'C:\\Program Files\\nodejs\\node.exe', home: 'C:\\Users\\홍길동', agent: 'gemini', comSpec });
  assert.equal(korean.hookCommand, 'C:\\Windows\\System32\\cmd.exe /d /c "C:\\Users\\홍길동\\.local\\bin\\trustdex-gemini-hook.cmd"');
  assert.match(korean.launcherText, /"C:\\Program Files\\nodejs\\node\.exe" "%~dp0\.\.\\share\\trustdex\\9\.9\.9\\bin\\trustdex\.mjs" gemini-hook --install-policy "%~dp0\.\.\\\.\.\\\.config\\trustdex\\install-policy\.json"/);
  assert.doesNotMatch(korean.launcherText, /홍길동/);
  assert.throws(() => planInit({ ...base, home: 'C:\\Users\\홍길동', nodePath: 'C:\\Users\\홍길동\\node.exe', agent: 'gemini', comSpec }), /only English letters/);
  for (const home of ['C:\\Users\\Jo%PATH%', 'C:\\Users\\Jo$x', 'C:\\Users\\Jo"x', 'C:\\Users\\Jo&x', 'C:\\Users\\Jo(x)', 'C:\\Users\\Jo`x', "C:\\Users\\Jo'x"]) {
    assert.throws(() => planInit({ ...base, home, agent: 'gemini', comSpec }), /treat specially/, home);
  }
  assert.throws(() => planInit({ ...base, home: 'C:\\Users\\Jo Lee', agent: 'gemini', comSpec: 'C:\\Program Files\\cmd.exe' }), /system folder/);
  assert.throws(() => planInit({ ...base, platform: 'linux', home: '/home/user', agent: 'other' }), /Unknown agent/);
});
