import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

import { claudeHookFailure, claudeHookResponse, normalizeHookInput } from '../src/claude-hook.mjs';
import { CODEX_HOOK_MATCHER, patchFiles } from '../src/codex-hook.mjs';
import { guardFileTool, guardPaths } from '../src/agent-guard.mjs';
import { applyInit, applyUninstall, planInit } from '../src/init.mjs';

const root = fileURLToPath(new URL('..', import.meta.url));
const cli = path.join(root, 'bin', 'trustdex.mjs');
const HOME = '/Users/tester';
const PATHS = guardPaths({ home: HOME, platform: 'darwin' });
const codex = (tool_name, tool_input) => ({ hook_event_name: 'PreToolUse', tool_name, tool_input, cwd: '/Users/tester/project', turn_id: 't1' });
const answer = (input) => claudeHookResponse(input, { paths: PATHS, onRisk: 'deny', policy: {}, platform: 'darwin', agent: 'codex' });
const decision = async (input) => (await answer(input))?.hookSpecificOutput?.permissionDecision ?? 'none';

const PATCH = [
  '*** Begin Patch',
  '*** Add File: src/new.js',
  '+export const x = 1;',
  '*** Update File: src/old.js',
  '*** Move to: src/renamed.js',
  '@@',
  '-a',
  '+b',
  '*** Delete File: src/gone.js',
  '*** End Patch'
].join('\n');

test('apply_patch patches name every file they add, update, move to, or delete', () => {
  assert.deepEqual(patchFiles(PATCH), ['src/new.js', 'src/old.js', 'src/renamed.js', 'src/gone.js']);
  assert.deepEqual(patchFiles('no patch here'), []);
});

test('Codex input is read as Codex only by the codex hook', () => {
  const argv = normalizeHookInput(codex('Bash', { command: ['bash', '-lc', 'ls -la'] }), { agent: 'codex' });
  assert.deepEqual([argv.tool_name, argv.tool_input], ['Bash', { command: 'ls -la' }]);
  const patch = normalizeHookInput(codex('apply_patch', { command: PATCH }), { agent: 'codex' });
  assert.equal(patch.tool_name, 'Write');
  assert.equal(patch.codex.extraCalls.length, 3);
  // Without the codex agent the same input is Claude Code input.
  const claude = codex('Bash', { command: 'ls' });
  assert.equal(normalizeHookInput(claude), claude);
});

test('risky Codex calls are denied (never "ask", which Codex does not support)', async () => {
  for (const input of [
    codex('Bash', { command: 'cat /Users/tester/.ssh/id_ed25519' }),
    codex('Bash', { command: ['bash', '-lc', 'cat /Users/tester/.aws/credentials'] }),
    codex('apply_patch', { command: PATCH.replace('src/gone.js', '/Users/tester/.codex/hooks.json') }),
    codex('apply_patch', { command: '*** Begin Patch\n*** Add File: .codex/hooks.json\n+{}\n*** End Patch' }),
    codex('apply_patch', { command: '*** Begin Patch\n*** Add File: /Users/tester/Library/LaunchAgents/x.plist\n+x\n*** End Patch' }),
    codex('mcp__slack__add_reaction', { name: 'white_check_mark' })
  ]) {
    assert.equal(await decision(input), 'deny', JSON.stringify(input));
  }
  for (const input of [codex('Bash', { command: 'ls -la' }), codex('apply_patch', { command: PATCH }), codex('mcp__github__list_issues', { query: 'bug' })]) {
    assert.equal(await answer(input), null, JSON.stringify(input));
  }
});

test('Codex calls TrustDex cannot check are denied', async () => {
  for (const [input, pattern] of [
    [codex('update_plan', { plan: [] }), /does not know this Codex tool/],
    [codex('apply_patch', { command: 'nothing' }), /missing the patch/],
    [codex('Bash', null), /no readable input/],
    [{ ...codex('Bash', { command: 'ls' }), hook_event_name: 'PostToolUse' }, /other than PreToolUse/]
  ]) {
    const out = await answer(input);
    assert.equal(out.hookSpecificOutput.permissionDecision, 'deny');
    assert.match(out.hookSpecificOutput.permissionDecisionReason, pattern);
    assert.deepEqual(claudeHookFailure(input, { agent: 'codex' }), out);
  }
});

test('the Codex hook matcher covers shell, patches, and MCP tools only', () => {
  const matcher = new RegExp(CODEX_HOOK_MATCHER);
  for (const tool of ['Bash', 'apply_patch', 'mcp__fs__read']) assert.ok(matcher.test(tool), tool);
  for (const tool of ['update_plan', 'WebSearch', 'Bashx']) assert.ok(!matcher.test(tool), tool);
});

test('agents cannot edit Codex or Devin CLI hook files', () => {
  for (const target of ['/Users/tester/.codex/hooks.json', '.codex/hooks.json', '/etc/codex/requirements.toml', '/Users/tester/.config/devin/config.json',
    '.devin/hooks.v1.json', 'repo/.devin/config.json', '.devin/config.local.json']) {
    assert.deepEqual(guardFileTool('Write', { file_path: target }, PATHS, { cwd: '/Users/tester/project', home: HOME }).map((item) => item.signals[0]), ['guard-tamper'], target);
    assert.deepEqual(guardFileTool('Read', { file_path: target }, PATHS, { cwd: '/Users/tester/project', home: HOME }), [], target);
  }
  assert.deepEqual(guardFileTool('Write', { file_path: '.devin/notes.md' }, PATHS, { cwd: '/Users/tester/project', home: HOME }), []);
});

test('the codex-hook command answers in Codex format and init --agent codex writes ~/.codex/hooks.json', { skip: process.platform === 'win32' }, (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'trustdex-codex-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const run = (input) => spawnSync(process.execPath, [cli, 'codex-hook', '--state-dir', path.join(dir, 'state'), '--on-risk', 'ask'], {
    input: JSON.stringify(input), encoding: 'utf8', env: { ...process.env, HOME: dir }
  });
  const denied = run(codex('Bash', { command: `cat ${path.join(dir, '.ssh', 'id_rsa')}` }));
  assert.equal(denied.status, 0);
  const out = JSON.parse(denied.stdout).hookSpecificOutput;
  assert.equal(out.permissionDecision, 'deny');
  assert.match(out.permissionDecisionReason, /trustdex allow-once [A-Z0-9]{8}/);
  assert.equal(run(codex('Bash', { command: 'ls' })).stdout, '');

  const hooksPath = path.join(dir, '.codex', 'hooks.json');
  fs.mkdirSync(path.dirname(hooksPath), { recursive: true });
  const other = { matcher: 'Bash', hooks: [{ type: 'command', command: 'echo other' }] };
  fs.writeFileSync(hooksPath, JSON.stringify({ hooks: { PreToolUse: [other] } }));
  const plan = planInit({ home: dir, sourceRoot: root, version: '9.9.9', nodePath: process.execPath, platform: 'linux', agent: 'codex' });
  assert.equal(plan.settingsPath, hooksPath);
  assert.match(plan.hookCommand, / codex-hook /);
  assert.doesNotMatch(plan.hookCommand, /--on-risk/);
  applyInit(plan);
  applyInit(plan);
  const hooks = JSON.parse(fs.readFileSync(hooksPath, 'utf8')).hooks.PreToolUse;
  assert.deepEqual(hooks[0], other);
  assert.equal(hooks.length, 2);
  assert.equal(hooks[1].matcher, CODEX_HOOK_MATCHER);
  assert.equal(hooks[1].hooks[0].timeout, 60);
  assert.equal(applyUninstall({ settingsPath: hooksPath }).removed, 1);
  assert.deepEqual(JSON.parse(fs.readFileSync(hooksPath, 'utf8')).hooks.PreToolUse, [other]);
  assert.throws(() => planInit({ ...plan, home: 'C:\\Users\\Jo&Lee', platform: 'win32', gitBash: null, agent: 'codex', nodePath: 'node', sourceRoot: root, version: '9.9.9', comSpec: 'C:\\Windows\\System32\\cmd.exe' }), /treat specially/);
});
