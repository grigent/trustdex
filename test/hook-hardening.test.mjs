import test, { mock } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import { syncBuiltinESMExports } from 'node:module';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { guardBashCommand, guardPaths } from '../src/agent-guard.mjs';
import { createApprovalStore } from '../src/approvals.mjs';
import { claudeHookResponse } from '../src/claude-hook.mjs';
import { HOOK_BUDGET_MS, fingerprintLocalScript, hookBudgetMs, localBinChecker, readLocalScript } from '../src/cli/hook.mjs';
import { TERMINAL_TEXT, summaryLine } from '../src/cli/messages.mjs';
import { SCRIPT_UNCHECKED } from '../src/guard/commands.mjs';
import { displayText } from '../src/messages.mjs';

const cli = fileURLToPath(new URL('../bin/trustdex.mjs', import.meta.url));
const PATHS = guardPaths({ trustdexRoot: '/opt/trustdex', policyPath: '/etc/trustdex/policy.json', stateDir: '/var/lib/trustdex' });
const offline = async () => ({ ok: false, status: 404, headers: new Map() });

function tempDir(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'trustdex-hardening-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
}

const signals = (command, cwd) => guardBashCommand(command, PATHS, { cwd, readScript: readLocalScript });

// ------------------------------------------------- scripts that cannot be checked

test('a script too large to read is a finding, not an empty check', (t) => {
  const dir = tempDir(t);
  fs.writeFileSync(path.join(dir, 'big.sh'), `# ${'x'.repeat(1024 * 1024 + 10)}\necho ok\n`);
  fs.writeFileSync(path.join(dir, 'small.sh'), 'echo ok\n');
  const items = signals('bash big.sh', dir);
  const item = items.find((entry) => entry.name === 'command:unchecked-script');
  assert.ok(item, 'the oversized script is reported');
  assert.deepEqual(item.signals, ['unreviewed-script']);
  assert.equal(item.action, 'ask');
  assert.match(item.reasons[0], /too large or could not be read, so TrustDex could not check it/);
  assert.doesNotMatch(JSON.stringify(items), /xxxx/, 'file contents are never echoed');

  assert.deepEqual(signals('bash small.sh', dir), [], 'a readable script is checked as before');
  assert.deepEqual(signals('python3 missing.py', dir), [], 'a missing script has nothing to check');
  assert.deepEqual(signals('node .', dir), [], 'a folder is not an unchecked script');
});

test('an unreadable script is a finding', { skip: process.getuid?.() === 0 || process.platform === 'win32' }, (t) => {
  const dir = tempDir(t);
  const file = path.join(dir, 'locked.sh');
  fs.writeFileSync(file, 'echo ok\n');
  fs.chmodSync(file, 0o000);
  try {
    assert.ok(signals('bash locked.sh', dir).some((item) => item.name === 'command:unchecked-script'));
  } finally {
    // Before the folder is removed.
    fs.chmodSync(file, 0o600);
  }
});

test('an oversized script is denied in deny mode and asked in ask mode, without an approval code', async (t) => {
  const dir = tempDir(t);
  fs.writeFileSync(path.join(dir, 'big.py'), `# ${'x'.repeat(1024 * 1024 + 10)}\n`);
  const store = createApprovalStore(path.join(dir, 'state'));
  const input = { tool_name: 'Bash', cwd: dir, tool_input: { command: 'python3 big.py' } };
  const options = { paths: PATHS, fetchImpl: offline, approvals: store, readScript: readLocalScript, fingerprintScript: fingerprintLocalScript };

  const denied = (await claudeHookResponse(input, { ...options, onRisk: 'deny' })).hookSpecificOutput;
  assert.equal(denied.permissionDecision, 'deny');
  assert.doesNotMatch(denied.permissionDecisionReason, /allow-once/);
  assert.deepEqual(store.listPending(), []);

  const asked = (await claudeHookResponse(input, { ...options, onRisk: 'ask' })).hookSpecificOutput;
  assert.equal(asked.permissionDecision, 'ask');
});

test('fingerprinting stops at the size limit instead of hashing a huge file', (t) => {
  const dir = tempDir(t);
  const sparse = path.join(dir, 'sparse.sh');
  fs.writeFileSync(sparse, '');
  // A sparse file: large on paper, nothing written.
  fs.truncateSync(sparse, 8 * 1024 * 1024 * 1024);
  const started = Date.now();
  assert.equal(fingerprintLocalScript('sparse.sh', dir), 'too-large');
  assert.ok(Date.now() - started < 2000, 'returns without reading the file');

  fs.writeFileSync(path.join(dir, 'ok.sh'), 'echo ok\n');
  assert.match(fingerprintLocalScript('ok.sh', dir), /^[0-9a-f]{64}$/);
  assert.equal(fingerprintLocalScript('ok.sh', dir, 3), 'too-large', 'the limit can be set');
  assert.equal(fingerprintLocalScript('none.sh', dir), 'missing');
});

// ------------------------------------------------- network paths

test('network paths are never opened or looked at while deciding', (t) => {
  const open = mock.method(fs, 'openSync');
  const stat = mock.method(fs, 'statSync');
  syncBuiltinESMExports();
  t.after(() => {
    mock.restoreAll();
    syncBuiltinESMExports();
  });

  for (const [file, cwd] of [
    ['//server/share/x.sh', '/tmp'],
    ['\\\\server\\share\\x.sh', '/tmp'],
    ['x.sh', '//server/share/project'],
    ['x.sh', '\\\\server\\share\\project']
  ]) {
    assert.throws(() => readLocalScript(file, cwd, 1024), (error) => error.code === SCRIPT_UNCHECKED, `${file} in ${cwd}`);
    assert.equal(fingerprintLocalScript(file, cwd), 'unc-path');
  }
  assert.equal(localBinChecker('//server/share/project')('tool'), false);
  assert.equal(localBinChecker('/tmp')('tool', '\\\\server\\share'), false);
  assert.equal(localBinChecker('/tmp')('tool', '//server/share'), false);

  const items = signals('bash //server/share/run.sh', '/tmp');
  assert.ok(items.some((item) => item.name === 'command:unchecked-script'), 'a script on a share counts as unchecked');
  assert.equal(open.mock.callCount(), 0);
  assert.equal(stat.mock.callCount(), 0);
});

test('a script on a network share gets no approval code', async (t) => {
  const store = createApprovalStore(path.join(tempDir(t), 'state'));
  const response = await claudeHookResponse({ tool_name: 'Bash', cwd: '/tmp', tool_input: { command: 'bash //server/share/run.sh' } }, {
    paths: PATHS, fetchImpl: offline, approvals: store, readScript: readLocalScript, fingerprintScript: fingerprintLocalScript, onRisk: 'deny'
  });
  assert.equal(response.hookSpecificOutput.permissionDecision, 'deny');
  assert.doesNotMatch(response.hookSpecificOutput.permissionDecisionReason, /allow-once/);
});

// ------------------------------------------------- the hook's time budget

test('the time budget can only be made shorter', () => {
  assert.equal(hookBudgetMs({}), HOOK_BUDGET_MS);
  assert.ok(HOOK_BUDGET_MS < 60_000, 'below the hook timeout that init sets');
  assert.equal(hookBudgetMs({ TRUSTDEX_TEST_HOOK_BUDGET_MS: '200' }), 200);
  assert.equal(hookBudgetMs({ TRUSTDEX_TEST_HOOK_BUDGET_MS: '600000' }), HOOK_BUDGET_MS);
  assert.equal(hookBudgetMs({ TRUSTDEX_TEST_HOOK_BUDGET_MS: '-1' }), HOOK_BUDGET_MS);
  assert.equal(hookBudgetMs({ TRUSTDEX_TEST_HOOK_BUDGET_MS: 'soon' }), HOOK_BUDGET_MS);
});

// Runs a hook whose standard input stays open, so its check never finishes.
function stalledHook(t, command, input) {
  const dir = tempDir(t);
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [cli, command, '--state-dir', path.join(dir, 'state')], {
      env: { ...process.env, TRUSTDEX_TEST_HOOK_BUDGET_MS: '300' }
    });
    let stdout = '';
    child.stdout.setEncoding('utf8');
    child.stdout.on('data', (chunk) => { stdout += chunk; });
    const killer = setTimeout(() => child.kill('SIGKILL'), 15_000);
    child.on('error', reject);
    child.on('close', (code) => {
      clearTimeout(killer);
      resolve({ code, stdout });
    });
    child.stdin.write(input);
  });
}

test('a check that does not finish in time is denied in each agent\'s format', async (t) => {
  const bash = JSON.stringify({ tool_name: 'Bash', cwd: '/tmp', tool_input: { command: 'echo hi' } });

  const claude = await stalledHook(t, 'claude-hook', bash);
  assert.equal(claude.code, 0);
  assert.equal(JSON.parse(claude.stdout).hookSpecificOutput.permissionDecision, 'deny');

  const codex = await stalledHook(t, 'codex-hook', bash);
  assert.equal(codex.code, 0);
  assert.equal(JSON.parse(codex.stdout).hookSpecificOutput.permissionDecision, 'deny');

  const gemini = await stalledHook(t, 'gemini-hook', JSON.stringify({ hook_event_name: 'BeforeTool', tool_name: 'run_shell_command', tool_input: { command: 'echo hi' } }));
  assert.equal(gemini.code, 0);
  assert.equal(JSON.parse(gemini.stdout).decision, 'deny');
});

// ------------------------------------------------- text an agent chose

const HIDDEN = /[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]/;

test('display text drops control and direction characters and caps names', () => {
  assert.equal(displayText('a\u0007b\u202ec\u2066d\ufeffe\u200bf\u009bg\u007fh\ni'), 'abcdefghi');
  const long = displayText('y'.repeat(500), 100);
  assert.equal(Array.from(long).length, 100);
  assert.ok(long.endsWith('…'));
  assert.equal(displayText('short', 100), 'short');
});

test('host names in the hook answer, the pending list and the terminal are cleaned and capped', async (t) => {
  const host = `ho\u202est\u0007${'x'.repeat(150)}`;
  const store = createApprovalStore(path.join(tempDir(t), 'state'));
  const response = await claudeHookResponse({ tool_name: 'Bash', cwd: '/tmp', tool_input: { command: `ssh "${host}" cat ~/.ssh/id_rsa` } }, {
    paths: PATHS, fetchImpl: offline, approvals: store, onRisk: 'deny'
  });
  const reason = response.hookSpecificOutput.permissionDecisionReason;
  assert.doesNotMatch(reason.replace(/\n/g, ' '), HIDDEN);
  assert.doesNotMatch(reason, /x{100}/, 'the name is cut short');

  const [entry] = store.listPending();
  for (const item of entry.summary) {
    assert.doesNotMatch(item.name, HIDDEN);
    assert.ok(Array.from(item.name).length <= 100);
  }

  // A pending list written by anything else is cleaned again when printed.
  const line = summaryLine({ name: `bad\u202e\u0007${'z'.repeat(300)}`, signals: ['remote-secret-access'], reasons: ['r\u2066eason\u001b[2J'] }, TERMINAL_TEXT.en);
  assert.doesNotMatch(line, HIDDEN);
  assert.ok(Array.from(line).length < 200);
  assert.match(line, /…/);
});
