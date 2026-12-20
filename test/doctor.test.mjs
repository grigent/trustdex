import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

import { guardBashCommand, guardPaths } from '../src/agent-guard.mjs';
import { compareVersions, isInstalledEntry, matcherCovers, protectsNode, requiredTools, selfTest, splitHookCommand } from '../src/doctor.mjs';
import { AGENTS } from '../src/init.mjs';
import { findGitBash } from '../src/cli/init.mjs';

const root = fileURLToPath(new URL('..', import.meta.url));
const cli = path.join(root, 'bin', 'trustdex.mjs');
const windows = process.platform === 'win32';

function tempHome(t) {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'trustdex-doctor-test-'));
  t.after(() => fs.rmSync(home, { recursive: true, force: true }));
  fs.mkdirSync(path.join(home, '.codex'));
  fs.mkdirSync(path.join(home, '.gemini'));
  return home;
}

function run(home, ...args) {
  return spawnSync(process.execPath, [cli, ...args], {
    cwd: home, encoding: 'utf8', timeout: 120_000, env: { ...process.env, HOME: home, USERPROFILE: home }
  });
}

function doctorJson(home, ...args) {
  const result = run(home, 'doctor', '--json', ...args);
  assert.ok([0, 1].includes(result.status), result.stderr);
  const report = JSON.parse(result.stdout);
  assert.equal(report.kind, 'trustdex-doctor');
  return { result, report, byAgent: Object.fromEntries(report.agents.map((entry) => [entry.agent, entry])) };
}

// Every file under the home folder with its content hash and modification time.
function snapshot(dir) {
  const files = {};
  for (const entry of fs.readdirSync(dir, { recursive: true })) {
    const file = path.join(dir, entry);
    // Open first and read type, time and content through the one descriptor.
    let fd;
    try {
      fd = fs.openSync(file, 'r');
    } catch {
      files[entry] = 'dir'; // Windows cannot open a folder for reading.
      continue;
    }
    try {
      const stat = fs.fstatSync(fd);
      files[entry] = stat.isFile()
        ? `${stat.mtimeMs}:${crypto.createHash('sha256').update(fs.readFileSync(fd)).digest('hex')}`
        : `${stat.isDirectory() ? 'dir' : 'other'}`;
    } finally {
      fs.closeSync(fd);
    }
  }
  return files;
}

function settingsFile(home, agent) {
  return path.join(home, ...AGENTS[agent].settings);
}

function editHook(home, agent, change) {
  const file = settingsFile(home, agent);
  const settings = JSON.parse(fs.readFileSync(file, 'utf8'));
  const group = settings.hooks[AGENTS[agent].event].at(-1);
  change(group, group.hooks[0]);
  fs.writeFileSync(file, JSON.stringify(settings, null, 2));
}

// init --agent all in a fresh home; on Windows the Claude Code hook needs Git Bash.
function initAll(t, home) {
  if (windows && !findGitBash()) {
    t.skip('Git Bash is not installed, and init needs it on Windows');
    return false;
  }
  const result = run(home, 'init', '--agent', 'all', '--yes');
  assert.equal(result.status, 0, result.stderr);
  return true;
}

test('a fresh home folder: every agent found is MISSING, with the command that fixes it', (t) => {
  const home = tempHome(t);
  const before = snapshot(home);
  const { result, report, byAgent } = doctorJson(home);
  assert.equal(result.status, 1);
  assert.deepEqual(report.agents.map((entry) => entry.agent), ['claude', 'codex', 'gemini']);
  for (const entry of report.agents) {
    assert.equal(entry.status, 'MISSING');
    assert.equal(entry.settingsPath, settingsFile(home, entry.agent));
    assert.ok(entry.problems.length > 0);
    for (const item of entry.problems) assert.equal(typeof item.message, 'string');
  }
  assert.equal(byAgent.claude.fix, 'trustdex init --agent claude');
  assert.equal(byAgent.codex.fix, 'trustdex init --agent codex');
  assert.equal(byAgent.gemini.fix, 'trustdex init --agent gemini');

  const text = run(home, 'doctor');
  assert.equal(text.status, 1);
  assert.match(text.stdout, /Claude Code: MISSING/);
  assert.match(text.stdout, /Fix: trustdex init --agent claude/);
  assert.match(text.stdout, /0 of 3 protected\. 3 need attention/);
  assert.deepEqual(snapshot(home), before, 'doctor wrote nothing');
});

test('after init --agent all every agent is OK, and --test sees each hook allow and deny', (t) => {
  const home = tempHome(t);
  if (!initAll(t, home)) return;
  const { result, byAgent } = doctorJson(home);
  assert.equal(byAgent.claude.status, 'OK');
  assert.equal(byAgent.claude.fix, null);
  assert.equal(result.status, 0);
  for (const agent of ['codex', 'gemini']) assert.equal(byAgent[agent].status, 'OK', JSON.stringify(byAgent[agent]));

  const text = run(home, 'doctor');
  assert.equal(text.status, 0, text.stdout);
  assert.match(text.stdout, /All 3 agents are protected by TrustDex\./);
  assert.match(text.stdout, /trustdex doctor --test/);

  const before = snapshot(home);
  const tested = doctorJson(home, '--test');
  assert.equal(tested.result.status, 0, tested.result.stdout);
  for (const entry of tested.report.agents) {
    assert.deepEqual(entry.test, { allowed: true, denied: true, passed: true }, entry.agent);
    assert.equal(entry.status, 'OK');
  }
  const testText = run(home, 'doctor', '--test');
  assert.equal(testText.status, 0);
  assert.match(testText.stdout, /The test passed\./);
  assert.deepEqual(snapshot(home), before, 'doctor --test wrote nothing in the home folder');
  assert.ok(!fs.existsSync(path.join(home, '.config', 'trustdex', 'state')), 'the stopped sample left no approval record behind');
});

test('a hook whose node is gone is BROKEN, and doctor names the fix', (t) => {
  const home = tempHome(t);
  if (!initAll(t, home)) return;
  const missing = path.join(home, 'no-such-dir', windows ? 'node.exe' : 'node').replace(/\\/g, '/');
  editHook(home, 'claude', (group, hook) => {
    hook.command = hook.command.replace(/^'[^']*'/, `'${missing}'`);
  });
  const before = snapshot(home);
  const { result, byAgent } = doctorJson(home, ...(windows ? [] : ['--test']));
  assert.equal(result.status, 1);
  assert.equal(byAgent.claude.status, 'BROKEN');
  assert.deepEqual(byAgent.claude.problems.map((item) => item.code), ['node-missing']);
  assert.equal(byAgent.claude.fix, 'trustdex init --agent claude');
  assert.equal(byAgent.claude.test, undefined, 'a BROKEN hook is not run');
  const text = run(home, 'doctor');
  assert.match(text.stdout, /Claude Code: BROKEN/);
  assert.match(text.stdout, /node program the hook starts no longer exists/);
  assert.match(text.stdout, /Fix: trustdex init --agent claude/);
  assert.ok(!text.stdout.includes(missing), 'doctor prints no value from the settings file');
  assert.deepEqual(snapshot(home), before, 'doctor wrote nothing');
});

test('a narrowed matcher, a lost fail-safe ending, a hand-changed command or a missing copy is BROKEN', (t) => {
  const home = tempHome(t);
  if (!initAll(t, home)) return;
  const original = fs.readFileSync(settingsFile(home, 'claude'), 'utf8');
  const codes = (change) => {
    fs.writeFileSync(settingsFile(home, 'claude'), original);
    editHook(home, 'claude', change);
    const { byAgent } = doctorJson(home);
    assert.equal(byAgent.claude.status, 'BROKEN');
    return byAgent.claude.problems.map((item) => item.code);
  };
  assert.deepEqual(codes((group) => { group.matcher = 'Bash'; }), ['matcher-gap']);
  assert.deepEqual(codes((group, hook) => { hook.command = hook.command.replace(/ \|\| \{.*$/, ''); }), ['no-fail-closed']);
  assert.ok(codes((group, hook) => { hook.command = `$(echo node) ${hook.command}`; }).includes('hook-changed'));
  fs.writeFileSync(settingsFile(home, 'claude'), original);
  const policy = path.join(home, '.config', 'trustdex', 'install-policy.json');
  fs.renameSync(policy, `${policy}.moved`);
  assert.deepEqual(doctorJson(home).byAgent.claude.problems.map((item) => item.code), ['policy-missing']);
  fs.renameSync(`${policy}.moved`, policy);
  assert.equal(doctorJson(home).byAgent.claude.status, 'OK');
});

test('a hook running an older copy than the newest installed one is OUTDATED', (t) => {
  const home = tempHome(t);
  if (!initAll(t, home)) return;
  const newer = path.join(home, '.local', 'share', 'trustdex', '99.0.0', 'bin');
  fs.mkdirSync(newer, { recursive: true });
  fs.writeFileSync(path.join(newer, 'trustdex.mjs'), '');
  // A folder without a TrustDex copy, or with a name that is not a version, does not count.
  fs.mkdirSync(path.join(home, '.local', 'share', 'trustdex', '100.0.0'));
  fs.mkdirSync(path.join(home, '.local', 'share', 'trustdex', '101.0.0.tmp', 'bin'), { recursive: true });
  fs.writeFileSync(path.join(home, '.local', 'share', 'trustdex', '101.0.0.tmp', 'bin', 'trustdex.mjs'), '');
  const { result, byAgent } = doctorJson(home);
  assert.equal(result.status, 1);
  assert.equal(byAgent.claude.status, 'OUTDATED');
  assert.deepEqual(byAgent.claude.problems.map((item) => item.code), ['older-version']);
  assert.match(byAgent.claude.problems[0].message, /\(99\.0\.0\)/);
  assert.equal(byAgent.claude.fix, 'trustdex init --agent claude');
  assert.match(run(home, 'doctor').stdout, /Claude Code: OUTDATED/);
});

test('a hook set up before init protected its node program is OUTDATED (node-unprotected)', (t) => {
  const home = tempHome(t);
  if (!initAll(t, home)) return;
  editHook(home, 'claude', (group, hook) => {
    const node = /^'([^']*)'/.exec(hook.command)[1];
    const flag = ` --protect '${node}'`;
    assert.ok(hook.command.includes(flag), 'init protects the node program it runs');
    hook.command = hook.command.split(flag).join('');
  });
  const before = snapshot(home);
  const { result, byAgent } = doctorJson(home, '--test');
  assert.equal(result.status, 1);
  assert.equal(byAgent.claude.status, 'OUTDATED');
  assert.deepEqual(byAgent.claude.problems.map((item) => item.code), ['node-unprotected']);
  assert.match(byAgent.claude.problems[0].message, /older TrustDex and does not protect the node program/);
  assert.equal(byAgent.claude.fix, 'trustdex init --agent claude');
  assert.equal(byAgent.claude.test, undefined, 'only an OK hook is run');
  assert.deepEqual(snapshot(home), before, 'doctor wrote nothing');
});

test('node protection and install folder checks compare paths the way each system does', () => {
  const words = ['/usr/bin/node', '/h/.local/share/trustdex/1.0.0/bin/trustdex.mjs', 'claude-hook', '--protect', '/usr/bin/../bin/node'];
  assert.equal(protectsNode(words, '/usr/bin/node', false), true);
  assert.equal(protectsNode(words.slice(0, 3), '/usr/bin/node', false), false);
  assert.equal(protectsNode([...words.slice(0, 3), '--protect', '/usr/bin/nodejs'], '/usr/bin/node', false), false);
  assert.equal(protectsNode(['C:/Node/node.exe', 'x', 'claude-hook', '--protect', 'c:\\node\\NODE.EXE'], 'C:/Node/node.exe', true), true);
  assert.equal(protectsNode(['C:/Node/node.exe', 'x', 'claude-hook', '--protect', 'c:\\node\\NODE.EXE'], 'C:/Node/node.exe', false), false);

  assert.equal(isInstalledEntry('/h/.local/share/trustdex/1.0.0/bin/trustdex.mjs', '/h', false), true);
  assert.equal(isInstalledEntry('/h/.local/share/trustdex/1.0.0-rc.1/bin/trustdex.mjs', '/h', false), true);
  assert.equal(isInstalledEntry('/h/.local/share/trustdex/1.0.0/../../../../evil/bin/trustdex.mjs', '/h', false), false);
  assert.equal(isInstalledEntry('/h/.local/share/trustdex/latest/bin/trustdex.mjs', '/h', false), false);
  assert.equal(isInstalledEntry('/other/.local/share/trustdex/1.0.0/bin/trustdex.mjs', '/h', false), false);
  assert.equal(isInstalledEntry('.local/share/trustdex/1.0.0/bin/trustdex.mjs', '/h', false), false);
  assert.equal(isInstalledEntry('c:/users/jo/.local/share/trustdex/1.0.0/bin/TrustDex.mjs', 'C:\\Users\\Jo', true), true);
  assert.equal(isInstalledEntry('D:/Users/Jo/.local/share/trustdex/1.0.0/bin/trustdex.mjs', 'C:\\Users\\Jo', true), false);
});

// A stand-in TrustDex copy that records how it was started and answers nothing (allow).
function fakeEntry(dir, record) {
  const entry = path.join(dir, 'bin', 'trustdex.mjs');
  fs.mkdirSync(path.dirname(entry), { recursive: true });
  fs.writeFileSync(entry, `import fs from 'node:fs';\nfs.appendFileSync(${JSON.stringify(record)}, JSON.stringify(process.argv.slice(2)) + '\\n');\n`);
  return entry;
}

const quoteWord = (value) => `'${String(value).replace(/'/g, `'\\''`)}'`;

test('the self-test runs nothing when the hook does not run an installed TrustDex copy with a node that exists', (t) => {
  const home = tempHome(t);
  const record = path.join(home, 'ran.txt');
  const outside = fakeEntry(path.join(home, 'elsewhere'), record);
  const escaping = [home, '.local', 'share', 'trustdex', '1.0.0', '..', '..', '..', '..', 'elsewhere', 'bin', 'trustdex.mjs'].join(path.sep);
  const installed = fakeEntry(path.join(home, '.local', 'share', 'trustdex', '1.0.0'), record);
  const missingNode = path.join(home, 'no-such-dir', windows ? 'node.exe' : 'node');
  const hook = (node, entry) => ({
    agent: 'claude', name: 'Claude Code',
    hook: { command: `${quoteWord(node)} ${quoteWord(entry)} claude-hook --protect ${quoteWord(node)} || { touch ${quoteWord(record)}; exit 2; }` }
  });
  for (const [node, entry] of [[process.execPath, outside], [process.execPath, escaping], [missingNode, installed]]) {
    const outcome = selfTest(hook(node, entry), { home });
    assert.equal(outcome.ran, false, entry);
    assert.equal(outcome.passed, false);
    assert.equal(typeof outcome.reason, 'string');
  }
  assert.ok(!fs.existsSync(record), 'nothing was run');

  // An installed copy is started directly, with the hook's own words and no shell:
  // the || tail is not run and quoted characters reach it as they are.
  const outcome = selfTest(hook(process.execPath, installed), { home });
  assert.deepEqual(outcome, { allowed: true, denied: false, passed: false });
  const runs = fs.readFileSync(record, 'utf8').trim().split('\n').map((line) => JSON.parse(line));
  assert.deepEqual(runs, [['claude-hook', '--protect', process.execPath], ['claude-hook', '--protect', process.execPath]]);
});

test('doctor takes only --test and --json', (t) => {
  const home = tempHome(t);
  const result = run(home, 'doctor', '--fix');
  assert.equal(result.status, 2);
  assert.match(result.stderr, /doctor takes only --test and --json/);
});

test('agents may run trustdex doctor (read-only) but not trustdex init', () => {
  const home = '/Users/tester';
  const paths = guardPaths({
    home,
    trustdexRoot: '/Users/tester/.local/share/trustdex/0.26.0',
    policyPath: '~/.config/trustdex/install-policy.json',
    stateDir: '~/.config/trustdex/state'
  });
  const signals = (command) => guardBashCommand(command, paths, { cwd: '/Users/tester/project', home }).map((item) => item.signals[0]);
  for (const command of [
    'trustdex doctor',
    'trustdex doctor --test',
    'trustdex doctor --json',
    'trustdex doctor --test --json',
    "'/c/Users/tester/.local/bin/trustdex.cmd' doctor --test"
  ]) {
    assert.deepEqual(signals(command), [], command);
  }
  for (const command of ['trustdex init --yes', 'trustdex init --agent all --yes', 'trustdex doctor && trustdex init --agent codex --yes']) {
    assert.ok(signals(command).includes('guard-tamper'), command);
  }
});

test('the installed Claude Code hook lets an agent run trustdex doctor --test and still stops trustdex init', { skip: windows ? 'the hook runs through Git Bash on Windows; covered by the guard test above' : false }, (t) => {
  const home = tempHome(t);
  if (!initAll(t, home)) return;
  const settings = JSON.parse(fs.readFileSync(settingsFile(home, 'claude'), 'utf8'));
  const command = settings.hooks.PreToolUse.at(-1).hooks[0].command;
  const ask = (bash) => spawnSync('/bin/sh', ['-c', command], {
    input: JSON.stringify({ hook_event_name: 'PreToolUse', tool_name: 'Bash', tool_input: { command: bash }, cwd: home }),
    encoding: 'utf8', env: { ...process.env, HOME: home }, timeout: 60_000
  });
  for (const bash of ['trustdex doctor', 'trustdex doctor --test --json']) {
    const out = ask(bash);
    assert.equal(out.status, 0, out.stderr);
    assert.equal(out.stdout.trim(), '', `${bash} is allowed`);
  }
  const init = ask('trustdex init --agent all --yes');
  assert.equal(init.status, 0, init.stderr);
  assert.equal(JSON.parse(init.stdout).hookSpecificOutput.permissionDecision, 'deny');
});

test('hook command words, matcher coverage and version order', () => {
  assert.deepEqual(splitHookCommand("'/usr/bin/node' '/h/.local/share/trustdex/1.0.0/bin/trustdex.mjs' claude-hook --protect '/a b/it'\\''s' || { exit 2; }"),
    ['/usr/bin/node', '/h/.local/share/trustdex/1.0.0/bin/trustdex.mjs', 'claude-hook', '--protect', "/a b/it's"]);
  assert.equal(splitHookCommand('$(curl x) trustdex.mjs claude-hook'), null);
  assert.equal(splitHookCommand("'unterminated"), null);
  for (const agent of Object.keys(AGENTS)) {
    assert.ok(matcherCovers(agent, AGENTS[agent].matcher), agent);
    assert.ok(matcherCovers(agent, undefined), agent);
    assert.ok(requiredTools(agent).length >= 3, agent);
  }
  assert.ok(requiredTools('claude').includes('Read'));
  assert.ok(!matcherCovers('claude', 'Bash|Read'));
  assert.ok(!matcherCovers('claude', 'Bash|PowerShell|Read|Grep|Glob|Write|Edit|MultiEdit|NotebookEdit'), 'MCP tools are no longer covered');
  assert.ok(!matcherCovers('codex', '^(?:Bash|mcp__.+)$'), 'apply_patch is no longer covered');
  assert.ok(!matcherCovers('gemini', '('));
  assert.ok(matcherCovers('gemini', '.*'));
  assert.equal(compareVersions('0.26.0', '0.27.0'), -1);
  assert.equal(compareVersions('1.0.0', '1.0.0-beta.1'), 1);
  assert.equal(compareVersions('0.10.0', '0.9.9'), 1);
});

test('doctor knows which Node.js versions have the JSON parser bug', async () => {
  const { nodeJsonBug } = await import('../src/doctor.mjs');
  assert.equal(nodeJsonBug([26, 10, 0]), true);
  assert.equal(nodeJsonBug([26, 15, 0]), true);
  assert.equal(nodeJsonBug([26, 15, 1]), false);
  assert.equal(nodeJsonBug([24, 3, 0]), false);
  assert.equal(nodeJsonBug(null), false);
});

test('doctor only runs a node it can recognise, and only the launcher init writes', async () => {
  const { runnableNode, launcherMatchesTemplate } = await import('../src/doctor.mjs');
  const { planInit } = await import('../src/init.mjs');
  assert.equal(runnableNode(process.execPath), /^node(?:js)?(?:\.exe)?$/i.test(path.basename(process.execPath)));
  assert.equal(runnableNode('node'), false, 'a bare name is looked up from the current folder');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'trustdex-doctor-node-'));
  try {
    const other = path.join(dir, 'evil.sh');
    fs.writeFileSync(other, '');
    assert.equal(runnableNode(other), false);
    const plan = planInit({ home: 'C:\\Users\\tester', sourceRoot: process.cwd(), version: '9.9.9', nodePath: 'C:\\Program Files (x86)\\nodejs\\node.exe', platform: 'win32', agent: 'codex', systemRoot: 'C:\\Windows' });
    const file = path.join(dir, 'launcher.cmd');
    fs.writeFileSync(file, plan.launcherText);
    assert.equal(launcherMatchesTemplate(file, 'codex'), true);
    fs.writeFileSync(file, plan.launcherText.replace('exit /b 0\r\n', 'exit /b 0\r\necho extra\r\n'));
    assert.equal(launcherMatchesTemplate(file, 'codex'), false, 'an extra line is not the template');
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('jsonMemberProblem stops on an unterminated string', async () => {
  const { jsonMemberProblem } = await import('../src/canonical.mjs');
  assert.equal(jsonMemberProblem('{"a'), 'invalid');
});
