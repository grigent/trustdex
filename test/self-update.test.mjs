// Update and repair offers from the Slack approver.
import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import zlib from 'node:zlib';

import { createApprovalStore } from '../src/approvals.mjs';
import { CODE_FILE_NAME, REJECT, APPROVE, createSlackApprover, parseApproverConfig, totpCode } from '../src/slack-approver.mjs';
import { HOOK_MATCHER, planInit } from '../src/init.mjs';
import {
  compareVersions, copyMatches, createUpdater, hookInstall, newerInstalledEntry, unpackTarball, UPDATE_WORKFLOW
} from '../src/self-update.mjs';

const REPO = 'git+https://github.com/example/trustdex.git';
const SECRET_KEY = Buffer.from('12345678901234567890');
const START = 1_800_000_000_000;

function tempDir(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'trustdex-update-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
}

function tarHeader(name, size, type) {
  const header = Buffer.alloc(512);
  header.write(name, 0, 100, 'utf8');
  header.write('0000644\0', 100);
  header.write('0000000\0', 108);
  header.write('0000000\0', 116);
  header.write(`${size.toString(8).padStart(11, '0')}\0`, 124);
  header.write('00000000000\0', 136);
  header.write('        ', 148);
  header.write(type, 156);
  header.write('ustar\0', 257);
  header.write('00', 263);
  let sum = 0;
  for (const byte of header) sum += byte;
  header.write(`${sum.toString(8).padStart(6, '0')}\0 `, 148);
  return header;
}

function makeTgz(entries) {
  const parts = [];
  for (const { name, body = '', type = '0' } of entries) {
    const data = Buffer.from(body);
    parts.push(tarHeader(name, data.length, type), data, Buffer.alloc((512 - (data.length % 512)) % 512));
  }
  parts.push(Buffer.alloc(1024));
  return zlib.gzipSync(Buffer.concat(parts));
}

const integrityOf = (bytes) => `sha512-${crypto.createHash('sha512').update(bytes).digest('base64')}`;

function packageTgz(version) {
  return makeTgz([
    { name: 'package/package.json', body: JSON.stringify({ name: 'trustdex', version }) },
    { name: 'package/bin/trustdex.mjs', body: '// entry\n' },
    { name: 'package/src/x.mjs', body: '// src\n' },
    { name: 'package/README.md', body: 'readme' }
  ]);
}

// A home with an installed copy of `version` and its hook in Claude Code settings.
function installedHome(t, version, { platform = 'linux' } = {}) {
  const home = tempDir(t);
  const plan = planInit({ home, sourceRoot: home, version, nodePath: process.execPath, platform });
  fs.mkdirSync(path.join(plan.installDir, 'bin'), { recursive: true });
  fs.writeFileSync(plan.entry, '// entry\n');
  writeHook(plan);
  return { home, plan };
}

function writeHook(plan, matcher = HOOK_MATCHER) {
  fs.mkdirSync(path.dirname(plan.settingsPath), { recursive: true });
  fs.writeFileSync(plan.settingsPath, JSON.stringify({ hooks: { PreToolUse: [{ matcher, hooks: [{ type: 'command', command: plan.hookCommand, timeout: 60 }] }] } }));
}

const matched = (version, integrity, overrides = {}) => async () => ({
  evidence: {
    latestVersion: version,
    artifact: { integrity },
    buildProvenance: { status: 'matched', signatureVerified: true, sourceRepository: 'example/trustdex', workflowPath: UPDATE_WORKFLOW, ...overrides }
  }
});

test('versions compare numerically and pre-releases are never newer', () => {
  assert.equal(compareVersions('0.25.0', '0.24.1'), 1);
  assert.equal(compareVersions('0.10.0', '0.9.9'), 1);
  assert.equal(compareVersions('0.24.1', '0.24.1'), 0);
  assert.equal(compareVersions('0.25.0-beta.1', '0.24.1'), null);
});

test('package archives unpack only plain files under package/', () => {
  const files = unpackTarball(packageTgz('1.0.0'));
  assert.equal(files.get('bin/trustdex.mjs').toString(), '// entry\n');
  assert.throws(() => unpackTarball(makeTgz([{ name: 'package/../evil.mjs', body: 'x' }])), /unexpected path/);
  assert.throws(() => unpackTarball(makeTgz([{ name: '/etc/evil', body: 'x' }])), /unexpected path/);
  assert.throws(() => unpackTarball(makeTgz([{ name: 'other/x', body: 'x' }])), /unexpected path/);
  assert.throws(() => unpackTarball(makeTgz([{ name: 'package/link', type: '2' }])), /link or special/);
  assert.throws(() => unpackTarball(makeTgz([{ name: 'package/hard', type: '1' }])), /link or special/);
});

test('the hook names the installed copy only when it is under this home', (t) => {
  const { home, plan } = installedHome(t, '0.24.1');
  const [hook] = JSON.parse(fs.readFileSync(plan.settingsPath, 'utf8')).hooks.PreToolUse[0].hooks;
  assert.deepEqual(hookInstall({ command: hook.command }, { home, platform: 'linux' }), { version: '0.24.1', entry: plan.entry, strict: false });
  assert.equal(hookInstall({ command: hook.command.replace(home, '/elsewhere') }, { home, platform: 'linux' }), null);
  const win = planInit({ home: 'C:\\Users\\user', sourceRoot: 'C:\\x', version: '0.24.1', nodePath: 'C:\\node.exe', platform: 'win32', gitBash: 'C:\\bash.exe' });
  assert.equal(hookInstall({ command: win.hookCommand }, { home: 'C:\\Users\\user', platform: 'win32' })?.version, '0.24.1');
});

test('a running approver hands over only to a newer copy the hook already runs', (t) => {
  const { home, plan } = installedHome(t, '0.25.0');
  assert.equal(newerInstalledEntry({ home, version: '0.24.1', platform: 'linux', settingsPath: plan.settingsPath }), plan.entry);
  assert.equal(newerInstalledEntry({ home, version: '0.25.0', platform: 'linux', settingsPath: plan.settingsPath }), null);
  assert.equal(newerInstalledEntry({ home, version: '0.26.0', platform: 'linux', settingsPath: plan.settingsPath }), null);
  fs.rmSync(plan.entry);
  assert.equal(newerInstalledEntry({ home, version: '0.24.1', platform: 'linux', settingsPath: plan.settingsPath }), null);
});

test('a newer version is offered only when its build provenance names this repository and workflow', async (t) => {
  const { home, plan } = installedHome(t, '0.24.1');
  const base = { home, version: '0.24.1', sourceRoot: plan.installDir, packageName: 'trustdex', repository: REPO, platform: 'linux', settingsPath: plan.settingsPath };
  const integrity = integrityOf(Buffer.from('package'));
  const ok = createUpdater({ ...base, inspect: matched('0.25.0', integrity) });
  assert.deepEqual(await ok.check(), { kind: 'update', version: '0.25.0', from: '0.24.1', integrity, strict: false });
  for (const overrides of [
    { status: 'mismatch' }, { signatureVerified: false }, { sourceRepository: 'someone/trustdex' }, { workflowPath: '.github/workflows/other.yml' }
  ]) {
    assert.equal(await createUpdater({ ...base, inspect: matched('0.25.0', 'sha512-AAAA', overrides) }).check(), null, JSON.stringify(overrides));
  }
  assert.equal(await createUpdater({ ...base, inspect: matched('0.24.0', 'sha512-AAAA') }).check(), null);
  assert.equal(await createUpdater({ ...base, inspect: async () => { throw new Error('offline'); } }).check(), null);
  // No TrustDex hook: init was never run here or was undone, so nothing is offered.
  fs.writeFileSync(plan.settingsPath, '{}');
  assert.equal(await ok.check(), null);
});

test('a hook that no longer matches the running copy is offered for repair', async (t) => {
  const { home, plan } = installedHome(t, '0.24.1');
  const base = { home, version: '0.24.1', sourceRoot: plan.installDir, packageName: 'trustdex', repository: REPO, platform: 'linux', settingsPath: plan.settingsPath, inspect: matched('0.24.1', 'sha512-AAAA') };
  // planInit uses this process's node path, so write the hook the way it would.
  const current = planInit({ home, sourceRoot: plan.installDir, version: '0.24.1', nodePath: process.execPath, platform: 'linux' });
  writeHook(current);
  assert.equal(await createUpdater(base).check(), null);
  writeHook(current, 'Bash|Read');
  assert.deepEqual(await createUpdater(base).check(), { kind: 'repair', version: '0.24.1', from: '0.24.1', strict: false });
  // Not from a working tree: only the copy init made repairs.
  assert.equal(await createUpdater({ ...base, sourceRoot: home }).check(), null);
});

test('an approved update installs only the package whose digest matches, through its own init', async (t) => {
  const { home, plan } = installedHome(t, '0.24.1');
  const bytes = packageTgz('0.25.0');
  const fetchImpl = async (url, options) => {
    assert.equal(url, 'https://registry.npmjs.org/trustdex/-/trustdex-0.25.0.tgz');
    assert.equal(options.redirect, 'error');
    return { ok: true, headers: new Map(), arrayBuffer: async () => bytes };
  };
  const inits = [];
  // Stands in for the package's own `init --yes`: copies and points the hook at it.
  const init = async (entry, options) => {
    inits.push({ entry, options });
    const root = path.dirname(path.dirname(entry));
    const next = planInit({ home, sourceRoot: root, version: '0.25.0', nodePath: '/usr/bin/node', platform: 'linux' });
    for (const item of ['bin', 'src', 'package.json']) fs.cpSync(path.join(root, item), path.join(next.installDir, item), { recursive: true });
    writeHook(next);
    return { ok: true };
  };
  const base = { home, version: '0.24.1', sourceRoot: plan.installDir, packageName: 'trustdex', repository: REPO, platform: 'linux', settingsPath: plan.settingsPath, fetchImpl, init };

  const wrong = await createUpdater(base).apply({ kind: 'update', version: '0.25.0', integrity: integrityOf(Buffer.from('other')), strict: false });
  assert.equal(wrong.ok, false);
  assert.equal(inits.length, 0);

  const result = await createUpdater(base).apply({ kind: 'update', version: '0.25.0', integrity: integrityOf(bytes), strict: true });
  assert.equal(result.ok, true, result.reason);
  assert.equal(result.entry, path.posix.join(home, '.local', 'share', 'trustdex', '0.25.0', 'bin', 'trustdex.mjs'));
  assert.equal(inits[0].options.strict, true);
  // The unpacked package is removed afterwards.
  assert.deepEqual(fs.readdirSync(path.join(home, '.local', 'share', 'trustdex')).sort(), ['0.24.1', '0.25.0']);
  assert.equal((await createUpdater(base).apply({ kind: 'update', version: '0.24.0', integrity: integrityOf(bytes) })).ok, false);
});

test('an existing copy of the offered version must match the package byte for byte', async (t) => {
  const { home, plan } = installedHome(t, '0.24.1');
  const bytes = packageTgz('0.25.0');
  const files = unpackTarball(bytes);
  const installDir = path.join(home, '.local', 'share', 'trustdex', '0.25.0');
  fs.mkdirSync(path.join(installDir, 'bin'), { recursive: true });
  fs.mkdirSync(path.join(installDir, 'src'), { recursive: true });
  fs.writeFileSync(path.join(installDir, 'package.json'), files.get('package.json'));
  fs.writeFileSync(path.join(installDir, 'src', 'x.mjs'), files.get('src/x.mjs'));
  fs.writeFileSync(path.join(installDir, 'bin', 'trustdex.mjs'), '// planted\n');
  assert.equal(copyMatches(installDir, files), false);
  let ran = false;
  const updater = createUpdater({
    home, version: '0.24.1', sourceRoot: plan.installDir, packageName: 'trustdex', repository: REPO, platform: 'linux', settingsPath: plan.settingsPath,
    fetchImpl: async () => ({ ok: true, headers: new Map(), arrayBuffer: async () => bytes }),
    init: async () => { ran = true; return { ok: true }; }
  });
  const result = await updater.apply({ kind: 'update', version: '0.25.0', integrity: integrityOf(bytes) });
  assert.equal(result.ok, false);
  assert.match(result.reason, /differs/);
  assert.equal(ran, false);
  fs.writeFileSync(path.join(installDir, 'bin', 'trustdex.mjs'), files.get('bin/trustdex.mjs'));
  assert.equal(copyMatches(installDir, files), true);
  fs.writeFileSync(path.join(installDir, 'bin', 'extra.mjs'), 'x');
  assert.equal(copyMatches(installDir, files), false);
});

function fakeSlack() {
  const calls = [];
  const reactions = new Map();
  const dm = [];
  let ts = 1000;
  return {
    calls,
    react(messageTs, name, user) {
      reactions.set(messageTs, [...(reactions.get(messageTs) || []), { name, users: [user] }]);
    },
    direct(message) {
      dm.push(message);
    },
    async call(method, params = {}) {
      calls.push({ method, ...params });
      if (method === 'auth.test') return { ok: true, team_id: 'T0TEAM0001', user_id: 'U0BOT00001' };
      if (method === 'conversations.open') return { ok: true, channel: { id: 'D0DM000001' } };
      if (method === 'chat.postMessage') return { ok: true, ts: `${(ts += 1)}.000100` };
      if (method === 'reactions.get') return { ok: true, message: { reactions: reactions.get(params.timestamp) || [] } };
      if (method === 'conversations.replies') return { ok: true, messages: [{ ts: params.ts, user: 'U0BOT00001' }] };
      if (method === 'conversations.history') return { ok: true, messages: dm.filter((m) => Number(m.ts) >= Number(params.oldest)).reverse() };
      return { ok: true };
    }
  };
}

async function approverWith(t, { approveWith = 'reaction+code', updates, offer = { kind: 'update', version: '0.25.0', from: '0.24.1', integrity: 'sha512-AAAA', strict: false } } = {}) {
  const dir = tempDir(t);
  const store = createApprovalStore(path.join(dir, 'state'));
  const slack = fakeSlack();
  const clock = { now: START };
  const applied = [];
  const updater = {
    repository: 'example/trustdex',
    checks: 0,
    async check() {
      this.checks += 1;
      return offer;
    },
    async apply(given) {
      applied.push(given);
      return { ok: true, entry: '/home/user/.local/share/trustdex/0.25.0/bin/trustdex.mjs' };
    }
  };
  const config = parseApproverConfig({
    tokenFile: '/tmp/token', teamId: 'T0TEAM0001', botUserId: 'U0BOT00001', ownerUserId: 'U0OWNER001', language: 'ko',
    ...(approveWith !== 'reaction' ? { codeFile: path.join(dir, CODE_FILE_NAME) } : {}), approveWith, ...(updates ? { updates } : {})
  });
  const approver = createSlackApprover({
    store, slack, config, stateDir: store.stateDir, codeSecret: approveWith === 'reaction' ? null : SECRET_KEY, updater, now: () => clock.now
  });
  await approver.start();
  return { slack, clock, approver, updater, applied };
}

const posts = (slack) => slack.calls.filter((call) => call.method === 'chat.postMessage');
const codeAt = (seconds) => {
  const at = START + seconds * 1000;
  return { ts: `${at / 1000}.000200`, user: 'U0OWNER001', text: totpCode(SECRET_KEY, Math.floor(at / 30_000)) };
};

test('an update is offered in the DM and installed only after a phone code, never a ✅', async (t) => {
  const { slack, clock, approver, applied } = await approverWith(t);
  await approver.tick();
  const [offer] = posts(slack);
  assert.match(offer.text, /TrustDex 0\.25\.0/);
  assert.ok(offer.text.includes('github.com/example/trustdex/releases'));
  // Only ❌ is added; ✅ installs nothing.
  assert.deepEqual(slack.calls.filter((c) => c.method === 'reactions.add').map((c) => c.name), [REJECT]);
  slack.react(offer.ts ?? '1001.000100', APPROVE, 'U0OWNER001');
  clock.now += 5000;
  await approver.tick();
  assert.equal(applied.length, 0);
  assert.equal(approver.handoffEntry, null);

  clock.now = START + 20_000;
  slack.direct(codeAt(15));
  await approver.tick();
  assert.equal(applied.length, 1);
  assert.equal(applied[0].version, '0.25.0');
  assert.match(slack.calls.filter((c) => c.method === 'chat.update').at(-1).text, /설치하고 설정을 맞췄어요/);
  assert.equal(approver.handoffEntry, '/home/user/.local/share/trustdex/0.25.0/bin/trustdex.mjs');
});

test('❌ skips that version for good, and checks are spaced hours apart', async (t) => {
  const { slack, clock, approver, updater, applied } = await approverWith(t);
  await approver.tick();
  assert.equal(updater.checks, 1);
  slack.react('1001.000100', REJECT, 'U0OWNER001');
  clock.now += 5000;
  await approver.tick();
  assert.equal(updater.checks, 1);
  assert.match(slack.calls.filter((c) => c.method === 'chat.update').at(-1).text, /건너뛰었어요/);
  clock.now += 7 * 60 * 60 * 1000;
  await approver.tick();
  assert.equal(updater.checks, 2);
  assert.equal(posts(slack).length, 1);
  assert.equal(applied.length, 0);
});

test('no offers without phone codes, or when turned off', async (t) => {
  for (const options of [{ approveWith: 'reaction' }, { updates: 'off' }]) {
    const { slack, approver, updater } = await approverWith(t, options);
    await approver.tick();
    assert.equal(updater.checks, 0);
    assert.equal(posts(slack).length, 0);
  }
  assert.throws(() => parseApproverConfig({ tokenFile: '/tmp/token', teamId: 'T0TEAM0001', botUserId: 'U0BOT00001', ownerUserId: 'U0OWNER001', updates: 'auto' }), /updates must be/);
});

test('a repair offer says so and runs without handing over', async (t) => {
  const { slack, clock, approver, applied } = await approverWith(t, { offer: { kind: 'repair', version: '0.24.1', from: '0.24.1', strict: false } });
  await approver.tick();
  assert.match(posts(slack)[0].text, /훅이 이 컴퓨터의 TrustDex 0\.24\.1과 달라요/);
  clock.now = START + 20_000;
  slack.direct(codeAt(15));
  await approver.tick();
  assert.equal(applied[0].kind, 'repair');
  assert.equal(approver.handoffEntry, null);
});
