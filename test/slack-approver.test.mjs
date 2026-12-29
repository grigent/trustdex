import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

import { createApprovalStore } from '../src/approvals.mjs';
import { APPROVE, APPROVE_TODAY, REJECT, createSlackApprover, formatLocalTime, messageText, parseApproverConfig, readToken, slackClient, terminalOnly } from '../src/slack-approver.mjs';

const cli = fileURLToPath(new URL('../bin/trustdex.mjs', import.meta.url));
const CONFIG = parseApproverConfig({ tokenFile: '/tmp/token', teamId: 'T0TEAM0001', botUserId: 'U0BOT00001', ownerUserId: 'U0OWNER001', language: 'ko' });

function tempDir(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'trustdex-slack-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
}

// A Slack stand-in that records calls and serves reactions set by the test.
function fakeSlack({ team = 'T0TEAM0001', bot = 'U0BOT00001' } = {}) {
  const calls = [];
  const reactions = new Map();
  let ts = 1000;
  return {
    calls,
    react(messageTs, name, user) {
      const list = reactions.get(messageTs) || [];
      const found = list.find((reaction) => reaction.name === name);
      if (found) found.users.push(user); else list.push({ name, users: [user] });
      reactions.set(messageTs, list);
    },
    async call(method, params = {}) {
      calls.push({ method, ...params });
      if (method === 'auth.test') return { ok: true, team_id: team, user_id: bot };
      if (method === 'conversations.open') return { ok: true, channel: { id: 'D0DM000001' } };
      if (method === 'chat.postMessage') return { ok: true, ts: `${(ts += 1)}.000100` };
      if (method === 'reactions.get') return { ok: true, message: { reactions: reactions.get(params.timestamp) || [] } };
      return { ok: true };
    }
  };
}

const SECRET = [{ name: 'command:credential-store', signals: ['secret-access'], reasons: ['Reads a credential store.'], detail: { program: 'cat', match: '~/.ssh/id_*' } }];
const TAMPER = [{ name: 'command:agent-or-gate-config', signals: ['guard-tamper'], reasons: ['Changes agent settings.'] }];
const UNREVIEWED = [{ name: 'command:unreviewed-script', signals: ['unreviewed-script'], reasons: ['Runs code that this command creates.'] }];

async function setup(t, slack = fakeSlack(), { now } = {}) {
  const dir = tempDir(t);
  const store = createApprovalStore(path.join(dir, 'state'), now ? { now } : {});
  const approver = createSlackApprover({ store, slack, config: CONFIG, stateDir: store.stateDir, ...(now ? { now } : {}) });
  await approver.start();
  return { dir, store, slack, approver };
}

const posted = (slack) => slack.calls.filter((call) => call.method === 'chat.postMessage');

test('config must name real Slack ids, an absolute token file, and an owner who is not the bot', () => {
  assert.throws(() => parseApproverConfig({ ...CONFIG, ownerUserId: CONFIG.botUserId }), /owner cannot be the bot/);
  assert.throws(() => parseApproverConfig({ ...CONFIG, teamId: 'nope' }), /teamId/);
  assert.throws(() => parseApproverConfig({ ...CONFIG, tokenFile: 'token' }), /absolute/);
  assert.throws(() => parseApproverConfig({ ...CONFIG, approveEveryone: true }), /Unsupported/);
  assert.throws(() => parseApproverConfig({ ...CONFIG, pollSeconds: 1 }), /pollSeconds/);
});

test('the token file must be private and hold a bot token', (t) => {
  const file = path.join(tempDir(t), 'token');
  fs.writeFileSync(file, 'xoxb-1-2-3\n', { mode: 0o644 });
  if (process.platform !== 'win32') assert.throws(() => readToken(file), /mode 600/);
  fs.chmodSync(file, 0o600);
  assert.equal(readToken(file), 'xoxb-1-2-3');
  fs.writeFileSync(file, 'xoxp-user-token');
  assert.throws(() => readToken(file), /bot token/);
});

test('it refuses a different workspace or bot', async (t) => {
  await assert.rejects(setup(t, fakeSlack({ bot: 'U0OTHER001' })), /does not match/);
});

test('only the owner’s ✅ approves; the bot’s or anyone else’s does not', async (t) => {
  const { store, slack, approver } = await setup(t);
  const code = store.recordPending('d1', SECRET);
  await approver.tick();
  const [message] = posted(slack);
  assert.equal(message.channel, 'D0DM000001');
  assert.match(message.text, new RegExp(code));
  assert.match(message.text, /비밀값·인증 정보 읽기/);
  assert.match(message.text, /프로그램: cat \| 걸린 보호 항목: ~\/\.ssh\/id_\*/);
  assert.match(message.text, /허용 끝나는 시각:/);
  assert.deepEqual(slack.calls.filter((c) => c.method === 'reactions.add').map((c) => c.name), [APPROVE, APPROVE_TODAY, REJECT]);

  const ts = slack.calls.find((c) => c.method === 'chat.postMessage').ts ?? '1001.000100';
  slack.react('1001.000100', APPROVE, CONFIG.botUserId);
  slack.react('1001.000100', APPROVE, 'U0STRANGER1');
  slack.react('1001.000100', APPROVE_TODAY, CONFIG.botUserId);
  slack.react('1001.000100', APPROVE_TODAY, 'U0STRANGER1');
  await approver.tick();
  assert.equal(store.consume('d1'), false, 'no approval from the bot or a stranger');
  assert.ok(ts);

  slack.react('1001.000100', APPROVE, CONFIG.ownerUserId);
  await approver.tick();
  assert.equal(store.consume('d1'), true, 'the owner approved it');
  assert.equal(store.consume('d1'), false, 'once reaction is single-use');
  assert.ok(slack.calls.some((c) => c.method === 'chat.update' && /허용했어요/.test(c.text)));
  await approver.tick();
  assert.equal(posted(slack).length, 1, 'no second message for the same code');
});

test('the owner’s 📅 allows only that exact digest until local midnight and never covers unreviewed scripts', async (t) => {
  const base = new Date(2026, 5, 15, 10, 30, 0, 0).getTime();
  let current = base;
  const { store, slack, approver } = await setup(t, fakeSlack(), { now: () => current });
  store.recordPending('d-today', SECRET);
  store.recordPending('d-unreviewed', UNREVIEWED);
  await approver.tick();

  const addsByTs = (ts) => slack.calls.filter((c) => c.method === 'reactions.add' && c.timestamp === ts).map((c) => c.name);
  assert.deepEqual(addsByTs('1001.000100'), [APPROVE, APPROVE_TODAY, REJECT]);
  assert.deepEqual(addsByTs('1002.000100'), [APPROVE, REJECT], 'unreviewed scripts never get a today reaction');

  slack.react('1001.000100', APPROVE_TODAY, CONFIG.ownerUserId);
  slack.react('1002.000100', APPROVE_TODAY, CONFIG.ownerUserId);
  await approver.tick();
  assert.equal(store.consume('d-unreviewed'), false, 'manual 📅 on unreviewed script does not approve');
  assert.equal(store.consume('d-today'), true);
  assert.equal(store.consume('d-today'), true, 'reusable for the exact same digest on the same day');
  assert.equal(store.consume('d-other'), false, 'never covers another digest');
  const midnight = new Date(2026, 5, 16, 0, 0, 0, 0).getTime();
  assert.ok(slack.calls.some((c) => c.method === 'chat.update' && c.text.includes(formatLocalTime(midnight))));

  current = midnight - 1;
  assert.equal(store.consume('d-today'), true, 'still valid just before midnight');
  current = midnight;
  assert.equal(store.consume('d-today'), false, 'expires at local midnight');
});

test('❌ refuses, and expired or terminal-approved actions are closed', async (t) => {
  const { store, slack, approver } = await setup(t);
  store.recordPending('d1', SECRET);
  const second = store.recordPending('d2', SECRET);
  await approver.tick();
  slack.react('1001.000100', REJECT, CONFIG.ownerUserId);
  slack.react('1001.000100', APPROVE, CONFIG.ownerUserId);
  store.approve(second); // decided in the terminal instead
  await approver.tick();
  assert.equal(store.consume('d1'), false, 'a refusal wins over an approval');
  const updates = slack.calls.filter((c) => c.method === 'chat.update').map((c) => c.text);
  assert.ok(updates.some((text) => /거절했어요/.test(text)));
  assert.ok(updates.some((text) => /더 기다리지 않아요/.test(text)));
});

test('changes to agent settings or TrustDex itself are never approvable from Slack', async (t) => {
  const { store, slack, approver } = await setup(t);
  store.recordPending('d1', TAMPER);
  await approver.tick();
  assert.match(posted(slack)[0].text, /터미널에서만/);
  assert.equal(slack.calls.filter((c) => c.method === 'reactions.add').length, 0);
  slack.react('1001.000100', APPROVE, CONFIG.ownerUserId);
  await approver.tick();
  assert.equal(store.consume('d1'), false);
  assert.equal(terminalOnly({ summary: TAMPER }), true);
});

test('it sends at most the configured number of messages an hour', async (t) => {
  const dir = tempDir(t);
  const store = createApprovalStore(path.join(dir, 'state'));
  const slack = fakeSlack();
  const approver = createSlackApprover({ store, slack, config: { ...CONFIG, maxMessagesPerHour: 2 }, stateDir: store.stateDir });
  await approver.start();
  for (let i = 0; i < 5; i += 1) store.recordPending(`d${i}`, SECRET);
  await approver.tick();
  await approver.tick();
  const texts = posted(slack).map((c) => c.text);
  assert.equal(texts.filter((text) => /코드/.test(text)).length, 2);
  assert.equal(texts.filter((text) => /알림 수를 넘었어요/.test(text)).length, 1, 'one warning, not one per tick');
});

test('messages escape Slack markup and name the approval scope', () => {
  const text = messageText({ code: 'K7M2QX9P', summary: [{ name: '<!channel>', signals: ['persistence-change'], reasons: ['<@U1> x'] }], itemKeys: ['signal:persistence-change'] }, 'en');
  assert.match(text, /&lt;!channel&gt;/);
  assert.match(text, /&lt;@U1&gt;/);
  assert.match(text, /this kind of work for 1 hour/);
});

test('the hook protects slack-approver.json next to the install policy', (t) => {
  const dir = tempDir(t);
  const policy = path.join(dir, 'install-policy.json');
  fs.writeFileSync(policy, '{"version":1}');
  const input = JSON.stringify({ tool_name: 'Write', tool_input: { file_path: path.join(dir, 'slack-approver.json'), content: '{}' } });
  const out = spawnSync(process.execPath, [cli, 'claude-hook', '--install-policy', policy, '--state-dir', path.join(dir, 'state')], { input, encoding: 'utf8' });
  assert.equal(JSON.parse(out.stdout).hookSpecificOutput.permissionDecision, 'deny');
});

test('only a value shaped like a bot token leaves the token file, and never across a redirect', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'trustdex-slack-token-'));
  const file = path.join(dir, 'token');
  for (const content of ['xoxb-1-2-3\nsecond line of another file', 'xoxb-1 2', 'xoxb-1\r\nX-Injected: 1', `xoxb-${'a'.repeat(300)}`, 'xoxb-']) {
    fs.writeFileSync(file, content, { mode: 0o600 });
    assert.throws(() => readToken(file), /bot token/, JSON.stringify(content.slice(0, 20)));
  }
  let seen;
  const client = slackClient('xoxb-1-2-3', async (url, options) => {
    seen = { url, options };
    return { status: 200, json: async () => ({ ok: true }) };
  });
  await client.call('auth.test');
  assert.equal(seen.url, 'https://slack.com/api/auth.test');
  assert.equal(seen.options.redirect, 'error');
});
