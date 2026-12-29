// Phone-code (TOTP) approvals in the Slack approver.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

import { createApprovalStore } from '../src/approvals.mjs';
import {
  APPROVE, REJECT, CODE_FILE_NAME, base32Decode, base32Encode, createCodeSecret, createSlackApprover,
  lastUsedCodeStep, matchTotp, messageText, parseApproverConfig, readCodeSecret, readTerminalCodeState, totpCode, writeTerminalCodeState
} from '../src/slack-approver.mjs';
import { terminalCodeFile } from '../src/cli/hook.mjs';
import { guardBashCommand, guardPaths } from '../src/agent-guard.mjs';
import { claudeHookFailure, claudeHookResponse, slackCodeMessage } from '../src/claude-hook.mjs';

const cli = fileURLToPath(new URL('../bin/trustdex.mjs', import.meta.url));
const BASE = { tokenFile: '/tmp/token', teamId: 'T0TEAM0001', botUserId: 'U0BOT00001', ownerUserId: 'U0OWNER001', language: 'ko' };
const SECRET_KEY = Buffer.from('12345678901234567890');
const SECRET = [{ name: 'command:credential-store', signals: ['secret-access'], reasons: ['Reads a credential store.'] }];
const TAMPER = [{ name: 'command:agent-or-gate-config', signals: ['guard-tamper'], reasons: ['Changes agent settings.'] }];
const START = 1_800_000_000_000;

function tempDir(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'trustdex-code-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
}

function fakeSlack() {
  const calls = [];
  const reactions = new Map();
  const replies = new Map();
  const dm = [];
  let ts = 1000;
  return {
    calls,
    react(messageTs, name, user) {
      const list = reactions.get(messageTs) || [];
      list.push({ name, users: [user] });
      reactions.set(messageTs, list);
    },
    direct(message) {
      dm.push(message);
    },
    reply(threadTs, message) {
      replies.set(threadTs, [...(replies.get(threadTs) || []), message]);
    },
    async call(method, params = {}) {
      calls.push({ method, ...params });
      if (method === 'auth.test') return { ok: true, team_id: 'T0TEAM0001', user_id: 'U0BOT00001' };
      if (method === 'conversations.open') return { ok: true, channel: { id: 'D0DM000001' } };
      if (method === 'chat.postMessage') return { ok: true, ts: `${(ts += 1)}.000100` };
      if (method === 'reactions.get') return { ok: true, message: { reactions: reactions.get(params.timestamp) || [] } };
      if (method === 'conversations.replies') return { ok: true, messages: [{ ts: params.ts, user: 'U0BOT00001' }, ...(replies.get(params.ts) || [])] };
      if (method === 'conversations.history') return { ok: true, messages: dm.filter((m) => Number(m.ts) >= Number(params.oldest)).reverse() };
      return { ok: true };
    }
  };
}

async function setup(t, approveWith = 'code') {
  const dir = tempDir(t);
  const store = createApprovalStore(path.join(dir, 'state'));
  const slack = fakeSlack();
  const clock = { now: START };
  const config = parseApproverConfig({ ...BASE, codeFile: path.join(dir, CODE_FILE_NAME), approveWith });
  const approver = createSlackApprover({ store, slack, config, stateDir: store.stateDir, codeSecret: SECRET_KEY, now: () => clock.now });
  await approver.start();
  return { store, slack, approver, clock };
}

// A reply sent `secondsAfter` the start, carrying the code for that moment.
const codeReply = (clock, seconds, { user = 'U0OWNER001', code } = {}) => {
  const at = START + seconds * 1000;
  return { ts: `${at / 1000}.000200`, user, text: code ?? totpCode(SECRET_KEY, Math.floor(at / 30_000)) };
};

test('the phone code is standard TOTP (RFC 6238 test vector) and base32 round-trips', () => {
  // RFC 6238 appendix B, SHA1, T = 59 s: 94287082 → last 6 digits.
  assert.equal(totpCode(SECRET_KEY, 1), '287082');
  assert.equal(matchTotp(SECRET_KEY, '287082', 59_000), 1);
  assert.equal(matchTotp(SECRET_KEY, '287083', 59_000), null);
  assert.equal(base32Encode(SECRET_KEY), 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ');
  assert.deepEqual(base32Decode('gezd gnbv-gy3tqojqgezdgnbvgy3tqojq'), SECRET_KEY);
});

test('the approval method is the owner’s choice and phone codes need a code file', () => {
  assert.equal(parseApproverConfig(BASE).approveWith, 'reaction');
  assert.throws(() => parseApproverConfig({ ...BASE, approveWith: 'code' }), /needs a codeFile/);
  assert.throws(() => parseApproverConfig({ ...BASE, codeFile: '/x/code', approveWith: 'button' }), /approveWith/);
  assert.throws(() => parseApproverConfig({ ...BASE, codeFile: 'code', approveWith: 'code' }), /absolute/);
  assert.equal(parseApproverConfig({ ...BASE, codeFile: '/x/code', approveWith: 'reaction+code' }).approveWith, 'reaction+code');
});

test('code files are private, never silently replaced, and hold a long enough key', (t) => {
  const file = path.join(tempDir(t), CODE_FILE_NAME);
  const text = createCodeSecret(file);
  assert.equal(readCodeSecret(file).length, 20);
  assert.equal(base32Encode(readCodeSecret(file)), text);
  assert.throws(() => createCodeSecret(file), /EEXIST/);
  assert.notEqual(createCodeSecret(file, { replace: true }), text);
  if (process.platform !== 'win32') {
    fs.chmodSync(file, 0o644);
    assert.throws(() => readCodeSecret(file), /mode 600/);
    fs.chmodSync(file, 0o600);
  }
  fs.writeFileSync(file, 'GEZDGNBV\n', { mode: 0o600 });
  assert.throws(() => readCodeSecret(file), /too short/);
});

test('with "code", only the owner’s correct phone code approves; ✅ does nothing', async (t) => {
  const { store, slack, approver, clock } = await setup(t);
  store.recordPending('d1', SECRET);
  await approver.tick();
  const [message] = slack.calls.filter((c) => c.method === 'chat.postMessage');
  assert.match(message.text, /6자리 숫자/);
  assert.deepEqual(slack.calls.filter((c) => c.method === 'reactions.add').map((c) => c.name), [REJECT]);

  slack.react('1001.000100', APPROVE, 'U0OWNER001');
  slack.reply('1001.000100', codeReply(clock, 5, { user: 'U0STRANGER1' }));
  slack.reply('1001.000100', { ...codeReply(clock, 6), bot_id: 'B1' });
  slack.reply('1001.000100', { ...codeReply(clock, 7), edited: { ts: '1' } });
  slack.reply('1001.000100', codeReply(clock, 8, { code: '000000' }));
  clock.now = START + 10_000;
  await approver.tick();
  assert.equal(store.consume('d1'), false, 'no ✅, stranger, bot, edited or wrong code approves');
  assert.ok(slack.calls.some((c) => c.method === 'chat.postMessage' && c.thread_ts === '1001.000100' && /맞지 않아요/.test(c.text)));

  slack.reply('1001.000100', codeReply(clock, 12));
  clock.now = START + 14_000;
  await approver.tick();
  assert.equal(store.consume('d1'), true);
  assert.ok(slack.calls.some((c) => c.method === 'chat.update' && /허용했어요/.test(c.text)));
});

test('with "reaction+code", ✅ approves everyday actions and settings changes need a code', async (t) => {
  const { store, slack, approver, clock } = await setup(t, 'reaction+code');
  store.recordPending('d1', SECRET);
  store.recordPending('d2', TAMPER);
  await approver.tick();
  const texts = slack.calls.filter((c) => c.method === 'chat.postMessage').map((c) => c.text);
  assert.match(texts[0], /✅를 누르면/);
  assert.match(texts[1], /6자리 숫자/);
  slack.react('1001.000100', APPROVE, 'U0OWNER001');
  slack.react('1002.000100', APPROVE, 'U0OWNER001');
  await approver.tick();
  assert.equal(store.consume('d1'), true);
  assert.equal(store.consume('d2'), false, '✅ never approves a settings change');
  slack.reply('1002.000100', codeReply(clock, 20));
  clock.now = START + 22_000;
  await approver.tick();
  assert.equal(store.consume('d2'), true);
});

test('a code is used once: copied into another thread it approves nothing', async (t) => {
  const { store, slack, approver, clock } = await setup(t);
  store.recordPending('d1', SECRET);
  store.recordPending('d2', TAMPER);
  await approver.tick();
  const owner = codeReply(clock, 10);
  slack.reply('1001.000100', owner);
  // The same digits, posted a moment later in the other thread (for example by an
  // agent that read them).
  slack.reply('1002.000100', { ...owner, ts: `${(START + 11_000) / 1000}.000300` });
  clock.now = START + 12_000;
  await approver.tick();
  assert.equal(store.consume('d1'), true, 'the earlier reply wins');
  assert.equal(store.consume('d2'), false, 'the copy is refused');
});

test('stale code replies are ignored and repeated wrong codes refuse the action', async (t) => {
  const { store, slack, approver, clock } = await setup(t);
  store.recordPending('d1', SECRET);
  await approver.tick();
  slack.reply('1001.000100', codeReply(clock, 1));
  clock.now = START + 300_000; // five minutes later
  await approver.tick();
  assert.equal(store.consume('d1'), false);
  assert.ok(slack.calls.some((c) => /너무 늦게/.test(c.text || '')));

  for (const [i, code] of ['111111', '222222', '333333'].entries()) {
    slack.reply('1001.000100', codeReply(clock, 290 + i, { code }));
  }
  await approver.tick();
  assert.ok(slack.calls.some((c) => c.method === 'chat.update' && /여러 번 틀려서/.test(c.text)));
  slack.reply('1001.000100', codeReply(clock, 299));
  await approver.tick();
  assert.equal(store.consume('d1'), false, 'refused for good');
});

test('reaction mode is unchanged: settings changes stay terminal-only', () => {
  const text = messageText({ code: 'K7M2QX9P', summary: TAMPER }, 'ko', parseApproverConfig(BASE));
  assert.match(text, /터미널에서만/);
});

test('agents cannot post a phone code through Slack tools or make the code key', async () => {
  const home = '/home/user';
  const paths = guardPaths({ home, trustdexRoot: '/home/user/.local/libexec/trustdex', stateDir: '~/.config/trustdex/state' });
  for (const text of ['123456', ' 123 456 ', '123456 today', '123 456 TODAY', '123456 오늘', ' 123 456 오늘 ']) {
    const input = { tool_name: 'mcp__claude_ai_Slack__slack_send_message', tool_input: { channel_id: 'D1', thread_ts: '1.2', message: text } };
    assert.ok(slackCodeMessage(input.tool_name, input.tool_input), text);
    const response = await claudeHookResponse(input, { paths });
    assert.equal(response.hookSpecificOutput.permissionDecision, 'deny', text);
    assert.match(response.hookSpecificOutput.permissionDecisionReason, /guard-tamper/);
    assert.doesNotMatch(JSON.stringify(response), /123\s?456/, 'the code is never echoed');
    assert.equal(claudeHookFailure(input).hookSpecificOutput.permissionDecision, 'deny');
  }
  for (const input of [
    { tool_name: 'mcp__slack__slack_send_message', tool_input: { message: 'meeting at 123456 room' } },
    { tool_name: 'mcp__slack__slack_read_thread', tool_input: { channel_id: 'D1', message_ts: '123456' } },
    { tool_name: 'mcp__github__add_comment', tool_input: { body: '123456' } }
  ]) {
    assert.equal(await claudeHookResponse(input, { paths }), null, input.tool_name);
  }
  for (const command of [
    'trustdex slack-approver --config ~/.config/trustdex/slack-approver.json --setup-code',
    'script -q /dev/null trustdex slack-approver --config c.json --setup-code --replace',
    "python3 -c \"import os; os.system('trustdex slack-approver --setup-code')\""
  ]) {
    const kinds = guardBashCommand(command, paths, { cwd: home, home }).flatMap((item) => item.signals);
    assert.ok(kinds.includes('guard-tamper'), command);
  }
});

test('the hook protects the code key next to the install policy from reads and writes', (t) => {
  const dir = tempDir(t);
  const policy = path.join(dir, 'install-policy.json');
  fs.writeFileSync(policy, '{"version":1}');
  for (const input of [
    { tool_name: 'Read', tool_input: { file_path: path.join(dir, CODE_FILE_NAME) } },
    { tool_name: 'Write', tool_input: { file_path: path.join(dir, CODE_FILE_NAME), content: 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ' } },
    // Forward slashes: in a shell command a backslash is an escape, on Windows too.
    { tool_name: 'Bash', tool_input: { command: `cat '${path.join(dir, CODE_FILE_NAME).replace(/\\/g, '/')}'` } }
  ]) {
    const out = spawnSync(process.execPath, [cli, 'claude-hook', '--install-policy', policy, '--state-dir', path.join(dir, 'state')], { input: JSON.stringify(input), encoding: 'utf8' });
    assert.ok(out.stdout.trim(), `${input.tool_name} was not stopped`);
    assert.equal(JSON.parse(out.stdout).hookSpecificOutput.permissionDecision, 'deny', input.tool_name);
  }
});

test('the approver refuses a code file anywhere but next to its config, and setup needs a person', (t) => {
  const dir = tempDir(t);
  const config = path.join(dir, 'slack-approver.json');
  fs.writeFileSync(config, JSON.stringify({ ...BASE, codeFile: path.join(os.tmpdir(), 'elsewhere-code'), approveWith: 'code' }));
  let out = spawnSync(process.execPath, [cli, 'slack-approver', '--config', config, '--setup-code'], { encoding: 'utf8' });
  assert.match(out.stderr, /next to the approver config/);
  fs.writeFileSync(config, JSON.stringify({ ...BASE, codeFile: path.join(dir, CODE_FILE_NAME), approveWith: 'code' }));
  out = spawnSync(process.execPath, [cli, 'slack-approver', '--config', config, '--setup-code'], { encoding: 'utf8' });
  assert.match(out.stderr, /interactive terminal/);
  assert.equal(fs.existsSync(path.join(dir, CODE_FILE_NAME)), false);
});

test('on Windows, shell commands that name a credential file by drive letter are stopped', () => {
  const home = 'C:\\Users\\me';
  const paths = guardPaths({ home, platform: 'win32', secretPaths: ['D:\\keys\\slack-approver-code'] });
  for (const command of ['cat C:/Users/me/.npmrc', "cat 'C:\\Users\\me\\.npmrc'", 'cat D:/keys/slack-approver-code', 'cp --target=D:/keys/slack-approver-code x']) {
    const kinds = guardBashCommand(command, paths, { cwd: 'D:\\work', home, platform: 'win32' }).flatMap((item) => item.signals);
    assert.ok(kinds.includes('secret-access'), command);
  }
  assert.deepEqual(guardBashCommand('cat C:/Users/me/notes.txt', paths, { cwd: 'D:\\work', home, platform: 'win32' }), []);
});

test('a code sent straight to the DM answers the one waiting request; with several, it asks which', async (t) => {
  const { store, slack, approver, clock } = await setup(t);
  store.recordPending('d1', TAMPER);
  await approver.tick();
  slack.direct(codeReply(clock, 10, { user: 'U0STRANGER1' }));
  slack.direct({ ...codeReply(clock, 11), thread_ts: '1001.000100' }); // a thread reply is read from the thread, not here
  clock.now = START + 12_000;
  await approver.tick();
  assert.equal(store.consume('d1'), false);
  slack.direct(codeReply(clock, 20));
  clock.now = START + 22_000;
  await approver.tick();
  assert.equal(store.consume('d1'), true, 'the DM code approved the only waiting request');

  store.recordPending('d2', TAMPER);
  store.recordPending('d3', TAMPER);
  await approver.tick();
  slack.direct(codeReply(clock, 70));
  clock.now = START + 72_000;
  await approver.tick();
  assert.equal(store.consume('d2'), false);
  assert.equal(store.consume('d3'), false);
  assert.ok(slack.calls.some((c) => c.method === 'chat.postMessage' && !c.thread_ts && /여러 개예요/.test(c.text)));
  await approver.tick();
  assert.equal(slack.calls.filter((c) => /여러 개예요/.test(c.text || '')).length, 1, 'asked once per message');
});

test('a phone code used in a terminal approval is not accepted again in Slack', async (t) => {
  const { store, slack, approver, clock } = await setup(t);
  store.recordPending('d1', SECRET);
  await approver.tick();
  // The person typed this moment's code into `trustdex allow-once` first.
  writeTerminalCodeState(store.stateDir, { lastCodeStep: Math.floor((START + 10_000) / 30_000), failures: [] });
  slack.reply('1001.000100', codeReply(clock, 10));
  clock.now = START + 12_000;
  await approver.tick();
  assert.equal(store.consume('d1'), false);
  assert.equal(lastUsedCodeStep(store.stateDir), Math.floor((START + 10_000) / 30_000));
});

test('terminal code state: a damaged file keeps every code used, and the key is found from the account home', (t) => {
  const dir = tempDir(t);
  assert.deepEqual(readTerminalCodeState(dir), { lastCodeStep: 0, failures: [] });
  fs.writeFileSync(path.join(dir, 'terminal-code.json'), '{not json');
  assert.equal(readTerminalCodeState(dir).lastCodeStep, Number.MAX_SAFE_INTEGER);
  // $HOME is set by whoever starts the command; the account's home folder is not.
  const file = terminalCodeFile(() => ({ homedir: '/home/person' }));
  assert.equal(file, path.join('/home/person', '.config', 'trustdex', CODE_FILE_NAME));
  const source = fs.readFileSync(fileURLToPath(new URL('../src/cli/hook.mjs', import.meta.url)), 'utf8');
  const allowOnce = source.slice(source.indexOf('export async function allowOnceCommand'));
  // The phone code is asked after the terminal and agent-shell checks, before approving.
  assert.ok(allowOnce.indexOf('codeKeyExists(codeFile)') > allowOnce.indexOf('agentShellVariable(process.env)'));
  assert.ok(allowOnce.indexOf('codeKeyExists(codeFile)') < allowOnce.indexOf('store.approve(code)'));
  assert.ok(allowOnce.indexOf('step <= lastUsedCodeStep(stateDir)') > 0);
});

test('in code mode, "123456 오늘" approves eligible actions for today only and never covers guard-tamper or 📅 reactions', async (t) => {
  const { store, slack, approver, clock } = await setup(t, 'code');
  store.recordPending('d-secret', SECRET);
  store.recordPending('d-tamper', TAMPER);
  await approver.tick();

  // 📅 reaction never approves in code mode.
  slack.react('1001.000100', 'calendar', 'U0OWNER001');
  // Sending "today" on guard-tamper is refused without approving.
  const tamperReply = codeReply(clock, 10);
  slack.reply('1002.000100', { ...tamperReply, text: `${tamperReply.text} 오늘` });
  clock.now = START + 12_000;
  await approver.tick();
  assert.equal(store.consume('d-secret'), false);
  assert.equal(store.consume('d-tamper'), false);
  assert.ok(slack.calls.some((c) => c.method === 'chat.postMessage' && c.thread_ts === '1002.000100' && /오늘 허용을 쓸 수 없어요/.test(c.text)));

  // Valid fresh code + 오늘 approves the eligible action for today (reusable for the exact digest).
  const secretReply = codeReply(clock, 40);
  slack.reply('1001.000100', { ...secretReply, text: `${secretReply.text} 오늘` });
  clock.now = START + 42_000;
  await approver.tick();
  assert.equal(store.consume('d-secret'), true);
  assert.equal(store.consume('d-secret'), true, 'reusable for the same digest today');
  assert.equal(store.consume('d-other'), false);
  assert.ok(slack.calls.some((c) => c.method === 'chat.update' && /이 명령만 오늘 허용했어요/.test(c.text)));
});
