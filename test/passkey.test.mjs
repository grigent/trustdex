// Passkey (Face ID) approvals: signature checks, the Slack approver flow, the
// hook's protection of passkey setup, and the example Worker mailbox.
import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

import { createApprovalStore } from '../src/approvals.mjs';
import { CODE_FILE_NAME, createSlackApprover, messageText, parseApproverConfig, totpCode } from '../src/slack-approver.mjs';
import {
  PASSKEY_FILE_NAME, approvalLink, b64url, decodeCbor, parsePasskeyOrigin, passkeyRelay, readPasskeys,
  verifyAssertion, verifyRegistration, writePasskeys
} from '../src/passkey.mjs';
import { guardBashCommand, guardPaths } from '../src/agent-guard.mjs';
import { guardPowerShellCommand } from '../src/powershell-guard.mjs';
import worker, { Mailbox } from '../examples/passkey-worker/worker.js';

const cli = fileURLToPath(new URL('../bin/trustdex.mjs', import.meta.url));
const ORIGIN = 'https://approve.example.com';
const RP_ID = 'approve.example.com';
const BASE = { tokenFile: '/tmp/token', teamId: 'T0TEAM0001', botUserId: 'U0BOT00001', ownerUserId: 'U0OWNER001', language: 'ko' };
const TAMPER = [{ name: 'command:agent-or-gate-config', signals: ['guard-tamper'], reasons: ['Changes agent settings.'] }];
const START = 1_800_000_000_000;

function tempDir(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'trustdex-passkey-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
}

// Minimal CBOR encoder for test fixtures.
function cbor(value) {
  const head = (major, n) => {
    if (n < 24) return Buffer.from([(major << 5) | n]);
    if (n < 256) return Buffer.from([(major << 5) | 24, n]);
    const b = Buffer.alloc(3);
    b[0] = (major << 5) | 25;
    b.writeUInt16BE(n, 1);
    return b;
  };
  if (typeof value === 'number') return value >= 0 ? head(0, value) : head(1, -1 - value);
  if (Buffer.isBuffer(value)) return Buffer.concat([head(2, value.length), value]);
  if (typeof value === 'string') return Buffer.concat([head(3, Buffer.byteLength(value)), Buffer.from(value)]);
  if (value instanceof Map) return Buffer.concat([head(5, value.size), ...[...value].flatMap(([k, v]) => [cbor(k), cbor(v)])]);
  throw new Error('unsupported');
}

// A software stand-in for a phone authenticator.
function fakeAuthenticator({ rpId = RP_ID, origin = ORIGIN, flags = 0x05 } = {}) {
  const { privateKey, publicKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const jwk = publicKey.export({ format: 'jwk' });
  const credentialId = crypto.randomBytes(20);
  let counter = 0;
  const rpHash = () => crypto.createHash('sha256').update(rpId).digest();
  return {
    credentialId: b64url(credentialId),
    register(challenge) {
      const cose = new Map([[1, 2], [3, -7], [-1, 1], [-2, Buffer.from(jwk.x, 'base64url')], [-3, Buffer.from(jwk.y, 'base64url')]]);
      const idLen = Buffer.alloc(2);
      idLen.writeUInt16BE(credentialId.length);
      const authData = Buffer.concat([rpHash(), Buffer.from([flags | 0x40]), Buffer.alloc(4), Buffer.alloc(16), idLen, credentialId, cbor(cose)]);
      const clientDataJSON = Buffer.from(JSON.stringify({ type: 'webauthn.create', challenge, origin }));
      return { id: b64url(credentialId), clientDataJSON: b64url(clientDataJSON), attestationObject: b64url(cbor(new Map([['fmt', 'none'], ['attStmt', new Map()], ['authData', authData]]))) };
    },
    sign(challenge, { type = 'webauthn.get', count = 0, signWith = privateKey } = {}) {
      counter = count;
      const sc = Buffer.alloc(4);
      sc.writeUInt32BE(counter);
      const authData = Buffer.concat([rpHash(), Buffer.from([flags]), sc]);
      const clientDataJSON = Buffer.from(JSON.stringify({ type, challenge, origin }));
      const signature = crypto.sign('sha256', Buffer.concat([authData, crypto.createHash('sha256').update(clientDataJSON).digest()]), { key: signWith, dsaEncoding: 'der' });
      return { id: b64url(credentialId), clientDataJSON: b64url(clientDataJSON), authenticatorData: b64url(authData), signature: b64url(signature) };
    }
  };
}

const registered = (phone, challenge = 'c'.repeat(43)) => ({ ...verifyRegistration(phone.register(challenge), { challenge, origin: ORIGIN, rpId: RP_ID }), name: 'Mac', addedAt: 1 });

test('passkeyOrigin must be a bare https origin', () => {
  assert.deepEqual(parsePasskeyOrigin(ORIGIN), { origin: ORIGIN, rpId: RP_ID });
  assert.deepEqual(parsePasskeyOrigin(`${ORIGIN}/`), { origin: ORIGIN, rpId: RP_ID });
  for (const bad of ['http://approve.example.com', `${ORIGIN}/x`, `${ORIGIN}?a=1`, `${ORIGIN}:8443`, 'https://u:p@approve.example.com', 'nope', undefined]) {
    assert.throws(() => parsePasskeyOrigin(bad), /passkeyOrigin/, String(bad));
  }
});

test('the CBOR reader handles WebAuthn shapes and fails closed on anything else', () => {
  const map = new Map([['a', 1], [-7, Buffer.from('xy')]]);
  assert.deepEqual(decodeCbor(cbor(map)).value, map);
  assert.throws(() => decodeCbor(Buffer.from([0xa1, 0x61])), /truncated/);
  assert.throws(() => decodeCbor(Buffer.from([0xf9, 0, 0])), /Unsupported/);
  assert.throws(() => decodeCbor(Buffer.from([0xa2, 0x01, 0x01, 0x01, 0x02])), /repeated/);
});

test('a registration is accepted only for the right challenge, page, site and a verified person', () => {
  const phone = fakeAuthenticator();
  const challenge = b64url(crypto.randomBytes(32));
  const added = verifyRegistration(phone.register(challenge), { challenge, origin: ORIGIN, rpId: RP_ID });
  assert.equal(added.credentialId, phone.credentialId);
  assert.equal(added.publicKey.crv, 'P-256');
  assert.throws(() => verifyRegistration(phone.register('other'), { challenge, origin: ORIGIN, rpId: RP_ID }), /different challenge/);
  assert.throws(() => verifyRegistration(fakeAuthenticator({ origin: 'https://evil.example.net' }).register(challenge), { challenge, origin: ORIGIN, rpId: RP_ID }), /different page/);
  assert.throws(() => verifyRegistration(fakeAuthenticator({ rpId: 'evil.example.net' }).register(challenge), { challenge, origin: ORIGIN, rpId: RP_ID }), /different site/);
  assert.throws(() => verifyRegistration(fakeAuthenticator({ flags: 0x01 }).register(challenge), { challenge, origin: ORIGIN, rpId: RP_ID }), /verify the person/);
  assert.throws(() => verifyRegistration({ clientDataJSON: '!!', attestationObject: 'AA' }, { challenge, origin: ORIGIN, rpId: RP_ID }), /base64url/);
});

test('an approval signature must come from a registered passkey, over this challenge, with Face ID', () => {
  const phone = fakeAuthenticator();
  const passkeys = [registered(phone)];
  const challenge = b64url(crypto.randomBytes(32));
  const opts = { challenge, origin: ORIGIN, rpId: RP_ID, passkeys };
  assert.equal(verifyAssertion(phone.sign(challenge), opts).credentialId, phone.credentialId);
  assert.throws(() => verifyAssertion(phone.sign('another-request'), opts), /different challenge/);
  assert.throws(() => verifyAssertion(phone.sign(challenge, { type: 'webauthn.create' }), opts), /wrong type/);
  assert.throws(() => verifyAssertion(fakeAuthenticator().sign(challenge), opts), /not registered/);
  const stranger = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' }).privateKey;
  assert.throws(() => verifyAssertion(phone.sign(challenge, { signWith: stranger }), opts), /signature is not valid/);
  const tampered = phone.sign(challenge);
  tampered.signature = b64url(Buffer.from('3006020101020101', 'hex'));
  assert.throws(() => verifyAssertion(tampered, opts), /signature is not valid/);
  // A counter that goes backwards means a cloned key.
  assert.throws(() => verifyAssertion(phone.sign(challenge, { count: 3 }), { ...opts, passkeys: [{ ...passkeys[0], signCount: 5 }] }), /backwards/);
  assert.equal(verifyAssertion(phone.sign(challenge, { count: 6 }), { ...opts, passkeys: [{ ...passkeys[0], signCount: 5 }] }).signCount, 6);
  const presentOnly = fakeAuthenticator({ flags: 0x01 });
  assert.throws(() => verifyAssertion(presentOnly.sign(challenge), { ...opts, passkeys: [registered(fakeAuthenticator()), { ...registered(phone), credentialId: presentOnly.credentialId }] }), /verify the person|signature/);
});

test('the passkey file is read strictly and written privately', (t) => {
  const dir = tempDir(t);
  const file = path.join(dir, PASSKEY_FILE_NAME);
  assert.deepEqual(readPasskeys(file), []);
  writePasskeys(file, [registered(fakeAuthenticator())]);
  assert.equal(readPasskeys(file).length, 1);
  if (process.platform !== 'win32') {
    assert.equal(fs.statSync(file).mode & 0o777, 0o600);
    fs.chmodSync(file, 0o666);
    assert.throws(() => readPasskeys(file), /writable only by you/);
    fs.chmodSync(file, 0o600);
  }
  fs.writeFileSync(file, JSON.stringify({ passkeys: [{ credentialId: 'short', publicKey: {} }] }), { mode: 0o600 });
  assert.throws(() => readPasskeys(file), /invalid credential id/);
});

test('config: passkeys need a code mode (the code stays as backup)', () => {
  const codeFile = '/home/user/.config/trustdex/slack-approver-code';
  const passkeyFile = '/home/user/.config/trustdex/slack-approver-passkeys.json';
  const config = parseApproverConfig({ ...BASE, codeFile, approveWith: 'reaction+code', passkeyOrigin: ORIGIN, passkeyFile });
  assert.deepEqual(config.passkey, { origin: ORIGIN, rpId: RP_ID });
  assert.throws(() => parseApproverConfig({ ...BASE, passkeyOrigin: ORIGIN, passkeyFile }), /phone code stays as the backup/);
  assert.throws(() => parseApproverConfig({ ...BASE, codeFile, approveWith: 'code', passkeyOrigin: ORIGIN }), /passkeyFile/);
  assert.throws(() => parseApproverConfig({ ...BASE, codeFile, approveWith: 'code', passkeyOrigin: 'http://x.example.com', passkeyFile }), /https/);
});

function fakeSlack() {
  const calls = [];
  let ts = 1000;
  return {
    calls,
    async call(method, params = {}) {
      calls.push({ method, ...params });
      if (method === 'auth.test') return { ok: true, team_id: 'T0TEAM0001', user_id: 'U0BOT00001' };
      if (method === 'conversations.open') return { ok: true, channel: { id: 'D0DM000001' } };
      if (method === 'chat.postMessage') return { ok: true, ts: `${(ts += 1)}.000100` };
      if (method === 'reactions.get') return { ok: true, message: { reactions: [] } };
      if (method === 'conversations.replies') return { ok: true, messages: [] };
      if (method === 'conversations.history') return { ok: true, messages: [] };
      return { ok: true };
    }
  };
}

async function setup(t, phone) {
  const dir = tempDir(t);
  const store = createApprovalStore(path.join(dir, 'state'));
  const slack = fakeSlack();
  const results = new Map();
  const relay = { fetches: 0, async fetchResult(id) { this.fetches += 1; return results.get(id) || null; } };
  const config = parseApproverConfig({
    ...BASE, codeFile: path.join(dir, CODE_FILE_NAME), approveWith: 'reaction+code', passkeyOrigin: ORIGIN, passkeyFile: path.join(dir, PASSKEY_FILE_NAME)
  });
  const approver = createSlackApprover({
    store, slack, config, stateDir: store.stateDir, codeSecret: Buffer.from('12345678901234567890'),
    passkeys: [registered(phone)], relay, now: () => START
  });
  await approver.start();
  // What the phone sees: the link in the Slack message.
  const linkOf = () => {
    const text = slack.calls.filter((c) => c.method === 'chat.postMessage' && /approve#/.test(c.text || '')).at(-1).text;
    const params = new URLSearchParams(/approve#([^|>]+)/.exec(text)[1]);
    return { id: params.get('r'), challenge: params.get('c'), keys: params.get('k'), code: params.get('t'), text };
  };
  return { store, slack, approver, results, relay, linkOf };
}

test('Face ID on the phone approves the waiting guard-tamper action; the code stays as backup', async (t) => {
  const phone = fakeAuthenticator();
  const { store, slack, approver, results, linkOf } = await setup(t, phone);
  store.recordPending('d1', TAMPER);
  await approver.tick();
  const link = linkOf();
  assert.match(link.text, /Face ID\(패스키\)로 승인/);
  assert.match(link.text, /6자리 숫자/, 'the phone-code instructions stay');
  assert.equal(link.keys, phone.credentialId);
  assert.ok(link.text.startsWith('*') && link.text.includes(`${ORIGIN}/approve#`));
  await approver.tick();
  assert.equal(store.consume('d1'), false, 'nothing approved before the phone answers');
  results.set(link.id, phone.sign(link.challenge));
  await approver.tick();
  assert.equal(store.consume('d1'), true);
  assert.ok(slack.calls.some((c) => c.method === 'chat.update' && /허용했어요/.test(c.text)));
});

test('a passkey answer for another request, or from an unregistered key, approves nothing and spends the link', async (t) => {
  const phone = fakeAuthenticator();
  const { store, slack, approver, results, relay, linkOf } = await setup(t, phone);
  store.recordPending('d1', TAMPER);
  await approver.tick();
  const first = linkOf();
  store.recordPending('d2', TAMPER);
  await approver.tick();
  const second = linkOf();
  assert.notEqual(first.challenge, second.challenge);
  // A signature made for the first link, replayed against the second.
  results.set(second.id, phone.sign(first.challenge));
  results.set(first.id, fakeAuthenticator().sign(first.challenge));
  await approver.tick();
  assert.equal(store.consume('d1'), false);
  assert.equal(store.consume('d2'), false);
  assert.equal(slack.calls.filter((c) => /서명이 맞지 않아/.test(c.text || '')).length, 2);
  // Spent: a later valid answer under the same link is not fetched again.
  const before = relay.fetches;
  results.set(second.id, phone.sign(second.challenge));
  await approver.tick();
  assert.equal(relay.fetches, before);
  assert.equal(store.consume('d2'), false);
});

test('without registered passkeys, messages carry no link; everyday ✅ actions never get one', async (t) => {
  const config = parseApproverConfig({
    ...BASE, codeFile: '/home/user/c/slack-approver-code', approveWith: 'reaction+code', passkeyOrigin: ORIGIN, passkeyFile: '/home/user/c/slack-approver-passkeys.json'
  });
  const text = messageText({ code: 'ABCDEFGH', summary: TAMPER }, 'ko', config, null);
  assert.doesNotMatch(text, /approve#/);
  const phone = fakeAuthenticator();
  const { store, slack, approver } = await setup(t, phone);
  store.recordPending('d9', [{ name: 'command:credential-store', signals: ['secret-access'], reasons: ['Reads a credential store.'] }]);
  await approver.tick();
  assert.ok(slack.calls.every((c) => !/approve#/.test(c.text || '')));
  assert.equal(totpCode(Buffer.from('12345678901234567890'), 1).length, 6);
});

test('the relay only fetches well-formed request ids, without redirects, and caps the size', async () => {
  const seen = [];
  const fetchImpl = async (url, init) => {
    seen.push({ url, init });
    return url.endsWith('A'.repeat(22)) ? new Response('not yet', { status: 404 }) : new Response('x'.repeat(20000));
  };
  const relay = passkeyRelay(ORIGIN, fetchImpl);
  assert.equal(await relay.fetchResult('A'.repeat(22)), null);
  assert.equal(seen[0].init.redirect, 'error');
  await assert.rejects(relay.fetchResult('B'.repeat(22)), /too large/);
  await assert.rejects(relay.fetchResult('../etc/passwd'), /Bad passkey request id/);
  assert.match(approvalLink(ORIGIN, { requestId: 'A'.repeat(22), challenge: 'c', credentialIds: ['k1', 'k2'], code: 'ABCDEFGH' }), /approve#r=A+&c=c&k=k1\.k2&t=ABCDEFGH$/);
});

test('the relay validates its origin at the fetch site, not only at config parse', () => {
  const fetchImpl = async () => new Response('{}');
  for (const bad of [
    'http://approve.example.com',
    'https://approve.example.com/evil',
    'https://user:pass@approve.example.com',
    'https://approve.example.com:8443',
    'https://approve.example.com?x=1',
    'not a url'
  ]) {
    assert.throws(() => passkeyRelay(bad, fetchImpl), /passkeyOrigin/, String(bad));
  }
  assert.doesNotThrow(() => passkeyRelay(`${ORIGIN}/`, fetchImpl));
});

test('agents cannot register a passkey or change the passkey file', (t) => {
  const home = '/home/user';
  const paths = guardPaths({ home, trustdexRoot: '/home/user/.local/libexec/trustdex', stateDir: '~/.config/trustdex/state' });
  for (const command of [
    'trustdex slack-approver --config ~/.config/trustdex/slack-approver.json --setup-passkey',
    'script -q /dev/null trustdex slack-approver --config c.json --setup-passkey --name x',
    "python3 -c \"import os; os.system('trustdex slack-approver --setup-passkey')\""
  ]) {
    const kinds = guardBashCommand(command, paths, { cwd: home, home }).flatMap((item) => item.signals);
    assert.ok(kinds.includes('guard-tamper'), command);
  }
  const winPaths = guardPaths({ home: 'C:\\Users\\me', platform: 'win32' });
  for (const command of ['trustdex slack-approver --config c.json --setup-passkey', 'powershell -c "trustdex slack-approver --setup-passkey"']) {
    const kinds = guardPowerShellCommand(command, winPaths, { cwd: 'D:\\work', home: 'C:\\Users\\me', platform: 'win32' }).items.flatMap((item) => item.signals);
    assert.ok(kinds.includes('guard-tamper'), command);
  }
  const dir = tempDir(t);
  const policy = path.join(dir, 'install-policy.json');
  fs.writeFileSync(policy, '{"version":1}');
  const file = path.join(dir, PASSKEY_FILE_NAME);
  for (const input of [
    { tool_name: 'Write', tool_input: { file_path: file, content: '{"passkeys":[]}' } },
    { tool_name: 'Bash', tool_input: { command: `echo '{}' > '${file.replace(/\\/g, '/')}'` } }
  ]) {
    const out = spawnSync(process.execPath, [cli, 'claude-hook', '--install-policy', policy, '--state-dir', path.join(dir, 'state')], { input: JSON.stringify(input), encoding: 'utf8' });
    assert.ok(out.stdout.trim(), `${input.tool_name} was not stopped`);
    assert.equal(JSON.parse(out.stdout).hookSpecificOutput.permissionDecision, 'deny', input.tool_name);
  }
});

test('passkey setup needs a person and a passkey file next to the config', (t) => {
  const dir = tempDir(t);
  const config = path.join(dir, 'slack-approver.json');
  const base = { ...BASE, codeFile: path.join(dir, CODE_FILE_NAME), approveWith: 'reaction+code', passkeyOrigin: ORIGIN };
  fs.writeFileSync(config, JSON.stringify({ ...base, passkeyFile: path.join(os.tmpdir(), 'elsewhere.json') }));
  let out = spawnSync(process.execPath, [cli, 'slack-approver', '--config', config, '--setup-passkey'], { encoding: 'utf8' });
  assert.match(out.stderr, /next to the approver config/);
  fs.writeFileSync(config, JSON.stringify({ ...base, passkeyFile: path.join(dir, PASSKEY_FILE_NAME) }));
  out = spawnSync(process.execPath, [cli, 'slack-approver', '--config', config, '--setup-passkey'], { encoding: 'utf8' });
  assert.match(out.stderr, /interactive terminal|직접 연 터미널/);
  assert.equal(fs.existsSync(path.join(dir, PASSKEY_FILE_NAME)), false);
});

// A stand-in for Durable Object storage.
function fakeStorage() {
  const map = new Map();
  let alarm = null;
  return {
    map,
    async get(key) { return map.get(key); },
    async put(key, value) { map.set(key, value); },
    async delete(keys) { for (const key of [].concat(keys)) map.delete(key); },
    async list({ limit } = {}) { return new Map([...map].slice(0, limit ?? map.size)); },
    async getAlarm() { return alarm; },
    async setAlarm(time) { alarm = time; }
  };
}

test('the example Worker is a first-answer-wins mailbox that only the page can post to', async () => {
  const storage = fakeStorage();
  const mailbox = new Mailbox({ storage });
  const env = { MAILBOX: { idFromName: () => 'one', get: () => mailbox } };
  const id = 'A'.repeat(22);
  const url = `${ORIGIN}/r/${id}`;
  const post = (body, headers = {}) => worker.fetch(new Request(url, {
    method: 'POST', body: JSON.stringify(body), headers: { 'Content-Type': 'application/json', Origin: ORIGIN, 'CF-Connecting-IP': '203.0.113.10', ...headers }
  }), env);
  const answer = { id: 'abc_-', clientDataJSON: 'e30', authenticatorData: 'AA', signature: 'AA' };

  assert.equal((await worker.fetch(new Request(url), env)).status, 404);
  assert.equal((await post(answer, { Origin: 'https://evil.example.net' })).status, 403);
  assert.equal((await post({ ...answer, extra: 'x' })).status, 400);
  assert.equal((await post({ ...answer, signature: '<script>' })).status, 400);
  assert.equal((await post({ ...answer, attestationObject: 'AA' })).status, 400, 'register or approve, not both');
  assert.equal((await post(answer)).status, 201);
  assert.equal((await post({ ...answer, signature: 'BB' })).status, 409, 'a link is answered once');
  const got = await worker.fetch(new Request(url), env);
  assert.deepEqual(await got.json(), answer);
  assert.equal(got.headers.get('Cache-Control'), 'no-store');
  assert.equal((await worker.fetch(new Request(`${ORIGIN}/r/short`), env)).status, 404);
  assert.equal((await worker.fetch(new Request(url, { method: 'DELETE' }), env)).status, 405);

  // Rate limit per address.
  let limited = false;
  for (let i = 0; i < 12; i += 1) {
    const res = await worker.fetch(new Request(`${ORIGIN}/r/${String(i).padStart(22, 'B')}`, {
      method: 'POST', body: JSON.stringify(answer), headers: { 'Content-Type': 'application/json', Origin: ORIGIN, 'CF-Connecting-IP': '203.0.113.20' }
    }), env);
    if (res.status === 429) limited = true;
  }
  assert.ok(limited);

  // Expired answers are gone.
  storage.map.get(id).expiresAt = 0;
  assert.equal((await worker.fetch(new Request(url), env)).status, 404);
  await mailbox.alarm();
  assert.equal(storage.map.has(id), false);
});

test('the example page is strict: CSP, no inline script, and its script parses', async () => {
  const page = await worker.fetch(new Request(`${ORIGIN}/approve`), {});
  const html = await page.text();
  assert.match(page.headers.get('Content-Security-Policy'), /script-src 'self'/);
  assert.match(page.headers.get('Content-Security-Policy'), /frame-ancestors 'none'/);
  assert.deepEqual([...html.matchAll(/<script\b([^>]*)>/gi)].map((m) => m[1].trim()), ['src="/app.js"'], 'only the external script');
  const js = await (await worker.fetch(new Request(`${ORIGIN}/app.js`), {})).text();
  assert.doesNotThrow(() => new Function(js));
  assert.equal((await worker.fetch(new Request('http://approve.example.com/approve'), {})).status, 400);
});
