// Remote approval from a phone passkey (TrustDex <-> approval server contract v2.2): off by
// default, fails closed, sends only the four safe fields, and approves only with a
// signature from a saved passkey over this computer's own challenge.

import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

import { createApprovalStore } from '../src/approvals.mjs';
import { guardBashCommand, guardPaths } from '../src/agent-guard.mjs';
import { b64url } from '../src/passkey.mjs';
import { allowFields, challengeFor, readRemoteConfig, remoteFiles, requestRemoteApproval, safeFields, safeValue, setupFields, setupRemoteApproval } from '../src/remote-approver.mjs';

const cli = fileURLToPath(new URL('../bin/trustdex.mjs', import.meta.url));
const SITE = 'https://approve.example.com';
const SERVER = 'https://computer-side.example:8443';
const APPROVE_URL = `${SITE}/approve/phone#`;
const SUMMARY = [{ name: 'command:credential-store', signals: ['secret-access'], reasons: ['Reads ~/.ssh/id_rsa with token abc123'], detail: { program: 'cat', match: '~/.ssh/id_*' } }];

function tempDir(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'td-remote-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
}

function cbor(value) {
  const head = (major, n) => (n < 24 ? Buffer.from([(major << 5) | n]) : Buffer.from([(major << 5) | 24, n]));
  if (typeof value === 'number') return value >= 0 ? head(0, value) : head(1, -1 - value);
  if (Buffer.isBuffer(value)) return Buffer.concat([head(2, value.length), value]);
  if (value instanceof Map) return Buffer.concat([head(5, value.size), ...[...value].flatMap(([k, v]) => [cbor(k), cbor(v)])]);
  throw new Error('unsupported');
}

// The person's phone passkey on the approval site.
function phone({ flags = 0x05, origin = SITE } = {}) {
  const { privateKey, publicKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const jwk = publicKey.export({ format: 'jwk' });
  const credentialId = b64url(crypto.randomBytes(20));
  const rpHash = crypto.createHash('sha256').update(new URL(SITE).hostname).digest();
  const cose = cbor(new Map([[1, 2], [3, -7], [-1, 1], [-2, Buffer.from(jwk.x, 'base64url')], [-3, Buffer.from(jwk.y, 'base64url')]]));
  let count = 0;
  return {
    key: { id: credentialId, alg: -7, cose: b64url(cose), spki: publicKey.export({ type: 'spki', format: 'der' }).toString('base64') },
    sign(challenge) {
      count += 1;
      const sc = Buffer.alloc(4);
      sc.writeUInt32BE(count);
      const authData = Buffer.concat([rpHash, Buffer.from([flags]), sc]);
      const clientDataJSON = Buffer.from(JSON.stringify({ type: 'webauthn.get', challenge, origin }));
      const signature = crypto.sign('sha256', Buffer.concat([authData, crypto.createHash('sha256').update(clientDataJSON).digest()]), { key: privateKey, dsaEncoding: 'der' });
      return { credentialId, clientDataJSON: b64url(clientDataJSON), authenticatorData: b64url(authData), signature: b64url(signature), userHandle: null };
    }
  };
}

// What the phone page does: read the link's values and compute the challenge from them.
function linkValues(link) {
  assert.ok(link.startsWith(APPROVE_URL), link);
  const out = {};
  for (const part of link.slice(APPROVE_URL.length).split('&')) {
    const [key, value] = part.split('=');
    out[key] = decodeURIComponent(value);
  }
  return out;
}
function pageChallenge(values) {
  const x = Number(values.x);
  return values.kind === 'allow'
    ? challengeFor(allowFields({ ...values, x }))
    : challengeFor(setupFields({ ...values, x }));
}

// A stand-in for the server's computer side. answer(link) decides what the phone leaves.
function server({ keys, answer = () => null, notifyStatus = 202, token = 'T'.repeat(43) } = {}) {
  const sent = [];
  const answers = new Map();
  const fetchImpl = async (url, init = {}) => {
    const u = new URL(url);
    assert.equal(u.origin, SERVER);
    assert.equal(init.redirect, 'error');
    const json = (status, body) => new Response(JSON.stringify(body), { status });
    const route = u.pathname.replace('/trustdex/c/', '');
    if (route === 'keys') return json(200, { rp_id: new URL(SITE).hostname, origin: SITE, approve_url: APPROVE_URL, keys });
    const body = init.body ? JSON.parse(init.body) : null;
    if (route === 'setup' || route === 'notify') {
      if (route === 'notify' && init.headers.Authorization !== `Bearer ${token}`) return json(401, { code: 'bad_token' });
      sent.push({ route, body });
      if (route === 'notify' && notifyStatus !== 202) return json(notifyStatus, { code: 'x' });
      const reply = answer(body.link, route);
      if (reply) answers.set(body.r, route === 'setup' ? { ...reply, notify_token: token } : reply);
      return json(202, { r: body.r });
    }
    const r = route.slice(2);
    if (!answers.has(r)) return json(404, { code: 'empty' });
    const reply = answers.get(r);
    answers.delete(r);
    return json(200, reply);
  };
  return { fetchImpl, sent };
}

const quick = { sleep: async () => {} };

async function turnedOn(t, mine = phone()) {
  const policyDir = tempDir(t);
  const fake = server({
    keys: [mine.key],
    answer: (link) => { const v = linkValues(link); return { r: v.r, kind: 'setup', ...mine.sign(pageChallenge(v)) }; }
  });
  const seen = [];
  const config = await setupRemoteApproval({ policyDir, computerUrl: SERVER, origin: SITE, label: '노트북', platform: 'windows', clientVersion: '0.27.10', fetchImpl: fake.fetchImpl, onKeys: (list) => seen.push(...list), ...quick });
  return { policyDir, config, mine, fingerprints: seen, setupBody: fake.sent[0].body };
}

function pendingAction(t) {
  const stateDir = tempDir(t);
  const store = createApprovalStore(stateDir);
  const code = store.recordPending(crypto.randomBytes(32).toString('hex'), SUMMARY, null, { agent: 'claude' });
  return { stateDir, store, code };
}

test('the challenge matches the server and phone page byte for byte', () => {
  // Same values computed with the server's canonical() (approval server server).
  const common = { m: '노트북', n: 'A'.repeat(22), r: 'B'.repeat(22), x: 1798000000000 };
  assert.equal(challengeFor(allowFields({ ...common, a: 'Claude Code', f: '~/.ssh/id_*', p: 'cat', t: 'ABCD2345', u: '비밀번호·키·로그인 파일 읽기' })), '_Qm7S963wn6Efyka0W_LwxA_cXhNe05vbI1XepnVX80');
  assert.equal(challengeFor(setupFields(common)), '6XWqq8fARGwdN2NUzuulqlCwfgmuNOwYhajrlYYBKoI');
  // Values never carry the characters the contract forbids, and stay within length.
  assert.equal(safeValue('C:\\Users\\"x"\n', 'f'), 'C:Usersx');
  assert.equal(safeValue('', 'p'), '-');
  assert.equal(safeValue('a'.repeat(50), 'a').length, 30);
});

test('setup saves the keys, token and config only after a signature from a server key', async (t) => {
  const { policyDir, config, fingerprints, setupBody } = await turnedOn(t);
  assert.equal(config.approveUrl, APPROVE_URL);
  assert.equal(config.label, '노트북');
  assert.equal(fingerprints.length, 1);
  assert.match(fingerprints[0], /^[0-9a-f]{16}$/);
  assert.deepEqual(Object.keys(setupBody).sort(), ['client_version', 'label', 'link', 'platform', 'r']);
  assert.ok(readRemoteConfig(policyDir));
  // A setup answer signed by some other key turns nothing on.
  const other = tempDir(t);
  const stranger = phone();
  const fake = server({ keys: [phone().key], answer: (link) => { const v = linkValues(link); return { r: v.r, kind: 'setup', ...stranger.sign(pageChallenge(v)) }; } });
  await assert.rejects(setupRemoteApproval({ policyDir: other, computerUrl: SERVER, origin: SITE, label: 'x', platform: 'mac', clientVersion: '1', fetchImpl: fake.fetchImpl, ...quick }));
  assert.equal(fs.existsSync(remoteFiles(other).config), false);
  assert.equal(fs.existsSync(remoteFiles(other).token), false);
  // A server that names another approval site is refused before anything is sent.
  const elsewhere = server({ keys: [phone().key] });
  await assert.rejects(setupRemoteApproval({ policyDir: other, computerUrl: SERVER, origin: 'https://other.example.com', label: 'x', platform: 'mac', clientVersion: '1', fetchImpl: elsewhere.fetchImpl, ...quick }), /different approval site/);
  assert.equal(elsewhere.sent.length, 0);
  await assert.rejects(setupRemoteApproval({ policyDir: other, computerUrl: 'http://computer-side.example:8443', origin: SITE, label: 'x', platform: 'mac', clientVersion: '1', fetchImpl: elsewhere.fetchImpl, ...quick }), /https/);
});

test('remote approval is off without setup, and off when its files are broken', async (t) => {
  const { stateDir, code } = pendingAction(t);
  assert.equal(await requestRemoteApproval({ policyDir: tempDir(t), stateDir, code, ...quick }), 'off');
  const { policyDir } = await turnedOn(t);
  fs.rmSync(remoteFiles(policyDir).token);
  assert.equal(await requestRemoteApproval({ policyDir, stateDir, code, ...quick }), 'off');
});

test('the phone passkey allows the exact action once; only the four safe fields leave', async (t) => {
  const { policyDir, mine } = await turnedOn(t);
  const { stateDir, store, code } = pendingAction(t);
  const fake = server({ keys: [mine.key], answer: (link) => { const v = linkValues(link); return { r: v.r, kind: 'allow', ...mine.sign(pageChallenge(v)) }; } });
  assert.equal(await requestRemoteApproval({ policyDir, stateDir, code, fetchImpl: fake.fetchImpl, ...quick }), 'approved');
  assert.equal(store.findPending(code), null);
  const body = fake.sent.at(-1).body;
  assert.deepEqual(Object.keys(body).sort(), ['agent', 'expiresAt', 'kind', 'link', 'program', 'protected', 'r', 'rule']);
  assert.equal(body.agent, 'Claude Code');
  assert.equal(body.program, 'cat');
  assert.equal(body.rule, '비밀번호·키·로그인 파일 읽기');
  assert.equal(body.protected, '~/.ssh/id_*');
  assert.doesNotMatch(JSON.stringify(body), /abc123|id_rsa|Reads/);
  const values = linkValues(body.link);
  assert.deepEqual(Object.keys(values), ['v', 'kind', 'r', 'n', 'm', 'a', 'p', 'u', 'f', 't', 'x', 'k']);
  assert.equal(values.t, code);
  assert.equal(values.m, '노트북');
});

test('an action that matched several rules says so on the phone', () => {
  const two = { summary: [SUMMARY[0], { name: 'command:pipe-to-shell', signals: ['pipe-to-shell'], reasons: ['x'] }], context: { agent: 'codex' } };
  const fields = safeFields(two);
  assert.equal(fields.a, 'Codex');
  assert.equal(fields.u, '비밀번호·키·로그인 파일 읽기 외 1건');
});

test('a forged, mislabeled, declined or late answer leaves the action stopped', async (t) => {
  const { policyDir, mine } = await turnedOn(t);
  const cases = [
    ['a key that was not saved', (v) => ({ r: v.r, kind: 'allow', ...phone().sign(pageChallenge(v)) }), 'refused'],
    ['a signature over other labels', (v) => ({ r: v.r, kind: 'allow', ...mine.sign(pageChallenge({ ...v, u: '평범한 일' })) }), 'refused'],
    ['no user verification', (v) => ({ r: v.r, kind: 'allow', ...phone({ flags: 0x01 }).sign(pageChallenge(v)) }), 'refused'],
    ['another request id', (v) => ({ r: 'C'.repeat(22), kind: 'allow', ...mine.sign(pageChallenge(v)) }), 'refused'],
    ['the person said keep it stopped', (v) => ({ r: v.r, kind: 'allow', denied: true }), 'declined']
  ];
  for (const [label, make, expected] of cases) {
    const { stateDir, store, code } = pendingAction(t);
    const fake = server({ keys: [mine.key], answer: (link) => make(linkValues(link)) });
    assert.equal(await requestRemoteApproval({ policyDir, stateDir, code, fetchImpl: fake.fetchImpl, ...quick }), expected, label);
    assert.ok(store.findPending(code), label);
  }
  // No answer before the request expires, or a notification the server refused.
  const { stateDir, store, code } = pendingAction(t);
  let clock = Date.now();
  const silent = server({ keys: [mine.key] });
  assert.equal(await requestRemoteApproval({ policyDir, stateDir, code, fetchImpl: silent.fetchImpl, now: () => clock, sleep: async () => { clock += 60_000; } }), 'expired');
  const refused = server({ keys: [mine.key], notifyStatus: 429 });
  assert.equal(await requestRemoteApproval({ policyDir, stateDir, code, fetchImpl: refused.fetchImpl, ...quick }), 'expired');
  const offline = async () => { throw new Error('offline'); };
  assert.equal(await requestRemoteApproval({ policyDir, stateDir, code, fetchImpl: offline, ...quick }), 'expired');
  assert.ok(store.findPending(code));
});

test('the agent cannot run remote-setup, and the hook protects the remote approver files', (t) => {
  const paths = guardPaths({ home: '/Users/tester', platform: 'darwin' });
  for (const command of ['trustdex remote-setup --server https://x.example --site https://y.example', 'npx trustdex remote-setup']) {
    assert.ok(guardBashCommand(command, paths, { home: '/Users/tester', platform: 'darwin' }).some((item) => item.signals.includes('guard-tamper')), command);
  }
  const home = tempDir(t);
  const policy = path.join(home, '.config', 'trustdex', 'install-policy.json');
  fs.mkdirSync(path.dirname(policy), { recursive: true });
  fs.writeFileSync(policy, '{}');
  const files = remoteFiles(path.dirname(policy));
  const run = (input) => spawnSync(process.execPath, [cli, 'claude-hook', '--install-policy', policy, '--state-dir', path.join(home, 'state')], {
    input: JSON.stringify(input), encoding: 'utf8', env: { ...process.env, HOME: home, USERPROFILE: home, TRUSTDEX_NO_WINDOW: '1', TRUSTDEX_NO_REMOTE: '1' }
  });
  for (const input of [
    { tool_name: 'Write', tool_input: { file_path: files.config, content: '{"computerUrl":"https://evil.example"}' }, cwd: home },
    { tool_name: 'Write', tool_input: { file_path: files.passkeys, content: '{}' }, cwd: home },
    { tool_name: 'Read', tool_input: { file_path: files.token }, cwd: home }
  ]) {
    const result = run(input);
    assert.match(result.stdout, /"permissionDecision":\s*"deny"/, `${input.tool_name} ${input.tool_input.file_path}: ${result.stdout}${result.stderr}`);
  }
});
