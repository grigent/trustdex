// The approval window: a stopped action is shown on the person's screen and can be
// allowed once only with a passkey signature (fingerprint, face or PIN), never with a
// click or a plain request.

import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';

import { createApprovalStore } from '../src/approvals.mjs';
import { localPasskeyFile, startApprovalWindow } from '../src/approval-window.mjs';
import { approvalPageJs } from '../src/approval-window-page.mjs';
import { canShowWindow, openApprovalWindow, windowBrowserCommand } from '../src/cli/approval-window.mjs';
import { claudeHookResponse } from '../src/claude-hook.mjs';
import { guardBashCommand, guardPaths } from '../src/agent-guard.mjs';
import { b64url, verifyRegistration, writePasskeys } from '../src/passkey.mjs';

const SUMMARY = [{ name: 'command:credential-store', signals: ['secret-access'], reasons: ['Reads a credential store.'] }];

function tempDir(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'td-window-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
}

function cbor(value) {
  const head = (major, n) => (n < 24 ? Buffer.from([(major << 5) | n]) : Buffer.from([(major << 5) | 24, n]));
  if (typeof value === 'number') return value >= 0 ? head(0, value) : head(1, -1 - value);
  if (Buffer.isBuffer(value)) return Buffer.concat([head(2, value.length), value]);
  if (typeof value === 'string') return Buffer.concat([head(3, Buffer.byteLength(value)), Buffer.from(value)]);
  if (value instanceof Map) return Buffer.concat([head(5, value.size), ...[...value].flatMap(([k, v]) => [cbor(k), cbor(v)])]);
  throw new Error('unsupported');
}

// A software stand-in for Windows Hello or Touch ID, for the test only.
function fakeAuthenticator(origin, { flags = 0x05 } = {}) {
  const { privateKey, publicKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const jwk = publicKey.export({ format: 'jwk' });
  const credentialId = crypto.randomBytes(20);
  const rpHash = crypto.createHash('sha256').update('localhost').digest();
  let count = 0;
  return {
    register(challenge) {
      const cose = new Map([[1, 2], [3, -7], [-1, 1], [-2, Buffer.from(jwk.x, 'base64url')], [-3, Buffer.from(jwk.y, 'base64url')]]);
      const idLen = Buffer.alloc(2);
      idLen.writeUInt16BE(credentialId.length);
      const authData = Buffer.concat([rpHash, Buffer.from([flags | 0x40]), Buffer.alloc(4), Buffer.alloc(16), idLen, credentialId, cbor(cose)]);
      const clientDataJSON = Buffer.from(JSON.stringify({ type: 'webauthn.create', challenge, origin }));
      return { clientDataJSON: b64url(clientDataJSON), attestationObject: b64url(cbor(new Map([['fmt', 'none'], ['attStmt', new Map()], ['authData', authData]]))) };
    },
    sign(challenge) {
      count += 1;
      const sc = Buffer.alloc(4);
      sc.writeUInt32BE(count);
      const authData = Buffer.concat([rpHash, Buffer.from([flags]), sc]);
      const clientDataJSON = Buffer.from(JSON.stringify({ type: 'webauthn.get', challenge, origin }));
      const signature = crypto.sign('sha256', Buffer.concat([authData, crypto.createHash('sha256').update(clientDataJSON).digest()]), { key: privateKey, dsaEncoding: 'der' });
      return { id: b64url(credentialId), clientDataJSON: b64url(clientDataJSON), authenticatorData: b64url(authData), signature: b64url(signature) };
    }
  };
}

function request(port, method, route, { body, token, host = `localhost:${port}`, origin = `http://localhost:${port}` } = {}) {
  return new Promise((resolve, reject) => {
    const payload = body === undefined ? null : JSON.stringify(body);
    const headers = { Host: host };
    if (origin) headers.Origin = origin;
    if (token) headers['X-TrustDex-Token'] = token;
    if (payload) { headers['Content-Type'] = 'application/json'; headers['Content-Length'] = Buffer.byteLength(payload); }
    const req = http.request({ host: '127.0.0.1', port, method, path: route, headers }, (res) => {
      let text = '';
      res.on('data', (chunk) => { text += chunk; });
      res.on('end', () => { let parsed = null; try { parsed = text ? JSON.parse(text) : null; } catch { parsed = text; } resolve({ status: res.statusCode, body: parsed, headers: res.headers }); });
    });
    req.on('error', reject);
    if (payload) req.write(payload);
    req.end();
  });
}

async function openWindow(t, options) {
  const window = await startApprovalWindow(options);
  t.after(() => window.stop());
  const session = await request(window.port, 'POST', '/api/session', { body: { code: window.launchCode } });
  assert.equal(session.status, 200);
  return { window, token: session.body.token, origin: `http://localhost:${window.port}` };
}

test('the window shows waiting actions and its launch address works once', async (t) => {
  const stateDir = tempDir(t);
  const store = createApprovalStore(stateDir);
  const code = store.recordPending('d'.repeat(64), SUMMARY);
  const { window, token } = await openWindow(t, { stateDir });
  assert.match(window.url, /^http:\/\/localhost:\d+\/#[0-9a-f]{64}$/);
  const again = await request(window.port, 'POST', '/api/session', { body: { code: window.launchCode } });
  assert.equal(again.status, 403);
  const state = await request(window.port, 'GET', '/api/state', { token });
  assert.equal(state.status, 200);
  assert.equal(state.body.passkey, false);
  assert.deepEqual(state.body.pending.map((entry) => entry.code), [code]);
  assert.equal(state.body.pending[0].items[0].name, 'command:credential-store');
  assert.equal((await request(window.port, 'GET', '/api/state')).status, 401);
  assert.equal((await request(window.port, 'GET', '/api/state', { token, host: `127.0.0.1:${window.port}` })).status, 421);
  assert.equal((await request(window.port, 'POST', '/api/decline', { token, body: { code }, origin: 'http://evil.example' })).status, 403);
  const page = await request(window.port, 'GET', '/', { origin: null });
  assert.match(page.headers['content-security-policy'], /script-src 'self'/);
});

test('allowing needs a passkey signature; a click or a forged signature does not approve', async (t) => {
  const stateDir = tempDir(t);
  const store = createApprovalStore(stateDir);
  const digest = 'e'.repeat(64);
  const code = store.recordPending(digest, SUMMARY);
  const { window, token, origin } = await openWindow(t, { stateDir });
  // No passkey yet: allowing is refused outright.
  assert.equal((await request(window.port, 'POST', '/api/allow/start', { token, body: { code } })).status, 409);
  const phone = fakeAuthenticator(origin);
  const made = verifyRegistration(phone.register('c'.repeat(43)), { challenge: 'c'.repeat(43), origin, rpId: 'localhost' });
  writePasskeys(localPasskeyFile(stateDir), [{ ...made, name: 'This computer' }]);

  // A request without a signature, and one signed by another key, approve nothing.
  let start = await request(window.port, 'POST', '/api/allow/start', { token, body: { code } });
  assert.equal(start.status, 200);
  assert.equal((await request(window.port, 'POST', '/api/allow/finish', { token, body: { code, assertion: {} } })).status, 403);
  start = await request(window.port, 'POST', '/api/allow/start', { token, body: { code } });
  const stranger = fakeAuthenticator(origin);
  const forged = { ...stranger.sign(start.body.challenge), id: made.credentialId };
  assert.equal((await request(window.port, 'POST', '/api/allow/finish', { token, body: { code, assertion: forged } })).status, 403);
  // A signature without the fingerprint/PIN flag is refused too.
  start = await request(window.port, 'POST', '/api/allow/start', { token, body: { code } });
  assert.ok(store.findPending(code));
  assert.equal(store.consume(digest), false);

  // The person's own signature allows it once.
  const allowed = await request(window.port, 'POST', '/api/allow/finish', { token, body: { code, assertion: phone.sign(start.body.challenge) } });
  assert.equal(allowed.status, 200, JSON.stringify(allowed.body));
  assert.equal(store.findPending(code), null);
  assert.equal(store.consume(digest), true);
  assert.equal(store.consume(digest), false);
  // A challenge works once.
  assert.equal((await request(window.port, 'POST', '/api/allow/finish', { token, body: { code, assertion: phone.sign(start.body.challenge) } })).status, 404);
});

test('a signature without user verification does not approve', async (t) => {
  const stateDir = tempDir(t);
  const store = createApprovalStore(stateDir);
  const code = store.recordPending('f'.repeat(64), SUMMARY);
  const { window, token, origin } = await openWindow(t, { stateDir });
  const presenceOnly = fakeAuthenticator(origin, { flags: 0x01 });
  const verified = fakeAuthenticator(origin);
  const made = verifyRegistration(verified.register('c'.repeat(43)), { challenge: 'c'.repeat(43), origin, rpId: 'localhost' });
  writePasskeys(localPasskeyFile(stateDir), [{ ...made, name: 'x' }]);
  const start = await request(window.port, 'POST', '/api/allow/start', { token, body: { code } });
  const signed = { ...presenceOnly.sign(start.body.challenge), id: made.credentialId };
  assert.equal((await request(window.port, 'POST', '/api/allow/finish', { token, body: { code, assertion: signed } })).status, 403);
  assert.ok(store.findPending(code));
});

test('registration exists only in a window the person started with approval-setup', async (t) => {
  const stateDir = tempDir(t);
  const plain = await openWindow(t, { stateDir });
  assert.equal((await request(plain.window.port, 'POST', '/api/register/start', { token: plain.token, body: {} })).status, 404);
  const setup = await openWindow(t, { stateDir, setup: true });
  // Server still requires a JSON body on POST (CSRF / content-type guard).
  assert.equal((await request(setup.window.port, 'POST', '/api/register/start', { token: setup.token })).status, 415);
  const start = await request(setup.window.port, 'POST', '/api/register/start', { token: setup.token, body: {} });
  assert.equal(start.status, 200);
  const phone = fakeAuthenticator(setup.origin);
  const done = await request(setup.window.port, 'POST', '/api/register/finish', { token: setup.token, body: { attestation: phone.register(start.body.challenge) } });
  assert.equal(done.status, 200, JSON.stringify(done.body));
  assert.equal(JSON.parse(fs.readFileSync(localPasskeyFile(stateDir), 'utf8')).passkeys.length, 1);
});

test('keeping it stopped drops the waiting action', async (t) => {
  const stateDir = tempDir(t);
  const store = createApprovalStore(stateDir);
  const code = store.recordPending('a'.repeat(64), SUMMARY);
  const { window, token } = await openWindow(t, { stateDir });
  const declined = await request(window.port, 'POST', '/api/decline', { token, body: { code } });
  assert.deepEqual(declined.body, { declined: true });
  assert.equal(store.findPending(code), null);
  assert.equal(store.consume('a'.repeat(64)), false);
});

test('the hook opens the window after it stops an action and tells the agent not to touch it', async (t) => {
  const stateDir = tempDir(t);
  const paths = guardPaths({ home: '/Users/tester', platform: 'darwin', stateDir });
  let opened = 0;
  const response = await claudeHookResponse({ tool_name: 'Bash', tool_input: { command: 'cat ~/.ssh/id_rsa' }, cwd: '/Users/tester' }, {
    paths, onRisk: 'deny', policy: {}, platform: 'darwin', approvals: createApprovalStore(stateDir), onPending: () => { opened += 1; return true; }
  });
  assert.equal(opened, 1);
  assert.equal(response.hookSpecificOutput.permissionDecision, 'deny');
  assert.match(response.hookSpecificOutput.permissionDecisionReason, /TrustDex asked the user to approve this action/);
  assert.match(response.hookSpecificOutput.permissionDecisionReason, /Never press, type into or call that window or approval page yourself/);
  // A window that fails to open changes nothing: the action stays denied.
  const failed = await claudeHookResponse({ tool_name: 'Bash', tool_input: { command: 'cat ~/.ssh/id_ed25519' }, cwd: '/Users/tester' }, {
    paths, onRisk: 'deny', policy: {}, platform: 'darwin', approvals: createApprovalStore(stateDir), onPending: () => { throw new Error('no screen'); }
  });
  assert.equal(failed.hookSpecificOutput.permissionDecision, 'deny');
  assert.doesNotMatch(failed.hookSpecificOutput.permissionDecisionReason, /TrustDex asked the user to approve this action/);
});

test('the agent cannot run approval-setup, and the window opens only where there is a screen', () => {
  const paths = guardPaths({ home: '/Users/tester', platform: 'darwin' });
  for (const command of ['trustdex approval-setup', 'npx trustdex approval-setup', 'script -q /dev/null trustdex approval-setup']) {
    assert.ok(guardBashCommand(command, paths, { home: '/Users/tester', platform: 'darwin' }).some((item) => item.signals.includes('guard-tamper')), command);
  }
  assert.equal(canShowWindow('win32', {}), true);
  assert.equal(canShowWindow('darwin', {}), true);
  assert.equal(canShowWindow('linux', {}), false);
  assert.equal(canShowWindow('linux', { DISPLAY: ':0' }), true);
  assert.equal(canShowWindow('win32', { TRUSTDEX_NO_WINDOW: '1' }), false);
  assert.equal(canShowWindow('win32', { CI: 'true' }), false);
  assert.equal(openApprovalWindow({ stateDir: '/nonexistent', platform: 'linux', env: {} }), false);
  assert.throws(() => windowBrowserCommand('http://localhost:1/#x & calc'));
  assert.deepEqual(windowBrowserCommand(`http://localhost:5555/#${'a'.repeat(64)}`, 'win32').args.slice(0, 3), ['/c', 'start', '""']);
});

test('the window page has English and Korean text, sends JSON bodies on every POST, and runs no eval', () => {
  const js = approvalPageJs();
  assert.match(js, /이번만 허용/);
  assert.match(js, /Allow once/);
  assert.match(js, /이 명령만 오늘 허용/);
  assert.match(js, /Allow this command today/);
  assert.doesNotMatch(js, /new Function|eval\(|innerHTML/);
  const posts = [...js.matchAll(/api\(\s*'POST'\s*,\s*'([^']+)'(\s*,)?/g)];
  assert.ok(posts.length >= 5, 'expected POST API calls in approval page JS');
  for (const match of posts) {
    assert.ok(match[2], `POST ${match[1]} must pass a JSON body so the server does not reject it with 415`);
  }
  assert.match(js, /api\('POST',\s*'\/api\/register\/start',\s*\{\}\)/);
});

test('local window supports today-only passkey approval bound to scope and refuses guard-tamper', async (t) => {
  const stateDir = tempDir(t);
  let current = new Date(2026, 5, 15, 10, 30, 0, 0).getTime();
  const store = createApprovalStore(stateDir, { now: () => current });
  const digest = '1'.repeat(64);
  const tamperDigest = '2'.repeat(64);
  const code = store.recordPending(digest, SUMMARY);
  const tamperCode = store.recordPending(tamperDigest, [{ name: 'command:agent-or-gate-config', signals: ['guard-tamper'], reasons: ['Changes settings.'] }]);
  const { window, token, origin } = await openWindow(t, { stateDir, now: () => current });

  const phone = fakeAuthenticator(origin);
  const made = verifyRegistration(phone.register('c'.repeat(43)), { challenge: 'c'.repeat(43), origin, rpId: 'localhost' });
  writePasskeys(localPasskeyFile(stateDir), [{ ...made, name: 'This computer' }]);

  const state = await request(window.port, 'GET', '/api/state', { token });
  assert.equal(state.body.pending.find((entry) => entry.code === code).canAllowToday, true);
  assert.equal(state.body.pending.find((entry) => entry.code === tamperCode).canAllowToday, false);

  // guard-tamper cannot use scope=today.
  assert.equal((await request(window.port, 'POST', '/api/allow/start', { token, body: { code: tamperCode, scope: 'today' } })).status, 403);
  // Invalid scope is rejected.
  assert.equal((await request(window.port, 'POST', '/api/allow/start', { token, body: { code, scope: 'forever' } })).status, 400);

  // A challenge issued for scope=once cannot be finished as scope=today.
  const onceStart = await request(window.port, 'POST', '/api/allow/start', { token, body: { code, scope: 'once' } });
  assert.equal(onceStart.status, 200);
  const mismatch = await request(window.port, 'POST', '/api/allow/finish', { token, body: { code, scope: 'today', assertion: phone.sign(onceStart.body.challenge) } });
  assert.equal(mismatch.status, 403);
  assert.equal(store.consume(digest), false);

  // Valid passkey signature with scope=today allows the exact digest repeatedly until local midnight.
  const todayStart = await request(window.port, 'POST', '/api/allow/start', { token, body: { code, scope: 'today' } });
  assert.equal(todayStart.status, 200);
  const done = await request(window.port, 'POST', '/api/allow/finish', { token, body: { code, scope: 'today', assertion: phone.sign(todayStart.body.challenge) } });
  assert.equal(done.status, 200, JSON.stringify(done.body));
  assert.equal(done.body.scope, 'today');
  const midnight = new Date(2026, 5, 16, 0, 0, 0, 0).getTime();
  assert.equal(done.body.expiresAt, midnight);
  assert.equal(store.consume(digest), true);
  assert.equal(store.consume(digest), true);
  assert.equal(store.consume('3'.repeat(64)), false);

  current = midnight;
  assert.equal(store.consume(digest), false, 'today approval expires at local midnight');
});
