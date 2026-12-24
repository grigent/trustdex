// Remote approval: allow a stopped action once from a phone, with the phone's passkey
// (Face ID, Touch ID or the phone's PIN), when the person is away from the computer.
//
// Off by default. It turns on only when a person runs `trustdex remote-setup` in their
// own terminal, which writes remote-approver.json next to the install policy.
//
// Protocol: the TrustDex <-> approval server "mailbox" contract v2 (v2.1 server notes, v2.2
// tailnet). The server only relays and notifies:
// - for each stopped action this computer makes a random request id r and nonce n,
//   and builds the challenge itself from four safe fields (agent, program, plain rule,
//   name of the protected entry from TrustDex's own list), the computer's name, the
//   approval code and an expiry. The phone page shows those values and signs exactly
//   them; a changed label changes the challenge and fails here.
// - the computer asks the server to send the person the link (POST /trustdex/c/notify,
//   bearer token that can only notify) and collects the answer (GET /trustdex/c/r/<r>).
// - every answer is checked here against the passkey keys saved at setup. A lying or
//   broken-into server can withhold or garble an answer but cannot make one that
//   verifies. An answer works once, for that one action, within the approval code's
//   hour, through the same store as `trustdex allow-once`.
// Fails closed: no server, no answer, an error, a bad signature or an expired request
// leaves the action stopped. Never sent: arguments, command text, file contents, values.

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

import { createApprovalStore } from './approvals.mjs';
import { TITLES } from './approval-window-page.mjs';
import { b64url, coseToJwk, decodeCbor, fromB64url, readPasskeys, verifyAssertion, writePasskeys } from './passkey.mjs';
import { parseJsonLimited } from './safe-json.mjs';

export const REMOTE_CONFIG_NAME = 'remote-approver.json';
export const REMOTE_PASSKEY_NAME = 'remote-approver-passkeys.json';
export const REMOTE_TOKEN_NAME = 'remote-approver-token';
const REQUESTS_NAME = 'remote-requests.json';
export const POLL_MS = 5000;
export const WAIT_MS = 15 * 60 * 1000;
const CLOCK_SLACK_MS = 60 * 1000;
const MAX_BODY = 16 * 1024;
const TOKEN_RE = /^[A-Za-z0-9_-]{43}$/;
const R_RE = /^[A-Za-z0-9_-]{22}$/;
// Contract §1: these never appear in a value, so canonical JSON never escapes.
const FORBIDDEN_RE = /[\u0000-\u001f\u007f\u2028\u2029"\\]/g;
export const LENGTHS = { a: [1, 30], p: [1, 40], u: [1, 80], f: [0, 120], m: [1, 40], t: [1, 12] };
const AGENT_NAMES = { claude: 'Claude Code', codex: 'Codex', gemini: 'Gemini CLI', cursor: 'Cursor', grok: 'Grok', devin: 'Devin' };

export function remoteFiles(policyDir) {
  return {
    config: path.join(policyDir, REMOTE_CONFIG_NAME),
    passkeys: path.join(policyDir, REMOTE_PASSKEY_NAME),
    token: path.join(policyDir, REMOTE_TOKEN_NAME)
  };
}

// An https origin, port allowed, no path, query, fragment or user info.
export function parseOrigin(value, { allowPort = true } = {}) {
  let url;
  try {
    url = new URL(String(value || ''));
  } catch {
    throw new Error('The address must be an https URL.');
  }
  if (url.protocol !== 'https:' || url.username || url.password || url.search || url.hash || (url.pathname && url.pathname !== '/')) {
    throw new Error('The address must be https://host[:port] with nothing after it.');
  }
  if (!allowPort && url.port) throw new Error('The approval page address cannot have a port.');
  return url.origin;
}

// UTF-16 length, the way the phone page (String.length) and the server count.
const u16 = (text) => String(text).length;

// A value made safe for the contract: forbidden characters dropped, cut to its length.
export function safeValue(value, key) {
  const [lo, hi] = LENGTHS[key];
  let text = String(value ?? '').replace(FORBIDDEN_RE, '').trim();
  while (u16(text) > hi) text = Array.from(text).slice(0, -1).join('');
  if (u16(text) < lo) text = '-';
  return text;
}

export function canonical(fields) {
  return `{${Object.keys(fields).sort().map((key) => {
    const value = fields[key];
    if (Number.isInteger(value)) return `"${key}":${value}`;
    if (typeof value !== 'string' || FORBIDDEN_RE.test(value)) {
      FORBIDDEN_RE.lastIndex = 0;
      throw new Error('A value breaks the contract rules.');
    }
    return `"${key}":"${value}"`;
  }).join(',')}}`;
}

// The WebAuthn challenge for these fields, as clientDataJSON carries it.
export function challengeFor(fields) {
  return b64url(crypto.createHash('sha256').update(canonical(fields), 'utf8').digest());
}

export const allowFields = ({ r, n, m, a, p, u, f, t, x }) => ({ a, f, kind: 'allow', m, n, p, purpose: 'trustdex', r, t, u, v: 2, x });
export const setupFields = ({ r, n, m, x }) => ({ kind: 'setup', m, n, purpose: 'trustdex', r, v: 2, x });

// Contract link: the values after # in a fixed order, each encodeURIComponent'd.
export function contractLink(prefix, kind, values) {
  const order = kind === 'allow' ? ['v', 'kind', 'r', 'n', 'm', 'a', 'p', 'u', 'f', 't', 'x', 'k'] : ['v', 'kind', 'r', 'n', 'm', 'x', 'k'];
  const all = { v: '2', kind, ...values };
  return `${prefix}${order.map((key) => `${key}=${encodeURIComponent(String(all[key]))}`).join('&')}`;
}

// The four safe fields for a pending entry: agent, program, plain rule, protected entry.
export function safeFields(pending, lang = 'ko') {
  const items = Array.isArray(pending?.summary) ? pending.summary : [];
  const first = items.find((item) => item?.detail) || items[0] || {};
  const signal = Array.isArray(first.signals) ? first.signals[0] : '';
  const agentKey = String(pending?.context?.agent || '');
  return {
    a: safeValue(AGENT_NAMES[agentKey] || agentKey || 'AI agent', 'a'),
    p: safeValue(first.detail?.program || '-', 'p'),
    // Every stopped part counts: the phone must not show one harmless rule for an
    // action that also matched others.
    u: safeValue(`${(TITLES[lang] || TITLES.ko)[signal] || first.name || 'TrustDex'}${items.length > 1 ? (lang === 'ko' ? ` 외 ${items.length - 1}건` : ` and ${items.length - 1} more`) : ''}`, 'u'),
    f: safeValue(first.detail?.match || '', 'f')
  };
}

// The config, or null when remote approval is off or the file is not valid.
export function readRemoteConfig(policyDir) {
  const files = remoteFiles(policyDir);
  let data;
  try {
    data = parseJsonLimited(fs.readFileSync(files.config, 'utf8'));
  } catch {
    return null;
  }
  if (!data || typeof data !== 'object' || data.enabled !== true || data.v !== 2) return null;
  try {
    const computerUrl = parseOrigin(data.computerUrl);
    const origin = parseOrigin(data.origin, { allowPort: false });
    const rpId = new URL(origin).hostname;
    const approveUrl = String(data.approveUrl || '');
    if (!approveUrl.startsWith(`${origin}/`) || !approveUrl.endsWith('#') || /[?\s]/.test(approveUrl)) return null;
    const label = String(data.label || '');
    if (safeValue(label, 'm') !== label) return null;
    return { computerUrl, origin, rpId, approveUrl, label, files };
  } catch {
    return null;
  }
}

// The approval page address rebuilt from checked parts: the approval site's origin
// and a plain path, so nothing else a server says can end up in the config.
export function approvePageUrl(value, origin) {
  let url;
  try {
    url = new URL(String(value || ''));
  } catch {
    throw new Error('The server named an approval page TrustDex cannot use.');
  }
  const segments = url.pathname.split('/').filter(Boolean);
  const clean = segments.map((segment) => segment.replace(/[^A-Za-z0-9_-]/g, ''));
  if (url.origin !== origin || !String(value).endsWith('#') || url.search || !segments.length || segments.length > 4 ||
      clean.some((segment, i) => !segment || segment !== segments[i])) {
    throw new Error('The server named an approval page on another site.');
  }
  return `${origin}/${clean.join('/')}#`;
}

export function writeRemoteConfig(policyDir, config) {
  const files = remoteFiles(policyDir);
  fs.mkdirSync(policyDir, { recursive: true, mode: 0o700 });
  const origin = parseOrigin(config.origin, { allowPort: false });
  const data = { v: 2, enabled: true, computerUrl: parseOrigin(config.computerUrl), origin, approveUrl: approvePageUrl(config.approveUrl, origin), label: safeValue(config.label, 'm') };
  const temporary = `${files.config}.${process.pid}.tmp`;
  fs.writeFileSync(temporary, `${JSON.stringify(data, null, 2)}\n`, { mode: 0o600 });
  fs.renameSync(temporary, files.config);
  return readRemoteConfig(policyDir);
}

export function readToken(file) {
  try {
    const token = fs.readFileSync(file, 'utf8').trim();
    return TOKEN_RE.test(token) ? token : null;
  } catch {
    return null;
  }
}

export function writeToken(file, token) {
  // Only the token's own alphabet is written, whatever else the server sent.
  const clean = String(token || '').replace(/[^A-Za-z0-9_-]/g, '');
  if (clean !== token || !TOKEN_RE.test(clean)) throw new Error('The server sent a notify token in the wrong shape.');
  fs.writeFileSync(file, `${clean}\n`, { mode: 0o600 });
}

async function readJsonResponse(response) {
  const text = await response.text();
  if (text.length > MAX_BODY) throw new Error('The server answer is too large.');
  return parseJsonLimited(text);
}

// The computer side of the server. Every address is built here from the person's
// configured computer URL, never from what the server says.
export function remoteServer(computerUrl, fetchImpl = globalThis.fetch) {
  const base = parseOrigin(computerUrl);
  const call = (route, init = {}) => fetchImpl(`${base}/trustdex/c/${route}`, { redirect: 'error', signal: AbortSignal.timeout(15_000), ...init });
  return {
    async keys() {
      const response = await call('keys');
      if (!response.ok) throw new Error(`The server answered ${response.status}.`);
      return readJsonResponse(response);
    },
    async setup(body) {
      const response = await call('setup', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
      if (response.status !== 202) throw new Error(`The server answered ${response.status}.`);
    },
    async notify(token, body) {
      const response = await call('notify', { method: 'POST', headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` }, body: JSON.stringify(body) });
      if (response.status !== 202) throw new Error(`The server answered ${response.status}.`);
    },
    // null while there is no answer yet.
    async result(r) {
      if (!R_RE.test(r)) throw new Error('Bad request id.');
      const response = await call(`r/${r}`);
      if (response.status === 404) return null;
      if (!response.ok) throw new Error(`The server answered ${response.status}.`);
      return readJsonResponse(response);
    }
  };
}

// The approval site's passkey keys from GET /trustdex/c/keys, checked and turned into the saved shape.
export function keysFromServer(data, origin) {
  if (!data || data.origin !== origin || data.rp_id !== new URL(origin).hostname) throw new Error('The server named a different approval site.');
  const keys = (Array.isArray(data.keys) ? data.keys : []).slice(0, 10).map((key) => {
    if (key?.alg !== -7 || typeof key.id !== 'string' || !/^[A-Za-z0-9_-]{16,1400}$/.test(key.id)) throw new Error('The server sent a key TrustDex cannot use.');
    const { value, rest } = decodeCbor(fromB64url(key.cose, 'cose'));
    if (rest.length) throw new Error('The server sent a malformed key.');
    const publicKey = coseToJwk(value);
    const spki = crypto.createPublicKey({ key: publicKey, format: 'jwk' }).export({ type: 'spki', format: 'der' });
    if (spki.toString('base64') !== key.spki) throw new Error('The server sent a key whose two forms differ.');
    return { credentialId: key.id, publicKey, signCount: 0, fingerprint: crypto.createHash('sha256').update(spki).digest('hex').slice(0, 16) };
  });
  if (!keys.length) throw new Error('The server has no passkey TrustDex can use.');
  return keys;
}

// The answer shape verifyAssertion reads.
const assertion = (answer) => ({ id: answer?.credentialId, clientDataJSON: answer?.clientDataJSON, authenticatorData: answer?.authenticatorData, signature: answer?.signature });

function requestsFile(stateDir) {
  return path.join(stateDir, REQUESTS_NAME);
}

function readRequests(stateDir, now) {
  try {
    const data = parseJsonLimited(fs.readFileSync(requestsFile(stateDir), 'utf8'));
    return (Array.isArray(data?.requests) ? data.requests : []).filter((entry) => Number(entry.x) + CLOCK_SLACK_MS > now);
  } catch {
    return [];
  }
}

function writeRequests(stateDir, requests) {
  fs.mkdirSync(stateDir, { recursive: true, mode: 0o700 });
  const file = requestsFile(stateDir);
  const temporary = `${file}.${process.pid}.tmp`;
  fs.writeFileSync(temporary, `${JSON.stringify({ requests }, null, 2)}\n`, { mode: 0o600 });
  fs.renameSync(temporary, file);
}

// Asks the phone about one stopped action and waits for the answer. Returns
// 'approved', 'declined', 'refused', 'expired', 'off' or 'gone'. Never approves
// anything that does not verify.
export async function requestRemoteApproval({
  policyDir, stateDir, code, fetchImpl = globalThis.fetch, now = () => Date.now(),
  sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms)), waitMs = WAIT_MS, log = () => {}
}) {
  const config = readRemoteConfig(policyDir);
  if (!config) return 'off';
  const token = readToken(config.files.token);
  let passkeys;
  try {
    passkeys = readPasskeys(config.files.passkeys);
  } catch {
    return 'off';
  }
  if (!token || !passkeys.length) return 'off';
  const store = createApprovalStore(stateDir, { now });
  const pending = store.findPending(code);
  if (!pending) return 'gone';
  const r = b64url(crypto.randomBytes(16));
  const n = b64url(crypto.randomBytes(16));
  const x = Math.floor(Math.min(Number(pending.expiresAt), now() + Math.min(waitMs, WAIT_MS)));
  const fields = { ...safeFields(pending), m: config.label, t: safeValue(code, 't') };
  const challenge = challengeFor(allowFields({ r, n, x, ...fields }));
  writeRequests(stateDir, [...readRequests(stateDir, now()), { code, r, challenge, x }]);
  const link = contractLink(config.approveUrl, 'allow', { r, n, m: fields.m, a: fields.a, p: fields.p, u: fields.u, f: fields.f, t: fields.t, x, k: passkeys.map((key) => key.credentialId).join('.') });
  const server = remoteServer(config.computerUrl, fetchImpl);
  try {
    await server.notify(token, { kind: 'allow', r, link, agent: fields.a, program: fields.p, rule: fields.u, protected: fields.f, expiresAt: x });
  } catch (error) {
    log(`notify failed: ${error.message}`);
    return 'expired';
  }
  const spend = () => writeRequests(stateDir, readRequests(stateDir, now()).filter((entry) => entry.r !== r));
  while (now() < x) {
    await sleep(POLL_MS);
    if (!store.findPending(code)) return 'gone';
    let answer;
    try {
      answer = await server.result(r);
    } catch (error) {
      log(`result fetch failed: ${error.message}`);
      continue;
    }
    if (!answer) continue;
    // The request is spent whatever the answer says.
    spend();
    if (answer.r !== r || answer.kind !== 'allow') return 'refused';
    if (answer.denied === true) return 'declined';
    if (now() > x + CLOCK_SLACK_MS) return 'expired';
    let signer;
    try {
      signer = verifyAssertion(assertion(answer), { challenge, origin: config.origin, rpId: config.rpId, passkeys: readPasskeys(config.files.passkeys) });
    } catch (error) {
      log(`answer refused: ${error.message}`);
      return 'refused';
    }
    writePasskeys(config.files.passkeys, readPasskeys(config.files.passkeys).map((key) => (key.credentialId === signer.credentialId ? signer : key)));
    return store.approve(code) ? 'approved' : 'gone';
  }
  spend();
  return 'expired';
}

// One-time setup: the person, in their own terminal. Fetches The approval site's passkey keys, asks
// the server to send the setup link, waits for the signed answer, checks it with
// those keys, then saves the keys, the notify token and the config.
export async function setupRemoteApproval({
  policyDir, computerUrl, origin, label, platform, clientVersion, fetchImpl = globalThis.fetch,
  now = () => Date.now(), sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms)), waitMs = WAIT_MS,
  onKeys = () => {}, onLink = () => {}
}) {
  const base = parseOrigin(computerUrl);
  const site = parseOrigin(origin, { allowPort: false });
  const m = safeValue(label, 'm');
  const server = remoteServer(base, fetchImpl);
  const data = await server.keys();
  const keys = keysFromServer(data, site);
  const approveUrl = approvePageUrl(data.approve_url, site);
  onKeys(keys.map((key) => key.fingerprint));
  const r = b64url(crypto.randomBytes(16));
  const n = b64url(crypto.randomBytes(16));
  const x = Math.floor(now() + Math.min(waitMs, WAIT_MS));
  const challenge = challengeFor(setupFields({ r, n, m, x }));
  const link = contractLink(approveUrl, 'setup', { r, n, m, x, k: keys.map((key) => key.credentialId).join('.') });
  await server.setup({ r, label: m, platform, client_version: clientVersion, link });
  onLink(link);
  while (now() < x) {
    await sleep(POLL_MS);
    let answer;
    try {
      answer = await server.result(r);
    } catch {
      continue;
    }
    if (!answer) continue;
    if (answer.r !== r || answer.kind !== 'setup') throw new Error('The server sent an answer for another request.');
    const signer = verifyAssertion(assertion(answer), { challenge, origin: site, rpId: new URL(site).hostname, passkeys: keys });
    const files = remoteFiles(policyDir);
    fs.mkdirSync(policyDir, { recursive: true, mode: 0o700 });
    writeToken(files.token, answer.notify_token);
    writePasskeys(files.passkeys, keys.map((key) => {
      const saved = key.credentialId === signer.credentialId ? signer : key;
      return { credentialId: saved.credentialId, publicKey: saved.publicKey, signCount: saved.signCount, name: `approval server ${key.fingerprint}`, addedAt: now() };
    }));
    return writeRemoteConfig(policyDir, { computerUrl: base, origin: site, approveUrl, label: m });
  }
  throw new Error('No answer from the phone in time. Nothing was turned on.');
}
