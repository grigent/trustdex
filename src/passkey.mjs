// Passkey (Face ID, Touch ID, Windows Hello) approvals for the Slack approver.
//
// The approver links each waiting action to a small approval page (the "relay",
// examples/passkey-relay, which you host yourself). The page asks the phone for a
// passkey signature over a challenge made from the action's request id, a random
// nonce and the summary the page shows, and hands the signed answer back to the
// relay. The approver fetches it and checks it here, on the computer, against the
// public keys in the passkey file. The relay only carries messages: it holds no key
// and cannot approve anything, and a changed summary changes the challenge, so a
// page that shows something else gets a signature the approver refuses.
//
// What an agent cannot do: produce a passkey signature. That needs the phone and
// the owner's face or fingerprint (userVerification "required", flag UV).

import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';

export const PASSKEY_FILE_NAME = 'slack-approver-passkeys.json';
const ID_RE = /^[A-Za-z0-9_-]{22,64}$/;
const B64U_RE = /^[A-Za-z0-9_-]*$/;
const FLAG_UP = 0x01;
const FLAG_UV = 0x04;
const FLAG_AT = 0x40;
const ALGS = new Set([-7, -257]);

const sha256 = (data) => crypto.createHash('sha256').update(data).digest();

function fromB64u(value, name, max = 4096) {
  if (typeof value !== 'string' || !B64U_RE.test(value) || value.length > max) throw new Error(`Passkey ${name} is not base64url.`);
  return Buffer.from(value, 'base64url');
}

export const randomId = () => crypto.randomBytes(18).toString('base64url');

// The page computes the same with SubtleCrypto. Fields are joined with newlines;
// the summary is last, so it can hold anything but cannot shift the other fields.
export function passkeyChallenge(kind, fields) {
  if (!['approve', 'register'].includes(kind)) throw new Error('Unknown passkey challenge kind.');
  return sha256([`trustdex-passkey-${kind}-v1`, ...fields].join('\n')).toString('base64url');
}

export function parseRelayUrl(value) {
  let url;
  try {
    url = new URL(String(value));
  } catch {
    throw new Error('passkeyRelay must be an https URL.');
  }
  if (url.protocol !== 'https:' || url.username || url.password || url.port || url.search || url.hash || (url.pathname !== '/' && url.pathname !== '')) {
    throw new Error('passkeyRelay must be a plain https origin, like https://approve.example.com');
  }
  return { origin: url.origin, rpId: url.hostname };
}

// The link carries everything the page shows in the URL fragment, which browsers
// do not send to the relay.
export function approvalLink(relay, { id, nonce, summary, credentials = [], language = 'en' }) {
  const data = { m: 'a', id, n: nonce, s: summary, c: credentials.map((item) => item.id), l: language };
  return `${relay.origin}/#${Buffer.from(JSON.stringify(data)).toString('base64url')}`;
}

export function registerLink(relay, { id, nonce, language = 'en' }) {
  return `${relay.origin}/#${Buffer.from(JSON.stringify({ m: 'r', id, n: nonce, l: language })).toString('base64url')}`;
}

function checkClientData(bytes, type, challenge, relay) {
  let data;
  try {
    data = JSON.parse(bytes.toString('utf8'));
  } catch {
    throw new Error('Passkey client data is not JSON.');
  }
  if (data.type !== type) throw new Error('Passkey answer has the wrong type.');
  if (data.challenge !== challenge) throw new Error('Passkey answer is for another request.');
  if (data.origin !== relay.origin || data.crossOrigin === true) throw new Error('Passkey answer came from another site.');
}

function checkAuthData(authData, relay, { attested = false } = {}) {
  if (authData.length < 37) throw new Error('Passkey authenticator data is too short.');
  if (!authData.subarray(0, 32).equals(sha256(relay.rpId))) throw new Error('Passkey is for another site.');
  const flags = authData[32];
  if (!(flags & FLAG_UP) || !(flags & FLAG_UV)) throw new Error('Passkey was used without Face ID, fingerprint or device PIN.');
  if (attested && !(flags & FLAG_AT)) throw new Error('Passkey registration has no credential data.');
  return { flags, signCount: authData.readUInt32BE(33) };
}

function publicKeyFor(credential) {
  const key = crypto.createPublicKey({ key: fromB64u(credential.publicKey, 'public key'), format: 'der', type: 'spki' });
  const type = key.asymmetricKeyType;
  if (credential.alg === -7 && !(type === 'ec' && key.asymmetricKeyDetails?.namedCurve === 'prime256v1')) throw new Error('Passkey key is not P-256.');
  if (credential.alg === -257 && type !== 'rsa') throw new Error('Passkey key is not RSA.');
  return key;
}

export function passkeyFingerprint(publicKey) {
  return sha256(fromB64u(publicKey, 'public key')).toString('hex').slice(0, 8).toUpperCase().replace(/(.{4})/, '$1-');
}

// Returns the id of the passkey that signed, or throws.
export function verifyAssertion({ relay, challenge, credentials, answer }) {
  if (!answer || answer.type !== 'get') throw new Error('Not a passkey approval.');
  const credential = credentials.find((item) => item.id === answer.credentialId);
  if (!credential) throw new Error('Unknown passkey.');
  const clientData = fromB64u(answer.clientDataJSON, 'client data');
  checkClientData(clientData, 'webauthn.get', challenge, relay);
  const authData = fromB64u(answer.authenticatorData, 'authenticator data');
  checkAuthData(authData, relay);
  const signature = fromB64u(answer.signature, 'signature', 1024);
  const signed = Buffer.concat([authData, sha256(clientData)]);
  const key = publicKeyFor(credential);
  const ok = credential.alg === -7
    ? crypto.verify('sha256', signed, { key, dsaEncoding: 'der' }, signature)
    : crypto.verify('sha256', signed, key, signature);
  if (!ok) throw new Error('Passkey signature does not match.');
  return credential.id;
}

// Checks a registration answer and returns the passkey to store.
export function verifyRegistration({ relay, challenge, answer }) {
  if (!answer || answer.type !== 'create') throw new Error('Not a passkey registration.');
  if (!ID_RE.test(String(answer.credentialId || '')) && !/^[A-Za-z0-9_-]{16,1400}$/.test(String(answer.credentialId || ''))) {
    throw new Error('Passkey id is not valid.');
  }
  if (!ALGS.has(answer.alg)) throw new Error('Passkey uses an unsupported algorithm.');
  checkClientData(fromB64u(answer.clientDataJSON, 'client data'), 'webauthn.create', challenge, relay);
  const authData = fromB64u(answer.authenticatorData, 'authenticator data');
  checkAuthData(authData, relay, { attested: true });
  // The credential id in the authenticator data must be the one reported.
  if (authData.length < 55) throw new Error('Passkey registration has no credential data.');
  const idLength = authData.readUInt16BE(53);
  const credentialId = authData.subarray(55, 55 + idLength);
  if (credentialId.length !== idLength || credentialId.toString('base64url') !== answer.credentialId) {
    throw new Error('Passkey id does not match the authenticator data.');
  }
  const credential = { id: answer.credentialId, publicKey: answer.publicKey, alg: answer.alg };
  publicKeyFor(credential);
  return credential;
}

export function readPasskeys(file) {
  let fd;
  try {
    fd = fs.openSync(file, fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW ?? 0));
  } catch (error) {
    if (error.code === 'ENOENT') return [];
    throw error;
  }
  try {
    const stat = fs.fstatSync(fd);
    if (!stat.isFile()) throw new Error('The passkey file must be a regular file.');
    if (process.platform !== 'win32' &&
        ((stat.mode & 0o022) !== 0 || (typeof process.getuid === 'function' && stat.uid !== process.getuid()))) {
      throw new Error('The passkey file must be owned by you and writable only by you.');
    }
    const data = JSON.parse(fs.readFileSync(fd, 'utf8').replace(/^﻿/, ''));
    if (!Array.isArray(data?.passkeys)) throw new Error('The passkey file has no "passkeys" list.');
    return data.passkeys.map((item) => {
      if (!item || typeof item.id !== 'string' || typeof item.publicKey !== 'string' || !ALGS.has(item.alg)) {
        throw new Error('The passkey file has an invalid entry.');
      }
      publicKeyFor(item);
      return { id: item.id, publicKey: item.publicKey, alg: item.alg, name: String(item.name || '') };
    });
  } finally {
    fs.closeSync(fd);
  }
}

export function addPasskey(file, credential, name = '') {
  const passkeys = readPasskeys(file).filter((item) => item.id !== credential.id);
  passkeys.push({ ...credential, name, added: new Date().toISOString() });
  fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
  const temporary = `${file}.${process.pid}.${crypto.randomBytes(4).toString('hex')}.tmp`;
  fs.writeFileSync(temporary, `${JSON.stringify({ passkeys }, null, 2)}\n`, { mode: 0o600, flag: 'wx' });
  fs.renameSync(temporary, file);
  return passkeys.length;
}

// Reads what the page handed to the relay for one request id. Anyone holding the
// link could post there, so every answer is checked before it counts.
export function relayClient(relay, fetchImpl = globalThis.fetch) {
  return {
    async answers(id) {
      if (!ID_RE.test(id)) throw new Error('Bad relay id.');
      const response = await fetchImpl(`${relay.origin}/r/${id}`, { headers: { accept: 'application/json' }, redirect: 'error' });
      if (response.status === 404) return [];
      if (!response.ok) throw new Error(`Passkey relay answered ${response.status}.`);
      const text = await response.text();
      if (text.length > 64 * 1024) throw new Error('Passkey relay answer is too large.');
      const data = JSON.parse(text);
      return Array.isArray(data?.answers) ? data.answers.slice(0, 10) : [];
    }
  };
}
