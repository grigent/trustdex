// Passkey (WebAuthn) approvals for the Slack approver: approve from a phone with
// Face ID or Touch ID instead of typing a 6-digit code.
//
// The person deploys a small page of their own (examples/passkey-worker) on a free
// Cloudflare Worker. The approver puts a link to that page in the Slack message;
// the page asks the phone for a passkey signature over a random challenge and
// hands the result back to the Worker, and the approver fetches it. The Worker is
// only a mailbox: every signature is checked here, on the computer, against the
// public keys saved by `slack-approver --setup-passkey`. A Worker that lies can
// withhold or garble a result, but cannot make one that verifies.
//
// Only ES256 keys (what phones and password managers create) are accepted, and
// every signature must say the person was verified (Face ID, Touch ID or the
// device passcode), not only present.

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { parseJsonLimited } from './safe-json.mjs';

export const PASSKEY_FILE_NAME = 'slack-approver-passkeys.json';
export const REQUEST_ID_RE = /^[A-Za-z0-9_-]{22}$/;
const MAX_RESULT_BYTES = 16 * 1024;
const MAX_PASSKEYS = 10;
const FLAG_USER_PRESENT = 0x01;
const FLAG_USER_VERIFIED = 0x04;
const FLAG_ATTESTED_DATA = 0x40;
const COSE_ALG_ES256 = -7;

export const b64url = (buffer) => Buffer.from(buffer).toString('base64url');

export function fromB64url(text, what = 'value') {
  if (typeof text !== 'string' || !/^[A-Za-z0-9_-]*$/.test(text)) throw new Error(`${what} is not base64url.`);
  return Buffer.from(text, 'base64url');
}

export const newRequestId = () => b64url(crypto.randomBytes(16));
export const newChallenge = () => b64url(crypto.randomBytes(32));

// The page origin must be a bare https origin; the passkey's relying party is its host.
export function parsePasskeyOrigin(value) {
  let url;
  try {
    url = new URL(String(value));
  } catch {
    throw new Error('passkeyOrigin must be an https URL.');
  }
  if (url.protocol !== 'https:' || url.username || url.password || url.port || url.search || url.hash ||
      (url.pathname !== '/' && url.pathname !== '') || String(value).replace(/\/$/, '') !== url.origin) {
    throw new Error('passkeyOrigin must be a bare https origin, such as https://approve.example.com');
  }
  return { origin: url.origin, rpId: url.hostname };
}

// Just enough CBOR (RFC 8949) for WebAuthn attestation objects and COSE keys:
// unsigned and negative integers, byte and text strings, arrays and maps.
// Anything else fails.
export function decodeCbor(buffer) {
  let offset = 0;
  const need = (count) => {
    if (offset + count > buffer.length) throw new Error('CBOR is truncated.');
  };
  const length = (info) => {
    if (info < 24) return info;
    const size = { 24: 1, 25: 2, 26: 4 }[info];
    if (!size) throw new Error('Unsupported CBOR length.');
    need(size);
    const value = buffer.readUIntBE(offset, size);
    offset += size;
    return value;
  };
  const item = (depth) => {
    if (depth > 8) throw new Error('CBOR is nested too deeply.');
    need(1);
    const head = buffer[offset++];
    const major = head >> 5;
    const value = length(head & 31);
    if (major === 0) return value;
    if (major === 1) return -1 - value;
    if (major === 2 || major === 3) {
      need(value);
      const bytes = buffer.subarray(offset, offset + value);
      offset += value;
      return major === 2 ? Buffer.from(bytes) : bytes.toString('utf8');
    }
    if (major === 4) return Array.from({ length: value }, () => item(depth + 1));
    if (major === 5) {
      const map = new Map();
      for (let i = 0; i < value; i += 1) {
        const key = item(depth + 1);
        if (map.has(key)) throw new Error('CBOR map has a repeated key.');
        map.set(key, item(depth + 1));
      }
      return map;
    }
    throw new Error('Unsupported CBOR type.');
  };
  const result = item(0);
  return { value: result, rest: buffer.subarray(offset) };
}

export function coseToJwk(cose) {
  if (!(cose instanceof Map)) throw new Error('The passkey public key is not a COSE key.');
  if (cose.get(1) !== 2 || cose.get(3) !== COSE_ALG_ES256 || cose.get(-1) !== 1) {
    throw new Error('Only ES256 (P-256) passkeys are supported.');
  }
  const x = cose.get(-2);
  const y = cose.get(-3);
  if (!Buffer.isBuffer(x) || !Buffer.isBuffer(y) || x.length !== 32 || y.length !== 32) throw new Error('The passkey public key is malformed.');
  const jwk = { kty: 'EC', crv: 'P-256', x: b64url(x), y: b64url(y) };
  crypto.createPublicKey({ key: jwk, format: 'jwk' });
  return jwk;
}

export function parseAuthData(data, { expectCredential = false } = {}) {
  if (!Buffer.isBuffer(data) || data.length < 37) throw new Error('Authenticator data is too short.');
  const out = { rpIdHash: data.subarray(0, 32), flags: data[32], signCount: data.readUInt32BE(33) };
  if (expectCredential) {
    if (!(out.flags & FLAG_ATTESTED_DATA) || data.length < 55) throw new Error('Authenticator data has no credential.');
    const idLength = data.readUInt16BE(53);
    if (idLength < 16 || idLength > 1023 || data.length < 55 + idLength) throw new Error('Credential id is malformed.');
    out.credentialId = data.subarray(55, 55 + idLength);
    const { value, rest } = decodeCbor(data.subarray(55 + idLength));
    if (rest.length) throw new Error('Authenticator data has trailing bytes.');
    out.publicKey = coseToJwk(value);
  }
  return out;
}

function checkClientData(clientDataJSON, { type, challenge, origin }) {
  let data;
  try {
    data = JSON.parse(clientDataJSON.toString('utf8'));
  } catch {
    throw new Error('Client data is not JSON.');
  }
  if (data.type !== type) throw new Error('Client data has the wrong type.');
  if (data.challenge !== challenge) throw new Error('Client data answers a different challenge.');
  if (data.origin !== origin) throw new Error('Client data comes from a different page.');
  if (data.crossOrigin === true) throw new Error('Client data comes from a frame.');
}

function checkFlags(auth, rpId) {
  const expected = crypto.createHash('sha256').update(rpId).digest();
  if (!crypto.timingSafeEqual(auth.rpIdHash, expected)) throw new Error('The passkey belongs to a different site.');
  if (!(auth.flags & FLAG_USER_PRESENT)) throw new Error('The passkey did not see the person.');
  if (!(auth.flags & FLAG_USER_VERIFIED)) throw new Error('The passkey did not verify the person (Face ID, Touch ID or passcode).');
}

// Checks a new passkey made on the setup page and returns what to save.
export function verifyRegistration(result, { challenge, origin, rpId }) {
  const clientDataJSON = fromB64url(result?.clientDataJSON, 'clientDataJSON');
  checkClientData(clientDataJSON, { type: 'webauthn.create', challenge, origin });
  const { value: attestation, rest } = decodeCbor(fromB64url(result?.attestationObject, 'attestationObject'));
  if (rest.length || !(attestation instanceof Map) || !Buffer.isBuffer(attestation.get('authData'))) {
    throw new Error('Attestation object is malformed.');
  }
  const auth = parseAuthData(attestation.get('authData'), { expectCredential: true });
  checkFlags(auth, rpId);
  return { credentialId: b64url(auth.credentialId), publicKey: auth.publicKey, signCount: auth.signCount };
}

// Checks a signature from the approval page against the saved passkeys. Returns
// the passkey that signed, with its new counter.
export function verifyAssertion(result, { challenge, origin, rpId, passkeys }) {
  const credentialId = String(result?.id || '');
  const passkey = (passkeys || []).find((candidate) => candidate.credentialId === credentialId);
  if (!passkey) throw new Error('Signed by a passkey that is not registered here.');
  const clientDataJSON = fromB64url(result?.clientDataJSON, 'clientDataJSON');
  checkClientData(clientDataJSON, { type: 'webauthn.get', challenge, origin });
  const authData = fromB64url(result?.authenticatorData, 'authenticatorData');
  const auth = parseAuthData(authData);
  checkFlags(auth, rpId);
  const signed = Buffer.concat([authData, crypto.createHash('sha256').update(clientDataJSON).digest()]);
  const key = crypto.createPublicKey({ key: passkey.publicKey, format: 'jwk' });
  let valid = false;
  try {
    valid = crypto.verify('sha256', signed, { key, dsaEncoding: 'der' }, fromB64url(result?.signature, 'signature'));
  } catch {
    valid = false;
  }
  if (!valid) throw new Error('The passkey signature is not valid.');
  // Synced passkeys (iCloud Keychain, Google Password Manager) always report 0.
  // A counter that goes backwards means a cloned key.
  if ((auth.signCount !== 0 || passkey.signCount !== 0) && auth.signCount <= passkey.signCount) {
    throw new Error('The passkey counter went backwards.');
  }
  return { ...passkey, signCount: auth.signCount };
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
    const data = JSON.parse(fs.readFileSync(fd, 'utf8'));
    if (!Array.isArray(data?.passkeys)) throw new Error('The passkey file is invalid.');
    return data.passkeys.map((entry) => {
      if (typeof entry?.credentialId !== 'string' || !/^[A-Za-z0-9_-]{16,1400}$/.test(entry.credentialId)) {
        throw new Error('The passkey file has an invalid credential id.');
      }
      crypto.createPublicKey({ key: entry.publicKey, format: 'jwk' });
      if (entry.publicKey.kty !== 'EC' || entry.publicKey.crv !== 'P-256') throw new Error('The passkey file has a non-P-256 key.');
      return {
        credentialId: entry.credentialId,
        publicKey: { kty: 'EC', crv: 'P-256', x: entry.publicKey.x, y: entry.publicKey.y },
        signCount: Number.isInteger(entry.signCount) && entry.signCount >= 0 ? entry.signCount : 0,
        name: typeof entry.name === 'string' ? entry.name.slice(0, 40) : '',
        addedAt: Number(entry.addedAt) || 0
      };
    });
  } finally {
    fs.closeSync(fd);
  }
}

export function writePasskeys(file, passkeys) {
  if (passkeys.length > MAX_PASSKEYS) throw new Error(`At most ${MAX_PASSKEYS} passkeys can be registered.`);
  fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
  const temporary = `${file}.${process.pid}.${crypto.randomBytes(4).toString('hex')}.tmp`;
  fs.writeFileSync(temporary, `${JSON.stringify({ passkeys }, null, 2)}\n`, { mode: 0o600, flag: 'wx' });
  fs.renameSync(temporary, file);
}

// Approval and setup links. Everything after # stays in the phone's browser and
// is never sent to the Worker.
export function approvalLink(origin, { requestId, challenge, credentialIds, code }) {
  const params = new URLSearchParams({ r: requestId, c: challenge, k: credentialIds.join('.'), t: code });
  return `${origin}/approve#${params}`;
}

export function registrationLink(origin, { requestId, challenge, userId, name }) {
  const params = new URLSearchParams({ r: requestId, c: challenge, u: userId, n: name });
  return `${origin}/register#${params}`;
}

// Fetches what the page left for a request. Returns null while there is nothing yet.
export function passkeyRelay(origin, fetchImpl = globalThis.fetch) {
  // Defense in depth: the origin comes from a config file, so validate it here
  // at the fetch site too, not only where the config is parsed. Otherwise file
  // data flows into an outbound request (CodeQL js/file-access-to-http).
  const { origin: validatedOrigin } = parsePasskeyOrigin(origin);
  return {
    async fetchResult(requestId) {
      if (!REQUEST_ID_RE.test(requestId)) throw new Error('Bad passkey request id.');
      const response = await fetchImpl(`${validatedOrigin}/r/${requestId}`, {
        method: 'GET',
        redirect: 'error',
        signal: AbortSignal.timeout(15_000)
      });
      if (response.status === 404) return null;
      if (!response.ok) throw new Error(`Passkey page answered ${response.status}.`);
      const text = await response.text();
      if (text.length > MAX_RESULT_BYTES) throw new Error('Passkey result is too large.');
      const data = parseJsonLimited(text);
      return data && typeof data === 'object' && !Array.isArray(data) ? data : null;
    }
  };
}
