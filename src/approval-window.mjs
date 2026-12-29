// The approval window: when the hook stops an action, a small local page opens on the
// person's screen. It says in plain words what was stopped and why, and offers
// "Allow once" and "Keep it stopped".
//
// Allowing needs the person's fingerprint, face or device PIN (a passkey made on this
// computer: Windows Hello or Touch ID). A click alone never approves, so a program
// running as the same user (the AI agent included) cannot approve by sending clicks
// or keystrokes to the window or by calling this server: it would need a signature
// from the passkey, which the operating system only gives after the person's own
// fingerprint, face or PIN. The passkey is registered once with
// `trustdex approval-setup`, which refuses to run outside the person's own terminal;
// this server only offers registration when that command started it.
//
// Every request must name the server as Host exactly (localhost:<port>); API requests
// carry a per-run token, which the page gets once by trading the launch code in its
// address. The server listens on 127.0.0.1 only and stops after a short time. If the
// window cannot open or nobody answers, the action simply stays stopped.

import crypto from 'node:crypto';
import http from 'node:http';
import path from 'node:path';

import { canApproveToday, createApprovalStore, defaultStateDir } from './approvals.mjs';
import { HttpError, SECURITY_HEADERS, pendingView, readBody, tokenMatches } from './gui/server.mjs';
import { APPROVAL_PAGE_CSS, APPROVAL_PAGE_HTML, approvalPageJs } from './approval-window-page.mjs';
import { b64url, newChallenge, readPasskeys, verifyAssertion, verifyRegistration, writePasskeys } from './passkey.mjs';

export const LOCAL_PASSKEY_FILE = 'approval-passkeys.json';
export const WINDOW_IDLE_MS = 10 * 60 * 1000;
export const WINDOW_LAUNCH_MS = 2 * 60 * 1000;
const CHALLENGE_MS = 2 * 60 * 1000;
const RP_ID = 'localhost';
const TOKEN_HEADER = 'x-trustdex-token';
const CODE_RE = /^[2-9A-HJ-NP-Z]{8}$/;

export function localPasskeyFile(stateDir) {
  return path.join(stateDir, LOCAL_PASSKEY_FILE);
}

export async function startApprovalWindow({
  stateDir = defaultStateDir(),
  lang = 'en',
  setup = false,
  idleMs = WINDOW_IDLE_MS,
  launchMs = WINDOW_LAUNCH_MS,
  now = () => Date.now()
} = {}) {
  const store = createApprovalStore(stateDir, { now });
  const passkeyFile = localPasskeyFile(stateDir);
  const token = crypto.randomBytes(32).toString('hex');
  let launchCode = crypto.randomBytes(32).toString('hex');
  const launchCodeValue = launchCode;
  const launchExpiresAt = now() + launchMs;
  // One outstanding challenge per purpose; each works once and expires.
  const challenges = new Map();
  const server = http.createServer();
  let port = 0;
  let idleTimer = null;
  let stopping = null;

  const stop = () => {
    if (!stopping) {
      clearTimeout(idleTimer);
      launchCode = null;
      stopping = new Promise((resolve) => {
        server.close(() => resolve());
        server.closeAllConnections?.();
      });
    }
    return stopping;
  };
  const touch = () => {
    clearTimeout(idleTimer);
    idleTimer = setTimeout(stop, idleMs);
    idleTimer.unref?.();
  };
  const passkeys = () => {
    try {
      return readPasskeys(passkeyFile);
    } catch {
      return [];
    }
  };
  const issue = (purpose, meta = {}) => {
    const challenge = newChallenge();
    challenges.set(purpose, { challenge, expiresAt: now() + CHALLENGE_MS, ...meta });
    return challenge;
  };
  const take = (purpose) => {
    const entry = challenges.get(purpose);
    challenges.delete(purpose);
    if (!entry || entry.expiresAt <= now()) throw new HttpError(400, 'The request expired. Press the button again.');
    return entry;
  };
  const pendingEntry = (body) => {
    const code = String(body.code || '');
    const entry = CODE_RE.test(code) ? store.findPending(code) : null;
    if (!entry) throw new HttpError(404, 'This action is no longer waiting.');
    return entry;
  };
  const parseScope = (body) => {
    const scope = body?.scope === undefined ? 'once' : body.scope;
    if (scope !== 'once' && scope !== 'today') throw new HttpError(400, 'Invalid approval scope.');
    return scope;
  };
  const origin = () => `http://${RP_ID}:${port}`;

  const routes = {
    'GET /api/state': () => ({
      lang,
      setup,
      passkey: passkeys().length > 0,
      pending: pendingView(store.listPending())
    }),
    'POST /api/allow/start': (body) => {
      const entry = pendingEntry(body);
      const scope = parseScope(body);
      if (scope === 'today' && !canApproveToday(entry)) {
        throw new HttpError(403, 'This kind of action can only be allowed once.');
      }
      const keys = passkeys();
      if (!keys.length) throw new HttpError(409, 'No fingerprint or PIN is registered for approvals yet.');
      return { challenge: issue(`allow:${entry.code}`, { scope }), scope, rpId: RP_ID, credentialIds: keys.map((key) => key.credentialId) };
    },
    'POST /api/allow/finish': (body) => {
      const entry = pendingEntry(body);
      const scope = parseScope(body);
      const issued = take(`allow:${entry.code}`);
      if (issued.scope !== scope) throw new HttpError(403, 'Approval scope does not match the signed request.');
      if (scope === 'today' && !canApproveToday(entry)) {
        throw new HttpError(403, 'This kind of action can only be allowed once.');
      }
      const keys = passkeys();
      let signed;
      try {
        signed = verifyAssertion(body.assertion, { challenge: issued.challenge, origin: origin(), rpId: RP_ID, passkeys: keys });
      } catch (error) {
        throw new HttpError(403, `Not approved: ${error.message}`);
      }
      writePasskeys(passkeyFile, keys.map((key) => (key.credentialId === signed.credentialId ? signed : key)));
      const approved = store.approve(entry.code, { scope });
      if (!approved) throw new HttpError(404, 'This action is no longer waiting.');
      return { approved: entry.code, scope: approved.scope, expiresAt: approved.approvedExpiresAt };
    },
    'POST /api/decline': (body) => {
      const code = String(body.code || '');
      return { declined: store.decline(code) };
    },
    'POST /api/quit': () => {
      setImmediate(stop);
      return { stopped: true };
    }
  };
  if (setup) {
    routes['POST /api/register/start'] = () => ({
      challenge: issue('register'), rpId: RP_ID, userId: b64url(crypto.randomBytes(16))
    });
    routes['POST /api/register/finish'] = (body) => {
      const { challenge } = take('register');
      let made;
      try {
        made = verifyRegistration(body.attestation, { challenge, origin: origin(), rpId: RP_ID });
      } catch (error) {
        throw new HttpError(400, `Not registered: ${error.message}`);
      }
      const keys = passkeys().filter((key) => key.credentialId !== made.credentialId);
      writePasskeys(passkeyFile, [...keys, { ...made, name: 'This computer', addedAt: now() }]);
      return { registered: true };
    };
  }
  const knownPaths = new Set(Object.keys(routes).map((key) => key.split(' ')[1]));
  const page = {
    '/': ['text/html; charset=utf-8', APPROVAL_PAGE_HTML],
    '/approval.css': ['text/css; charset=utf-8', APPROVAL_PAGE_CSS],
    '/approval.js': ['text/javascript; charset=utf-8', approvalPageJs()]
  };

  server.on('request', async (request, response) => {
    const send = (status, body, type = 'application/json; charset=utf-8') => {
      const payload = type.startsWith('application/json') ? JSON.stringify(body) : body;
      response.writeHead(status, { ...SECURITY_HEADERS, 'Content-Type': type, 'Content-Length': Buffer.byteLength(payload) });
      response.end(payload);
    };
    try {
      const expectedHost = `${RP_ID}:${port}`;
      if (request.headers.host !== expectedHost) throw new HttpError(421, 'Wrong host.');
      const requestOrigin = request.headers.origin;
      if (requestOrigin !== undefined && requestOrigin !== origin()) throw new HttpError(403, 'Wrong origin.');
      const site = request.headers['sec-fetch-site'];
      if (site !== undefined && site !== 'same-origin' && site !== 'none') throw new HttpError(403, 'Cross-site request.');
      const url = new URL(request.url, origin());
      const method = request.method;
      if (Object.hasOwn(page, url.pathname)) {
        if (method !== 'GET') throw new HttpError(405, 'Method not allowed.');
        const [type, body] = page[url.pathname];
        return send(200, body, type);
      }
      if (!url.pathname.startsWith('/api/')) throw new HttpError(404, 'Not found.');
      if (url.pathname === '/api/session') {
        if (method !== 'POST') throw new HttpError(405, 'Method not allowed.');
        if (requestOrigin !== origin()) throw new HttpError(403, 'Wrong origin.');
        const body = await readBody(request);
        const valid = launchCode !== null && now() < launchExpiresAt && tokenMatches(body.code, launchCode);
        if (!valid) throw new HttpError(403, 'This window address works once.');
        launchCode = null;
        touch();
        return send(200, { token });
      }
      if (!tokenMatches(request.headers[TOKEN_HEADER], token)) throw new HttpError(401, 'Not signed in to this window.');
      const handler = routes[`${method} ${url.pathname}`];
      if (!handler) throw new HttpError(knownPaths.has(url.pathname) ? 405 : 404, knownPaths.has(url.pathname) ? 'Method not allowed.' : 'Not found.');
      let body = {};
      if (method === 'POST') {
        if (requestOrigin !== origin()) throw new HttpError(403, 'Wrong origin.');
        body = await readBody(request);
      }
      touch();
      return send(200, await handler(body));
    } catch (error) {
      if (error instanceof HttpError) return send(error.status, { error: error.message });
      return send(500, { error: 'Something went wrong.' });
    }
  });

  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen({ port: 0, host: '127.0.0.1', exclusive: true }, () => {
      server.off('error', reject);
      resolve();
    });
  });
  port = server.address().port;
  touch();
  const closed = new Promise((resolve) => server.once('close', resolve));
  return { server, port, token, launchCode: launchCodeValue, url: `${origin()}/#${launchCodeValue}`, stop, closed };
}
