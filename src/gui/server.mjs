// `trustdex gui`: a small local web screen for people who do not use a terminal.
//
// The server runs inside the trustdex command, uses only Node's built-in http
// module, and serves a page with no remote assets. It can only check and add
// protection, never weaken it:
//   - read: doctor, actions waiting for approval (as `allow-once --list` shows
//     them), the plan for setting up an agent
//   - act: doctor --test, set up one agent (the same plan as `trustdex init`,
//     shown first and applied only with the plan's one-time id), scan a folder
//     (read-only), quit
// There is no route to uninstall, approve a stopped action, change the policy
// or switch a hook off; unknown routes answer 404. It can open the approval window,
// where allowing needs the person's fingerprint, face or PIN.
//
// Every request must name the server as Host exactly (127.0.0.1:<port>, against
// DNS rebinding). API requests must carry the per-run token in a header (compared
// in constant time), and POST requests must come from the page's own Origin with
// a small JSON body. The token itself never appears in an address: the printed
// address carries a separate launch code that works once, within a minute, and
// the page trades it for the token (POST /api/session). The server listens on
// 127.0.0.1 only and stops after a time without authenticated requests.

import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';

import { canApproveToday, createApprovalStore, defaultStateDir } from '../approvals.mjs';
import { compareVersions, doctorJson, installedVersions, runDoctor } from '../doctor.mjs';
import { AGENTS, applyInit, describePlan, detectAgents, planInit } from '../init.mjs';
import { scanRepository } from '../scan-repo.mjs';
import { SIGNAL_LABELS } from '../slack-approver.mjs';
import { PAGE_CSS, PAGE_HTML, PAGE_JS } from './page.mjs';
import { openApprovalWindow } from '../cli/approval-window.mjs';
import { parseJsonLimited } from '../safe-json.mjs';

export const IDLE_MS = 30 * 60 * 1000;
export const MAX_BODY_BYTES = 16 * 1024;
export const LAUNCH_MS = 60 * 1000;
export const MAX_PLANS = 10;
const PLAN_TTL_MS = 10 * 60 * 1000;
const TOKEN_HEADER = 'x-trustdex-token';

export const SECURITY_HEADERS = {
  'Content-Security-Policy': "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
  'X-Frame-Options': 'DENY',
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'no-referrer',
  'Cross-Origin-Opener-Policy': 'same-origin',
  'Cross-Origin-Resource-Policy': 'same-origin',
  'Cache-Control': 'no-store'
};

const STATIC = {
  '/': ['text/html; charset=utf-8', PAGE_HTML],
  '/app.js': ['text/javascript; charset=utf-8', PAGE_JS],
  '/app.css': ['text/css; charset=utf-8', PAGE_CSS]
};

// Constant-time comparison of a presented token with the real one. Both are
// hashed first so their lengths match and the length itself is not compared.
export function tokenMatches(presented, token) {
  if (typeof presented !== 'string') return false;
  const a = crypto.createHash('sha256').update(presented).digest();
  const b = crypto.createHash('sha256').update(token).digest();
  return crypto.timingSafeEqual(a, b);
}

export class HttpError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

export function readBody(request) {
  return new Promise((resolve, reject) => {
    const type = String(request.headers['content-type'] || '').split(';')[0].trim().toLowerCase();
    if (type !== 'application/json') return reject(new HttpError(415, 'JSON body required.'));
    const declared = Number(request.headers['content-length'] || 0);
    if (declared > MAX_BODY_BYTES) return reject(new HttpError(413, 'Body too large.'));
    const chunks = [];
    let size = 0;
    request.on('data', (chunk) => {
      size += chunk.length;
      if (size > MAX_BODY_BYTES) {
        reject(new HttpError(413, 'Body too large.'));
        request.destroy();
        return;
      }
      chunks.push(chunk);
    });
    request.on('end', () => {
      const text = Buffer.concat(chunks).toString('utf8');
      if (!text) return resolve({});
      try {
        const value = parseJsonLimited(text);
        if (!value || typeof value !== 'object' || Array.isArray(value)) throw new Error('not an object');
        resolve(value);
      } catch {
        reject(new HttpError(400, 'Invalid JSON body.'));
      }
    });
    request.on('error', reject);
  });
}

// A Claude Code hook that already denies risky actions (init --strict) stays strict.
function existingStrictHook(settingsPath) {
  try {
    const settings = parseJsonLimited(fs.readFileSync(settingsPath, 'utf8'));
    return Object.values(settings?.hooks || {}).flat()
      .flatMap((group) => (Array.isArray(group?.hooks) ? group.hooks : []))
      .some((hook) => /trustdex\.mjs['"]?\s+claude-hook/.test(String(hook?.command || '')) && /--on-risk\s+deny\b/.test(String(hook.command)));
  } catch {
    return false;
  }
}

// Only the fields `trustdex allow-once --list` prints: code, expiry, and per item
// its name, signals and reasons.
export function pendingView(entries) {
  const strings = (list) => (Array.isArray(list) ? list.filter((value) => typeof value === 'string') : []);
  const text = (value, limit) => (typeof value === 'string' ? value.slice(0, limit) : null);
  return entries.map((entry) => ({
    code: String(entry.code),
    expiresAt: Number(entry.expiresAt),
    canAllowToday: canApproveToday(entry),
    agent: text(entry.context?.agent, 30),
    cwd: text(entry.context?.cwd, 200),
    items: (Array.isArray(entry.summary) ? entry.summary : []).map((item) => {
      const signals = strings(item?.signals);
      return {
        name: String(item?.name ?? ''),
        signals,
        labelsKo: signals.map((signal) => SIGNAL_LABELS.ko[signal]).filter(Boolean),
        reasons: strings(item?.reasons),
        program: text(item?.detail?.program, 60),
        match: text(item?.detail?.match, 160)
      };
    })
  }));
}

function resolveFolder(input, home, platform) {
  if (typeof input !== 'string' || !input.trim() || input.length > 4096 || input.includes('\0')) {
    throw new HttpError(400, 'Type a folder path.');
  }
  const text = input.trim();
  const expanded = text === '~' ? home : /^~[\\/]/.test(text) ? path.join(home, text.slice(2)) : text;
  const folder = path.resolve(home, expanded);
  // Only folders inside the home folder, compared after following links.
  let real;
  let realHome;
  try {
    realHome = fs.realpathSync.native(home);
    real = fs.realpathSync.native(folder);
  } catch (error) {
    throw new HttpError(400, error.code === 'ENOENT' ? 'Folder not found.' : error.code === 'EACCES' ? 'Folder cannot be read.' : 'Not a folder that can be scanned.');
  }
  const fold = (value) => (platform === 'win32' ? value.toLowerCase() : value);
  const base = fold(realHome.endsWith(path.sep) ? realHome : realHome + path.sep);
  if (fold(real) !== fold(realHome) && !fold(real).startsWith(base)) {
    throw new HttpError(400, 'Only folders inside your home folder can be scanned.');
  }
  return { folder, real };
}

export async function startGuiServer({
  home,
  platform = process.platform,
  env = process.env,
  gitBash = undefined,
  sourceRoot,
  version,
  nodePath = process.execPath,
  stateDir = defaultStateDir(home),
  lang = 'en',
  idleMs = IDLE_MS,
  launchMs = LAUNCH_MS
}) {
  const token = crypto.randomBytes(32).toString('hex');
  // The code in the printed address: traded once for the token, then gone.
  let launchCode = crypto.randomBytes(32).toString('hex');
  const launchCodeValue = launchCode;
  const launchExpiresAt = Date.now() + launchMs;
  const launchTimer = setTimeout(() => { launchCode = null; }, launchMs);
  launchTimer.unref?.();
  const plans = new Map();
  const server = http.createServer();
  let port = 0;
  let idleTimer = null;
  let stopping = null;

  const stop = () => {
    if (!stopping) {
      clearTimeout(idleTimer);
      clearTimeout(launchTimer);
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

  // Checked when the plan is made and again right before it is applied.
  const refuseOlderCopy = () => {
    const newest = installedVersions(home, platform).at(-1);
    if (newest && compareVersions(newest, version) > 0) {
      throw new HttpError(409, `A newer TrustDex (${newest}) is already installed. Open the screen from that one: ~/.local/bin/trustdex gui`);
    }
  };
  const claudeStrict = () => existingStrictHook(path.join(home, ...AGENTS.claude.settings));

  const doctor = (test) => doctorJson(runDoctor({ home, platform, test, gitBash, env }));

  const routes = {
    'GET /api/info': () => ({
      version, lang, platform,
      agents: detectAgents(home, { platform }).map((agent) => ({ agent, name: AGENTS[agent].name }))
    }),
    'GET /api/doctor': () => doctor(false),
    'POST /api/doctor/test': () => doctor(true),
    'GET /api/pending': () => ({ pending: pendingView(createApprovalStore(stateDir).listPending()) }),
    'POST /api/setup/plan': (body) => {
      const agent = body.agent;
      if (typeof agent !== 'string' || !Object.hasOwn(AGENTS, agent)) throw new HttpError(400, 'Unknown agent.');
      refuseOlderCopy();
      let onRisk = body.strict === true ? 'deny' : 'ask';
      const keptStrict = agent === 'claude' && onRisk === 'ask' && claudeStrict();
      if (keptStrict) onRisk = 'deny';
      let plan;
      try {
        plan = planInit({ home, sourceRoot, version, nodePath, onRisk, platform, gitBash: gitBash ?? null, agent });
      } catch (error) {
        throw new HttpError(409, error.message);
      }
      const planId = crypto.randomBytes(16).toString('hex');
      for (const [id, entry] of plans) if (entry.expiresAt <= Date.now()) plans.delete(id);
      while (plans.size >= MAX_PLANS) plans.delete(plans.keys().next().value);
      plans.set(planId, { plan, expiresAt: Date.now() + PLAN_TTL_MS });
      return {
        planId, agent, agentName: plan.agentName, keptStrict, onRisk: plan.onRisk,
        steps: {
          version: plan.version, installDir: plan.installDir, wrapper: plan.wrapper, wrapperCmd: plan.wrapperCmd,
          policyPath: plan.policyPath, settingsPath: plan.settingsPath, event: plan.event, launcher: plan.launcher, gitBash: plan.gitBash
        },
        text: describePlan(plan)
      };
    },
    'POST /api/setup/apply': (body) => {
      const entry = typeof body.planId === 'string' ? plans.get(body.planId) : undefined;
      if (!entry || entry.expiresAt <= Date.now() || body.confirm !== true) {
        throw new HttpError(400, 'Show the plan first and confirm it.');
      }
      plans.delete(body.planId);
      // Things may have changed since the plan was shown.
      refuseOlderCopy();
      if (entry.plan.agent === 'claude' && entry.plan.onRisk !== 'deny' && claudeStrict()) {
        throw new HttpError(409, 'The Claude Code hook is now strict. Show the plan again.');
      }
      const result = applyInit(entry.plan);
      return {
        agent: entry.plan.agent, agentName: entry.plan.agentName,
        backupPath: result.backupPath, policyCreated: result.policyCreated,
        settingsPath: entry.plan.settingsPath, wrapperDir: path.dirname(entry.plan.wrapper)
      };
    },
    'POST /api/scan': async (body) => {
      const { folder, real } = resolveFolder(body.path, home, platform);
      let report;
      try {
        report = await scanRepository(real);
      } catch (error) {
        throw new HttpError(400, error.code === 'ENOENT' ? 'Folder not found.' : error.code === 'EACCES' ? 'Folder cannot be read.' : 'Not a folder that can be scanned.');
      }
      return {
        folder,
        findings: report.findings.map(({ path: file, kind, action, summary }) => ({ path: file, kind, action, summary }))
      };
    },
    // Opens the approval window, where allowing needs the person's fingerprint, face
    // or PIN (src/approval-window.mjs). This screen itself still approves nothing.
    'POST /api/window': () => ({ opened: openApprovalWindow({ stateDir, lang, platform, env }) }),
    'POST /api/quit': () => {
      setImmediate(stop);
      return { stopped: true };
    }
  };
  const knownPaths = new Set(Object.keys(routes).map((key) => key.split(' ')[1]));

  server.on('request', async (request, response) => {
    const send = (status, body, type = 'application/json; charset=utf-8') => {
      const payload = type.startsWith('application/json') ? JSON.stringify(body) : body;
      response.writeHead(status, { ...SECURITY_HEADERS, 'Content-Type': type, 'Content-Length': Buffer.byteLength(payload) });
      response.end(payload);
    };
    try {
      const expectedHost = `127.0.0.1:${port}`;
      if (request.headers.host !== expectedHost) throw new HttpError(421, 'Wrong host.');
      const origin = request.headers.origin;
      if (origin !== undefined && origin !== `http://${expectedHost}`) throw new HttpError(403, 'Wrong origin.');
      const site = request.headers['sec-fetch-site'];
      if (site !== undefined && site !== 'same-origin' && site !== 'none') throw new HttpError(403, 'Cross-site request.');
      const url = new URL(request.url, `http://${expectedHost}`);
      const method = request.method;

      if (Object.hasOwn(STATIC, url.pathname)) {
        if (method !== 'GET') throw new HttpError(405, 'Method not allowed.');
        const [type, body] = STATIC[url.pathname];
        return send(200, body, type);
      }
      if (!url.pathname.startsWith('/api/')) throw new HttpError(404, 'Not found.');
      if (url.pathname === '/api/session') {
        // Authenticated by the launch code instead of the token; same Origin and body checks.
        if (method !== 'POST') throw new HttpError(405, 'Method not allowed.');
        if (origin !== `http://${expectedHost}`) throw new HttpError(403, 'Wrong origin.');
        const body = await readBody(request);
        const valid = launchCode !== null && Date.now() < launchExpiresAt && tokenMatches(body.code, launchCode);
        if (!valid) throw new HttpError(403, 'This address works once. Run trustdex gui again.');
        launchCode = null;
        clearTimeout(launchTimer);
        touch();
        return send(200, { token });
      }
      if (!tokenMatches(request.headers[TOKEN_HEADER], token)) throw new HttpError(401, 'Open the address the trustdex gui command printed.');
      const handler = routes[`${method} ${url.pathname}`];
      if (!handler) throw new HttpError(knownPaths.has(url.pathname) ? 405 : 404, knownPaths.has(url.pathname) ? 'Method not allowed.' : 'Not found.');
      let body = {};
      if (method === 'POST') {
        if (origin !== `http://${expectedHost}`) throw new HttpError(403, 'Wrong origin.');
        body = await readBody(request);
      }
      touch();
      return send(200, await handler(body));
    } catch (error) {
      if (error instanceof HttpError) return send(error.status, { error: error.message });
      return send(500, { error: error?.message ? String(error.message) : 'Something went wrong.' });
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
  return { server, port, token, launchCode: launchCodeValue, url: `http://127.0.0.1:${port}/#${launchCodeValue}`, stop, closed };
}

export const defaultHome = () => (process.platform === 'win32' ? os.homedir() : process.env.HOME || os.homedir());
