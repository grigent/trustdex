// TrustDex passkey page: approve a stopped action with Face ID from a Slack link.
//
// Deploy this to your own free Cloudflare account (see docs/SLACK_APPROVER.md).
// Do not use somebody else's copy: the page your phone opens must be one you control.
//
// The Worker is only a mailbox. It serves the page, takes the passkey answer the
// phone sends, and hands it to the approver on your computer when asked. It never
// checks or trusts the answer itself; your computer checks every signature against
// the passkeys you registered there. Answers are kept for 15 minutes at most.
//
// Free plan: Workers with a SQLite-backed Durable Object (no KV, no paid features).

const ID_RE = /^[A-Za-z0-9_-]{22}$/;
const B64URL_RE = /^[A-Za-z0-9_-]{1,8000}$/;
const RESULT_TTL_MS = 15 * 60 * 1000;
const MAX_BODY_BYTES = 8 * 1024;
const MAX_STORED = 200;
// Per address, per minute.
const POSTS_PER_MINUTE = 10;
const GETS_PER_MINUTE = 240;
// Everyone together, per minute: keeps the free daily allowance safe from abuse.
const ALL_POSTS_PER_MINUTE = 60;

const SECURITY_HEADERS = {
  'Cache-Control': 'no-store',
  'Referrer-Policy': 'no-referrer',
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Strict-Transport-Security': 'max-age=31536000',
  'Cross-Origin-Opener-Policy': 'same-origin',
  'Cross-Origin-Resource-Policy': 'same-origin',
  'Permissions-Policy': 'publickey-credentials-get=(self), publickey-credentials-create=(self), camera=(), microphone=(), geolocation=()',
  'Content-Security-Policy': "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
};

function respond(body, status = 200, type = 'text/plain; charset=utf-8') {
  return new Response(body, { status, headers: { ...SECURITY_HEADERS, 'Content-Type': type } });
}

const PAGE = `<!doctype html>
<html lang="ko">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex">
<title>TrustDex</title>
<link rel="stylesheet" href="/app.css">
</head>
<body>
<main>
<h1>TrustDex</h1>
<p id="what"></p>
<button id="go" type="button" hidden></button>
<p id="status" role="status"></p>
</main>
<script src="/app.js"></script>
</body>
</html>`;

const CSS = `
body{margin:0;font:17px/1.5 -apple-system,system-ui,sans-serif;background:#f6f7f9;color:#14171a}
main{max-width:420px;margin:12vh auto;padding:24px}
h1{font-size:20px;margin:0 0 16px}
#what{font-size:18px}
code{font:600 18px ui-monospace,monospace;letter-spacing:1px}
button{width:100%;padding:16px;font-size:18px;font-weight:600;border:0;border-radius:12px;background:#1f6feb;color:#fff}
button:disabled{opacity:.5}
#status{min-height:3em}
.ok{color:#1a7f37}.err{color:#cf222e}
@media (prefers-color-scheme:dark){body{background:#0d1117;color:#e6edf3}}
`;

// Runs in the phone's browser. Everything it needs comes from the part of the
// link after #, which browsers never send to the server.
const APP = `(() => {
  const ko = /^ko/i.test(navigator.language || '');
  const T = ko ? {
    approve: (c) => 'TrustDex가 멈춘 작업(코드 <code>' + c + '</code>)을 허용할까요? 직접 시킨 일일 때만 누르세요.',
    approveBtn: 'Face ID로 허용',
    register: (n) => '이 폰에 "' + n + '" 승인용 패스키를 만들어요.',
    registerBtn: 'Face ID로 패스키 만들기',
    working: 'Face ID를 확인하는 중...',
    sent: '보냈어요 ✅ 컴퓨터가 서명을 확인하면 슬랙 메시지가 "허용했어요"로 바뀌어요. 이 창은 닫아도 돼요.',
    registered: '패스키를 만들었어요 ✅ 컴퓨터 터미널에 "저장했어요"가 나오면 끝이에요.',
    used: '이 링크는 이미 쓰였어요.',
    bad: '링크가 잘못됐어요. 슬랙 메시지의 링크를 다시 눌러 주세요.',
    unsupported: '이 브라우저는 패스키를 지원하지 않아요. Safari로 열어 주세요.',
    cancelled: '취소했어요. 다시 누르거나 인증번호로 승인할 수 있어요.',
    failed: '보내지 못했어요. 잠시 뒤 다시 눌러 주세요.'
  } : {
    approve: (c) => 'Allow the action TrustDex stopped (code <code>' + c + '</code>)? Only if you asked for it yourself.',
    approveBtn: 'Allow with Face ID',
    register: (n) => 'Make a passkey on this phone for approving "' + n + '".',
    registerBtn: 'Make passkey with Face ID',
    working: 'Checking Face ID...',
    sent: 'Sent ✅ When your computer checks the signature, the Slack message changes to "Allowed". You can close this page.',
    registered: 'Passkey made ✅ Done when your terminal says it was saved.',
    used: 'This link was already used.',
    bad: 'This link is broken. Open the link in the Slack message again.',
    unsupported: 'This browser does not support passkeys. Open it in Safari.',
    cancelled: 'Cancelled. Tap again, or approve with the code.',
    failed: 'Could not send. Tap again in a moment.'
  };
  const $ = (id) => document.getElementById(id);
  const status = (text, cls) => { $('status').textContent = text; $('status').className = cls || ''; };
  const p = new URLSearchParams(location.hash.slice(1));
  const b64 = /^[A-Za-z0-9_-]+$/;
  const enc = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\\+/g, '-').replace(/\\//g, '_').replace(/=+$/, '');
  const dec = (s) => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0));
  const esc = (s) => String(s).replace(/[^A-Za-z0-9 ._-]/g, '');
  const id = p.get('r') || '';
  const challenge = p.get('c') || '';
  const register = location.pathname === '/register';
  if (!/^[A-Za-z0-9_-]{22}$/.test(id) || !b64.test(challenge)) { status(T.bad, 'err'); return; }
  if (!window.PublicKeyCredential) { status(T.unsupported, 'err'); return; }
  async function send(body) {
    const res = await fetch('/r/' + id, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
    if (res.status === 409) throw Object.assign(new Error('used'), { used: true });
    if (!res.ok) throw new Error('send');
  }
  async function run() {
    $('go').disabled = true;
    status(T.working);
    try {
      if (register) {
        const name = esc(p.get('n') || 'computer').slice(0, 30);
        const user = p.get('u') || '';
        if (!b64.test(user)) throw new Error('bad');
        const cred = await navigator.credentials.create({ publicKey: {
          rp: { id: location.hostname, name: 'TrustDex' },
          user: { id: dec(user), name: 'TrustDex ' + name, displayName: 'TrustDex ' + name },
          challenge: dec(challenge),
          pubKeyCredParams: [{ type: 'public-key', alg: -7 }],
          authenticatorSelection: { residentKey: 'preferred', userVerification: 'required' },
          attestation: 'none',
          timeout: 120000
        } });
        await send({ id: cred.id, clientDataJSON: enc(cred.response.clientDataJSON), attestationObject: enc(cred.response.attestationObject) });
        status(T.registered, 'ok');
      } else {
        const keys = (p.get('k') || '').split('.').filter((k) => b64.test(k));
        if (!keys.length) throw new Error('bad');
        const cred = await navigator.credentials.get({ publicKey: {
          rpId: location.hostname,
          challenge: dec(challenge),
          allowCredentials: keys.map((k) => ({ type: 'public-key', id: dec(k) })),
          userVerification: 'required',
          timeout: 120000
        } });
        await send({
          id: cred.id,
          clientDataJSON: enc(cred.response.clientDataJSON),
          authenticatorData: enc(cred.response.authenticatorData),
          signature: enc(cred.response.signature)
        });
        status(T.sent, 'ok');
      }
      $('go').hidden = true;
    } catch (error) {
      $('go').disabled = false;
      if (error && error.used) { status(T.used, 'err'); $('go').hidden = true; }
      else if (error && error.name === 'NotAllowedError') status(T.cancelled, 'err');
      else if (error && error.message === 'bad') status(T.bad, 'err');
      else status(T.failed, 'err');
    }
  }
  if (register) {
    $('what').textContent = T.register(esc(p.get('n') || 'computer').slice(0, 30));
  } else {
    const code = (p.get('t') || '').replace(/[^2-9A-HJ-NP-Z]/g, '').slice(0, 8);
    $('what').innerHTML = T.approve(code);
  }
  $('go').textContent = register ? T.registerBtn : T.approveBtn;
  $('go').hidden = false;
  $('go').addEventListener('click', run);
})();`;

// Only the fields the approver reads, each base64url, and nothing else.
function cleanResult(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return null;
  const allowed = ['id', 'clientDataJSON', 'attestationObject', 'authenticatorData', 'signature'];
  const out = {};
  for (const [key, field] of Object.entries(value)) {
    if (!allowed.includes(key) || typeof field !== 'string' || !B64URL_RE.test(field)) return null;
    out[key] = field;
  }
  if (!out.id || !out.clientDataJSON) return null;
  if (!out.attestationObject === !out.signature) return null;
  return out;
}

export class Mailbox {
  constructor(ctx) {
    this.ctx = ctx;
    this.counters = new Map();
  }

  // In-memory per-minute counters. They reset if the object restarts, which only
  // makes the limit looser for a moment, never stricter for you.
  limited(key, limit) {
    const minute = Math.floor(Date.now() / 60000);
    const entry = this.counters.get(key);
    if (!entry || entry.minute !== minute) {
      if (this.counters.size > 5000) this.counters.clear();
      this.counters.set(key, { minute, count: 1 });
      return false;
    }
    entry.count += 1;
    return entry.count > limit;
  }

  async fetch(request) {
    const url = new URL(request.url);
    const id = url.pathname.slice(3);
    const who = request.headers.get('CF-Connecting-IP') || 'unknown';
    if (request.method === 'GET') {
      if (this.limited(`get:${who}`, GETS_PER_MINUTE)) return respond('slow down', 429);
      const entry = await this.ctx.storage.get(id);
      if (!entry || entry.expiresAt < Date.now()) return respond('not yet', 404);
      return respond(entry.body, 200, 'application/json');
    }
    if (this.limited(`post:${who}`, POSTS_PER_MINUTE) || this.limited('post:all', ALL_POSTS_PER_MINUTE)) {
      return respond('slow down', 429);
    }
    const text = await request.text();
    if (text.length > MAX_BODY_BYTES) return respond('too large', 413);
    let result;
    try {
      result = cleanResult(JSON.parse(text));
    } catch {
      result = null;
    }
    if (!result) return respond('bad request', 400);
    // The first answer for a link wins; a link cannot be answered twice.
    if (await this.ctx.storage.get(id)) return respond('already answered', 409);
    const stored = await this.ctx.storage.list({ limit: MAX_STORED + 1 });
    if (stored.size > MAX_STORED) return respond('busy', 503);
    await this.ctx.storage.put(id, { body: JSON.stringify(result), expiresAt: Date.now() + RESULT_TTL_MS });
    if (!(await this.ctx.storage.getAlarm())) await this.ctx.storage.setAlarm(Date.now() + RESULT_TTL_MS);
    return respond('ok', 201);
  }

  // Deletes expired answers.
  async alarm() {
    const now = Date.now();
    const stored = await this.ctx.storage.list();
    const expired = [...stored].filter(([, entry]) => !entry || entry.expiresAt < now).map(([key]) => key);
    for (let i = 0; i < expired.length; i += 128) await this.ctx.storage.delete(expired.slice(i, i + 128));
    if (stored.size > expired.length) await this.ctx.storage.setAlarm(now + RESULT_TTL_MS);
  }
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.protocol !== 'https:') return respond('https only', 400);
    if (request.method === 'GET' && (url.pathname === '/approve' || url.pathname === '/register')) {
      return respond(PAGE, 200, 'text/html; charset=utf-8');
    }
    if (request.method === 'GET' && url.pathname === '/app.js') return respond(APP, 200, 'text/javascript; charset=utf-8');
    if (request.method === 'GET' && url.pathname === '/app.css') return respond(CSS, 200, 'text/css; charset=utf-8');
    if (url.pathname.startsWith('/r/') && ID_RE.test(url.pathname.slice(3))) {
      if (request.method === 'POST') {
        // Only the page itself may post; a browser always sends Origin on POST.
        if (request.headers.get('Origin') !== url.origin) return respond('forbidden', 403);
        if (!/^application\/json\b/i.test(request.headers.get('Content-Type') || '')) return respond('bad request', 400);
      } else if (request.method !== 'GET') {
        return respond('method not allowed', 405);
      }
      const mailbox = env.MAILBOX.get(env.MAILBOX.idFromName('mailbox'));
      return mailbox.fetch(request);
    }
    return respond('not found', 404);
  }
};
