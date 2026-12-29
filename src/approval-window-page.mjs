// The page of the approval window (src/approval-window.mjs): plain words in English
// and Korean, no remote assets, text set with textContent only.

export const APPROVAL_PAGE_HTML = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>TrustDex</title>
<link rel="stylesheet" href="/approval.css">
</head>
<body>
<main>
  <h1 id="title">TrustDex</h1>
  <p id="intro" class="small"></p>
  <div id="notice" class="notice" hidden></div>
  <section id="setupBox" hidden>
    <h2 id="setupTitle"></h2>
    <p id="setupText" class="small"></p>
    <button id="register" type="button" class="primary"></button>
  </section>
  <ul id="list"></ul>
  <p id="empty" class="small" hidden></p>
  <p id="foot" class="small"></p>
</main>
<script src="/approval.js"></script>
</body>
</html>
`;

export const APPROVAL_PAGE_CSS = `
:root { color-scheme: light dark; font-family: system-ui, -apple-system, "Segoe UI", "Malgun Gothic", sans-serif; }
body { margin: 0; padding: 24px; line-height: 1.5; }
main { max-width: 640px; margin: 0 auto; }
h1 { font-size: 1.4rem; margin: 0 0 8px; }
h2 { font-size: 1.1rem; }
.small { font-size: 0.95rem; opacity: 0.85; }
ul { list-style: none; padding: 0; }
li { border: 1px solid rgba(127,127,127,0.4); border-radius: 12px; padding: 16px; margin: 12px 0; }
li strong { display: block; font-size: 1.05rem; margin-bottom: 4px; }
.row { display: flex; gap: 12px; flex-wrap: wrap; margin-top: 12px; }
button { font-size: 1rem; padding: 10px 18px; border-radius: 10px; border: 1px solid rgba(127,127,127,0.6); background: transparent; color: inherit; cursor: pointer; }
button.primary { background: #1f6feb; color: #fff; border-color: #1f6feb; }
button:disabled { opacity: 0.5; cursor: default; }
.notice { padding: 12px; border-radius: 10px; background: rgba(255, 170, 0, 0.18); margin: 12px 0; }
.notice.good { background: rgba(0, 170, 80, 0.18); }
`;

// Plain titles for what was stopped, by signal.
export const TITLES = {
  en: {
    'secret-access': 'Reading a password, key or login file', 'guard-tamper': 'Changing AI agent or TrustDex settings',
    'persistence-change': 'Adding something that starts by itself', 'unparseable-guarded-command': 'A command TrustDex could not read, near protected files',
    'unreviewed-script': 'Running code TrustDex cannot see', 'agent-permission-bypass': 'Starting an AI agent with its safety checks off',
    'malicious-skill': 'Running a script from a malicious skill', 'pipe-to-shell': 'Running something straight from the internet',
    'obfuscated-execution': 'Running hidden code', 'known-malicious-release': 'Installing a known malicious package',
    'known-malicious-skill': 'Installing a known malicious skill', 'remote-secret-access': 'Reading secrets on a server'
  },
  ko: {
    'secret-access': '비밀번호·키·로그인 파일 읽기', 'guard-tamper': 'AI 에이전트나 TrustDex 설정 바꾸기',
    'persistence-change': '저절로 실행되는 것 추가', 'unparseable-guarded-command': '보호 파일 근처의 알아볼 수 없는 명령',
    'unreviewed-script': '내용을 볼 수 없는 코드 실행', 'agent-permission-bypass': '안전장치를 끈 AI 에이전트 실행',
    'malicious-skill': '악성 스킬의 스크립트 실행', 'pipe-to-shell': '인터넷에서 받은 것을 바로 실행',
    'obfuscated-execution': '숨긴 코드 실행', 'known-malicious-release': '악성으로 알려진 패키지 설치',
    'known-malicious-skill': '악성으로 알려진 스킬 설치', 'remote-secret-access': '서버의 비밀값 읽기'
  }
};

const TEXT = {
  en: {
    intro: 'Your AI agent tried something TrustDex stopped. Read what it was. Allow it only if you asked for it yourself.',
    allow: 'Allow once', allowToday: 'Allow this command today', decline: 'Keep it stopped', busy: 'Waiting for your fingerprint or PIN...',
    allowed: 'Allowed once (until {time}). The agent can try the same action again now.',
    allowedToday: 'Allowed this exact command today (until {time}). If the command, script content, or folder changes, TrustDex will ask again.',
    todayHint: 'Today-only expires at midnight and applies only when the command, script content, and folder stay identical.',
    declined: 'Kept stopped.', failed: 'Not allowed: ',
    noPasskey: 'To allow from this window, first register your fingerprint, face or PIN once: in your own terminal app type trustdex approval-setup. Until then this window only shows what was stopped.',
    setupTitle: 'Register your fingerprint, face or PIN',
    setupText: 'Press the button and confirm with Windows Hello or Touch ID. After this, allowing a stopped action always needs your fingerprint, face or PIN, so the AI agent cannot allow anything by itself.',
    register: 'Register', registered: 'Registered. You can close this window.',
    empty: 'Nothing is waiting. You can close this window.',
    foot: 'If you do nothing, the action stays stopped. This window closes by itself after a while.',
    expires: 'Waits until {time}', agent: 'Agent', program: 'Program', match: 'Protected item', cwd: 'Folder', reopen: 'This window needs a new address. It opens again the next time TrustDex stops something.'
  },
  ko: {
    intro: 'AI 에이전트가 하려던 일을 TrustDex가 멈췄어요. 무엇인지 읽어 보고, 직접 시킨 일일 때만 허용하세요.',
    allow: '이번만 허용', allowToday: '이 명령만 오늘 허용', decline: '계속 막기', busy: '지문이나 PIN을 확인하는 중...',
    allowed: '이번 한 번 허용했어요 ({time}까지). 에이전트가 같은 작업을 다시 하면 진행돼요.',
    allowedToday: '이 명령만 오늘 허용했어요 ({time}까지). 명령, 스크립트 내용, 폴더 중 하나라도 바뀌면 다시 물어봐요.',
    todayHint: '오늘 허용은 자정에 끝나며, 명령·스크립트 내용·폴더가 모두 같을 때만 적용돼요.',
    declined: '계속 막아 둘게요.', failed: '허용하지 못했어요: ',
    noPasskey: '이 창에서 허용하려면 먼저 지문·얼굴·PIN을 한 번 등록해야 해요. 내 터미널 앱에서 trustdex approval-setup 을 입력하세요. 그 전까지 이 창은 무엇이 막혔는지만 보여 줘요.',
    setupTitle: '지문·얼굴·PIN 등록',
    setupText: '버튼을 누르고 Windows Hello나 Touch ID로 확인하세요. 그다음부터 막힌 작업을 허용할 때는 항상 지문·얼굴·PIN이 필요해서, AI 에이전트가 혼자 허용할 수 없어요.',
    register: '등록하기', registered: '등록했어요. 이 창은 닫아도 돼요.',
    empty: '기다리는 작업이 없어요. 이 창은 닫아도 돼요.',
    foot: '아무것도 누르지 않으면 작업은 계속 막혀 있어요. 이 창은 조금 뒤에 저절로 닫혀요.',
    expires: '{time}까지 기다려요', agent: '에이전트', program: '프로그램', match: '걸린 보호 항목', cwd: '작업 폴더', reopen: '이 창은 새 주소가 필요해요. 다음에 TrustDex가 무언가를 막으면 다시 열려요.'
  }
};

export function approvalPageJs() {
  return `'use strict';
const TEXT = ${JSON.stringify(TEXT)};
const TITLES = ${JSON.stringify(TITLES)};
let token = null;
let lang = (navigator.languages || [navigator.language || 'en']).some((l) => /^ko/i.test(String(l))) ? 'ko' : 'en';
let t = TEXT[lang];
let state = null;
const $ = (id) => document.getElementById(id);
const el = (tag, text, cls) => { const n = document.createElement(tag); if (text !== undefined) n.textContent = text; if (cls) n.className = cls; return n; };
const toBuf = (s) => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((s.length + 3) % 4)), (c) => c.charCodeAt(0));
const toB64 = (b) => btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\\+/g, '-').replace(/\\//g, '_').replace(/=+$/, '');
const fmtTime = (ms, withDate) => withDate
  ? new Date(ms).toLocaleString([], { month: 'numeric', day: 'numeric', hour: '2-digit', minute: '2-digit' })
  : new Date(ms).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
async function api(method, route, body) {
  const options = { method, headers: { 'X-TrustDex-Token': token }, cache: 'no-store', credentials: 'omit' };
  if (body !== undefined) { options.headers['Content-Type'] = 'application/json'; options.body = JSON.stringify(body); }
  const response = await fetch(route, options);
  const data = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(data.error || String(response.status));
  return data;
}
function notice(text, good) { const n = $('notice'); n.hidden = !text; n.textContent = text || ''; n.className = good ? 'notice good' : 'notice'; }
function render() {
  document.documentElement.lang = lang;
  $('intro').textContent = t.intro;
  $('foot').textContent = t.foot;
  $('setupBox').hidden = !state.setup;
  $('setupTitle').textContent = t.setupTitle;
  $('setupText').textContent = t.setupText;
  $('register').textContent = t.register;
  const list = $('list');
  list.replaceChildren();
  $('empty').hidden = state.setup || state.pending.length > 0;
  $('empty').textContent = t.empty;
  if (!state.setup && !state.passkey && state.pending.length) notice(t.noPasskey);
  for (const entry of state.setup ? [] : state.pending) {
    const item = el('li');
    for (const part of entry.items) {
      const title = part.signals.map((signal) => TITLES[lang][signal]).find(Boolean) || part.name;
      item.append(el('strong', title));
      const facts = [[t.agent, entry.agent], [t.program, part.program], [t.match, part.match], [t.cwd, entry.cwd]];
      for (const [label, value] of facts) if (value) item.append(el('p', label + ': ' + value, 'small'));
      if (lang !== 'ko') for (const line of part.reasons) item.append(el('p', line, 'small'));
    }
    item.append(el('p', t.expires.split('{time}').join(fmtTime(entry.expiresAt, false)), 'small'));
    if (entry.canAllowToday) item.append(el('p', t.todayHint, 'small'));
    const row = el('div', undefined, 'row');
    const allow = el('button', t.allow, 'primary');
    allow.type = 'button';
    allow.disabled = !state.passkey;
    allow.addEventListener('click', () => allowAction(entry.code, 'once', allow, row));
    row.append(allow);
    if (entry.canAllowToday) {
      const allowToday = el('button', t.allowToday);
      allowToday.type = 'button';
      allowToday.disabled = !state.passkey;
      allowToday.addEventListener('click', () => allowAction(entry.code, 'today', allowToday, row));
      row.append(allowToday);
    }
    const decline = el('button', t.decline);
    decline.type = 'button';
    decline.addEventListener('click', async () => { await api('POST', '/api/decline', { code: entry.code }).catch(() => {}); notice(t.declined, true); refresh(); });
    row.append(decline);
    item.append(row);
    list.append(item);
  }
}
async function allowAction(code, scope, button, row) {
  for (const b of row.querySelectorAll('button')) b.disabled = true;
  const label = button.textContent;
  button.textContent = t.busy;
  try {
    const start = await api('POST', '/api/allow/start', { code, scope });
    const credential = await navigator.credentials.get({ publicKey: {
      challenge: toBuf(start.challenge), rpId: start.rpId, userVerification: 'required', timeout: 60000,
      allowCredentials: start.credentialIds.map((id) => ({ type: 'public-key', id: toBuf(id) }))
    } });
    const r = credential.response;
    const done = await api('POST', '/api/allow/finish', { code, scope, assertion: {
      id: credential.id, clientDataJSON: toB64(r.clientDataJSON), authenticatorData: toB64(r.authenticatorData), signature: toB64(r.signature)
    } });
    const template = scope === 'today' ? t.allowedToday : t.allowed;
    const until = done.expiresAt ? fmtTime(done.expiresAt, scope === 'today') : '';
    notice(template.split('{time}').join(until), true);
  } catch (error) {
    notice(t.failed + error.message);
  } finally {
    button.textContent = label;
    refresh();
  }
}
async function register() {
  const button = $('register');
  button.disabled = true;
  try {
    const start = await api('POST', '/api/register/start', {});
    const credential = await navigator.credentials.create({ publicKey: {
      rp: { id: start.rpId, name: 'TrustDex' }, user: { id: toBuf(start.userId), name: 'trustdex', displayName: 'TrustDex' },
      challenge: toBuf(start.challenge), pubKeyCredParams: [{ type: 'public-key', alg: -7 }], attestation: 'none', timeout: 120000,
      authenticatorSelection: { authenticatorAttachment: 'platform', userVerification: 'required', residentKey: 'discouraged' }
    } });
    const r = credential.response;
    await api('POST', '/api/register/finish', { attestation: { clientDataJSON: toB64(r.clientDataJSON), attestationObject: toB64(r.attestationObject) } });
    notice(t.registered, true);
  } catch (error) {
    notice(t.failed + error.message);
    button.disabled = false;
  }
}
async function refresh() {
  try { state = await api('GET', '/api/state'); render(); } catch (error) { notice(t.failed + error.message); }
}
async function start() {
  const code = location.hash.slice(1);
  history.replaceState(null, '', '/');
  try {
    token = (await api('POST', '/api/session', { code })).token;
  } catch {
    notice(t.reopen);
    return;
  }
  $('register').addEventListener('click', register);
  await refresh();
  setInterval(refresh, 4000);
}
start();
`;
}
