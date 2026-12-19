// The `trustdex gui` page: plain HTML, CSS and JavaScript served from the trustdex
// command itself. No framework, no remote assets, no inline script or style (the
// Content-Security-Policy allows only these files), and every value from the
// server is put on the page as text, never as HTML.

export const PAGE_HTML = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="referrer" content="no-referrer">
<title>TrustDex</title>
<link rel="stylesheet" href="/app.css">
<script src="/app.js" defer></script>
</head>
<body>
<header>
  <h1>TrustDex <span id="version"></span></h1>
  <div class="tools">
    <button id="lang" type="button"></button>
    <button id="quit" type="button" data-t="quit"></button>
  </div>
</header>
<main>
  <p id="notice" class="notice" hidden></p>
  <section>
    <h2 data-t="statusTitle"></h2>
    <p class="hint" data-t="statusHint"></p>
    <div class="row">
      <button id="check" type="button" data-t="check"></button>
      <button id="test" type="button" data-t="test"></button>
    </div>
    <ul id="agents" class="list"></ul>
  </section>
  <section id="setup" hidden>
    <h2 data-t="setupTitle"></h2>
    <p id="setupIntro"></p>
    <ol id="setupSteps"></ol>
    <p id="setupStrict" class="hint" hidden data-t="keptStrict"></p>
    <div class="row">
      <button id="apply" type="button" class="primary" data-t="apply"></button>
      <button id="cancel" type="button" data-t="cancel"></button>
    </div>
  </section>
  <section>
    <h2 data-t="pendingTitle"></h2>
    <p class="hint" data-t="pendingHint"></p>
    <div class="row"><button id="pendingRefresh" type="button" data-t="refresh"></button></div>
    <ul id="pending" class="list"></ul>
  </section>
  <section>
    <h2 data-t="scanTitle"></h2>
    <p class="hint" data-t="scanHint"></p>
    <div class="row">
      <input id="folder" type="text" autocomplete="off" spellcheck="false">
      <button id="scan" type="button" data-t="scan"></button>
    </div>
    <ul id="findings" class="list"></ul>
  </section>
</main>
</body>
</html>
`;

export const PAGE_CSS = `
:root { color-scheme: light dark; --ok: #1a7f37; --warn: #9a6700; --bad: #cf222e; --line: #8884; }
body { font: 16px/1.5 system-ui, -apple-system, "Segoe UI", "Apple SD Gothic Neo", "Malgun Gothic", sans-serif; margin: 0; }
header { display: flex; justify-content: space-between; align-items: center; padding: 12px 20px; border-bottom: 1px solid var(--line); }
h1 { font-size: 20px; margin: 0; }
#version { font-size: 13px; font-weight: normal; opacity: .7; }
main { max-width: 820px; margin: 0 auto; padding: 8px 20px 40px; }
section { border: 1px solid var(--line); border-radius: 10px; padding: 12px 16px; margin: 16px 0; }
h2 { font-size: 17px; margin: 4px 0 8px; }
.hint { opacity: .8; font-size: 14px; margin: 4px 0 10px; }
.row { display: flex; gap: 8px; flex-wrap: wrap; margin: 8px 0; }
.tools { display: flex; gap: 8px; }
button { font: inherit; padding: 6px 14px; border-radius: 8px; border: 1px solid var(--line); cursor: pointer; }
button.primary { background: var(--ok); color: #fff; border-color: var(--ok); }
button:disabled { opacity: .5; cursor: progress; }
input { font: inherit; flex: 1; min-width: 240px; padding: 6px 10px; border-radius: 8px; border: 1px solid var(--line); }
.list { list-style: none; padding: 0; margin: 0; }
.list > li { border-top: 1px solid var(--line); padding: 10px 0; }
.badge { display: inline-block; font-size: 13px; font-weight: 600; padding: 1px 8px; border-radius: 6px; margin-right: 8px; color: #fff; }
.OK, .none { background: var(--ok); } .OUTDATED, .ask { background: var(--warn); } .MISSING, .BROKEN, .block { background: var(--bad); }
.small { font-size: 14px; opacity: .85; margin: 4px 0; }
code { font: 14px ui-monospace, Menlo, Consolas, monospace; background: #8882; padding: 1px 5px; border-radius: 4px; word-break: break-all; }
.notice { border: 1px solid var(--bad); border-radius: 8px; padding: 8px 12px; }
.notice.good { border-color: var(--ok); }
`;

export const PAGE_JS = `'use strict';
const TEXT = {
  en: {
    other: '한국어', quit: 'Quit', statusTitle: 'Protection status', check: 'Check again', test: 'Check and test each hook',
    statusHint: 'Shows whether TrustDex checks each AI coding agent on this computer.',
    status: { OK: 'Protected', MISSING: 'Not protected', BROKEN: 'Not working', OUTDATED: 'Older copy' },
    summary: { OK: (n) => 'TrustDex checks what ' + n + ' does.', MISSING: (n) => n + ' is not protected.', BROKEN: (n) => 'TrustDex is set up for ' + n + ' but cannot do its job.', OUTDATED: (n) => 'TrustDex checks ' + n + ', but with an older copy.' },
    tested: (t) => 'Test: ' + (t.allowed ? 'a harmless action went through' : 'a harmless action was stopped') + ', ' + (t.denied ? 'a private key read was stopped.' : 'a private key read was NOT stopped.'),
    codexNote: 'Codex runs the hook only after you trust it once: type /hooks in Codex.',
    setUp: 'Set up protection', strict: 'Stop risky actions instead of asking me',
    setupTitle: 'Set up protection', setupIntro: (n) => 'TrustDex will make these changes for ' + n + '. Nothing changes until you press the button below.',
    steps: (s) => [
      'Copy TrustDex ' + s.version + ' to ' + s.installDir,
      'Write a small "trustdex" command to ' + s.wrapper + (s.wrapperCmd ? ' and ' + s.wrapperCmd : ''),
      'Create ' + s.policyPath + ' if it does not exist (an existing policy is kept)',
      'Add one ' + (s.event || 'PreToolUse') + ' hook to ' + s.settingsPath + ' (backed up first; other settings and hooks are kept)'
    ],
    onRisk: (r, n) => r === 'ask' ? 'Risky actions are shown as a ' + n + ' question; very risky ones are stopped.' : 'Risky actions are stopped; you allow one with trustdex allow-once in your own terminal.',
    keptStrict: 'Your current setup already stops risky actions, so it stays that way.',
    apply: 'Confirm and set up', cancel: 'Cancel',
    done: (r) => 'Done. Start a new ' + r.agentName + ' session for protection to take effect.' + (r.agent === 'codex' ? ' Then type /hooks in Codex and trust the TrustDex hook.' : '') + (r.backupPath ? ' Previous settings: ' + r.backupPath : ''),
    pendingTitle: 'Actions waiting for your approval',
    pendingHint: 'This screen only shows them. To allow one, type the command shown in your own terminal (or approve it in Slack if you set that up). Approve only if you asked for it yourself.',
    refresh: 'Refresh', noneWaiting: 'No actions are waiting for approval.', expires: (t) => 'expires ' + t,
    approveWith: 'To allow it, type in your own terminal:',
    scanTitle: 'Check a downloaded project', scanHint: 'Type the folder of a project you cloned. TrustDex looks for files that run code when the project is opened with an AI agent or editor. Nothing is run or changed.',
    scan: 'Check folder', folder: 'Folder path, for example ~/projects/app',
    scanClean: 'Nothing found that runs code when this project is opened.',
    action: { block: 'Stop', ask: 'Check' }, busy: 'Working...', failed: 'Could not do that: '
  },
  ko: {
    other: 'English', quit: '종료', statusTitle: '보호 상태', check: '다시 확인', test: '확인하고 훅 실제로 시험',
    statusHint: '이 컴퓨터의 AI 코딩 에이전트를 TrustDex가 검사하고 있는지 보여줘요.',
    status: { OK: '보호 중', MISSING: '보호 안 됨', BROKEN: '작동 안 함', OUTDATED: '옛 버전' },
    summary: { OK: (n) => 'TrustDex가 ' + n + '의 작업을 검사하고 있어요.', MISSING: (n) => n + '은(는) 보호되지 않고 있어요.', BROKEN: (n) => n + '에 TrustDex가 설정돼 있지만 제대로 작동하지 않아요.', OUTDATED: (n) => 'TrustDex가 ' + n + '을(를) 검사하지만 옛 버전이에요.' },
    tested: (t) => '시험: ' + (t.allowed ? '안전한 작업은 통과' : '안전한 작업이 막힘') + ', ' + (t.denied ? '개인 키 읽기는 막음.' : '개인 키 읽기를 막지 못함.'),
    codexNote: 'Codex는 한 번 신뢰해야 훅을 실행해요: Codex에서 /hooks 를 입력하세요.',
    setUp: '보호 설정', strict: '위험한 작업은 묻지 말고 바로 막기',
    setupTitle: '보호 설정', setupIntro: (n) => n + '을(를) 위해 TrustDex가 아래처럼 바꿔요. 아래 버튼을 누르기 전에는 아무것도 바뀌지 않아요.',
    steps: (s) => [
      'TrustDex ' + s.version + '을(를) ' + s.installDir + ' 에 복사',
      '작은 "trustdex" 명령을 ' + s.wrapper + (s.wrapperCmd ? ', ' + s.wrapperCmd : '') + ' 에 작성',
      s.policyPath + ' 이(가) 없으면 만들기 (있으면 그대로 둠)',
      s.settingsPath + ' 에 ' + (s.event || 'PreToolUse') + ' 훅 하나 추가 (먼저 백업, 다른 설정과 훅은 유지)'
    ],
    onRisk: (r, n) => r === 'ask' ? '위험한 작업은 ' + n + ' 확인 창으로 묻고, 매우 위험한 작업은 막아요.' : '위험한 작업은 막아요. 허용하려면 본인 터미널에서 trustdex allow-once 를 입력해요.',
    keptStrict: '지금 설정이 이미 위험한 작업을 바로 막고 있어서 그대로 유지해요.',
    apply: '확인하고 설정', cancel: '취소',
    done: (r) => '완료. 보호가 적용되도록 ' + r.agentName + '을(를) 새로 시작하세요.' + (r.agent === 'codex' ? ' 그다음 Codex에서 /hooks 를 입력해 TrustDex 훅을 신뢰하세요.' : '') + (r.backupPath ? ' 이전 설정: ' + r.backupPath : ''),
    pendingTitle: '허용을 기다리는 작업',
    pendingHint: '이 화면은 보여주기만 해요. 허용하려면 보이는 명령을 본인 터미널에 입력하세요 (슬랙 승인을 설정했다면 슬랙에서도 돼요). 직접 요청한 작업일 때만 허용하세요.',
    refresh: '새로고침', noneWaiting: '허용을 기다리는 작업이 없어요.', expires: (t) => t + '까지',
    approveWith: '허용하려면 본인 터미널에 입력:',
    scanTitle: '내려받은 프로젝트 검사', scanHint: '복제한 프로젝트 폴더 경로를 입력하세요. AI 에이전트나 편집기로 열 때 코드를 실행하는 파일을 찾아요. 아무것도 실행하거나 바꾸지 않아요.',
    scan: '폴더 검사', folder: '폴더 경로, 예: ~/projects/app',
    scanClean: '프로젝트를 열 때 코드를 실행하는 파일이 없어요.',
    action: { block: '차단', ask: '확인 필요' }, busy: '처리 중...', failed: '실행하지 못했어요: '
  }
};

const $ = (id) => document.getElementById(id);
const el = (tag, text, cls) => { const node = document.createElement(tag); if (text !== undefined) node.textContent = text; if (cls) node.className = cls; return node; };

let token = sessionStorage.getItem('trustdex-token') || '';
if (location.hash.length > 1) {
  token = location.hash.slice(1);
  sessionStorage.setItem('trustdex-token', token);
  history.replaceState(null, '', '/');
}
let lang = 'en';
let t = TEXT.en;
let lastDoctor = null;
let lastPending = null;
let lastFindings = null;
let plan = null;

async function api(method, route, body) {
  const options = { method, headers: { 'X-TrustDex-Token': token }, cache: 'no-store', credentials: 'omit' };
  if (body !== undefined) { options.headers['Content-Type'] = 'application/json'; options.body = JSON.stringify(body); }
  const response = await fetch(route, options);
  const data = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(data.error || String(response.status));
  return data;
}

function notice(text, good) {
  const node = $('notice');
  node.hidden = !text;
  node.textContent = text || '';
  node.className = good ? 'notice good' : 'notice';
}

async function busy(button, work) {
  const label = button.textContent;
  button.disabled = true;
  button.textContent = t.busy;
  try { await work(); } catch (error) { notice(t.failed + error.message); } finally { button.disabled = false; button.textContent = label; }
}

function renderDoctor() {
  const list = $('agents');
  list.replaceChildren();
  if (!lastDoctor) return;
  for (const a of lastDoctor.agents) {
    const item = el('li');
    const head = el('div');
    head.append(el('span', t.status[a.status] || a.status, 'badge ' + a.status), el('strong', a.name));
    item.append(head, el('p', t.summary[a.status] ? t.summary[a.status](a.name) : '', 'small'));
    for (const p of a.problems || []) item.append(el('p', '- ' + p.message, 'small'));
    if (a.test) item.append(el('p', t.tested(a.test), 'small'));
    if (a.agent === 'codex' && a.status === 'OK') item.append(el('p', t.codexNote, 'small'));
    if (a.status !== 'OK') {
      const row = el('div', undefined, 'row');
      const strictLabel = el('label', undefined, 'small');
      const strict = el('input');
      strict.type = 'checkbox';
      strict.className = 'strict';
      if (a.agent === 'claude') strictLabel.append(strict, ' ' + t.strict);
      const button = el('button', t.setUp, 'primary');
      button.type = 'button';
      button.addEventListener('click', () => busy(button, () => showPlan(a.agent, a.agent === 'claude' && strict.checked)));
      row.append(button);
      if (a.agent === 'claude') row.append(strictLabel);
      item.append(row);
    }
    list.append(item);
  }
}

function renderPlan() {
  const section = $('setup');
  section.hidden = !plan;
  if (!plan) return;
  $('setupIntro').textContent = t.setupIntro(plan.agentName);
  const steps = $('setupSteps');
  steps.replaceChildren(...t.steps(plan.steps).map((s) => el('li', s)), el('li', t.onRisk(plan.onRisk, plan.agentName)));
  $('setupStrict').hidden = !plan.keptStrict;
}

function renderPending() {
  const list = $('pending');
  list.replaceChildren();
  if (!lastPending) return;
  if (!lastPending.length) { list.append(el('li', t.noneWaiting, 'small')); return; }
  for (const entry of lastPending) {
    const item = el('li');
    const head = el('div');
    head.append(el('strong', entry.code), el('span', '  (' + t.expires(new Date(entry.expiresAt).toLocaleTimeString()) + ')', 'small'));
    item.append(head);
    for (const thing of entry.items) {
      const labels = lang === 'ko' && thing.labelsKo.length ? thing.labelsKo : thing.signals;
      item.append(el('p', '- ' + thing.name + (labels.length ? ' [' + labels.join(', ') + ']' : '') + ' ' + thing.reasons.join(' '), 'small'));
    }
    const how = el('p', t.approveWith + ' ', 'small');
    how.append(el('code', 'trustdex allow-once ' + entry.code));
    item.append(how);
    list.append(item);
  }
}

function renderFindings() {
  const list = $('findings');
  list.replaceChildren();
  if (!lastFindings) return;
  if (!lastFindings.findings.length) {
    const item = el('li');
    item.append(el('span', 'OK', 'badge none'), el('span', t.scanClean));
    list.append(item);
    return;
  }
  for (const f of lastFindings.findings) {
    const item = el('li');
    item.append(el('span', t.action[f.action] || f.action, 'badge ' + f.action), el('code', f.path), el('p', f.summary, 'small'));
    list.append(item);
  }
}

function render() {
  t = TEXT[lang];
  document.documentElement.lang = lang;
  for (const node of document.querySelectorAll('[data-t]')) node.textContent = t[node.dataset.t];
  $('lang').textContent = t.other;
  $('folder').placeholder = t.folder;
  renderDoctor(); renderPlan(); renderPending(); renderFindings();
}

async function loadDoctor(test) { lastDoctor = test ? await api('POST', '/api/doctor/test', {}) : await api('GET', '/api/doctor'); renderDoctor(); }
async function loadPending() { lastPending = (await api('GET', '/api/pending')).pending; renderPending(); }
async function showPlan(agent, strict) { notice(''); plan = await api('POST', '/api/setup/plan', { agent, strict }); renderPlan(); $('setup').scrollIntoView(); }

$('lang').addEventListener('click', () => { lang = lang === 'ko' ? 'en' : 'ko'; render(); });
$('check').addEventListener('click', () => busy($('check'), () => loadDoctor(false)));
$('test').addEventListener('click', () => busy($('test'), () => loadDoctor(true)));
$('pendingRefresh').addEventListener('click', () => busy($('pendingRefresh'), loadPending));
$('cancel').addEventListener('click', () => { plan = null; renderPlan(); });
$('apply').addEventListener('click', () => busy($('apply'), async () => {
  const result = await api('POST', '/api/setup/apply', { planId: plan.planId, confirm: true });
  plan = null; renderPlan();
  notice(t.done(result), true);
  await loadDoctor(false);
}));
$('scan').addEventListener('click', () => busy($('scan'), async () => {
  lastFindings = await api('POST', '/api/scan', { path: $('folder').value });
  renderFindings();
}));
$('folder').addEventListener('keydown', (event) => { if (event.key === 'Enter') $('scan').click(); });
$('quit').addEventListener('click', async () => {
  try { await api('POST', '/api/quit', {}); } catch {}
  sessionStorage.removeItem('trustdex-token');
  document.body.replaceChildren(el('p', lang === 'ko' ? 'TrustDex 화면을 닫았어요. 이 탭을 닫아도 돼요.' : 'The TrustDex screen has stopped. You can close this tab.', 'notice good'));
});

(async () => {
  try {
    const info = await api('GET', '/api/info');
    lang = info.lang === 'ko' ? 'ko' : 'en';
    $('version').textContent = 'v' + info.version;
    render();
    await Promise.all([loadDoctor(false), loadPending()]);
  } catch (error) {
    render();
    notice(t.failed + error.message);
  }
})();
`;
