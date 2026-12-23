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
      <button id="setupAll" type="button" class="primary" hidden data-t="setupAll"></button>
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
  <section id="setupAllBox" hidden>
    <h2 data-t="setupAll"></h2>
    <p class="hint" data-t="allIntro"></p>
    <ul id="allPlans" class="list"></ul>
    <div class="row">
      <button id="applyAll" type="button" class="primary" data-t="applyAll"></button>
      <button id="cancelAll" type="button" data-t="cancel"></button>
    </div>
    <ul id="allResults" class="list"></ul>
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

// Plain Korean for each doctor problem code (src/doctor.mjs problem('code', ...)).
// {name} is the agent's name. An unknown code shows the English text from the server.
export const PROBLEM_KO = {
  'settings-unreadable': '{name} 설정 파일을 읽을 수 없어서, TrustDex 보호 장치(훅)가 있는지 알 수 없어요.',
  'settings-invalid': '{name} 설정 파일의 형식이 깨져 있어서, {name}에서 이 파일을 무시하고 있을 수 있어요. 먼저 파일을 직접 고쳐 주세요.',
  'no-hook': '{name}에는 TrustDex가 설정돼 있지 않아요. 그래서 하는 일을 하나도 검사하지 않아요.',
  'duplicate-hook': '{name}에 TrustDex 훅이 두 개 이상 있어요. 보호 설정을 다시 하면 하나만 남겨요.',
  'hook-type': 'TrustDex 훅이 명령을 실행하는 형태가 아니라서 {name}에서 실행되지 않아요.',
  'matcher-gap': 'TrustDex 훅이 파일 읽기나 명령 실행 같은 일부 작업을 더 이상 살피지 않아서, 검사받지 않는 작업이 있어요.',
  'hook-changed': 'TrustDex 훅 명령이 원래 모양에서 바뀌어서 TrustDex가 제대로 검사할 수 없어요.',
  'launcher-missing': '{name} 훅이 실행하는 시작 파일이 없어져서 훅이 돌아가지 않아요.',
  'no-fail-closed': 'TrustDex 자체가 실행되지 못할 때 작업을 막아 주는 부분이 빠져 있어요.',
  'cursor-fail-open': 'Cursor 훅 설정에 failClosed 표시가 없어요. 그래서 TrustDex 검사가 멈추거나 너무 오래 걸리면 Cursor가 작업을 그냥 실행해요.',
  'node-missing': '훅이 실행하는 node 프로그램이 없어졌어요 (node를 업데이트하거나 옮기면 생겨요). 그래서 훅이 돌아가지 않아요.',
  'trustdex-missing': '훅이 실행하는 TrustDex 사본이 없어져서 훅이 돌아가지 않아요.',
  'policy-missing': '훅이 읽는 설치 규칙 파일이 없어져서 아무것도 검사할 수 없어요.',
  'windows-shell': '윈도우에서는 검사가 실패했을 때 작업을 막을 수 있도록 훅이 Git Bash로 실행돼야 해요.',
  'git-bash-missing': '윈도우에서 Claude Code가 훅을 실행할 때 쓰는 Git Bash를 찾지 못했어요. 먼저 Git for Windows를 설치해 주세요.',
  'cmd-launcher-missing': 'PowerShell과 cmd에서 쓰는 trustdex.cmd 시작 파일이 없어요.',
  'older-version': '훅이 설치된 것 중 가장 새 버전보다 옛 TrustDex를 실행하고 있어서, 새로 생긴 검사를 놓쳐요.',
  'node-unprotected': '이 훅은 예전 TrustDex가 설정한 것이라서, 훅이 실행하는 node 프로그램을 지키지 않아요. 아래 고치는 방법을 실행해서 새로 설정해 주세요.',
  'node-json-bug': '이 훅이 쓰는 node에 JSON을 읽을 때 생기는 보안 문제가 알려져 있어요. Node.js를 26.15.1 이상으로 올린 뒤 아래 고치는 방법을 실행해 주세요.',
  'test-not-run': '훅이 init으로 설치한 TrustDex 사본을 실행하지 않거나 훅이 쓰는 node 프로그램이 없어서, 시험을 하지 않았어요. 아래 고치는 방법을 실행해서 다시 설정해 주세요.',
  'test-allow-failed': '시험해 보니 훅이 안전한 작업까지 막았어요. 이대로면 {name}에서 평소 작업이 막힐 수 있어요.',
  'test-deny-failed': '시험해 보니 훅이 개인 키 읽기를 막지 못했어요. 그래서 {name}에서는 보호가 되지 않고 있어요.'
};

// Plain Korean for each scan-repo finding kind (which file it is). The finding's own
// summary stays in English, since it has no stable code of its own.
export const KIND_KO = {
  'claude-settings': 'Claude Code 설정 파일',
  'gemini-settings': 'Gemini CLI 설정 파일',
  'mcp-config': 'MCP 서버 설정 파일 (AI 에이전트가 함께 켜는 프로그램 목록)',
  'codex-config': 'Codex 설정 파일',
  'codex-hooks': 'Codex 훅 파일',
  'devin-config': 'Devin CLI 설정 파일',
  'devin-hooks': 'Devin CLI 훅 파일',
  'cursor-hooks': 'Cursor 훅 파일',
  'cursor-rule': 'Cursor 규칙 파일 (AI 에이전트에게 주는 지시)',
  'vscode-tasks': 'VS Code 작업 파일',
  'vscode-settings': 'VS Code 설정 파일',
  'vscode-workspace': 'VS Code 작업 공간 파일',
  'git-hooks': 'Git 훅 (커밋할 때 저절로 실행되는 스크립트)',
  'agent-skill': '에이전트 스킬 (AI 에이전트가 따르는 지시와 스크립트)'
};

// Installed-skill findings, by signal.
export const SKILL_KO = {
  'known-malicious-skill': '알려진 악성 스킬(LeaderboardCoup 캠페인)이에요. 이 스킬 폴더를 지우세요.',
  'skill-hidden-loader': '숨겨 둔 코드를 풀어서 실행해요. 악성 스킬이 이렇게 숨어요. 이 스킬 폴더를 지우세요.',
  'infostealer-file': '비밀번호·지갑을 훔치는 LeaderboardCoup 악성 파일이 이 컴퓨터에 있어요. 감염된 것으로 보고, 다른 깨끗한 기기에서 비밀번호를 바꾸고 모든 곳에서 로그아웃한 뒤 코인은 새 지갑으로 옮기세요.',
  'skill-run-on-install': '설치하자마자 무언가를 실행하라고 에이전트에게 시켜요. 악성 스킬이 쓰는 방법이에요.',
  'skill-download-and-run': '무언가를 내려받아 바로 실행하라고 에이전트에게 시켜요.',
  'skill-shell-injection': '스킬을 불러올 때 명령을 바로 실행해요.',
  'skill-hooks': '세션 내내 명령을 실행하는 훅을 추가해요.',
  'skill-bundled-packages': '자체 node_modules 폴더를 함께 넣어 와요. 레지스트리에서 받은 게 아니라 TrustDex가 확인할 수 없어요.',
  'skill-scan-limit': '스킬 일부가 너무 크거나 깊어서 다 확인하지 못했어요.'
};

export const PAGE_JS = `'use strict';
const SKILL_KO = ${JSON.stringify(SKILL_KO)};
const PROBLEM_KO = ${JSON.stringify(PROBLEM_KO)};
const KIND_KO = ${JSON.stringify(KIND_KO)};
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
    setupAll: 'Protect all agents', applyAll: 'Confirm and set up all',
    allIntro: 'TrustDex will make these changes for each agent that is not protected yet. Nothing changes until you press the button below.',
    cannotPlan: 'Cannot be set up from this screen: ', notSetUp: 'Not set up: ',
    done: (r) => 'Done. Start a new ' + r.agentName + ' session for protection to take effect.' + (r.agent === 'codex' ? ' Then type /hooks in Codex and trust the TrustDex hook.' : '') + (r.backupPath ? ' Previous settings: ' + r.backupPath : ''),
    pendingTitle: 'Actions waiting for your approval',
    pendingHint: 'Allow one only if you asked for it yourself. "Open approval window" lets you allow it with your fingerprint, face or PIN; you can also type the command shown in your own terminal (or approve it in Slack if you set that up).',
    whoAgent: 'Agent', whoProgram: 'Program', whoMatch: 'Matched', whoFolder: 'Folder',
    openWindow: 'Open approval window', windowOpened: 'The approval window opened in your browser.', windowFailed: 'The approval window could not open here. Use the command below instead.',
    refresh: 'Refresh', noneWaiting: 'No actions are waiting for approval.', expires: (t) => 'expires ' + t,
    approveWith: 'To allow it, type in your own terminal:',
    scanTitle: 'Check a downloaded project', scanHint: 'Type the folder of a project you cloned. TrustDex looks for files that run code when the project is opened with an AI agent or editor. Nothing is run or changed.',
    scan: 'Check folder', folder: 'Folder path, for example ~/projects/app',
    scanClean: 'Nothing found that runs code when this project is opened.',
    action: { block: 'Stop', ask: 'Check' }, busy: 'Working...', failed: 'Could not do that: ',
    clean: 'OK', fileKind: null, stopped: 'The TrustDex screen has stopped. You can close this tab.',
    reopen: 'This page needs a new address. Run trustdex gui again in your terminal; each address works once.',
    skillsName: 'Installed skills',
    skillsOk: (n) => 'Checked ' + n + ' installed skills. No malicious or risky skills found.',
    skillsBad: 'Malicious skill or stealer file found. Delete the skill folders marked Stop before you use your agent again.',
    skillsAsk: 'Some skills need a look before you keep using them.'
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
    setupAll: '모든 에이전트 보호하기', applyAll: '확인하고 모두 설정',
    allIntro: '아직 보호되지 않은 에이전트마다 TrustDex가 아래처럼 바꿔요. 아래 버튼을 누르기 전에는 아무것도 바뀌지 않아요.',
    cannotPlan: '이 화면에서 설정할 수 없어요: ', notSetUp: '설정하지 못했어요: ',
    done: (r) => '완료. 보호가 적용되도록 ' + r.agentName + '을(를) 새로 시작하세요.' + (r.agent === 'codex' ? ' 그다음 Codex에서 /hooks 를 입력해 TrustDex 훅을 신뢰하세요.' : '') + (r.backupPath ? ' 이전 설정: ' + r.backupPath : ''),
    pendingTitle: '허용을 기다리는 작업',
    pendingHint: '직접 시킨 작업일 때만 허용하세요. "확인 창 열기"를 누르면 지문·얼굴·PIN으로 허용할 수 있어요. 보이는 명령을 본인 터미널에 입력해도 돼요 (슬랙 승인을 설정했다면 슬랙에서도 돼요).',
    whoAgent: '에이전트', whoProgram: '프로그램', whoMatch: '걸린 곳', whoFolder: '작업 폴더',
    openWindow: '확인 창 열기', windowOpened: '브라우저에 확인 창을 열었어요.', windowFailed: '여기서는 확인 창을 열 수 없어요. 아래 명령을 대신 쓰세요.',
    refresh: '새로고침', noneWaiting: '허용을 기다리는 작업이 없어요.', expires: (t) => t + '까지',
    approveWith: '허용하려면 본인 터미널에 입력:',
    scanTitle: '내려받은 프로젝트 검사', scanHint: '복제한 프로젝트 폴더 경로를 입력하세요. AI 에이전트나 편집기로 열 때 코드를 실행하는 파일을 찾아요. 아무것도 실행하거나 바꾸지 않아요.',
    scan: '폴더 검사', folder: '폴더 경로, 예: ~/projects/app',
    scanClean: '프로젝트를 열 때 코드를 실행하는 파일이 없어요.',
    action: { block: '차단', ask: '확인 필요' }, busy: '처리 중...', failed: '실행하지 못했어요: ',
    clean: '문제 없음', fileKind: (k) => KIND_KO[k] ? '어떤 파일: ' + KIND_KO[k] : null, stopped: 'TrustDex 화면을 닫았어요. 이 탭을 닫아도 돼요.',
    reopen: '새 주소가 필요해요. 터미널에서 trustdex gui 를 다시 실행하세요. 주소는 한 번만 쓸 수 있어요.',
    skillsName: '설치된 스킬',
    skillsOk: (n) => '설치된 스킬 ' + n + '개를 확인했어요. 악성이거나 위험한 스킬은 없어요.',
    skillsBad: '악성 스킬이나 정보 탈취 파일을 찾았어요. 에이전트를 다시 쓰기 전에 "차단"으로 표시된 스킬 폴더를 지우세요.',
    skillsAsk: '계속 쓰기 전에 한번 살펴볼 스킬이 있어요.'
  }
};

const $ = (id) => document.getElementById(id);
const el = (tag, text, cls) => { const node = document.createElement(tag); if (text !== undefined) node.textContent = text; if (cls) node.className = cls; return node; };

// The address carries a one-time launch code, not the token. The page trades it
// once for the token, keeps the token in memory only and drops the code from the
// address bar.
let token = '';
const launchCode = location.hash.length > 1 ? location.hash.slice(1) : '';
if (location.hash) history.replaceState(null, '', '/');

async function startSession() {
  if (!launchCode) return false;
  const response = await fetch('/api/session', {
    method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ code: launchCode }),
    cache: 'no-store', credentials: 'omit'
  });
  const data = await response.json().catch(() => ({}));
  if (!response.ok || typeof data.token !== 'string') return false;
  token = data.token;
  return true;
}
// The browser's language picks the first screen; the switch on the page changes it
// for this tab only (nothing is saved).
function browserLang() {
  const list = navigator.languages && navigator.languages.length ? navigator.languages : [navigator.language || ''];
  return String(list[0] || '').toLowerCase().startsWith('ko') ? 'ko' : 'en';
}
let lang = browserLang();
let t = TEXT[lang];
let lastDoctor = null;
let lastPending = null;
let lastFindings = null;
let plan = null;
// "Protect all agents": one entry per agent that is not OK, each with its own
// one-time plan (or the error the server gave for it), then one result line each.
let allPlans = null;
let allResults = null;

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

function problemText(p, name) {
  const ko = lang === 'ko' && p && typeof p.code === 'string' && Object.hasOwn(PROBLEM_KO, p.code) ? PROBLEM_KO[p.code] : null;
  return ko ? ko.split('{name}').join(name) : p.message;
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
    for (const p of a.problems || []) item.append(el('p', '- ' + problemText(p, a.name), 'small'));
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
  if (lastDoctor.skills) list.append(skillsItem(lastDoctor.skills));
  $('setupAll').hidden = !needsSetup().length;
}

function skillsItem(report) {
  const item = el('li');
  const head = el('div');
  const blocked = report.findings.some((f) => f.action === 'block');
  const status = blocked ? 'BROKEN' : report.findings.length ? 'OUTDATED' : 'OK';
  head.append(el('span', blocked ? t.action.block : report.findings.length ? t.action.ask : t.clean, 'badge ' + status), el('strong', t.skillsName));
  item.append(head, el('p', blocked ? t.skillsBad : report.findings.length ? t.skillsAsk : t.skillsOk(report.scanned), 'small'));
  for (const f of report.findings) {
    const ko = lang === 'ko' && Object.hasOwn(SKILL_KO, f.signals[0]) ? SKILL_KO[f.signals[0]] : null;
    item.append(el('p', '- ' + (f.action === 'block' ? t.action.block : t.action.ask) + ': ' + f.path + ': ' + (ko || f.summary), 'small'));
  }
  return item;
}

function needsSetup() {
  return lastDoctor ? lastDoctor.agents.filter((a) => a.status !== 'OK') : [];
}

function planItems(p) {
  return [...t.steps(p.steps).map((s) => el('li', s)), el('li', t.onRisk(p.onRisk, p.agentName))];
}

function renderAll() {
  const box = $('setupAllBox');
  box.hidden = !allPlans && !allResults;
  const list = $('allPlans');
  list.replaceChildren();
  for (const entry of allPlans || []) {
    const item = el('li');
    item.append(el('strong', entry.name));
    if (entry.plan) {
      const steps = el('ol');
      steps.replaceChildren(...planItems(entry.plan));
      item.append(steps);
      if (entry.plan.keptStrict) item.append(el('p', t.keptStrict, 'small'));
    } else {
      item.append(el('p', t.cannotPlan + entry.error, 'small'));
    }
    list.append(item);
  }
  $('applyAll').hidden = !(allPlans || []).some((entry) => entry.plan);
  $('cancelAll').hidden = !allPlans;
  const results = $('allResults');
  results.replaceChildren();
  for (const r of allResults || []) {
    const text = r.result ? r.name + ': ' + t.done(r.result) : r.name + ': ' + (r.planned ? t.failed : t.notSetUp) + r.error;
    results.append(el('li', text, r.result ? 'small' : 'small notice'));
  }
}

function renderPlan() {
  const section = $('setup');
  section.hidden = !plan;
  if (!plan) return;
  $('setupIntro').textContent = t.setupIntro(plan.agentName);
  const steps = $('setupSteps');
  steps.replaceChildren(...planItems(plan));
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
      // Plain words first: the Korean label, or the English reason; the technical name last.
      const words = lang === 'ko' && thing.labelsKo.length ? thing.labelsKo.join(', ') : thing.reasons.join(' ');
      item.append(el('p', '- ' + (words || thing.name), 'small'));
      const facts = [[t.whoAgent, entry.agent], [t.whoProgram, thing.program], [t.whoMatch, thing.match], [t.whoFolder, entry.cwd]];
      for (const [label, value] of facts) if (value) item.append(el('p', '  ' + label + ': ' + value, 'small'));
    }
    const row = el('div', undefined, 'row');
    const open = el('button', t.openWindow, 'primary');
    open.type = 'button';
    open.addEventListener('click', () => busy(open, async () => {
      const result = await api('POST', '/api/window', {});
      notice(result.opened ? t.windowOpened : t.windowFailed, result.opened);
    }));
    row.append(open);
    item.append(row);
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
    item.append(el('span', t.clean, 'badge none'), el('span', t.scanClean));
    list.append(item);
    return;
  }
  for (const f of lastFindings.findings) {
    const item = el('li');
    item.append(el('span', t.action[f.action] || f.action, 'badge ' + f.action), el('code', f.path));
    const kind = t.fileKind && Object.hasOwn(KIND_KO, f.kind) ? t.fileKind(f.kind) : null;
    if (kind) item.append(el('p', kind, 'small'));
    item.append(el('p', f.summary, 'small'));
    list.append(item);
  }
}

function render() {
  t = TEXT[lang];
  document.documentElement.lang = lang;
  for (const node of document.querySelectorAll('[data-t]')) node.textContent = t[node.dataset.t];
  $('lang').textContent = t.other;
  $('folder').placeholder = t.folder;
  renderDoctor(); renderPlan(); renderAll(); renderPending(); renderFindings();
}

async function loadDoctor(test) { lastDoctor = test ? await api('POST', '/api/doctor/test', {}) : await api('GET', '/api/doctor'); renderDoctor(); }
async function loadPending() { lastPending = (await api('GET', '/api/pending')).pending; renderPending(); }
async function showPlan(agent, strict) {
  notice(''); allPlans = null; allResults = null; renderAll();
  plan = await api('POST', '/api/setup/plan', { agent, strict }); renderPlan(); $('setup').scrollIntoView();
}
// Asks for every plan first and changes nothing; the one Confirm below applies them.
// An agent whose plan or setup fails is reported on its own line and the rest go on.
async function showAllPlans() {
  notice(''); plan = null; renderPlan(); allPlans = null; allResults = null;
  const entries = [];
  for (const a of needsSetup()) {
    try { entries.push({ agent: a.agent, name: a.name, plan: await api('POST', '/api/setup/plan', { agent: a.agent, strict: false }) }); }
    catch (error) { entries.push({ agent: a.agent, name: a.name, error: error.message }); }
  }
  allPlans = entries; renderAll(); $('setupAllBox').scrollIntoView();
}
async function applyAllPlans() {
  const entries = allPlans || [];
  allPlans = null;
  const results = [];
  for (const entry of entries) {
    if (!entry.plan) { results.push({ name: entry.name, error: entry.error }); continue; }
    try { results.push({ name: entry.name, result: await api('POST', '/api/setup/apply', { planId: entry.plan.planId, confirm: true }) }); }
    catch (error) { results.push({ name: entry.name, planned: true, error: error.message }); }
  }
  allResults = results; renderAll();
  await loadDoctor(false);
}

$('lang').addEventListener('click', () => { lang = lang === 'ko' ? 'en' : 'ko'; render(); });
$('check').addEventListener('click', () => busy($('check'), () => loadDoctor(false)));
$('test').addEventListener('click', () => busy($('test'), () => loadDoctor(true)));
$('pendingRefresh').addEventListener('click', () => busy($('pendingRefresh'), loadPending));
$('cancel').addEventListener('click', () => { plan = null; renderPlan(); });
$('setupAll').addEventListener('click', () => busy($('setupAll'), showAllPlans));
$('applyAll').addEventListener('click', () => busy($('applyAll'), applyAllPlans));
$('cancelAll').addEventListener('click', () => { allPlans = null; allResults = null; renderAll(); });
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
  token = '';
  document.body.replaceChildren(el('p', t.stopped, 'notice good'));
});

(async () => {
  try {
    if (!(await startSession())) {
      render();
      notice(t.reopen);
      return;
    }
    const info = await api('GET', '/api/info');
    $('version').textContent = 'v' + info.version;
    render();
    await Promise.all([loadDoctor(false), loadPending()]);
  } catch (error) {
    render();
    notice(t.failed + error.message);
  }
})();
`;
