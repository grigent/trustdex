// The first, plain line of the text an agent hook shows when TrustDex stops or
// pauses an action: what was stopped and what the person can do, in words a
// non-developer understands, in English or Korean. The technical lines that
// follow it (signal names, codes, allow-once steps) stay English for the agent.
//
// These sentences are fixed text. They never include a tool name, a path, a
// command, file contents or anything else taken from the action.

const KO = /^ko(?![a-z])/i;
const EN = /^en(?![a-z])/i;

// Korean when TRUSTDEX_LANG starts with "ko", else when the locale variables or
// the system locale do. TRUSTDEX_LANG=en always means English.
export function stopLanguage(env = process.env, systemLocale = defaultLocale()) {
  const chosen = String(env?.TRUSTDEX_LANG || '').trim();
  if (KO.test(chosen)) return 'ko';
  if (EN.test(chosen)) return 'en';
  const locale = env?.LC_ALL || env?.LC_MESSAGES || env?.LANG || '';
  if (KO.test(String(locale))) return 'ko';
  return KO.test(String(systemLocale || '')) ? 'ko' : 'en';
}

function defaultLocale() {
  try {
    return Intl.DateTimeFormat().resolvedOptions().locale;
  } catch {
    return '';
  }
}

export const STOP_TEXT = {
  en: {
    why: {
      general: 'it could harm your computer or leak passwords',
      package: 'a package it wanted to install looks unsafe',
      remote: 'it would read passwords or change settings on another server',
      persistence: 'it would change what starts by itself on this computer or a server',
      unchecked: 'it could not check whether it is safe'
    },
    stopped: (why) => `TrustDex stopped this step because ${why}.`,
    paused: (why) => `TrustDex paused this step because ${why}.`,
    withCode: 'Nothing has run yet. If you still want it, you can approve it yourself in your own terminal app with the command shown below.',
    noCode: 'Nothing has run yet. Ask the AI to explain what it was trying to do.',
    ask: 'Allow it only if you expected it.',
    update: 'Nothing has run yet. Updating TrustDex may fix this.',
    failure: 'Nothing has run yet. TrustDex\'s settings or installation may need a look.'
  },
  ko: {
    why: {
      general: '컴퓨터에 해를 주거나 비밀번호가 새어 나갈 수 있어서',
      package: '설치하려던 패키지가 위험해 보여서',
      remote: '다른 서버의 비밀번호를 읽거나 설정을 바꾸려고 해서',
      persistence: '이 컴퓨터나 서버에서 저절로 실행되는 항목을 바꾸려고 해서',
      unchecked: '안전한지 확인할 수 없어서'
    },
    stopped: (why) => `TrustDex가 ${why} 이 작업을 멈췄어요.`,
    paused: (why) => `TrustDex가 ${why} 이 작업을 잠시 세웠어요.`,
    withCode: '아직 아무것도 실행되지 않았어요. 그래도 하고 싶다면 직접 연 터미널 앱에서 아래 명령으로 허용할 수 있어요.',
    noCode: '아직 아무것도 실행되지 않았어요. AI에게 무엇을 하려던 건지 설명해 달라고 해 보세요.',
    ask: '예상한 작업일 때만 허용해 주세요.',
    update: '아직 아무것도 실행되지 않았어요. TrustDex를 업데이트하면 해결될 수 있어요.',
    failure: '아직 아무것도 실행되지 않았어요. TrustDex 설정이나 설치 상태를 확인해 봐야 해요.'
  }
};

const KINDS = new Set(['general', 'package', 'remote', 'persistence', 'unchecked']);
const NEXT = new Set(['withCode', 'noCode', 'ask', 'update', 'failure']);

// kind: why it was stopped. next: what the person can do. mode: 'stopped' or 'paused'.
export function plainStopLine({ kind = 'general', next = 'noCode', mode = 'stopped', lang } = {}) {
  const t = STOP_TEXT[lang === 'ko' || lang === 'en' ? lang : stopLanguage()];
  const why = t.why[KINDS.has(kind) ? kind : 'general'];
  const head = (mode === 'paused' ? t.paused : t.stopped)(why);
  return `${head} ${t[NEXT.has(next) ? next : 'noCode']}`;
}

// Control characters, DEL and invisible or direction-changing Unicode characters,
// which could hide or reorder text an agent chose (a host, package or item name)
// in the hook's answer, the approval list and Slack.
const DISPLAY_CONTROLS_RE = /[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u2028\u2029\u202a-\u202e\u2066-\u2069\ufeff]/g;

export const MAX_DISPLAY_NAME = 100;

// Text safe to show a person: those characters removed and, with a limit, cut to
// that many characters with an ellipsis.
export function displayText(value, limit = Infinity) {
  const clean = String(value ?? '').replace(DISPLAY_CONTROLS_RE, '');
  const chars = Array.from(clean);
  return chars.length > limit ? `${chars.slice(0, limit - 1).join('')}…` : clean;
}
