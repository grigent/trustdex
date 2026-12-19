// Terminal text for the commands a person runs by hand (allow-once, slack-approver
// --setup-code), in English or Korean. TRUSTDEX_LANG=en|ko chooses; otherwise the
// system locale does, and anything else is English. Hook output for agents stays
// English after its first, plain line (src/messages.mjs).

import { SIGNAL_LABELS } from '../slack-approver.mjs';
import { MAX_DISPLAY_NAME, displayText } from '../messages.mjs';

export function terminalLanguage(env = process.env, systemLocale = Intl.DateTimeFormat().resolvedOptions().locale) {
  const chosen = String(env.TRUSTDEX_LANG || '').toLowerCase();
  if (chosen === 'ko' || chosen === 'en') return chosen;
  const locale = env.LC_ALL || env.LC_MESSAGES || env.LANG || systemLocale || '';
  return /^ko(?:[_-]|$)/i.test(String(locale)) ? 'ko' : 'en';
}

const SCOPE = {
  en: {
    packages: 'these exact package versions for 24 hours',
    persistence: 'startup-item and scheduled-job changes for 1 hour',
    remote: (hosts) => `reading secrets or changing settings over SSH on ${hosts} for 1 hour`,
    join: ' and '
  },
  ko: {
    packages: '이 패키지 버전들을 24시간',
    persistence: '자동 실행·예약 작업 변경을 1시간',
    remote: (hosts) => `${hosts}에서 SSH로 비밀값을 읽거나 설정을 바꾸는 일을 1시간`,
    join: ', '
  }
};

export const TERMINAL_TEXT = {
  en: {
    noneWaiting: 'No actions are waiting for approval.',
    expires: (time) => `expires ${time}`,
    badCode: 'allow-once requires the 8-character code shown when TrustDex stopped the action.',
    notTerminal: 'allow-once must be run by a person in an interactive terminal.',
    agentShell: (name) => `allow-once must be run by a person in their own terminal app, not in a shell an AI agent started (${name} is set).`,
    noSuchCode: 'No waiting action has this code (it may have expired after an hour).',
    stopped: 'TrustDex stopped this action:',
    warning: 'Approve only if you understand the risk and asked for this yourself.',
    askScoped: (scope) => `Type "yes" to allow ${scope}: `,
    askExact: 'Type "yes" to allow this exact action once within an hour: ',
    yes: ['yes'],
    notApproved: 'Not approved.',
    askCodeScoped: (scope) => `To allow ${scope}, type the 6-digit TrustDex code from your phone's authenticator app: `,
    askCodeExact: "To allow this exact action once within an hour, type the 6-digit TrustDex code from your phone's authenticator app: ",
    codeWrong: 'That code is wrong, already used, or expired. Not approved.',
    codeLocked: 'Too many wrong phone codes in the last hour. Try again later.',
    approvedScoped: (scope) => `Approved: ${scope}. Ask the agent to continue.`,
    approvedExact: 'Approved once. Ask the agent to run the same action again.',
    setupNotTerminal: '--setup-code must be run by a person in an interactive terminal.',
    setupAgentShell: (name) => `--setup-code must be run in your own terminal app, not in a shell an AI agent started (${name} is set).`,
    setupNeedsCodeFile: 'Add "codeFile" to the approver config first.',
    setupExists: 'A code file already exists. Add --replace to make a new one (the old phone entry stops working).',
    setupScan: 'Scan this with your authenticator app (Google Authenticator, 1Password, ...):',
    setupByHand: 'Or add it by hand as a time-based code:',
    setupKey: 'Key',
    setupDone: 'Then clear this terminal. Restart slack-approver so it loads the new key.',
    passkeyNeedsConfig: 'Add "passkeyOrigin" and "passkeyFile" to the approver config first.',
    passkeyNotTerminal: '--setup-passkey must be run by a person in an interactive terminal.',
    passkeyAgentShell: (name) => `--setup-passkey must be run in your own terminal app, not in a shell an AI agent started (${name} is set).`,
    passkeyScan: 'Scan this with your phone camera and make the passkey with Face ID:',
    passkeyWaiting: 'Waiting up to 5 minutes for the phone...',
    passkeyDuplicate: 'This passkey is already registered.',
    passkeyDone: (name) => `Passkey saved (${name}). Restart slack-approver so it loads it.`,
    passkeyTimeout: 'No passkey arrived within 5 minutes. Run --setup-passkey again.',
    label: () => null,
    scope: SCOPE.en
  },
  ko: {
    noneWaiting: '허용을 기다리는 작업이 없어요.',
    expires: (time) => `${time}까지`,
    badCode: 'allow-once 뒤에 TrustDex가 멈출 때 보여 준 8자리 코드를 넣어 주세요.',
    notTerminal: 'allow-once는 사람이 직접 연 터미널에서만 실행할 수 있어요.',
    agentShell: (name) => `allow-once는 AI 에이전트가 연 셸이 아니라 직접 연 터미널 앱에서 실행해 주세요(${name}가 설정되어 있어요).`,
    noSuchCode: '이 코드로 기다리는 작업이 없어요(1시간이 지나 만료됐을 수 있어요). trustdex allow-once --list로 확인해 보세요.',
    stopped: 'TrustDex가 멈춘 작업:',
    warning: '위험을 이해하고 직접 시킨 일일 때만 허용하세요.',
    askScoped: (scope) => `${scope} 허용하려면 "yes"를 입력하세요: `,
    askExact: '이 작업을 1시간 안에 한 번만 허용하려면 "yes"를 입력하세요: ',
    yes: ['yes', '네', '예'],
    notApproved: '허용하지 않았어요.',
    askCodeScoped: (scope) => `${scope} 허용하려면 휴대폰 인증 앱의 TrustDex 6자리 숫자를 입력하세요: `,
    askCodeExact: '이 작업을 1시간 안에 한 번만 허용하려면 휴대폰 인증 앱의 TrustDex 6자리 숫자를 입력하세요: ',
    codeWrong: '숫자가 틀렸거나, 이미 썼거나, 시간이 지났어요. 허용하지 않았어요.',
    codeLocked: '최근 1시간 동안 틀린 숫자가 너무 많아요. 잠시 뒤에 다시 해 주세요.',
    approvedScoped: (scope) => `허용했어요: ${scope}. 에이전트에게 계속하라고 말해 주세요.`,
    approvedExact: '한 번 허용했어요. 에이전트에게 같은 작업을 다시 실행하라고 말해 주세요.',
    setupNotTerminal: '--setup-code는 사람이 직접 연 터미널에서만 실행할 수 있어요.',
    setupAgentShell: (name) => `--setup-code는 AI 에이전트가 연 셸이 아니라 직접 연 터미널 앱에서 실행해 주세요(${name}가 설정되어 있어요).`,
    setupNeedsCodeFile: '먼저 승인기 설정에 "codeFile"을 넣어 주세요.',
    setupExists: '인증 키 파일이 이미 있어요. 새로 만들려면 --replace를 붙이세요(폰에 있던 예전 항목은 더 이상 맞지 않아요).',
    setupScan: '폰 인증앱(Google Authenticator, 1Password 등)으로 이 QR 코드를 찍으세요:',
    setupByHand: '또는 "시간 기준" 키로 직접 입력하세요:',
    setupKey: '키',
    setupDone: '그다음 터미널 화면을 지우고(clear), slack-approver를 다시 켜서 새 키를 읽게 하세요.',
    passkeyNeedsConfig: '먼저 승인기 설정에 "passkeyOrigin"과 "passkeyFile"을 넣어 주세요.',
    passkeyNotTerminal: '--setup-passkey는 사람이 직접 연 터미널에서만 실행할 수 있어요.',
    passkeyAgentShell: (name) => `--setup-passkey는 AI 에이전트가 연 셸이 아니라 직접 연 터미널 앱에서 실행해 주세요(${name}가 설정되어 있어요).`,
    passkeyScan: '폰 카메라로 이 QR 코드를 찍고, Face ID로 패스키를 만들어 주세요:',
    passkeyWaiting: '폰에서 패스키를 만들 때까지 최대 5분 기다려요...',
    passkeyDuplicate: '이미 등록된 패스키예요.',
    passkeyDone: (name) => `패스키를 저장했어요(${name}). slack-approver를 다시 켜서 읽게 하세요.`,
    passkeyTimeout: '5분 안에 패스키가 오지 않았어요. --setup-passkey를 다시 실행해 주세요.',
    label: (signal) => SIGNAL_LABELS.ko[signal] || null,
    scope: SCOPE.ko
  }
};

// One line per stopped item. Korean adds the kind of risk in Korean before the
// (English) reason. Names and reasons are cleaned again here, since the pending
// list is a file on disk.
export function summaryLine(item, t) {
  const labels = (item.signals || []).map((signal) => t.label(signal)).filter(Boolean);
  const reason = displayText((item.reasons || []).join(' '));
  return `  - ${displayText(item.name, MAX_DISPLAY_NAME)}: ${labels.length ? `[${labels.join(', ')}] ` : ''}${reason}`;
}
