// Approve stopped actions from Slack, for people who are away from their terminal.
//
// `trustdex slack-approver --config <file>` runs on the user's computer (for example
// as a launch agent). For each action the hook stopped, it sends the configured
// owner a direct message with what was stopped and why, and adds ✅ and ❌
// reactions. When the owner — and only the owner, by Slack user id — reacts with
// ✅, it records the same one-time approval `trustdex allow-once <code>` would.
//
// What it will not do:
// - approve changes to agent settings or TrustDex itself (guard-tamper) or
//   commands that could not be parsed near protected files: those stay terminal-only;
// - accept reactions from anyone but the owner, including its own bot user;
// - send more than a fixed number of messages per hour.
//
// approveWith picks how the owner approves:
// - "reaction" (default): ✅ for everyday actions; guard-tamper stays terminal-only.
// - "reaction+code": ✅ for everyday actions; guard-tamper with a phone code.
// - "code": every action with a phone code; ✅ approves nothing.
// With a code (an authenticator-app secret in codeFile), actions are approved by replying in the message's thread
// with the 6-digit code from the owner's phone. An agent that can act as the owner
// in Slack, a browser or the desktop can tap a reaction, but it cannot read the
// phone, so the code is what makes those approvals safe.
//
// Its message state lives in the approval state directory, which the hook already
// protects from agent writes, so an agent cannot point it at an older message.
// Anyone who can react as the owner in Slack can approve what needs no code, so keep
// Slack behind two-factor sign-in and do not give agents a Slack connection that acts as you.

import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { APPROVAL_TTL_MS, ITEM_APPROVAL_TTL_MS, canApproveToday, endOfLocalDay } from './approvals.mjs';
import { approvalLink, newChallenge, newRequestId, parsePasskeyOrigin, verifyAssertion } from './passkey.mjs';

export const APPROVE = 'white_check_mark';
export const APPROVE_TODAY = 'calendar';
export const REJECT = 'x';
const TERMINAL_ONLY = new Set(['guard-tamper', 'unparseable-guarded-command']);
const ID_RE = /^[A-Z][A-Z0-9]{6,20}$/;
const STATE_FILE = 'slack-approver.json';
export const CODE_FILE_NAME = 'slack-approver-code';
const CODE_REPLY_RE = /^\s*(\d{3})\s?(\d{3})(?:\s+(today|오늘))?\s*$/i;
const CODE_STEP_MS = 30_000;
// A code reply older than this is ignored, so an old code read from the thread
// later cannot be reused.
const CODE_REPLY_MAX_AGE_MS = 120_000;
const CODE_TRIES_PER_MESSAGE = 3;
const CODE_FAILURES_PER_HOUR = 10;
const UPDATE_CHECK_MS = 6 * 60 * 60 * 1000;
const DAY_MS = 24 * 60 * 60 * 1000;
// What the passkey page shows as the "code" for an update or repair offer.
const UPDATE_LINK_CODE = 'UPDATE';

const TEXT = {
  en: {
    head: (code) => `TrustDex stopped an action (code ${code})`,
    program: 'Program',
    match: 'Protected item',
    approve: 'React with ✅ to allow it, ❌ to refuse. Only approve what you asked for yourself.',
    approveWithToday: 'React with ✅ to allow once, 📅 to allow only this exact command today, ❌ to refuse. Only approve what you asked for yourself.',
    terminal: 'This kind of action can only be allowed in your own terminal: trustdex allow-once',
    code: 'To allow it, send the 6-digit code from your authenticator app in this DM (or in this thread, when several are waiting). ❌ refuses. Only approve what you asked for yourself.',
    codeWithToday: 'To allow it once, send the 6-digit code from your authenticator app in this DM (or in this thread, when several are waiting). To allow only this exact command today, send `123456 today`. ❌ refuses. Only approve what you asked for yourself.',
    codeTodayDisallowed: 'This kind of action cannot be approved for today. Send only the 6-digit code to allow it once.',
    expiresOnce: (until) => `Approval expires: ${until}`,
    expiresBoth: (onceUntil, todayUntil) => `Approval expires: once ${onceUntil} / today ${todayUntil} (only if command, script content, and folder stay identical)`,
    codeWhich: 'Several actions are waiting for a code. Reply with the code in the thread of the one you mean.',
    codeWrong: 'That code did not match.',
    codeLocked: 'Refused ❌ — too many wrong codes.',
    codeOld: 'That code reply arrived too late; send a fresh code.',
    passkey: (link) => `Or <${link}|approve with Face ID / passkey> on your phone.`,
    passkeyBad: 'A passkey answer arrived but did not verify, so nothing was approved. Use the code or your terminal.',
    scope: { exact: 'Covers this exact action once, within an hour.', packages: 'Covers these exact package versions for 24 hours.', signal: 'Covers this kind of work for 1 hour.' },
    approved: (until) => (until ? `Allowed ✅ (until ${until}) — ask the agent to run it again.` : 'Allowed ✅ — ask the agent to run it again.'),
    approvedToday: (until) => `Allowed this exact command today 📅 (until ${until}; TrustDex will ask again if command, script content, or folder changes) — ask the agent to run it again.`,
    rejected: 'Refused ❌',
    closed: 'No longer waiting (expired or decided elsewhere).',
    tooMany: 'TrustDex stopped more actions than it will message about in an hour. Check `trustdex allow-once --list` on the computer.',
    updateHead: (to, from) => `TrustDex ${to} is out (this computer runs ${from})`,
    updateWhy: (repo) => `npm's signed build record says it was built from github.com/${repo} by its publish workflow. Changes: https://github.com/${repo}/releases`,
    repairHead: (version) => `The Claude Code hook does not match TrustDex ${version} on this computer`,
    repairWhy: 'Setting it up again is what `trustdex init` does: it rewrites only the TrustDex hook (settings are backed up first).',
    updateCode: 'To install it and set up Claude Code, send the 6-digit code from your authenticator app in this DM. ❌ skips it. It is never done with ✅.',
    repairCode: 'To set it up again, send the 6-digit code from your authenticator app in this DM. ❌ skips it. It is never done with ✅.',
    updated: (version) => `Done ✅ TrustDex ${version} is installed and set up. New Claude Code sessions use it.`,
    repaired: 'Done ✅ The hook is set up again. New Claude Code sessions use it.',
    updateFailed: (version, reason) => `Could not finish (${reason}). Nothing else was changed. In your own terminal: npx trustdex@${version} init`,
    updateSkipped: 'Skipped ❌',
    updateExpired: 'No answer within a day; it will be offered again later.',
    signals: {}
  },
  ko: {
    head: (code) => `TrustDex가 작업을 멈췄어요 (코드 ${code})`,
    program: '프로그램',
    match: '걸린 보호 항목',
    approve: '✅를 누르면 이 작업을 허용하고, ❌는 거절해요. 직접 시킨 일이 아니면 누르지 마세요.',
    approveWithToday: '✅를 누르면 이번만 허용하고, 📅를 누르면 이 명령만 오늘 허용해요. ❌는 거절해요. 직접 시킨 일이 아니면 누르지 마세요.',
    terminal: '이 종류는 컴퓨터 터미널에서만 허용할 수 있어요: trustdex allow-once',
    code: '허용하려면 폰 인증앱의 6자리 숫자를 이 DM에 그냥 보내 주세요(기다리는 요청이 여러 개면 이 메시지 스레드에 답글로). ❌는 거절해요. 직접 시킨 일이 아니면 보내지 마세요.',
    codeWithToday: '이번만 허용하려면 폰 인증앱의 6자리 숫자를 이 DM에 그냥 보내 주세요(기다리는 요청이 여러 개면 이 메시지 스레드에 답글로). 이 명령만 오늘 허용하려면 `123456 오늘`(또는 `123456 today`)로 보내세요. ❌는 거절해요. 직접 시킨 일이 아니면 보내지 마세요.',
    codeTodayDisallowed: '이 종류의 작업은 오늘 허용을 쓸 수 없어요. 한 번만 허용하려면 6자리 숫자만 보내 주세요.',
    expiresOnce: (until) => `허용 끝나는 시각: ${until}`,
    expiresBoth: (onceUntil, todayUntil) => `허용 끝나는 시각: 이번만 ${onceUntil} / 오늘만 ${todayUntil} (명령·스크립트 내용·폴더가 모두 같을 때만 적용)`,
    codeWhich: '인증번호를 기다리는 요청이 여러 개예요. 허용할 메시지의 스레드에 답글로 보내 주세요.',
    codeWrong: '인증번호가 맞지 않아요.',
    codeLocked: '인증번호가 여러 번 틀려서 거절했어요 ❌',
    codeOld: '답글이 너무 늦게 도착했어요. 새 숫자로 다시 보내 주세요.',
    passkey: (link) => `또는 폰에서 <${link}|Face ID(패스키)로 승인>을 눌러 주세요.`,
    passkeyBad: '패스키 응답이 왔지만 서명이 맞지 않아 승인하지 않았어요. 인증번호나 터미널로 승인해 주세요.',
    scope: { exact: '이 작업 한 번만, 1시간 안에 허용돼요.', packages: '이 패키지 버전을 24시간 허용해요.', signal: '이 종류의 작업을 1시간 허용해요.' },
    approved: (until) => (until ? `허용했어요 ✅ (${until}까지) 에이전트에게 다시 실행하라고 말해 주세요.` : '허용했어요 ✅ 에이전트에게 다시 실행하라고 말해 주세요.'),
    approvedToday: (until) => `이 명령만 오늘 허용했어요 📅 (${until}까지 — 명령·스크립트 내용·폴더가 바뀌면 다시 물어봐요). 에이전트에게 다시 실행하라고 말해 주세요.`,
    rejected: '거절했어요 ❌',
    closed: '더 기다리지 않아요(만료됐거나 다른 곳에서 정해짐).',
    tooMany: '한 시간에 보내는 알림 수를 넘었어요. 컴퓨터에서 `trustdex allow-once --list`로 확인해 주세요.',
    updateHead: (to, from) => `TrustDex ${to}이 나왔어요 (이 컴퓨터는 ${from})`,
    updateWhy: (repo) => `npm의 서명된 빌드 기록으로 github.com/${repo}의 배포 작업에서 만든 것임을 확인했어요. 바뀐 내용: https://github.com/${repo}/releases`,
    repairHead: (version) => `Claude Code 훅이 이 컴퓨터의 TrustDex ${version}과 달라요`,
    repairWhy: '다시 맞추는 건 `trustdex init`과 같아요. TrustDex 훅만 다시 쓰고, 설정은 먼저 백업해요.',
    updateCode: '설치하고 Claude Code 설정까지 맞추려면 폰 인증앱의 6자리 숫자를 이 DM에 보내 주세요. ❌는 건너뛰기예요. ✅로는 설치되지 않아요.',
    repairCode: '다시 맞추려면 폰 인증앱의 6자리 숫자를 이 DM에 보내 주세요. ❌는 건너뛰기예요. ✅로는 바뀌지 않아요.',
    updated: (version) => `끝났어요 ✅ TrustDex ${version}을 설치하고 설정을 맞췄어요. 새로 여는 Claude Code 세션부터 적용돼요.`,
    repaired: '끝났어요 ✅ 훅을 다시 맞췄어요. 새로 여는 Claude Code 세션부터 적용돼요.',
    updateFailed: (version, reason) => `끝내지 못했어요(${reason}). 다른 것은 바꾸지 않았어요. 내 터미널에서: npx trustdex@${version} init`,
    updateSkipped: '건너뛰었어요 ❌',
    updateExpired: '하루 동안 답이 없어서 닫았어요. 나중에 다시 물어볼게요.',
    signals: {
      'guard-tamper': '에이전트·트러스트덱스 설정 변경',
      'secret-access': '비밀값·인증 정보 읽기',
      'agent-permission-bypass': '안전장치를 끈 AI 실행',
      'obfuscated-execution': '숨긴 내용을 풀어서 실행',
      'persistence-change': '자동 실행·예약 작업 변경',
      'unreviewed-script': '내용을 볼 수 없는 스크립트 실행',
      'remote-secret-access': '서버의 비밀값 읽기',
      'remote-config-change': '서버 설정 변경',
      'unparseable-guarded-command': '보호 파일 근처의 해석 못 한 명령'
    }
  }
};

export function parseApproverConfig(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw new Error('Slack approver config must be a JSON object.');
  const allowed = new Set(['tokenFile', 'teamId', 'botUserId', 'ownerUserId', 'pollSeconds', 'maxMessagesPerHour', 'language', 'codeFile', 'approveWith', 'passkeyOrigin', 'passkeyFile', 'updates']);
  for (const key of Object.keys(value)) if (!allowed.has(key)) throw new Error(`Unsupported Slack approver key: ${key}`);
  for (const key of ['teamId', 'botUserId', 'ownerUserId']) {
    if (!ID_RE.test(String(value[key] || ''))) throw new Error(`Slack approver ${key} must be a Slack id.`);
  }
  if (value.ownerUserId === value.botUserId) throw new Error('The owner cannot be the bot.');
  if (typeof value.tokenFile !== 'string' || !path.isAbsolute(value.tokenFile)) throw new Error('Slack approver tokenFile must be an absolute path.');
  const pollSeconds = value.pollSeconds ?? 5;
  const maxMessagesPerHour = value.maxMessagesPerHour ?? 20;
  if (!Number.isInteger(pollSeconds) || pollSeconds < 2 || pollSeconds > 60) throw new Error('pollSeconds must be 2 to 60.');
  if (!Number.isInteger(maxMessagesPerHour) || maxMessagesPerHour < 1 || maxMessagesPerHour > 100) throw new Error('maxMessagesPerHour must be 1 to 100.');
  const language = value.language ?? 'en';
  if (!TEXT[language]) throw new Error('language must be "en" or "ko".');
  if (value.codeFile !== undefined && (typeof value.codeFile !== 'string' || !path.isAbsolute(value.codeFile))) {
    throw new Error('Slack approver codeFile must be an absolute path.');
  }
  const approveWith = value.approveWith ?? 'reaction';
  if (!['reaction', 'reaction+code', 'code'].includes(approveWith)) throw new Error('approveWith must be "reaction", "reaction+code" or "code".');
  if (approveWith !== 'reaction' && value.codeFile === undefined) throw new Error(`approveWith "${approveWith}" needs a codeFile.`);
  const updates = value.updates ?? 'offer';
  if (!['offer', 'off'].includes(updates)) throw new Error('updates must be "offer" or "off".');
  let passkey = null;
  if (value.passkeyOrigin !== undefined || value.passkeyFile !== undefined) {
    if (typeof value.passkeyFile !== 'string' || !path.isAbsolute(value.passkeyFile)) throw new Error('Slack approver passkeyFile must be an absolute path.');
    passkey = parsePasskeyOrigin(value.passkeyOrigin);
    // Passkeys stand in for the phone code, which stays as the backup.
    if (approveWith === 'reaction') throw new Error('Passkeys need approveWith "reaction+code" or "code"; the phone code stays as the backup.');
  }
  return { ...value, pollSeconds, maxMessagesPerHour, language, approveWith, updates, ...(passkey ? { passkey } : {}) };
}

export function readToken(file) {
  const fd = fs.openSync(file, fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW ?? 0));
  try {
    const stat = fs.fstatSync(fd);
    if (!stat.isFile()) throw new Error('The Slack token file must be a regular file.');
    // POSIX permission bits; Windows protects files with ACLs instead.
    if (process.platform !== 'win32' &&
        ((stat.mode & 0o077) !== 0 || (typeof process.getuid === 'function' && stat.uid !== process.getuid()))) {
      throw new Error('The Slack token file must be a regular file owned by you with mode 600.');
    }
    const token = fs.readFileSync(fd, 'utf8').trim();
    // Only a value shaped like a bot token is ever sent, so pointing tokenFile at another
    // file cannot send that file's contents to Slack.
    if (!/^xoxb-[A-Za-z0-9-]{1,250}$/.test(token)) throw new Error('The Slack token must be a bot token (xoxb-).');
    return token;
  } finally {
    fs.closeSync(fd);
  }
}

// RFC 4648 base32, as authenticator apps expect.
const BASE32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

export function base32Encode(buffer) {
  let bits = 0;
  let value = 0;
  let out = '';
  for (const byte of buffer) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      out += BASE32[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) out += BASE32[(value << (5 - bits)) & 31];
  return out;
}

export function base32Decode(text) {
  const clean = String(text).toUpperCase().replace(/[\s=-]/g, '');
  if (!/^[A-Z2-7]+$/.test(clean)) throw new Error('not base32');
  let bits = 0;
  let value = 0;
  const out = [];
  for (const char of clean) {
    value = (value << 5) | BASE32.indexOf(char);
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 255);
      bits -= 8;
    }
  }
  return Buffer.from(out);
}

// RFC 6238 time-based code: HMAC-SHA1, 30-second steps, 6 digits.
export function totpCode(secret, counter) {
  const message = Buffer.alloc(8);
  message.writeBigUInt64BE(BigInt(counter));
  const mac = crypto.createHmac('sha1', secret).update(message).digest();
  const offset = mac[mac.length - 1] & 15;
  const number = (mac.readUInt32BE(offset) & 0x7fffffff) % 1_000_000;
  return String(number).padStart(6, '0');
}

// Returns the time step the code belongs to (one step either side of timeMs, for
// clock drift), or null.
export function matchTotp(secret, code, timeMs) {
  const step = Math.floor(timeMs / CODE_STEP_MS);
  for (const counter of [step - 1, step, step + 1]) {
    const expected = Buffer.from(totpCode(secret, counter));
    const given = Buffer.from(String(code));
    if (given.length === expected.length && crypto.timingSafeEqual(given, expected)) return counter;
  }
  return null;
}

// Phone codes used to approve in a terminal (`trustdex allow-once`). Kept next to the
// Slack approver state so that a code is accepted once, in Slack or in a terminal.
const TERMINAL_CODE_FILE = 'terminal-code.json';
export const TERMINAL_CODE_FAILURES_PER_HOUR = 5;

export function readTerminalCodeState(stateDir) {
  try {
    const data = JSON.parse(fs.readFileSync(path.join(stateDir, TERMINAL_CODE_FILE), 'utf8'));
    return {
      lastCodeStep: Number(data.lastCodeStep) || 0,
      failures: Array.isArray(data.failures) ? data.failures.filter((time) => Number.isFinite(time)) : []
    };
  } catch (error) {
    if (error.code === 'ENOENT') return { lastCodeStep: 0, failures: [] };
    // A damaged file must not reopen used codes or clear failures.
    return { lastCodeStep: Number.MAX_SAFE_INTEGER, failures: [] };
  }
}

export function writeTerminalCodeState(stateDir, state) {
  writeState(path.join(stateDir, TERMINAL_CODE_FILE), state);
}

// The latest phone-code time step used anywhere, so the same code is not used twice.
export function lastUsedCodeStep(stateDir) {
  let slack = 0;
  try {
    slack = readState(path.join(stateDir, STATE_FILE)).lastCodeStep;
  } catch {
    slack = Number.MAX_SAFE_INTEGER;
  }
  return Math.max(slack, readTerminalCodeState(stateDir).lastCodeStep);
}

export function readCodeSecret(file) {
  const fd = fs.openSync(file, fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW ?? 0));
  try {
    const stat = fs.fstatSync(fd);
    if (!stat.isFile()) throw new Error('The code file must be a regular file.');
    if (process.platform !== 'win32' &&
        ((stat.mode & 0o077) !== 0 || (typeof process.getuid === 'function' && stat.uid !== process.getuid()))) {
      throw new Error('The code file must be a regular file owned by you with mode 600.');
    }
    const secret = base32Decode(fs.readFileSync(fd, 'utf8').trim());
    if (secret.length < 16) throw new Error('The code file secret is too short.');
    return secret;
  } finally {
    fs.closeSync(fd);
  }
}

// Writes a new authenticator secret. Refuses to replace an existing one unless asked,
// so a stray run cannot lock the owner out of their phone codes.
export function createCodeSecret(file, { replace = false } = {}) {
  const secret = crypto.randomBytes(20);
  const text = base32Encode(secret);
  fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
  if (replace) {
    const temporary = `${file}.${process.pid}.${crypto.randomBytes(4).toString('hex')}.tmp`;
    fs.writeFileSync(temporary, `${text}\n`, { mode: 0o600, flag: 'wx' });
    fs.renameSync(temporary, file);
  } else {
    fs.writeFileSync(file, `${text}\n`, { mode: 0o600, flag: 'wx' });
  }
  return text;
}

export function slackClient(token, fetchImpl = globalThis.fetch) {
  return {
    async call(method, params = {}) {
      const body = new URLSearchParams(Object.entries(params).map(([key, value]) => [key, String(value)]));
      const response = await fetchImpl(`https://slack.com/api/${method}`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/x-www-form-urlencoded' },
        body,
        // The token is only for slack.com; never follow a redirect with it.
        redirect: 'error',
        signal: AbortSignal.timeout(15_000)
      });
      const data = await response.json().catch(() => ({}));
      if (data.ok !== true) throw new Error(`Slack ${method} failed: ${String(data.error || response.status).slice(0, 60)}`);
      return data;
    }
  };
}

const escapeSlack = (text) => String(text).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');

function readState(file) {
  let fd;
  try {
    fd = fs.openSync(file, fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW ?? 0));
  } catch (error) {
    if (error.code === 'ENOENT') return { messages: {}, sent: [], lastCodeStep: 0, codeFailures: [], dmSeen: [], signCounts: {}, lastUpdateCheck: 0, updates: {} };
    throw error;
  }
  try {
    if (!fs.fstatSync(fd).isFile()) throw new Error('Slack approver state must be a regular file.');
    const data = JSON.parse(fs.readFileSync(fd, 'utf8'));
    return {
      messages: data.messages && typeof data.messages === 'object' ? data.messages : {},
      sent: Array.isArray(data.sent) ? data.sent : [],
      warned: Number(data.warned) || 0,
      lastCodeStep: Number(data.lastCodeStep) || 0,
      dmSeen: Array.isArray(data.dmSeen) ? data.dmSeen : [],
      codeFailures: Array.isArray(data.codeFailures) ? data.codeFailures : [],
      signCounts: data.signCounts && typeof data.signCounts === 'object' && !Array.isArray(data.signCounts) ? data.signCounts : {},
      lastUpdateCheck: Number(data.lastUpdateCheck) || 0,
      updates: data.updates && typeof data.updates === 'object' && !Array.isArray(data.updates) ? data.updates : {}
    };
  } finally {
    fs.closeSync(fd);
  }
}

function writeState(file, state) {
  fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
  const temporary = `${file}.${process.pid}.${crypto.randomBytes(4).toString('hex')}.tmp`;
  fs.writeFileSync(temporary, `${JSON.stringify(state)}\n`, { mode: 0o600, flag: 'wx' });
  fs.renameSync(temporary, file);
}

export function terminalOnly(entry) {
  return (entry.summary || []).some((item) => (item.signals || []).some((signal) => TERMINAL_ONLY.has(signal)));
}

function scopeKind(entry) {
  const keys = Array.isArray(entry.itemKeys) ? entry.itemKeys : [];
  if (!keys.length) return 'exact';
  return keys.some((key) => !key.startsWith('signal:')) ? 'packages' : 'signal';
}

export function needsCode(entry, config) {
  if (!config?.codeFile || !config.approveWith || config.approveWith === 'reaction') return false;
  return config.approveWith === 'code' || terminalOnly(entry);
}

export function formatLocalTime(timeMs) {
  const date = new Date(timeMs);
  const pad = (n) => String(n).padStart(2, '0');
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())} ${pad(date.getHours())}:${pad(date.getMinutes())}`;
}

export function messageText(entry, language = 'en', config = null, link = null, nowMs = Date.now()) {
  const t = TEXT[language];
  const lines = [`*${t.head(entry.code)}*`];
  for (const item of entry.summary || []) {
    const kinds = (item.signals || []).map((signal) => t.signals[signal] || signal).join(', ');
    lines.push(`• ${escapeSlack(item.name)} — ${escapeSlack(kinds)}: ${escapeSlack((item.reasons || []).join(' ')).slice(0, 300)}`);
    const facts = [];
    if (item.detail?.program) facts.push(`${t.program}: ${escapeSlack(item.detail.program)}`);
    if (item.detail?.match) facts.push(`${t.match}: ${escapeSlack(item.detail.match)}`);
    if (facts.length) lines.push(`  ${facts.join(' | ')}`);
  }
  const allowToday = canApproveToday(entry);
  const kind = scopeKind(entry);
  const onceUntil = formatLocalTime(nowMs + (kind === 'packages' ? ITEM_APPROVAL_TTL_MS : APPROVAL_TTL_MS));
  const todayUntil = formatLocalTime(endOfLocalDay(nowMs));
  if (needsCode(entry, config)) {
    const prompt = allowToday ? t.codeWithToday : t.code;
    lines.push(`${prompt} ${terminalOnly(entry) ? '' : t.scope[kind]}`.trim());
    lines.push(allowToday ? t.expiresBoth(onceUntil, todayUntil) : t.expiresOnce(onceUntil));
    if (link) lines.push(t.passkey(link));
  } else if (terminalOnly(entry)) {
    lines.push(t.terminal);
  } else {
    const prompt = allowToday ? t.approveWithToday : t.approve;
    lines.push(`${prompt} ${t.scope[kind]}`);
    lines.push(allowToday ? t.expiresBoth(onceUntil, todayUntil) : t.expiresOnce(onceUntil));
  }
  return lines.join('\n');
}

export function createSlackApprover({
  store, slack, config, stateDir, codeSecret = null, passkeys = [], relay = null, updater = null, now = () => Date.now(), log = () => {}
}) {
  const file = path.join(stateDir, STATE_FILE);
  if (config.approveWith !== 'reaction' && !codeSecret) throw new Error('Phone codes are on but no code secret was loaded.');
  const t = TEXT[config.language];
  const usePasskeys = Boolean(config.passkey && relay && passkeys.length);
  // Updates and repairs change TrustDex itself, so they are offered only with phone codes.
  const offerUpdates = Boolean(updater && config.updates !== 'off' && config.approveWith !== 'reaction' && codeSecret);
  let channel = null;
  let handoffEntry = null;

  async function finish(code, record, status, text) {
    record.status = status;
    try {
      await slack.call('chat.update', { channel: record.channel, ts: record.ts, text });
    } catch (error) {
      log(`update failed for ${code}: ${error.message}`);
    }
  }

  // Records the approval: a one-time or same-day exact approval for a stopped action,
  // or for an update offer, installing that version (only what the offer named).
  async function grant(code, record, state, how, scope = 'once') {
    if (record.kind !== 'update') {
      const approved = store.approve(code, { scope });
      if (approved) {
        log(`approved ${code} (${scope}) from Slack ${how}`);
        const until = approved.approvedExpiresAt ? formatLocalTime(approved.approvedExpiresAt) : null;
        await finish(code, record, 'approved', scope === 'today' ? t.approvedToday(until) : t.approved(until));
      } else {
        await finish(code, record, 'closed', t.closed);
      }
      return;
    }
    const { offer } = record;
    log(`${offer.kind} to ${offer.version} approved from Slack ${how}`);
    let result;
    try {
      result = await updater.apply(offer);
    } catch (error) {
      result = { ok: false, reason: error.message };
    }
    state.updates[record.offerId] = result.ok ? 'done' : 'failed';
    if (result.ok) {
      log(`${offer.kind} to ${offer.version} finished`);
      if (offer.kind === 'update' && result.entry) handoffEntry = result.entry;
      await finish(code, record, 'approved', offer.kind === 'update' ? t.updated(offer.version) : t.repaired);
    } else {
      log(`${offer.kind} to ${offer.version} failed: ${result.reason}`);
      await finish(code, record, 'failed', t.updateFailed(offer.version, escapeSlack(String(result.reason || '?')).slice(0, 200)));
    }
  }

  async function offerUpdate(state) {
    if (Object.values(state.messages).some((record) => record.kind === 'update' && record.status === 'waiting')) return;
    if (now() - state.lastUpdateCheck < UPDATE_CHECK_MS || state.sent.length >= config.maxMessagesPerHour) return;
    state.lastUpdateCheck = now();
    let offer = null;
    try {
      offer = await updater.check();
    } catch (error) {
      log(`update check failed: ${error.message}`);
    }
    if (!offer || !['update', 'repair'].includes(offer.kind) || !/^\d+\.\d+\.\d+$/.test(String(offer.version))) return;
    const offerId = `${offer.kind}-${offer.version}`;
    if (['declined', 'done', 'failed', 'offered'].includes(state.updates[offerId])) return;
    const passkey = usePasskeys ? { requestId: newRequestId(), challenge: newChallenge() } : null;
    const link = passkey
      ? approvalLink(config.passkey.origin, { ...passkey, credentialIds: passkeys.map((key) => key.credentialId), code: UPDATE_LINK_CODE })
      : null;
    const lines = offer.kind === 'update'
      ? [`*${t.updateHead(offer.version, offer.from)}*`, t.updateWhy(updater.repository), t.updateCode]
      : [`*${t.repairHead(offer.version)}*`, t.repairWhy, t.repairCode];
    if (link) lines.push(t.passkey(link));
    const posted = await slack.call('chat.postMessage', { channel, text: lines.join('\n'), unfurl_links: false, unfurl_media: false });
    state.sent.push(now());
    state.updates[offerId] = 'offered';
    state.messages[`update:${offerId}`] = {
      kind: 'update', offerId, offer, channel, ts: posted.ts, status: 'waiting', postedAt: now(),
      needsCode: true, seen: [], failures: 0, ...(passkey ? { passkey } : {})
    };
    await slack.call('reactions.add', { channel, timestamp: posted.ts, name: REJECT }).catch(() => {});
  }

  // Fetches and checks what the passkey page left for this message. Returns true
  // when the message is finished. A result that does not verify is never retried:
  // the link is spent and the code or the terminal remain.
  async function passkeyApproved(code, record, state) {
    let result;
    try {
      result = await relay.fetchResult(record.passkey.requestId);
    } catch (error) {
      log(`passkey fetch failed for ${code}: ${error.message}`);
      return false;
    }
    if (!result) return false;
    record.passkey.done = true;
    let signer;
    try {
      // Counters are kept in the protected state, so a cloned key is noticed across restarts.
      const counted = passkeys.map((key) => ({ ...key, signCount: Math.max(key.signCount, Number(state.signCounts[key.credentialId]) || 0) }));
      signer = verifyAssertion(result, { challenge: record.passkey.challenge, origin: config.passkey.origin, rpId: config.passkey.rpId, passkeys: counted });
    } catch (error) {
      log(`passkey answer refused for ${code}: ${error.message}`);
      await slack.call('chat.postMessage', { channel: record.channel, thread_ts: record.ts, text: t.passkeyBad }).catch(() => {});
      return false;
    }
    state.signCounts[signer.credentialId] = signer.signCount;
    await grant(code, record, state, 'with a passkey', 'once');
    return true;
  }

  return {
    // Set after an update is installed: the new copy's entry, for the command to hand over to.
    get handoffEntry() {
      return handoffEntry;
    },

    async start() {
      const auth = await slack.call('auth.test');
      if (auth.team_id !== config.teamId || auth.user_id !== config.botUserId) throw new Error('Slack workspace or bot does not match the configuration.');
      channel = (await slack.call('conversations.open', { users: config.ownerUserId })).channel?.id;
      if (!channel) throw new Error('Could not open a direct message with the owner.');
    },

    async tick() {
      if (!channel) throw new Error('start() first');
      const state = readState(file);
      const hourAgo = now() - 60 * 60 * 1000;
      state.sent = state.sent.filter((time) => time > hourAgo);
      const pending = new Map(store.listPending().map((entry) => [entry.code, store.findPending(entry.code) || entry]));

      // New stopped actions.
      for (const [code, entry] of pending) {
        if (state.messages[code]) continue;
        if (state.sent.length >= config.maxMessagesPerHour) {
          if (!state.warned || state.warned < hourAgo) {
            await slack.call('chat.postMessage', { channel, text: t.tooMany });
            state.warned = now();
          }
          break;
        }
        const withCode = needsCode(entry, config);
        // A fresh random challenge per message, kept in the protected state
        // directory: a signature answers this one message and nothing else.
        const passkey = withCode && usePasskeys ? { requestId: newRequestId(), challenge: newChallenge() } : null;
        const link = passkey
          ? approvalLink(config.passkey.origin, { ...passkey, credentialIds: passkeys.map((key) => key.credentialId), code })
          : null;
        const posted = await slack.call('chat.postMessage', {
          channel, text: messageText(entry, config.language, config, link, now()), unfurl_links: false, unfurl_media: false
        });
        state.sent.push(now());
        state.messages[code] = {
          channel, ts: posted.ts, status: terminalOnly(entry) && !withCode ? 'terminal' : 'waiting',
          digest: entry.digest, postedAt: now(), ...(withCode ? { needsCode: true, seen: [], failures: 0 } : {}),
          ...(passkey ? { passkey } : {})
        };
        if (withCode) {
          await slack.call('reactions.add', { channel, timestamp: posted.ts, name: REJECT }).catch(() => {});
        } else if (!terminalOnly(entry)) {
          const choices = canApproveToday(entry) ? [APPROVE, APPROVE_TODAY, REJECT] : [APPROVE, REJECT];
          for (const name of choices) {
            await slack.call('reactions.add', { channel, timestamp: posted.ts, name }).catch(() => {});
          }
        }
      }

      if (offerUpdates) await offerUpdate(state);

      // Answers to waiting messages.
      const codeReplies = [];
      for (const [code, record] of Object.entries(state.messages)) {
        if (record.status !== 'waiting') continue;
        let entry = null;
        if (record.kind === 'update') {
          if (now() - record.postedAt > DAY_MS) {
            state.updates[record.offerId] = 'expired';
            await finish(code, record, 'closed', t.updateExpired);
            continue;
          }
        } else {
          entry = pending.get(code);
          if (!entry || entry.digest !== record.digest) {
            await finish(code, record, 'closed', t.closed);
            continue;
          }
        }
        const reply = await slack.call('reactions.get', { channel: record.channel, timestamp: record.ts, full: true });
        const reactions = reply.message?.reactions || [];
        const by = (name) => (reactions.find((reaction) => reaction.name === name)?.users || []).includes(config.ownerUserId);
        if (by(REJECT)) {
          if (record.kind === 'update') state.updates[record.offerId] = 'declined';
          await finish(code, record, 'rejected', record.kind === 'update' ? t.updateSkipped : t.rejected);
        } else if (record.needsCode && record.passkey && !record.passkey.done && await passkeyApproved(code, record, state)) {
          continue;
        } else if (record.needsCode) {
          // ✅ and 📅 never approve these; only a code reply from the owner does.
          const thread = await slack.call('conversations.replies', { channel: record.channel, ts: record.ts, limit: 50 });
          for (const message of thread.messages || []) {
            if (message.ts === record.ts || record.seen.includes(message.ts)) continue;
            if (message.user !== config.ownerUserId || message.bot_id || message.subtype || message.edited) continue;
            const match = CODE_REPLY_RE.exec(String(message.text || ''));
            if (!match) continue;
            codeReplies.push({ code, record, ts: message.ts, digits: match[1] + match[2], scope: match[3] ? 'today' : 'once' });
          }
        } else if (by(APPROVE)) {
          await grant(code, record, state, 'reaction', 'once');
        } else if (by(APPROVE_TODAY) && canApproveToday(entry)) {
          await grant(code, record, state, 'today reaction', 'today');
        }
      }

      // A code sent straight to the DM, not in a thread, answers the one waiting
      // request that needs a code. With several waiting, it is ambiguous, so the
      // owner is asked to reply in the right thread instead.
      const codeWaiting = Object.values(state.messages).filter((record) => record.status === 'waiting' && record.needsCode);
      if (codeWaiting.length && channel) {
        const oldest = codeWaiting.reduce((min, record) => (Number(record.ts) < Number(min) ? record.ts : min), codeWaiting[0].ts);
        const history = await slack.call('conversations.history', { channel, oldest, limit: 50 });
        for (const message of history.messages || []) {
          if (state.dmSeen.includes(message.ts)) continue;
          if (message.thread_ts && message.thread_ts !== message.ts) continue;
          if (message.user !== config.ownerUserId || message.bot_id || message.subtype || message.edited) continue;
          const match = CODE_REPLY_RE.exec(String(message.text || ''));
          if (!match) continue;
          state.dmSeen.push(message.ts);
          const targets = codeWaiting.filter((record) => Number(record.ts) < Number(message.ts));
          if (targets.length === 1) {
            const [code] = Object.entries(state.messages).find(([, record]) => record === targets[0]);
            codeReplies.push({ code, record: targets[0], ts: message.ts, digits: match[1] + match[2], scope: match[3] ? 'today' : 'once' });
          } else if (targets.length > 1) {
            await slack.call('chat.postMessage', { channel, text: t.codeWhich }).catch(() => {});
          }
        }
        state.dmSeen = state.dmSeen.slice(-200);
      }

      // Code replies are checked oldest first across all threads, and each phone code
      // is used once: a code copied from one thread into another arrives later and
      // finds its time step already used.
      codeReplies.sort((a, b) => Number(a.ts) - Number(b.ts));
      state.codeFailures = state.codeFailures.filter((time) => time > hourAgo);
      for (const reply of codeReplies) {
        const { code, record, scope } = reply;
        if (record.status !== 'waiting') continue;
        record.seen.push(reply.ts);
        if (scope === 'today' && (record.kind === 'update' || !canApproveToday(pending.get(code)))) {
          await slack.call('chat.postMessage', { channel: record.channel, thread_ts: record.ts, text: t.codeTodayDisallowed }).catch(() => {});
          continue;
        }
        const sentAt = Number(reply.ts) * 1000;
        if (!(sentAt > now() - CODE_REPLY_MAX_AGE_MS) || sentAt < record.postedAt - CODE_STEP_MS) {
          await slack.call('chat.postMessage', { channel: record.channel, thread_ts: record.ts, text: t.codeOld }).catch(() => {});
          continue;
        }
        const step = state.codeFailures.length >= CODE_FAILURES_PER_HOUR ? null : matchTotp(codeSecret, reply.digits, sentAt);
        if (step === null || step <= Math.max(state.lastCodeStep, readTerminalCodeState(stateDir).lastCodeStep)) {
          record.failures += 1;
          state.codeFailures.push(now());
          log(`wrong code for ${code}`);
          if (record.failures >= CODE_TRIES_PER_MESSAGE || state.codeFailures.length >= CODE_FAILURES_PER_HOUR) {
            await finish(code, record, 'rejected', t.codeLocked);
          } else {
            await slack.call('chat.postMessage', { channel: record.channel, thread_ts: record.ts, text: t.codeWrong }).catch(() => {});
          }
          continue;
        }
        state.lastCodeStep = step;
        await grant(code, record, state, 'with a phone code', scope);
      }

      // Forget finished messages after a day.
      for (const [code, record] of Object.entries(state.messages)) {
        if (record.status !== 'waiting' && now() - record.postedAt > 24 * 60 * 60 * 1000) delete state.messages[code];
      }
      writeState(file, state);
    }
  };
}

export const SIGNAL_LABELS = { ko: TEXT.ko.signals };
