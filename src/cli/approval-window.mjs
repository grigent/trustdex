// `trustdex approval-window` (started by the hook, never by hand) and
// `trustdex approval-setup` (the person, once, in their own terminal).
// See src/approval-window.mjs for what the window can and cannot do.

import { spawn } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import process from 'node:process';

import { createApprovalStore, defaultStateDir } from '../approvals.mjs';
import { startApprovalWindow } from '../approval-window.mjs';
import { TRUSTDEX_ROOT, getFlag } from './common.mjs';
import { agentShellVariable } from './hook.mjs';
import { terminalLanguage } from './messages.mjs';

const URL_RE = /^http:\/\/localhost:\d{1,5}\/#[0-9a-f]{64}$/;
const LOCK_NAME = 'approval-window.json';
const MAX_LIFE_MS = 30 * 60 * 1000;
const EMPTY_GRACE_MS = 90 * 1000;

export function windowBrowserCommand(url, platform = process.platform) {
  if (!URL_RE.test(url)) throw new Error('Unexpected window address.');
  if (platform === 'darwin') return { command: 'open', args: [url], options: {} };
  if (platform === 'win32') return { command: 'cmd', args: ['/c', 'start', '""', url], options: { windowsVerbatimArguments: true } };
  return { command: 'xdg-open', args: [url], options: {} };
}

function openBrowser(url) {
  try {
    const { command, args, options } = windowBrowserCommand(url);
    const child = spawn(command, args, { ...options, stdio: 'ignore', detached: true, windowsHide: true });
    child.on('error', () => {});
    child.unref();
    return true;
  } catch {
    return false;
  }
}

function lockFile(stateDir) {
  return path.join(stateDir, LOCK_NAME);
}

function alive(pid) {
  try {
    process.kill(pid, 0);
    return true;
  } catch (error) {
    return error.code === 'EPERM';
  }
}

// True while a window process is already showing the waiting actions.
export function windowRunning(stateDir) {
  try {
    const lock = JSON.parse(fs.readFileSync(lockFile(stateDir), 'utf8'));
    return Number.isInteger(lock.pid) && Date.now() - Number(lock.startedAt) < MAX_LIFE_MS && alive(lock.pid);
  } catch {
    return false;
  }
}

// Whether this computer has a screen a window can open on.
export function canShowWindow(platform = process.platform, env = process.env) {
  if (env.TRUSTDEX_NO_WINDOW === '1' || env.CI) return false;
  if (platform === 'win32' || platform === 'darwin') return true;
  return Boolean(env.DISPLAY || env.WAYLAND_DISPLAY);
}

// Called by the hook after it stops an action and records its approval code. Starts
// the window process in the background unless one is already open. Never throws and
// never waits: if the window cannot open, the action just stays stopped.
export function openApprovalWindow({ stateDir, lang = 'en', platform = process.platform, env = process.env, nodePath = process.execPath, root = TRUSTDEX_ROOT } = {}) {
  try {
    if (!stateDir || !canShowWindow(platform, env) || windowRunning(stateDir)) return windowRunning(stateDir);
    const child = spawn(nodePath, [path.join(root, 'bin', 'trustdex.mjs'), 'approval-window', '--state-dir', stateDir, '--lang', lang === 'ko' ? 'ko' : 'en'], {
      detached: true, stdio: 'ignore', windowsHide: true, cwd: root
    });
    child.on('error', () => {});
    child.unref();
    return true;
  } catch {
    return false;
  }
}

async function runWindow({ stateDir, lang, setup }) {
  const window = await startApprovalWindow({ stateDir, lang, setup });
  const started = Date.now();
  const store = createApprovalStore(stateDir);
  const check = setInterval(() => {
    const empty = !setup && store.listPending().length === 0;
    if (Date.now() - started > MAX_LIFE_MS || (empty && Date.now() - started > EMPTY_GRACE_MS)) window.stop();
  }, 15 * 1000);
  check.unref();
  return { window, done: window.closed.finally(() => clearInterval(check)) };
}

export async function approvalWindowCommand(args) {
  const stateDir = path.resolve(getFlag(args, '--state-dir') || defaultStateDir());
  const lang = getFlag(args, '--lang') === 'ko' ? 'ko' : 'en';
  if (windowRunning(stateDir)) return;
  // Nothing to show: no window.
  if (!createApprovalStore(stateDir).listPending().length) return;
  fs.mkdirSync(stateDir, { recursive: true, mode: 0o700 });
  const { window, done } = await runWindow({ stateDir, lang, setup: false });
  fs.writeFileSync(lockFile(stateDir), JSON.stringify({ pid: process.pid, port: window.port, startedAt: Date.now() }), { mode: 0o600 });
  if (!openBrowser(window.url)) window.stop();
  await done;
  try {
    const lock = JSON.parse(fs.readFileSync(lockFile(stateDir), 'utf8'));
    if (lock.pid === process.pid) fs.rmSync(lockFile(stateDir), { force: true });
  } catch {}
}

const TEXT = {
  en: {
    agent: (name) => `trustdex approval-setup must be run by a person in their own terminal, not in a shell an AI agent started (${name} is set).`,
    tty: 'trustdex approval-setup must be run by a person in their own terminal.',
    open: 'A window opened in your browser. Press Register and confirm with your fingerprint, face or PIN. If no window opened, open this address:',
    done: 'Registration window closed.'
  },
  ko: {
    agent: (name) => `trustdex approval-setup 은 AI 에이전트가 연 셸이 아니라 본인 터미널에서 직접 실행해야 해요 (${name} 설정됨).`,
    tty: 'trustdex approval-setup 은 본인 터미널에서 직접 실행해야 해요.',
    open: '브라우저에 창이 열렸어요. "등록하기"를 누르고 지문·얼굴·PIN으로 확인하세요. 창이 안 열렸으면 이 주소를 여세요:',
    done: '등록 창을 닫았어요.'
  }
};

// Registers the passkey that approvals in the window need. Whoever registers can
// approve, so only a person in their own terminal may do it.
export async function approvalSetupCommand(args) {
  const lang = terminalLanguage();
  const t = TEXT[lang] || TEXT.en;
  const agentShell = agentShellVariable(process.env);
  if (agentShell) throw new Error(t.agent(agentShell));
  if (!process.stdin.isTTY || !process.stdout.isTTY) throw new Error(t.tty);
  const stateDir = path.resolve(getFlag(args, '--state-dir') || defaultStateDir());
  fs.mkdirSync(stateDir, { recursive: true, mode: 0o700 });
  const { window, done } = await runWindow({ stateDir, lang, setup: true });
  console.log(`${t.open}\n\n  ${window.url}\n`);
  openBrowser(window.url);
  await done;
  console.log(t.done);
}
