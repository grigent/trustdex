// `trustdex gui [--no-open]`: start the local TrustDex screen (see src/gui/server.mjs)
// and open it in the default browser. It stops after 30 minutes without use, when
// the page's Quit button is pressed, or with Ctrl+C. The printed address holds a
// launch code that works once (see src/gui/server.mjs), never the session token.

import { spawn } from 'node:child_process';
import process from 'node:process';

import { startGuiServer, defaultHome } from '../gui/server.mjs';
import { TRUSTDEX_ROOT, VERSION } from './common.mjs';
import { agentShellVariable } from './hook.mjs';
import { findGitBash } from './init.mjs';
import { terminalLanguage } from './messages.mjs';

const URL_RE = /^http:\/\/127\.0\.0\.1:\d{1,5}\/#[0-9a-f]{64}$/;

// The program and arguments that open a URL in the default browser. The URL is
// passed as one argument, never built into a shell string; on Windows `start`
// is a cmd built-in, so the URL is checked to hold only digits, hex and URL
// punctuation that cmd does not treat specially.
export function browserCommand(url, platform = process.platform) {
  if (!URL_RE.test(url)) throw new Error('Unexpected screen address.');
  if (platform === 'darwin') return { command: 'open', args: [url], options: {} };
  if (platform === 'win32') return { command: 'cmd', args: ['/c', 'start', '""', url], options: { windowsVerbatimArguments: true } };
  return { command: 'xdg-open', args: [url], options: {} };
}

function openBrowser(url, onFail) {
  const { command, args, options } = browserCommand(url);
  try {
    const child = spawn(command, args, { ...options, stdio: 'ignore', detached: true, windowsHide: true });
    child.on('error', onFail);
    child.unref();
  } catch {
    onFail();
  }
}

const TEXT = {
  en: {
    agent: (name) => `trustdex gui must be started by a person in their own terminal, not in a shell an AI agent started (${name} is set).`,
    open: 'TrustDex screen is open at this address (only this computer can reach it):',
    once: 'The address works once, within 1 minute. To open the screen again, run trustdex gui again.',
    noBrowser: 'Could not open a browser. Copy the address above into your browser.',
    stop: 'It stops after 30 minutes without use, with the Quit button, or with Ctrl+C.',
    stopped: 'TrustDex screen stopped.'
  },
  ko: {
    agent: (name) => `trustdex gui 는 AI 에이전트가 연 셸이 아니라 본인 터미널에서 직접 실행해야 해요 (${name} 설정됨).`,
    open: 'TrustDex 화면 주소 (이 컴퓨터에서만 열 수 있어요):',
    once: '이 주소는 1분 안에 한 번만 쓸 수 있어요. 화면을 다시 열려면 trustdex gui 를 다시 실행하세요.',
    noBrowser: '브라우저를 열지 못했어요. 위 주소를 브라우저에 붙여 넣으세요.',
    stop: '30분 동안 쓰지 않거나, 종료 버튼이나 Ctrl+C 를 누르면 멈춰요.',
    stopped: 'TrustDex 화면을 멈췄어요.'
  }
};

export async function guiCommand(args) {
  const unknown = args.slice(1).filter((word) => word !== '--no-open');
  if (unknown.length) throw new Error('gui takes only --no-open.');
  const lang = terminalLanguage();
  const t = TEXT[lang];
  // A speed bump like allow-once: the hook separately stops an agent's `trustdex gui`.
  const agentShell = agentShellVariable(process.env);
  if (agentShell) throw new Error(t.agent(agentShell));
  const windows = process.platform === 'win32';
  const gui = await startGuiServer({
    home: defaultHome(),
    sourceRoot: TRUSTDEX_ROOT,
    version: VERSION,
    gitBash: windows ? findGitBash() : undefined,
    lang
  });
  console.log(`${t.open}\n\n  ${gui.url}\n\n${t.once}\n${t.stop}`);
  if (!args.includes('--no-open')) openBrowser(gui.url, () => console.log(t.noBrowser));
  const onSignal = () => gui.stop();
  process.once('SIGINT', onSignal);
  process.once('SIGTERM', onSignal);
  await gui.closed;
  process.off('SIGINT', onSignal);
  process.off('SIGTERM', onSignal);
  console.log(t.stopped);
}
