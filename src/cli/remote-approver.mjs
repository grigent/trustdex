// `trustdex remote-approval` (started by the hook, never by hand) and
// `trustdex remote-setup` (the person, once, in their own terminal).
// See src/remote-approver.mjs.

import { spawn } from 'node:child_process';
import os from 'node:os';
import path from 'node:path';
import process from 'node:process';

import { defaultStateDir } from '../approvals.mjs';
import { encodeQr, qrToTerminal } from '../qr.mjs';
import { readRemoteConfig, requestRemoteApproval, safeValue, setupRemoteApproval } from '../remote-approver.mjs';
import { TRUSTDEX_ROOT, VERSION, getFlag } from './common.mjs';
import { agentShellVariable } from './hook.mjs';
import { terminalLanguage } from './messages.mjs';

const CODE_RE = /^[2-9A-HJ-NP-Z]{8}$/;

export function defaultPolicyDir(home = os.homedir()) {
  return path.join(home, '.config', 'trustdex');
}

// Called by the hook after it stops an action. Starts the phone request in the
// background when remote approval is set up. Never throws, never waits.
export function startRemoteApproval({ policyDir, stateDir, code, env = process.env, nodePath = process.execPath, root = TRUSTDEX_ROOT } = {}) {
  try {
    if (!policyDir || !stateDir || !CODE_RE.test(String(code)) || env.TRUSTDEX_NO_REMOTE === '1' || !readRemoteConfig(policyDir)) return false;
    const child = spawn(nodePath, [path.join(root, 'bin', 'trustdex.mjs'), 'remote-approval', '--code', code, '--policy-dir', policyDir, '--state-dir', stateDir], {
      detached: true, stdio: 'ignore', windowsHide: true, cwd: root
    });
    child.on('error', () => {});
    child.unref();
    return true;
  } catch {
    return false;
  }
}

export async function remoteApprovalCommand(args) {
  const code = String(getFlag(args, '--code') || '');
  if (!CODE_RE.test(code)) throw new Error('remote-approval needs --code.');
  const policyDir = path.resolve(getFlag(args, '--policy-dir') || defaultPolicyDir());
  const stateDir = path.resolve(getFlag(args, '--state-dir') || defaultStateDir());
  await requestRemoteApproval({ policyDir, stateDir, code });
}

const TEXT = {
  en: {
    agent: (name) => `trustdex remote-setup must be run by a person in their own terminal, not in a shell an AI agent started (${name} is set).`,
    tty: 'trustdex remote-setup must be run by a person in their own terminal.',
    usage: 'Usage: trustdex remote-setup --server https://computer-side.example[:port] --site https://approval-page.example [--name this-computer]',
    keys: (list) => `Approval passkeys on the server (check these against your server's security page): ${list.join(', ')}`,
    sent: 'The server sent the setup link to you. Open it on your phone and confirm with Face ID, Touch ID or your phone PIN.',
    scan: 'Or scan this with your phone camera:',
    waiting: 'Waiting for your phone (15 minutes)...',
    done: (name) => `Remote approval is on for "${name}". When TrustDex stops something, you get a link to allow it once from your phone.`
  },
  ko: {
    agent: (name) => `trustdex remote-setup 은 AI 에이전트가 연 셸이 아니라 본인 터미널에서 직접 실행해야 해요 (${name} 설정됨).`,
    tty: 'trustdex remote-setup 은 본인 터미널에서 직접 실행해야 해요.',
    usage: '사용법: trustdex remote-setup --server https://컴퓨터쪽.example[:포트] --site https://승인화면.example [--name 이-컴퓨터]',
    keys: (list) => `서버에 있는 승인 패스키(서버 보안 화면의 값과 같은지 보세요): ${list.join(', ')}`,
    sent: '서버가 켜기 링크를 보냈어요. 폰에서 열고 Face ID, Touch ID 나 폰 PIN 으로 확인하세요.',
    scan: '또는 폰 카메라로 이걸 찍으세요:',
    waiting: '폰의 답을 기다리는 중 (15분)...',
    done: (name) => `"${name}" 에서 원격 승인을 켰어요. 이제 TrustDex가 무언가를 막으면 폰으로 한 번 허용할 수 있는 링크가 가요.`
  }
};

function platformName() {
  return process.platform === 'win32' ? 'windows' : process.platform === 'darwin' ? 'mac' : 'linux';
}

// Turns remote approval on. Whoever does this decides which server is trusted to
// carry approvals, so only a person in their own terminal may.
export async function remoteSetupCommand(args, { fetchImpl = globalThis.fetch } = {}) {
  const t = TEXT[terminalLanguage()] || TEXT.en;
  const agentShell = agentShellVariable(process.env);
  if (agentShell) throw new Error(t.agent(agentShell));
  if (!process.stdin.isTTY || !process.stdout.isTTY) throw new Error(t.tty);
  const server = getFlag(args, '--server');
  const site = getFlag(args, '--site');
  if (!server || !site) throw new Error(t.usage);
  const policyDir = path.resolve(getFlag(args, '--policy-dir') || defaultPolicyDir());
  const name = safeValue(getFlag(args, '--name') || os.hostname(), 'm');
  const config = await setupRemoteApproval({
    policyDir, computerUrl: server, origin: site, label: name, platform: platformName(), clientVersion: VERSION, fetchImpl,
    onKeys: (fingerprints) => console.log(t.keys(fingerprints)),
    onLink: (link) => {
      console.log(t.sent);
      console.log(t.scan);
      console.log(qrToTerminal(encodeQr(link)));
      console.log(t.waiting);
    }
  });
  console.log(t.done(config.label));
}
