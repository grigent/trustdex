import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

import { TERMINAL_TEXT, summaryLine, terminalLanguage } from '../src/cli/messages.mjs';
import { createApprovalStore } from '../src/approvals.mjs';

const cli = fileURLToPath(new URL('../bin/trustdex.mjs', import.meta.url));

test('TRUSTDEX_LANG wins, then the locale; anything else is English', () => {
  assert.equal(terminalLanguage({ TRUSTDEX_LANG: 'ko' }, 'en-US'), 'ko');
  assert.equal(terminalLanguage({ TRUSTDEX_LANG: 'en', LANG: 'ko_KR.UTF-8' }, 'ko-KR'), 'en');
  assert.equal(terminalLanguage({ LANG: 'ko_KR.UTF-8' }, 'en-US'), 'ko');
  assert.equal(terminalLanguage({}, 'ko-KR'), 'ko');
  assert.equal(terminalLanguage({ TRUSTDEX_LANG: 'fr' }, 'en-US'), 'en');
  assert.equal(terminalLanguage({ LANG: 'kok_IN' }, 'en-US'), 'en');
});

test('Korean lines name the kind of risk; English lines are unchanged', () => {
  const item = { name: 'command:credential-store', signals: ['secret-access'], reasons: ['Reads a credential store.'] };
  assert.equal(summaryLine(item, TERMINAL_TEXT.en), '  - command:credential-store: Reads a credential store.');
  assert.equal(summaryLine(item, TERMINAL_TEXT.ko), '  - command:credential-store: [비밀값·인증 정보 읽기] Reads a credential store.');
  assert.deepEqual(Object.keys(TERMINAL_TEXT.ko).sort(), Object.keys(TERMINAL_TEXT.en).sort(), 'every message has both languages');
});

test('allow-once speaks Korean when asked, and its checks are unchanged', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'trustdex-lang-'));
  try {
    const state = path.join(dir, 'state');
    const env = { ...process.env, TRUSTDEX_LANG: 'ko' };
    delete env.CLAUDECODE;
    let out = spawnSync(process.execPath, [cli, 'allow-once', '--list', '--state-dir', state], { encoding: 'utf8', env });
    assert.match(out.stdout, /기다리는 작업이 없어요/);
    const code = createApprovalStore(state).recordPending('d1', [{ name: 'command:credential-store', signals: ['secret-access'], reasons: ['Reads a credential store.'] }]);
    out = spawnSync(process.execPath, [cli, 'allow-once', '--list', '--state-dir', state], { encoding: 'utf8', env });
    assert.match(out.stdout, new RegExp(`${code} .*까지`));
    assert.match(out.stdout, /비밀값·인증 정보 읽기/);
    out = spawnSync(process.execPath, [cli, 'allow-once', code, '--state-dir', state], { encoding: 'utf8', env, input: 'yes\n' });
    assert.match(out.stderr, /직접 연 터미널/);
    assert.equal(createApprovalStore(state).consume('d1'), false, 'no terminal, no approval');
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
