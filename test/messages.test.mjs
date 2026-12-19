import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

import { guardPaths } from '../src/agent-guard.mjs';
import { createApprovalStore } from '../src/approvals.mjs';
import { claudeHookFailure, claudeHookResponse } from '../src/claude-hook.mjs';
import { geminiOutput } from '../src/gemini-hook.mjs';
import { STOP_TEXT, plainStopLine, stopLanguage } from '../src/messages.mjs';

const PATHS = guardPaths({
  home: '/Users/tester',
  trustdexRoot: '/Users/tester/.local/libexec/trustdex',
  policyPath: '~/.config/trustdex/install-policy.json',
  stateDir: '~/.config/trustdex/state'
});
const offline = async () => ({ ok: false, status: 404, headers: new Map() });
const HANGUL = /[\uAC00-\uD7A3]/;

function tempDir(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'trustdex-messages-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
}

test('TRUSTDEX_LANG wins, then the locale variables, then the system locale', () => {
  assert.equal(stopLanguage({ TRUSTDEX_LANG: 'ko' }, 'en-US'), 'ko');
  assert.equal(stopLanguage({ TRUSTDEX_LANG: 'ko_KR.UTF-8' }, 'en-US'), 'ko');
  assert.equal(stopLanguage({ TRUSTDEX_LANG: 'en', LANG: 'ko_KR.UTF-8', LC_ALL: 'ko_KR.UTF-8' }, 'ko-KR'), 'en', 'en forces English');
  assert.equal(stopLanguage({ LC_ALL: 'ko_KR.UTF-8' }, 'en-US'), 'ko');
  assert.equal(stopLanguage({ LC_MESSAGES: 'ko_KR' }, 'en-US'), 'ko');
  assert.equal(stopLanguage({ LANG: 'ko_KR.UTF-8' }, 'en-US'), 'ko');
  assert.equal(stopLanguage({}, 'ko-KR'), 'ko');
  assert.equal(stopLanguage({ LANG: 'en_US.UTF-8' }, 'en-US'), 'en');
  assert.equal(stopLanguage({}, 'en-US'), 'en');
  assert.equal(stopLanguage({ LANG: 'kok_IN' }, 'en-US'), 'en', 'Konkani is not Korean');
  assert.equal(stopLanguage({ TRUSTDEX_LANG: 'fr' }, 'en-US'), 'en');
  assert.equal(stopLanguage({}, undefined), 'en');
});

test('both languages have every message, and Korean lines are Korean', () => {
  assert.deepEqual(Object.keys(STOP_TEXT.ko).sort(), Object.keys(STOP_TEXT.en).sort());
  assert.deepEqual(Object.keys(STOP_TEXT.ko.why).sort(), Object.keys(STOP_TEXT.en.why).sort());
  for (const kind of Object.keys(STOP_TEXT.en.why)) {
    for (const next of ['withCode', 'noCode', 'ask', 'update', 'failure']) {
      const en = plainStopLine({ kind, next, lang: 'en' });
      const ko = plainStopLine({ kind, next, lang: 'ko' });
      assert.match(en, /^TrustDex stopped this step because /);
      assert.doesNotMatch(en, HANGUL);
      assert.match(ko, /^TrustDex가 /);
      assert.match(ko, HANGUL);
      assert.doesNotMatch(en, /\n/);
      assert.doesNotMatch(ko, /\n/);
    }
  }
  assert.match(plainStopLine({ mode: 'paused', next: 'ask', lang: 'en' }), /^TrustDex paused this step/);
  assert.match(plainStopLine({ kind: 'no-such-kind', next: 'no-such-next', lang: 'en' }), /harm your computer.*Ask the AI/);
});

test('a stopped action starts with a plain sentence and keeps the technical lines and the code', async (t) => {
  const input = { tool_name: 'Bash', tool_input: { command: 'cat ~/.ssh/id_ed25519' } };
  for (const lang of ['en', 'ko']) {
    const store = createApprovalStore(tempDir(t));
    const out = await claudeHookResponse(input, { paths: PATHS, fetchImpl: offline, approvals: store, lang });
    assert.equal(out.hookSpecificOutput.permissionDecision, 'deny');
    const [first, second, ...rest] = out.hookSpecificOutput.permissionDecisionReason.split('\n');
    assert.equal(first, plainStopLine({ kind: 'general', next: 'withCode', lang }));
    assert.equal(second, 'TrustDex stopped this action because it could harm this computer or leak credentials.');
    assert.match(rest.join('\n'), /\[secret-access\]/);
    assert.match(rest.join('\n'), /trustdex allow-once [2-9A-HJ-NP-Z]{8}/);
    assert.ok(!out.hookSpecificOutput.permissionDecisionReason.includes('id_ed25519'), 'paths are not echoed');
  }
});

test('the plain sentence names the kind of risk and the dialog wording', async () => {
  const options = { paths: PATHS, fetchImpl: offline, lang: 'en' };
  const persist = await claudeHookResponse({ tool_name: 'Bash', tool_input: { command: 'launchctl bootstrap gui/501 x.plist' } }, options);
  assert.equal(persist.hookSpecificOutput.permissionDecision, 'deny');
  assert.match(persist.hookSpecificOutput.permissionDecisionReason.split('\n')[0], /starts by itself/);

  const ask = await claudeHookResponse({ tool_name: 'Bash', tool_input: { command: 'launchctl bootstrap gui/501 x.plist' } }, { ...options, onRisk: 'ask', lang: 'ko' });
  assert.equal(ask.hookSpecificOutput.permissionDecision, 'ask');
  const lines = ask.hookSpecificOutput.permissionDecisionReason.split('\n');
  assert.equal(lines[0], plainStopLine({ kind: 'persistence', next: 'ask', mode: 'paused', lang: 'ko' }));
  assert.match(lines[1], /^TrustDex flagged this action because/);

  const remote = await claudeHookResponse({ tool_name: 'Bash', tool_input: { command: 'ssh app.example.com "cat /srv/app/.env"' } }, options);
  assert.equal(remote.hookSpecificOutput.permissionDecision, 'deny');
  assert.match(remote.hookSpecificOutput.permissionDecisionReason.split('\n')[0], /another server/);
  assert.ok(!remote.hookSpecificOutput.permissionDecisionReason.split('\n')[0].includes('app.example.com'), 'the plain sentence names no host');
});

test('unchecked and failed calls get a plain sentence without the tool name', async () => {
  const codex = await claudeHookResponse(
    { hook_event_name: 'PreToolUse', tool_name: 'secret_tool_CANARY', tool_input: {}, cwd: '/Users/tester/project', turn_id: 't1' },
    { paths: PATHS, onRisk: 'deny', policy: {}, platform: 'darwin', agent: 'codex', lang: 'ko' }
  );
  assert.equal(codex.hookSpecificOutput.permissionDecision, 'deny');
  const codexReason = codex.hookSpecificOutput.permissionDecisionReason;
  assert.equal(codexReason.split('\n')[0], plainStopLine({ kind: 'unchecked', next: 'update', lang: 'ko' }));
  assert.match(codexReason, /TrustDex stopped this Codex action \(an unrecognized tool\)/);
  assert.doesNotMatch(codexReason, /CANARY/i);

  const gemini = geminiOutput(await claudeHookResponse(
    { hook_event_name: 'BeforeTool', tool_name: 'secret_tool_CANARY', tool_input: {}, cwd: '/Users/tester/project' },
    { paths: PATHS, onRisk: 'deny', policy: {}, platform: 'darwin', lang: 'en' }
  ));
  assert.equal(gemini.decision, 'deny');
  assert.equal(gemini.reason.split('\n')[0], plainStopLine({ kind: 'unchecked', next: 'update', lang: 'en' }));
  assert.match(gemini.reason, /TrustDex stopped this Gemini CLI action \(an unrecognized tool\)/);
  assert.doesNotMatch(gemini.reason, /CANARY/i);

  const failed = claudeHookFailure({ tool_name: 'Bash', tool_input: { command: 'cat ~/.ssh/x' } }, { lang: 'ko' });
  assert.equal(failed.hookSpecificOutput.permissionDecision, 'deny');
  const [first, second] = failed.hookSpecificOutput.permissionDecisionReason.split('\n');
  assert.equal(first, plainStopLine({ kind: 'unchecked', next: 'failure', lang: 'ko' }));
  assert.match(second, /could not evaluate this action/);
});
