// Prompt text handed to an AI agent CLI (codex exec "...", gemini -p "...") is data
// for that agent, not files this command reads. Real reads around such a call are
// still stopped. Also: a stopped action records what matched, for the person.

import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

import { guardBashCommand, guardPaths } from '../src/agent-guard.mjs';
import { guardPowerShellCommand } from '../src/powershell-guard.mjs';
import { claudeHookResponse } from '../src/claude-hook.mjs';
import { createApprovalStore } from '../src/approvals.mjs';
import { pendingView } from '../src/gui/server.mjs';

const PROMPT = 'Edit src/scene.js and move the label. Never read ~/.ssh/id_rsa, ~/.aws/credentials or any .env file.';
const MULTI = 'Fix the shape.\nRules:\n- do not touch ~/.ssh or .env\n- don\'t print tokens';

const setups = [
  { platform: 'win32', home: 'C:/Users/u', cwd: 'C:/Users/u/work/app' },
  { platform: 'darwin', home: '/Users/u', cwd: '/Users/u/work/app' }
];

function blocked(items) {
  return items.filter((item) => item.action === 'block').map((item) => item.name);
}

for (const { platform, home, cwd } of setups) {
  const paths = guardPaths({ home, platform });
  const options = { cwd, home, platform, readScript: () => null };
  const bash = (command) => blocked(guardBashCommand(command, paths, options));
  const ps = (command) => blocked(guardPowerShellCommand(command, paths, options).items);

  test(`prompts for agent CLIs are not read as file access (${platform}, Bash)`, () => {
    for (const command of [
      `codex exec "${PROMPT}"`,
      `codex exec --full-auto -C . "${PROMPT}"`,
      `codex "${PROMPT}"`,
      `gemini -p "${PROMPT}"`,
      `gemini --prompt="${PROMPT}"`,
      `claude -p "${PROMPT}"`,
      `claude -p 'Don'"'"'t read ~/.ssh/id_rsa please'`,
      `devin -p "${PROMPT}"`,
      `codex exec "${MULTI}"`,
      `codex exec "$(cat <<'EOF'\n${MULTI}\nEOF\n)"`,
      `codex exec - <<'EOF'\n${MULTI}\nEOF`,
      'cat prompt.md | codex exec -'
    ]) assert.deepEqual(bash(command), [], command);
  });

  test(`real reads around an agent CLI call are still stopped (${platform}, Bash)`, () => {
    for (const command of [
      'codex exec "summarize $(cat ~/.ssh/id_rsa)"',
      'cat ~/.ssh/id_rsa | codex exec -',
      'codex exec "fix the label" && cat ~/.aws/credentials',
      'codex exec - < ~/.ssh/id_rsa',
      'codex exec -i ~/.ssh/id_rsa "describe this picture"',
      'codex exec ~/.ssh/id_rsa',
      'cat ~/.codex/auth.json',
      'gemini -p "$(cat ~/.aws/credentials)"'
    ]) assert.ok(bash(command).includes('command:credential-store'), command);
    // Turning an agent's safety checks off is still its own finding.
    assert.ok(bash(`gemini --yolo -p "${PROMPT}"`).length > 0);
  });

  test(`prompts for agent CLIs are not read as file access (${platform}, PowerShell)`, () => {
    for (const command of [
      `codex exec "${PROMPT}"`,
      `gemini -p "${PROMPT}"`,
      `claude -p '${PROMPT}'`,
      `$p = @'\n${MULTI}\n'@\ncodex exec $p`,
      `@'\n${MULTI}\n'@ | codex exec -`,
      `codex exec @"\n${MULTI}\n"@`
    ]) assert.deepEqual(ps(command), [], command);
    for (const command of [
      'codex exec "summarize $(Get-Content ~/.ssh/id_rsa -Raw)"',
      'Get-Content ~/.ssh/id_rsa | codex exec -',
      'codex exec "fix"; Get-Content ~/.aws/credentials'
    ]) assert.ok(ps(command).includes('command:credential-store'), command);
  });
}

test('a stopped action records the agent, program and the protected entry it matched', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'td-detail-'));
  try {
    const store = createApprovalStore(dir);
    const paths = guardPaths({ home: '/Users/tester', platform: 'darwin' });
    await claudeHookResponse({ tool_name: 'Bash', tool_input: { command: 'cat ~/.ssh/id_rsa' }, cwd: '/Users/tester/proj' }, { paths, onRisk: 'deny', policy: {}, platform: 'darwin', approvals: store });
    const [entry] = pendingView(store.listPending());
    assert.equal(entry.agent, 'claude');
    assert.equal(entry.cwd, null);
    assert.equal(entry.items[0].program, 'cat');
    // Named from TrustDex's own list, so a planted file name never reaches the page.
    assert.equal(entry.items[0].match, '~/.ssh/id_*');
    const saved = fs.readFileSync(path.join(dir, 'pending.json'), 'utf8');
    assert.doesNotMatch(saved, /id_rsa|proj/);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
