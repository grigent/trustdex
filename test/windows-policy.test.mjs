import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const cli = fileURLToPath(new URL('../bin/trustdex.mjs', import.meta.url));

// Windows PowerShell 5.1 writes a byte order mark and Windows paths. Before, either
// made the policy unreadable, and the hook then stopped nearly every command.
test('a policy with a byte order mark and a Windows secret path still guards normally', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'trustdex-winpolicy-'));
  try {
    const policy = path.join(dir, 'install-policy.json');
    fs.writeFileSync(policy, `\uFEFF${JSON.stringify({ version: 1, secretPaths: ['C:\\Users\\me\\.config\\trustdex\\slack-bot-token', '~/.config/app/token'] })}`);
    const run = (command) => spawnSync(process.execPath, [cli, 'claude-hook', '--install-policy', policy, '--state-dir', path.join(dir, 'state')], {
      input: JSON.stringify({ tool_name: 'Bash', tool_input: { command }, cwd: dir }), encoding: 'utf8'
    });
    assert.equal(run('ls ~/projects').stdout.trim(), '', 'an ordinary command passes');
    const stopped = JSON.parse(run('cat ~/.config/app/token').stdout);
    assert.equal(stopped.hookSpecificOutput.permissionDecision, 'deny');
    assert.match(stopped.hookSpecificOutput.permissionDecisionReason, /secret-access/);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
