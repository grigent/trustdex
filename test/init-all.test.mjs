import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

import { detectAgents } from '../src/init.mjs';

const root = fileURLToPath(new URL('..', import.meta.url));
const cli = path.join(root, 'bin', 'trustdex.mjs');

test('detectAgents finds the agents whose settings folder exists, Claude Code always', () => {
  const present = new Set(['/home/user/.gemini']);
  assert.deepEqual(detectAgents('/home/user', { platform: 'linux', exists: (dir) => present.has(dir) }), ['claude', 'gemini']);
  present.add('/home/user/.codex');
  assert.deepEqual(detectAgents('/home/user', { platform: 'linux', exists: (dir) => present.has(dir) }), ['claude', 'codex', 'gemini']);
  assert.deepEqual(detectAgents('/home/user', { platform: 'linux', exists: () => false }), ['claude']);
});

test('init --agent all sets up and removes the hook for every agent found, after one yes', { skip: process.platform === 'win32' }, (t) => {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'trustdex-all-'));
  t.after(() => fs.rmSync(home, { recursive: true, force: true }));
  fs.mkdirSync(path.join(home, '.codex'));
  const run = (...args) => spawnSync(process.execPath, [cli, 'init', '--agent', 'all', ...args], { encoding: 'utf8', env: { ...process.env, HOME: home } });
  const hookCommands = (file, event) => JSON.parse(fs.readFileSync(path.join(home, file), 'utf8')).hooks?.[event]?.flatMap((group) => group.hooks.map((hook) => hook.command)) ?? [];

  const dry = run('--dry-run');
  assert.equal(dry.status, 0);
  assert.match(dry.stdout, /Found: Claude Code, Codex\./);
  assert.ok(!fs.existsSync(path.join(home, '.claude', 'settings.json')));
  // Without a terminal and without --yes nothing is changed.
  assert.notEqual(run().status, 0);
  assert.ok(!fs.existsSync(path.join(home, '.codex', 'hooks.json')));

  assert.equal(run('--yes').status, 0);
  assert.match(hookCommands('.claude/settings.json', 'PreToolUse').join('\n'), / claude-hook /);
  assert.match(hookCommands('.codex/hooks.json', 'PreToolUse').join('\n'), / codex-hook /);
  assert.ok(!fs.existsSync(path.join(home, '.gemini')));

  assert.equal(run('--uninstall', '--yes').status, 0);
  assert.deepEqual(hookCommands('.claude/settings.json', 'PreToolUse'), []);
  assert.deepEqual(hookCommands('.codex/hooks.json', 'PreToolUse'), []);
});
