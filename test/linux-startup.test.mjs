import test from 'node:test';
import assert from 'node:assert/strict';

import { guardBashCommand, guardPaths } from '../src/agent-guard.mjs';

const HOME = '/home/tester';
const PATHS = guardPaths({ home: HOME });
const signals = (command) => guardBashCommand(command, PATHS, { cwd: HOME, home: HOME }).map((item) => item.signals[0]);

test('Linux startup places are flagged', () => {
  for (const command of [
    'systemctl --user enable x.service', 'sudo systemctl enable --now x', 'systemctl --user link ./x.service',
    'systemd-run --user --on-calendar=daily /tmp/x', 'systemd-run --on-boot=5min /tmp/x',
    'echo /tmp/x | at now + 1 minute', 'batch < job.txt', 'loginctl enable-linger',
    'echo x >> ~/.xprofile', 'echo x >> ~/.xinitrc', 'echo x >> ~/.bash_login'
  ]) assert.ok(signals(command).includes('persistence-change'), command);
});

test('reading Linux startup state is not flagged', () => {
  for (const command of ['systemctl --user status x', 'systemctl list-timers', 'systemctl --user start x', 'systemd-run --user --scope ls', 'at -l', 'atq', 'loginctl list-sessions']) {
    assert.ok(!signals(command).includes('persistence-change'), command);
  }
});
