import test from 'node:test';
import assert from 'node:assert/strict';

import { guardBashCommand, guardPaths } from '../src/agent-guard.mjs';
import { guardPowerShellCommand } from '../src/powershell-guard.mjs';

const unix = { paths: guardPaths({ home: '/home/user' }), options: { home: '/home/user', cwd: '/home/user/project' } };
const windows = {
  paths: guardPaths({ home: 'C:\\Users\\user', platform: 'win32' }),
  options: { home: 'C:\\Users\\user', cwd: 'C:\\Users\\user\\project', platform: 'win32' }
};

const signals = (items) => items.map((item) => item.signals[0]);

test('a git commit or tag message is text, not a path', () => {
  const commands = [
    'git add -A && git commit -m "1~3번 정리 / 렌더" && git push',
    'git commit -m "steps 1~3"',
    'git commit -m "render / upload"',
    'git commit -am "docs: explain ~/.claude/settings.json"',
    'git commit -qam "~"',
    'git commit -m"10~20s"',
    'git commit --message="a / b"',
    'git commit --message "~/ cleanup"',
    'git commit -m "title" -m "body ~ / more" --trailer "Co-Authored-By: A <a@example.com>"',
    'git -C ../repo commit -m "~"',
    'git tag -a v1 -m "1~2"',
    'git stash push -m "wip ~ /"',
    'git merge --no-ff -m "merge ~ /" topic',
    `git commit -m "$(cat <<'EOF'\nfix: 1~3\n\n- a / b\nEOF\n)"`
  ];
  for (const platform of [unix, windows]) {
    for (const command of commands) {
      assert.deepEqual(signals(guardBashCommand(command, platform.paths, platform.options)), [], command);
    }
  }
});

test('the same commit from PowerShell is not stopped', () => {
  const { items } = guardPowerShellCommand('git add -A; git commit -m "1~3번 / 렌더"; git push', windows.paths, windows.options);
  assert.deepEqual(signals(items), []);
});

test('git still may not read credential files around a commit message', () => {
  const commands = [
    'git commit -F ~/.ssh/id_ed25519',
    'git commit --file=~/.aws/credentials',
    'git commit -m "$(cat ~/.ssh/id_ed25519)"',
    'git commit -m x ~/.ssh/id_ed25519',
    'git commit -m x -- ~/.aws/credentials',
    'git add ~/.ssh && git commit -m x',
    'cd ~ && git add ./ && git commit -m x'
  ];
  for (const platform of [unix, windows]) {
    for (const command of commands) {
      assert.ok(signals(guardBashCommand(command, platform.paths, platform.options)).includes('secret-access'), command);
    }
  }
});

test('a message never hides a change to agent settings', () => {
  assert.ok(signals(guardBashCommand('git commit -m x && cp evil.json ~/.claude/settings.json', unix.paths, unix.options)).includes('guard-tamper'));
});
