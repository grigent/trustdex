import test from 'node:test';
import assert from 'node:assert/strict';

import { guardBashCommand, guardPaths } from '../src/agent-guard.mjs';
import { guardPowerShellCommand } from '../src/powershell-guard.mjs';
import { windowsStartupCommand } from '../src/guard/windows-startup.mjs';

const HOME = '/home/tester';
const PATHS = guardPaths({ home: HOME });
const bash = (command) => guardBashCommand(command, PATHS, { cwd: HOME, home: HOME }).map((item) => item.signals[0]);
const ps = (command) => guardPowerShellCommand(command, PATHS, { cwd: HOME, home: HOME }).items.map((item) => item.signals[0]);

const STARTS = [
  'reg add "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run" /v x /d c:\\x.exe /f',
  'reg.exe add "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce" /v x /d c:\\x.exe',
  'reg add "HKCU\\Software\\Classes\\CLSID\\{00000000-0000-0000-0000-000000000001}\\InprocServer32" /ve /d c:\\x.dll /f',
  'reg add "HKCU\\Software\\Classes\\txtfile\\shell\\open\\command" /ve /d c:\\x.exe /f',
  'reg add "HKCU\\Environment" /v UserInitMprLogonScript /d c:\\x.cmd',
  'reg add "HKCU\\Software\\Microsoft\\Command Processor" /v AutoRun /d c:\\x.cmd',
  'reg import settings.reg',
  'schtasks /create /tn x /tr c:\\x.exe /sc onlogon',
  'schtasks.exe /Change /tn x /tr c:\\x.exe',
  'sc create x binPath= c:\\x.exe',
  'sc.exe config x binPath= c:\\x.exe'
];

test('Windows startup places are flagged from Git Bash and PowerShell', () => {
  for (const command of STARTS) {
    assert.ok(bash(command).includes('persistence-change'), `bash: ${command}`);
    assert.ok(ps(command).includes('persistence-change'), `powershell: ${command}`);
  }
});

test('reading the registry or tasks is not flagged', () => {
  for (const command of ['reg query HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run', 'schtasks /query', 'sc query x', 'reg add HKCU\\Software\\MyApp /v Theme /d dark']) {
    assert.deepEqual(bash(command), [], command);
    assert.equal(windowsStartupCommand(command.split(' ')[0], command.split(' ').slice(1)), false, command);
  }
});
