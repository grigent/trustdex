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

const RUN = 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run';

test('cmd wrappers, quoted reg paths, regedit /s and the Windows NT Load key are flagged', () => {
  const both = [
    `cmd //c reg add "${RUN}" /v x /d c:\\x.exe /f`,
    `cmd //k reg add "${RUN}" /v x /d c:\\x.exe /f`,
    `cmd /c "reg add ${RUN} /v x /d c:\\x.exe /f"`,
    `cmd.exe /d /c "echo hi & reg add ${RUN} /v x /d c:\\x.exe"`,
    'regedit /s settings.reg',
    'regedit.exe -s settings.reg',
    'reg add "HKCU\\Software\\Microsoft\\Windows NT\\CurrentVersion\\Windows" /v Load /d c:\\x.exe /f'
  ];
  for (const command of both) {
    assert.ok(bash(command).includes('persistence-change'), `bash: ${command}`);
    assert.ok(ps(command).includes('persistence-change'), `powershell: ${command}`);
  }
  assert.ok(bash(`"C:\\Windows\\System32\\reg.exe" add "${RUN}" /v x /d c:\\x.exe /f`).includes('persistence-change'));
  assert.ok(ps(`& "C:\\Windows\\System32\\reg.exe" add "${RUN}" /v x /d c:\\x.exe /f`).includes('persistence-change'));
  assert.ok(ps("Start-Process regedit -ArgumentList '/s','settings.reg'").includes('persistence-change'));
  assert.equal(windowsStartupCommand('C:\\Windows\\regedit.exe', ['/S', 'x.reg']), true);
});

test('PowerShell registry API calls and key moves into startup keys are flagged', () => {
  for (const command of [
    `[Microsoft.Win32.Registry]::SetValue('HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Run', 'x', 'c:\\x.exe')`,
    `[Microsoft.Win32.Registry]::CurrentUser.CreateSubKey('Software\\Microsoft\\Windows\\CurrentVersion\\Run').SetValue('x', 'c:\\x.exe')`,
    `$k = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('Software/Microsoft/Windows/CurrentVersion/Run', $true); $k.SetValue('x', 'c:\\x.exe')`,
    `Move-Item -Path HKCU:\\Software\\Temp\\x -Destination 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run'`,
    `Copy-Item 'HKCU:\\Software\\Temp\\x' 'Registry::HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce'`,
    `Rename-Item -Path 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\RunX' -NewName Run`
  ]) {
    assert.ok(ps(command).includes('persistence-change'), command);
  }
});

test('Git Bash AppData variables name the Startup folder', () => {
  for (const command of [
    'cp x.exe "$APPDATA/Microsoft/Windows/Start Menu/Programs/Startup/"',
    'cp x.exe "${APPDATA}/Microsoft/Windows/Start Menu/Programs/Startup/x.exe"'
  ]) {
    assert.ok(bash(command).includes('persistence-change'), command);
  }
  assert.deepEqual(bash('cp x.exe "$LOCALAPPDATA/Temp/x.exe"'), []);
});

test('reading the registry and ordinary moves are not flagged', () => {
  for (const command of [
    'regedit',
    `cmd /c "reg query ${RUN}"`,
    `[Microsoft.Win32.Registry]::GetValue('HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Run', 'x', $null)`,
    `[Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('Software\\Microsoft\\Windows\\CurrentVersion\\Run').GetValue('x')`,
    'Move-Item a.txt b.txt',
    'Rename-Item a.txt Run',
    'Copy-Item C:\\scripts\\run\\a.ps1 C:\\tmp\\run\\'
  ]) {
    assert.deepEqual(ps(command), [], command);
  }
  assert.deepEqual(bash('regedit'), []);
  assert.deepEqual(bash(`cmd //c reg query "${RUN}"`), []);
});

test('a .NET registry write is flagged when the startup key name is held in a variable', () => {
  assert.ok(ps("$k = 'Software\\Microsoft\\Windows\\CurrentVersion\\Run'; $r = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey($k, $true); $r.SetValue('x', 'c:\\x.exe')").includes('persistence-change'));
  assert.ok(ps("$p = 'Software\\Microsoft\\Windows\\CurrentVersion\\' + 'Run'; [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey($p).SetValue('x','y')").includes('persistence-change'));
  assert.deepEqual(ps("$k = 'Software\\MyApp'; $r = [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey($k); $r.SetValue('Theme','dark')"), []);
  assert.deepEqual(ps("$k = 'Software\\Microsoft\\Windows\\CurrentVersion\\Run'; [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey($k).GetValue('x')"), []);
});

test('WMI event subscriptions that run a command are flagged', () => {
  assert.ok(ps("Set-WmiInstance -Namespace root\\subscription -Class CommandLineEventConsumer -Arguments @{Name='x'; CommandLineTemplate='c:\\x.exe'}").includes('persistence-change'));
  assert.ok(ps("New-CimInstance -Namespace root/subscription -ClassName __FilterToConsumerBinding -Property @{Filter=$f; Consumer=$c}").includes('persistence-change'));
  assert.ok(bash('wmic /namespace:\\\\root\\subscription path CommandLineEventConsumer create Name="x", CommandLineTemplate="c:\\x.exe"').includes('persistence-change'));
  assert.deepEqual(ps('Get-CimInstance -Namespace root/subscription -ClassName CommandLineEventConsumer'), []);
});
