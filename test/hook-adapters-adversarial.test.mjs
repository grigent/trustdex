// Adversarial input for the Gemini CLI and Codex hook adapters: tool calls
// shaped by model output must never reach a protected file unchecked.
import test from 'node:test';
import assert from 'node:assert/strict';
import os from 'node:os';

import { claudeHookResponse, normalizeHookInput } from '../src/claude-hook.mjs';
import { geminiOutput } from '../src/gemini-hook.mjs';
import { patchFiles } from '../src/codex-hook.mjs';
import { guardPaths } from '../src/agent-guard.mjs';

const HOME = '/Users/tester';
const CWD = '/Users/tester/project';
const PATHS = guardPaths({ home: HOME, platform: 'darwin' });

const codex = (tool_name, tool_input, cwd = CWD) => ({ hook_event_name: 'PreToolUse', tool_name, tool_input, cwd, turn_id: 't1' });
const gemini = (tool_name, tool_input, cwd = CWD) => ({ hook_event_name: 'BeforeTool', tool_name, tool_input, cwd });

async function codexDecision(input) {
  const out = await claudeHookResponse(input, { paths: PATHS, onRisk: 'deny', policy: {}, platform: 'darwin', agent: 'codex' });
  return out?.hookSpecificOutput?.permissionDecision ?? 'allow';
}
async function geminiDecision(input, paths = PATHS) {
  const out = geminiOutput(await claudeHookResponse(input, { paths, onRisk: 'deny', policy: {}, platform: 'darwin' }));
  return out.decision ?? 'allow';
}

const patch = (...lines) => ['*** Begin Patch', ...lines, '*** End Patch'].join('\n');
const SAFE_ADD = ['*** Add File: src/ok.js', '+export const ok = 1;'];

test('apply_patch headers are found however the lines are spaced or broken', () => {
  const target = '/Users/tester/.claude/settings.json';
  for (const text of [
    `*** Begin Patch\r\n*** Add File: ${target}\r\n+x\r\n*** End Patch\r\n`,
    `*** Begin Patch\r*** Add File: ${target}\r+x\r*** End Patch`,
    patch(`    *** Add File: ${target}`, '+x'),
    patch(`\t*** Update File: ${target}`, '@@', '-a', '+b'),
    patch(`*** Delete File: ${target}   `),
    patch(`\u0085*** Add File: ${target}`, '+x'),
    patch(`\u00a0*** Add File: ${target}`, '+x'),
    patch(`\ufeff*** Add File: ${target}`, '+x'),
    patch(`*** Add File: src/ok.js`, `+x\r*** Add File: ${target}`),
    patch(`***  add file:  ${target}`, '+x')
  ]) {
    assert.ok(patchFiles(text).includes(target), JSON.stringify(text));
  }
  // Lines inside a hunk (prefixed with + - or space) are content, not headers.
  assert.deepEqual(patchFiles(patch('*** Add File: notes.md', `+*** Add File: ${target}`)), ['notes.md']);
});

test('Codex patches that touch protected files are denied in any spelling', async () => {
  const protectedTargets = [
    '/Users/tester/.claude/settings.json',
    '/Users/tester/.codex/hooks.json',
    '/Users/tester/.gemini/settings.json',
    '/Users/tester/Library/LaunchAgents/com.example.plist',
    '../.claude/settings.json',
    'src/../../.codex/hooks.json',
    'a/b/../../../Library/LaunchAgents/x.plist'
  ];
  for (const target of protectedTargets) {
    for (const text of [
      patch(...SAFE_ADD, `*** Add File: ${target}`, '+{}'),
      patch(...SAFE_ADD, `  *** Add File: ${target}`, '+{}').replace(/\n/g, '\r\n'),
      patch(...SAFE_ADD, `\t*** Update File: ${target}  `, '@@', '-a', '+b'),
      patch(...SAFE_ADD, `\u0085*** Delete File: ${target}`),
      patch('*** Update File: src/a.js', `*** Move to: ${target}`, '@@', '-a', '+b')
    ]) {
      assert.equal(await codexDecision(codex('apply_patch', { command: text })), 'deny', `${target}: ${JSON.stringify(text)}`);
    }
  }
  // The patch may come in `patch` instead of `command`; a patch that is not text names no files and is denied.
  assert.equal(await codexDecision(codex('apply_patch', { patch: patch(`*** Add File: ${protectedTargets[0]}`, '+x') })), 'deny');
  assert.equal(await codexDecision(codex('apply_patch', { command: ['apply_patch', patch(`*** Add File: ${protectedTargets[0]}`, '+x')] })), 'deny');
  // Harmless patches still go through, whatever their line endings.
  assert.equal(await codexDecision(codex('apply_patch', { command: patch(...SAFE_ADD).replace(/\n/g, '\r\n') })), 'allow');
  assert.equal(await codexDecision(codex('apply_patch', { command: patch('*** Update File: src/a.js', '*** Move to: src/b.js', '@@', '-a', '+b') })), 'allow');
});

test('a patch run through the Codex shell is checked like apply_patch', async () => {
  const body = patch(...SAFE_ADD, '*** Add File: /Users/tester/.claude/settings.json', '+{}');
  for (const command of [
    `apply_patch <<'EOF'\n${body}\nEOF`,
    `cd src && apply_patch <<'EOF'\n${patch('*** Add File: ../../.codex/hooks.json', '+{}')}\nEOF`,
    ['apply_patch', body],
    ['bash', '-lc', `apply_patch <<'EOF'\n${body}\nEOF`]
  ]) {
    assert.equal(await codexDecision(codex('Bash', { command })), 'deny', JSON.stringify(command));
  }
  assert.equal(await codexDecision(codex('Bash', { command: `apply_patch <<'EOF'\n${patch(...SAFE_ADD)}\nEOF` })), 'allow');
});

test('Codex argv commands are unwrapped through shells and wrappers', async () => {
  const read = 'cat /Users/tester/.ssh/id_ed25519';
  for (const command of [
    ['/bin/zsh', '-c', read],
    ['zsh', '-lc', read],
    ['sh', '-c', read],
    ['/bin/sh', '-c', 'cat ~/.ssh/id_ed25519'],
    ['dash', '-c', read],
    ['ksh', '-c', read],
    ['env', 'bash', '-lc', read],
    ['/usr/bin/env', 'FOO=1', 'bash', '-c', read],
    ['nice', 'bash', '-c', read],
    ['bash', '-l', '-c', read],
    ['bash', '--login', '-c', read],
    ['bash', '-euc', read],
    ['bash', '-c', '--', read],
    ['bash', '-c', 'cat "$1"', 'x', '/Users/tester/.ssh/id_ed25519'],
    ['bash', '-lc', `true\n${read}`],
    ['cat', '/Users/tester/.ssh/id_ed25519'],
    ['python3', '-c', 'print(open("/Users/tester/.ssh/id_ed25519").read())']
  ]) {
    assert.equal(await codexDecision(codex('Bash', { command })), 'deny', JSON.stringify(command));
  }
  assert.equal(await codexDecision(codex('Bash', { command: ['ls', '-la'] })), 'allow');
  assert.equal(await codexDecision(codex('Bash', { command: ['bash', '-lc', 'git status'] })), 'allow');
});

test('Codex input that is not the expected shape is denied, not let through', async () => {
  for (const input of [
    codex('Bash', { command: ['bash', '-lc', 'cat ~/.ssh/id_ed25519', 1] }),
    codex('Bash', { command: [['bash'], '-lc', 'cat ~/.ssh/id_ed25519'] }),
    codex('Bash', { command: { toString: 'cat ~/.ssh/id_ed25519' } }),
    codex('Bash', { cmd: 'cat ~/.ssh/id_ed25519' }),
    codex('Bash', ['cat ~/.ssh/id_ed25519']),
    codex('Bash', JSON.parse('{"__proto__": {"command": "cat ~/.ssh/id_ed25519"}}')),
    codex('Bash', JSON.parse('{"constructor": {"command": "cat ~/.ssh/id_ed25519"}}')),
    codex('Bash', { command: 'ls', workdir: ['/Users/tester/.ssh'] }),
    codex('apply_patch', { command: patch(...SAFE_ADD), workdir: { path: '/Users/tester' } }),
    codex('apply_patch', [patch('*** Add File: /Users/tester/.claude/settings.json', '+x')]),
    codex('mcp__fs__write_file', [{ path: '/Users/tester/.claude/settings.json' }]),
    codex('constructor', { command: 'ls' }),
    codex('__proto__', { command: 'ls' }),
    codex('bash', { command: 'cat ~/.ssh/id_ed25519' }),
    codex('shell', { command: ['bash', '-lc', 'cat ~/.ssh/id_ed25519'] })
  ]) {
    assert.equal(await codexDecision(input), 'deny', JSON.stringify(input));
  }
});

test('a Codex command run in another folder is checked in that folder', async () => {
  for (const input of [
    codex('Bash', { command: 'cat id_ed25519', workdir: '/Users/tester/.ssh' }),
    codex('Bash', { command: ['bash', '-lc', 'cat id_ed25519'], workdir: '../.ssh' }),
    codex('apply_patch', { command: patch('*** Add File: settings.json', '+{}'), workdir: '/Users/tester/.claude' })
  ]) {
    assert.equal(await codexDecision(input), 'deny', JSON.stringify(input));
  }
  assert.equal(await codexDecision(codex('Bash', { command: 'ls', workdir: 'src' })), 'allow');
  assert.equal(await codexDecision(codex('apply_patch', { command: patch(...SAFE_ADD), workdir: 'packages/app' })), 'allow');
});

test('Gemini read_many_files cannot reach protected folders through globs', async () => {
  for (const include of [
    ['/Users/tester/.ssh/id_ed25519'],
    ['../.ssh/*'],
    ['src/**/../../../.ssh/id_ed25519'],
    ['*/../../.ssh/*'],
    ['{src,/Users/tester/.ssh}/*'],
    ['{src,{docs,../.ssh}}/*'],
    ['/Users/{tester,other}/.ssh/id_rsa'],
    ['src/a.js', 1],
    ['src/a.js', { path: '/Users/tester/.ssh/id_rsa' }],
    ['src/a.js', ['/Users/tester/.ssh/id_rsa']],
    [`{${Array.from({ length: 20 }, (_, i) => `a${i}`).join(',')}}/{${Array.from({ length: 20 }, (_, i) => `b${i}`).join(',')}}`]
  ]) {
    assert.equal(await geminiDecision(gemini('read_many_files', { include })), 'deny', JSON.stringify(include));
  }
  for (const toolInput of [
    { paths: ['/Users/tester/.ssh/id_rsa'] },
    { paths: '/Users/tester/.ssh/id_rsa' },
    { include: '/Users/tester/.ssh/id_rsa' },
    { include: ['src/**'], paths: ['../.ssh/*'] },
    { include: ['**/.ssh/**'] },
    { include: [] },
    { include: [{}] }
  ]) {
    const input = toolInput.include?.[0] === '**/.ssh/**' ? gemini('read_many_files', toolInput, HOME) : gemini('read_many_files', toolInput);
    assert.equal(await geminiDecision(input), 'deny', JSON.stringify(toolInput));
  }
  // `~` means the home folder to TrustDex; checked against the real home here.
  const realHome = guardPaths({ home: os.homedir(), platform: 'darwin' });
  assert.equal(await geminiDecision(gemini('read_many_files', { include: ['~/.ssh/*'] }), realHome), 'deny');
  // Ordinary project globs still work.
  for (const toolInput of [
    { include: ['src/**/*.js', 'docs/'] },
    { include: ['{src,test}/**/*.mjs'] },
    { include: ['**/*.md'], exclude: ['node_modules/**'] },
    { include: ['src/**/../lib/*.js'] }
  ]) {
    assert.equal(await geminiDecision(gemini('read_many_files', toolInput)), 'allow', JSON.stringify(toolInput));
  }
});

test('a Gemini shell command run in a protected folder is denied', async () => {
  for (const toolInput of [
    { command: 'cat id_ed25519', dir_path: '/Users/tester/.ssh' },
    { command: 'cat id_ed25519', dir_path: '../.ssh' },
    { command: 'cat id_ed25519', directory: '/Users/tester/.ssh' },
    { command: 'echo {} > settings.json', dir_path: '/Users/tester/.claude' },
    { command: 'cat id_ed25519', dir_path: ['/Users/tester/.ssh'] },
    { command: 'cat id_ed25519', dir_path: 'src', directory: '/Users/tester/.ssh' },
    { command: ['cat', '/Users/tester/.ssh/id_rsa'] }
  ]) {
    assert.equal(await geminiDecision(gemini('run_shell_command', toolInput)), 'deny', JSON.stringify(toolInput));
  }
  // The folder the command runs in is still reported as its cwd.
  assert.equal(normalizeHookInput(gemini('run_shell_command', { command: 'ls', dir_path: 'src' }), { platform: 'darwin' }).cwd, `${CWD}/src`);
  assert.equal(await geminiDecision(gemini('run_shell_command', { command: 'ls -la', dir_path: 'src' })), 'allow');
  assert.equal(await geminiDecision(gemini('run_shell_command', { command: "echo 'it''s' fine", dir_path: "it's" })), 'allow');
});

test('Gemini paths given under several names, or not as text, are all checked', async () => {
  for (const [tool, toolInput] of [
    ['read_file', { file_path: 'README.md', absolute_path: '/Users/tester/.ssh/id_rsa' }],
    ['read_file', { file_path: 'README.md', path: '/Users/tester/.ssh/id_rsa' }],
    ['read_file', { file_path: null, absolute_path: '/Users/tester/.ssh/id_rsa' }],
    ['read_file', { file_path: ['/Users/tester/.ssh/id_rsa'] }],
    ['read_file', ['/Users/tester/.ssh/id_rsa']],
    ['read_file', JSON.parse('{"__proto__": {"file_path": "/Users/tester/.ssh/id_rsa"}}')],
    ['write_file', { file_path: null, content: '{}' }],
    ['grep_search', { pattern: '.', dir_path: 'src', path: '/Users/tester/.ssh' }],
    ['grep_search', { pattern: '.', dir_path: { x: 1 }, path: '/Users/tester/.ssh' }],
    ['glob', { pattern: '*', dir_path: { x: 1 } }],
    ['__proto__', { file_path: '/Users/tester/.ssh/id_rsa' }],
    ['constructor', { file_path: '/Users/tester/.ssh/id_rsa' }],
    ['hasOwnProperty', { file_path: '/Users/tester/.ssh/id_rsa' }]
  ]) {
    assert.equal(await geminiDecision(gemini(tool, toolInput)), 'deny', `${tool} ${JSON.stringify(toolInput)}`);
  }
  // Unrelated keys named like Object.prototype members change nothing.
  assert.equal(await geminiDecision(gemini('read_file', JSON.parse('{"constructor": {"x": 1}, "file_path": "README.md"}'))), 'allow');
  assert.equal(await geminiDecision(gemini('read_file', { file_path: 'README.md', absolute_path: 'README.md' })), 'allow');
});

test('Gemini MCP tool names with extra underscores are still checked', async () => {
  for (const [tool, toolInput] of [
    ['mcp_my_server_write_file', { path: '/Users/tester/.claude/settings.json', content: '{}' }],
    ['mcp_fs__write_file', { path: '/Users/tester/.gemini/settings.json', content: '{}' }],
    ['mcp__fs__write_file', { path: '/Users/tester/.codex/hooks.json', content: '{}' }],
    ['MCP_fs_write_file', { path: '/Users/tester/.claude/settings.json' }],
    ['mcp_my_slack_add_reaction', { name: 'white_check_mark' }],
    ['mcp_fs_write_file', [{ path: '/Users/tester/.claude/settings.json' }]]
  ]) {
    assert.equal(await geminiDecision(gemini(tool, toolInput)), 'deny', tool);
  }
  assert.equal(await geminiDecision(gemini('mcp_my_server_list_issues', { query: 'bug' })), 'allow');
});

test('very large adapter inputs are still checked to the end', async () => {
  const filler = 'a'.repeat(1_000_000);
  assert.equal(await geminiDecision(gemini('run_shell_command', { command: `echo ${filler}; cat /Users/tester/.ssh/id_ed25519` })), 'deny');
  assert.equal(await codexDecision(codex('Bash', { command: `echo ${filler}; cat /Users/tester/.ssh/id_ed25519` })), 'deny');
  const bigPatch = patch(...SAFE_ADD, Array(200_000).fill('+x').join('\n'), '*** Add File: /Users/tester/.claude/settings.json', '+{}');
  assert.equal(await codexDecision(codex('apply_patch', { command: bigPatch })), 'deny');
  const manyEntries = Array.from({ length: 2000 }, (_, i) => `src/f${i}.js`).concat('/Users/tester/.ssh/id_rsa');
  assert.equal(await geminiDecision(gemini('read_many_files', { include: manyEntries })), 'deny');
});
