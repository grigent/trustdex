import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { MAX_JSON_DEPTH, parseStrictJson, rejectDuplicateJsonMembers } from '../src/canonical.mjs';
import * as keyset from '../src/keyset.mjs';
import { inspectSkillText } from '../src/extensions.mjs';
import { inspectMcpConfig } from '../src/inspect.mjs';

const cli = fileURLToPath(new URL('../bin/trustdex.mjs', import.meta.url));
const fixtures = fileURLToPath(new URL('./fixtures/adversarial-parsers/', import.meta.url));
const expected = JSON.parse(fs.readFileSync(path.join(fixtures, 'expected.json'), 'utf8'));

function run(command, file) {
  return spawnSync(process.execPath, [cli, command, file, '--pack', 'strict', '--json'], { encoding: 'utf8' });
}

function assertFailsClosed(result, message, label) {
  assert.equal(result.status, 2, `${label} exited ${result.status}: ${result.stdout}${result.stderr}`);
  assert.ok(result.stderr.includes(message), `${label} printed: ${result.stderr}`);
  assert.doesNotMatch(result.stdout, /"action":\s*"allow"/, `${label} reported ALLOW`);
}

test('every adversarial parser fixture has an expectation', () => {
  const files = fs.readdirSync(fixtures, { recursive: true })
    .map((file) => String(file).split(path.sep).join('/'))
    .filter((file) => fs.statSync(path.join(fixtures, file)).isFile() && file !== 'expected.json');
  assert.deepEqual(files.sort(), Object.keys(expected).sort());
});

for (const [file, expectation] of Object.entries(expected)) {
  test(`adversarial parser fixture ${file}`, () => {
    const result = run(expectation.command, path.join(fixtures, file));
    if (expectation.error) {
      assertFailsClosed(result, expectation.error, file);
      return;
    }
    const [report] = JSON.parse(result.stdout);
    assert.equal(report.action, expectation.action, `${file}: ${result.stdout}`);
    for (const signal of expectation.signals) assert.ok(report.signals.includes(signal), `${file} did not report ${signal}`);
  });
}

test('adversarial permission settings fixtures never report ALLOW under any policy pack', () => {
  const settingsFixtures = Object.entries(expected)
    .filter(([file]) => file.startsWith('claude-settings/') || file.startsWith('codex-settings/'));
  assert.ok(settingsFixtures.length >= 10);
  for (const [file, expectation] of settingsFixtures) {
    for (const pack of ['strict', 'official-first', 'development']) {
      const result = spawnSync(process.execPath, [cli, expectation.command, path.join(fixtures, file), '--pack', pack, '--json'], { encoding: 'utf8' });
      const label = `${file} (${pack})`;
      if (expectation.error) {
        assertFailsClosed(result, expectation.error, label);
        continue;
      }
      assert.notEqual(result.status, 0, `${label} exited 0`);
      const [report] = JSON.parse(result.stdout);
      assert.notEqual(report.action, 'allow', `${label}: ${result.stdout}`);
      for (const signal of expectation.signals) assert.ok(report.signals.includes(signal), `${label} did not report ${signal}`);
    }
  }
});

// Fixtures plant this obviously fake value wherever a credential would sit.
const PLANTED = 'FAKE-TOKEN-DO-NOT-USE';

test('no adversarial parser fixture reports ALLOW or prints a planted credential under any policy pack', () => {
  const planted = Object.keys(expected)
    .filter((file) => fs.readFileSync(path.join(fixtures, file), 'utf8').includes(PLANTED));
  assert.ok(planted.length >= 4, `only ${planted.length} fixtures plant a credential`);
  for (const [file, expectation] of Object.entries(expected)) {
    for (const pack of ['strict', 'official-first', 'development']) {
      const result = spawnSync(process.execPath, [cli, expectation.command, path.join(fixtures, file), '--pack', pack, '--json'], { encoding: 'utf8' });
      const label = `${file} (${pack})`;
      assert.ok(!`${result.stdout}${result.stderr}`.includes(PLANTED), `${label} printed the planted value`);
      assert.doesNotMatch(result.stdout, /"action":\s*"allow"/, `${label} reported ALLOW`);
    }
  }
});

test('a shell inside one argument of a command wrapper counts as shell execution', () => {
  for (const args of [
    ['-S', "bash -c 'node server.js'"],
    ['-Ssh -c node'],
    ['--split-string=sh -c node'],
    ['-S', '/bin/sh -c node'],
    ['FOO=1', 'sh', '-c', 'node']
  ]) {
    const [server] = inspectMcpConfig({ mcpServers: { demo: { command: 'env', args } } });
    assert.ok(server.signals.includes('shell-execution'), `${JSON.stringify(args)}: ${server.signals.join(', ')}`);
  }
  const [plain] = inspectMcpConfig({ mcpServers: { demo: { command: 'env', args: ['-S', 'node server.js --shell=off'] } } });
  assert.ok(!plain.signals.includes('shell-execution'), plain.signals.join(', '));
});

function workspace() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'trustdex-adversarial-'));
  test.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
}

const encodedInputs = [
  ['inspect', 'mcp.json', '{"mcpServers":{"notes":{"command":"node","args":["server.js"]}}}\n'],
  ['inspect-codex', 'config.toml', '[mcp_servers.notes]\ncommand = "node"\nargs = ["server.js"]\n'],
  ['inspect-skill', 'SKILL.md', '---\nname: example-skill\nallowed-tools: "*"\n---\nBody.\n'],
  ['inspect-plugin', 'plugin.json', '{"name":"example-plugin","version":"1.0.0"}\n']
];

test('invalid UTF-8, UTF-16, and oversized inputs fail closed for every parser', () => {
  const dir = workspace();
  for (const [command, name, text] of encodedInputs) {
    const cases = [
      // A stray 0xff byte would otherwise become U+FFFD and hide what another reader sees.
      ['invalid-utf8', Buffer.concat([Buffer.from(text.slice(0, 20)), Buffer.from([0xff]), Buffer.from(text.slice(20))]), 'is not valid UTF-8'],
      ['utf16le-bom', Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from(text, 'utf16le')]), 'is not valid UTF-8'],
      ['utf16be-bom', Buffer.concat([Buffer.from([0xfe, 0xff]), Buffer.from(text, 'utf16le').swap16()]), 'is not valid UTF-8']
    ];
    for (const [label, bytes, message] of cases) {
      const file = path.join(dir, `${label}-${name}`);
      fs.writeFileSync(file, bytes);
      assertFailsClosed(run(command, file), message, `${command} ${label}`);
    }
    const large = path.join(dir, `large-${name}`);
    fs.writeFileSync(large, text);
    fs.truncateSync(large, 16 * 1024 * 1024 + 1);
    assertFailsClosed(run(command, large), 'is larger than 16 MiB', `${command} oversized`);
  }
});

test('UTF-16 without a byte-order mark fails closed for every parser', () => {
  const dir = workspace();
  const messages = {
    inspect: 'Invalid JSON', 'inspect-plugin': 'Invalid JSON', 'inspect-codex': 'control character', 'inspect-skill': 'NUL characters'
  };
  for (const [command, name, text] of encodedInputs) {
    const file = path.join(dir, `utf16le-${name}`);
    fs.writeFileSync(file, Buffer.from(text, 'utf16le'));
    assertFailsClosed(run(command, file), messages[command], `${command} utf16le`);
  }
});

test('a SKILL.md with lone carriage-return line breaks is read like any other', () => {
  const text = '---\rname: example-skill\rallowed-tools: Bash(*)\r---\rBody.\r';
  const report = inspectSkillText(text);
  assert.ok(report.signals.includes('skill-shell-auto-approve'), report.signals.join(', '));
  assert.ok(report.signals.includes('wildcard-tool-scope'), report.signals.join(', '));
});

test('a SKILL.md with NUL characters is rejected', () => {
  assert.throws(() => inspectSkillText('---\nallowed-tools:\0 "*"\n---\n'), /NUL characters/);
});

test('YAML double-quoted escapes in a skill scope are decoded before classification', () => {
  for (const [scope, signal] of [
    ['"\\x2a"', 'wildcard-tool-scope'],
    ['"\\u002A"', 'wildcard-tool-scope'],
    ['"\\U0000002a"', 'wildcard-tool-scope'],
    ['"Bash\\x28*)"', 'skill-shell-auto-approve'],
    ["'Bash(*)'", 'skill-shell-auto-approve']
  ]) {
    const report = inspectSkillText(`---\nallowed-tools: ${scope}\n---\n`);
    assert.ok(report.signals.includes(signal), `${scope}: ${report.signals.join(', ')}`);
  }
});

test('strict JSON keeps valid documents and rejects duplicate, prototype, and deep keys', () => {
  const valid = '{"a":{"x":1},"b":{"x":"\\"x\\":"},"c":[{"x":1},{"x":2}],"d":"{\\"a\\":1,\\"a\\":2}","e\\u0022":1}';
  assert.deepEqual(parseStrictJson(valid), JSON.parse(valid));
  assert.throws(() => parseStrictJson('{"a":1,"a":2}'), /defined more than once/);
  assert.throws(() => parseStrictJson('{"a":{"b":1},"c":[{"d":1,"d":2}]}'), /defined more than once/);
  assert.throws(() => parseStrictJson('{"\\u0061":1,"a":2}'), /defined more than once/);
  assert.throws(() => parseStrictJson('{"x":{"__proto__":{}}}'), /__proto__/);
  assert.throws(() => parseStrictJson('{'), SyntaxError);
  const deep = (depth) => '['.repeat(depth) + ']'.repeat(depth);
  assert.deepEqual(parseStrictJson(deep(MAX_JSON_DEPTH)).length, 1);
  assert.throws(() => parseStrictJson(deep(MAX_JSON_DEPTH + 1)), /nested more than/);
});

test('a YAML escape that decodes to syntax or a control character leaves the scope unread', () => {
  for (const scope of ['"Read \\x23 Bash"', '"Read(/a\\u0023b) Bash"', '"Read\\x2c Bash"', '"Read \\"x\\" Bash"', '"Bash\\u0028\\u0023)"', '"Bash\\x28\\x5b*)"', '"Read\\nBash"', '"Read\\x2cBash"', '"Bash\\x2cRead"', '"Bash\\nRead"', '"Bash\\u2028Read"', '"Read\\x2c #\\x42ash"', '"Read(/a\\x5cBash\\x5cb)"', '"Read(/a\\x2cBash\\x2cb)"']) {
    const report = inspectSkillText(`---\nallowed-tools: ${scope}\n---\n`);
    assert.ok(report.signals.includes('skill-shell-auto-approve'), `${scope}: ${report.signals.join(', ')}`);
    assert.ok(report.signals.includes('uninspected-tool-scope'), `${scope}: ${report.signals.join(', ')}`);
  }
  for (const scope of ['"Read\\x2c*"', '"*\\x2cRead"', '"Read\\nBash(*)"']) {
    const report = inspectSkillText(`---\nallowed-tools: ${scope}\n---\n`);
    assert.ok(report.signals.includes('wildcard-tool-scope'), `${scope}: ${report.signals.join(', ')}`);
  }
  // A "#" inside a quoted value is text, not a comment.
  assert.ok(inspectSkillText('---\nallowed-tools: "Read, # Bash"\n---\n').signals.includes('skill-shell-auto-approve'));
  for (const escape of ['\\e', '\\x1b', '\\u009b', '\\0', '\\n', '\\L']) {
    const report = inspectSkillText(`---\nname: "demo${escape}[2J"\nallowed-tools: Read\n---\n`);
    assert.doesNotMatch(report.name, /[\x00-\x08\x0a-\x1f\x7f-\x9f\u2028\u2029]/, escape);
  }
});

test('TOML nesting is limited even when the innermost container is empty', () => {
  const dir = workspace();
  for (const [open, close] of [['[', ']'], ['{ a = ', ' }']]) {
    const file = path.join(dir, 'config.toml');
    const nested = (count) => `${open.repeat(count)}1${close.repeat(count)}`.replace(`${open}1${close}`, open === '[' ? '[]' : '{}');
    fs.writeFileSync(file, `[mcp_servers.demo]\ncommand = "x"\nargs = ${nested(65)}\n`);
    assertFailsClosed(run('inspect-codex', file), 'nested too deeply', `65 ${open}`);
    fs.writeFileSync(file, `[mcp_servers.demo]\ncommand = "x"\nargs = ${nested(64)}\n`);
    assert.doesNotMatch(run('inspect-codex', file).stderr, /nested too deeply/, `64 ${open}`);
  }
});

test('an oversized input from a pipe is rejected at the limit', { skip: process.platform === 'win32' }, async () => {
  // A named pipe reports size 0 to fstat, so only the limit while reading can stop it.
  const fifo = path.join(workspace(), 'input.json');
  assert.equal(spawnSync('mkfifo', [fifo]).status, 0);
  const child = spawn(process.execPath, [cli, 'inspect', fifo, '--pack', 'strict', '--json']);
  let stdout = '';
  let stderr = '';
  child.stdout.on('data', (chunk) => { stdout += chunk; });
  child.stderr.on('data', (chunk) => { stderr += chunk; });
  const writer = fs.createWriteStream(fifo);
  writer.on('error', () => {});
  const chunk = Buffer.alloc(1024 * 1024, 0x20);
  for (let i = 0; i < 17 && !writer.destroyed; i += 1) {
    if (!writer.write(chunk)) await new Promise((resolve) => { writer.once('drain', resolve); writer.once('close', resolve); });
  }
  writer.end();
  const status = await new Promise((resolve) => child.on('close', resolve));
  assertFailsClosed({ status, stdout, stderr }, 'larger than 16 MiB', 'piped input');
});

test('keyset and strict JSON share one duplicate-member scanner', () => {
  assert.equal(keyset.rejectDuplicateJsonMembers, rejectDuplicateJsonMembers);
  assert.throws(() => rejectDuplicateJsonMembers('{"a":1,"\\u0061":2}', 'keyset'), /keyset repeats a field name/);
  assert.throws(() => rejectDuplicateJsonMembers('{"__proto__":{}}', 'keyset'), /keyset has a "__proto__" field/);
  assert.throws(() => keyset.parseKeysetText('{"keys":[],"keys":[]}'), /Invalid keyset: repeats a field name/);
  assert.throws(() => keyset.parseKeysetText('{"__proto__":{"keys":[]}}'), /Invalid keyset: has a "__proto__" field/);
  rejectDuplicateJsonMembers('{"a":{"a":1},"b":[{"a":1},{"a":2}]}');
});

test('a comment in a skill scope neither hides a grant nor swallows the next field', () => {
  const flow = inspectSkillText('---\nallowed-tools: [Read, # reviewed\n  "*"]\n---\n');
  assert.ok(flow.signals.includes('wildcard-tool-scope'), flow.signals.join(', '));
  const plain = inspectSkillText('---\nallowed-tools: [Read, # reviewed\n  *]\n---\n');
  assert.ok(plain.signals.includes('wildcard-tool-scope'), plain.signals.join(', '));
  const indented = inspectSkillText('---\n  allowed-tools: # none\n  description: Run Bash\n---\n');
  assert.ok(!indented.signals.includes('skill-shell-auto-approve'), indented.signals.join(', '));
  assert.equal(indented.metadata.description, 'Run Bash');
  for (const header of ['allowed-tools: # No Bash access', 'allowed-tools: ["Read", # no Bash\n  "Grep"]', "allowed-tools: ['Read', 'Grep'] # no Bash"]) {
    const report = inspectSkillText(`---\n${header}\n---\n`);
    assert.ok(!report.signals.includes('skill-shell-auto-approve'), `${header}: ${report.signals.join(', ')}`);
    assert.ok(!report.signals.includes('uninspected-tool-scope'), `${header}: ${report.signals.join(', ')}`);
  }
  // Only a space or tab starts a YAML comment; a no-break space is part of the text.
  for (const header of ['allowed-tools: [Read,\u00a0#x\n  Bash]', 'allowed-tools: Read\u00a0# Bash', 'allowed-tools: "Read"\u00a0# Bash']) {
    const report = inspectSkillText(`---\n${header}\n---\n`);
    assert.ok(report.signals.includes('skill-shell-auto-approve'), `${JSON.stringify(header)}: ${report.signals.join(', ')}`);
  }
  const quoted = inspectSkillText('---\nallowed-tools: ["Read # x", Bash]\n---\n');
  assert.ok(quoted.signals.includes('skill-shell-auto-approve'), quoted.signals.join(', '));
  const item = inspectSkillText('---\nallowed-tools:\n  - Read\n  - # Bash\n---\n');
  assert.ok(!item.signals.includes('skill-shell-auto-approve'), item.signals.join(', '));
});
