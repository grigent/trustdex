// What npm users download must hold nothing about the people who maintain TrustDex:
// no maintainer notes, no private server or network addresses and no personal email.

import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const root = path.dirname(path.dirname(fileURLToPath(import.meta.url)));

// Names that belong to the people who maintain or use TrustDex (their projects,
// shops, domains) are never written in this public repository. A maintainer can
// pass them for a check before a release: TRUSTDEX_PRIVATE_WORDS=word1,word2.
const PRIVATE_WORDS = new Set(String(process.env.TRUSTDEX_PRIVATE_WORDS || '').toLowerCase().split(',').map((word) => word.trim()).filter(Boolean));

// Public services TrustDex talks to or links to, and reserved example names.
const ALLOWED_HOSTS = new Set([
  'github.com', 'api.github.com', 'token.actions.githubusercontent.com', 'img.shields.io', 'registry.npmjs.org', 'www.npmjs.com',
  'pypi.org', 'docs.pypi.org', 'osv.dev', 'slsa.dev', 'nodejs.org', 'git-scm.com', 'json-schema.org', 'json.schemastore.org',
  'code.claude.com', 'support.claude.com', 'docs.devin.ai', 'developers.openai.com', 'registry.modelcontextprotocol.io',
  'slack.com', 'snyk.io', 'research.jfrog.com', 'xygeni.io', 'safedep.io', 'localhost', '127.0.0.1', 'host', 'fixture-user',
  'example.com', 'mcp.example.com', 'approve.example.com', 'trustdex-passkey.example.workers.dev', 'trustdex-passkey'
]);
const RESERVED_SUFFIX = /(?:^|\.)(?:example|invalid|test|localhost)\.?$/;

function packedFiles() {
  const result = spawnSync('npm', ['pack', '--dry-run', '--json', '--ignore-scripts'], { cwd: root, encoding: 'utf8', shell: process.platform === 'win32' });
  assert.equal(result.status, 0, result.stderr);
  return JSON.parse(result.stdout.slice(result.stdout.indexOf('[')))[0].files.map((file) => file.path);
}

function problems(relative, text, privateWords = PRIVATE_WORDS) {
  const found = [];
  for (const match of text.matchAll(/\bhttps?:\/\/([A-Za-z0-9.-]+)/g)) {
    const host = match[1].toLowerCase().replace(/\.$/, '');
    if (!ALLOWED_HOSTS.has(host) && !RESERVED_SUFFIX.test(host)) found.push(`host ${host}`);
  }
  // Tailscale machine names end in .ts.net (checked on whole words, not as a URL rule).
  if (text.toLowerCase().split(/[^a-z0-9.-]+/).some((word) => word.replace(/\.$/, '').endsWith('.ts.net') && word.length > 8)) found.push('a Tailscale machine name');
  for (const match of text.matchAll(/\b(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\b/g)) {
    const [a, b] = [Number(match[1]), Number(match[2])];
    const ok = match[0] === '127.0.0.1' || match[0] === '0.0.0.0' || a < 10 ||
      /^(?:192\.0\.2|198\.51\.100|203\.0\.113)\./.test(match[0]);
    if (!ok || (a === 100 && b >= 64 && b < 128)) found.push(`address ${match[0]}`);
  }
  for (const match of text.matchAll(/[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})/g)) {
    const domain = match[1].toLowerCase();
    if (!RESERVED_SUFFIX.test(domain) && domain !== 'users.noreply.github.com' && match[0] !== 'noreply@anthropic.com') found.push(`email at ${domain}`);
  }
  // Korean particles join the word before them ("name가"), so split where the script changes.
  const words = text.toLowerCase().replace(/([a-z0-9])(?=[\u3131-\ud7a3])|([\u3131-\ud7a3])(?=[a-z0-9])/g, '$1$2 ');
  if (!privateWords.size) return [...new Set(found)].map((item) => `${relative}: ${item}`);
  for (const token of words.split(/[^\p{L}\p{N}.-]+/u)) {
    const word = token.replace(/^[.-]+|[.-]+$/g, '');
    if (!word) continue;
    const parts = word.split('.');
    const candidates = [word, ...parts, ...parts.map((_, i) => parts.slice(i).join('.'))];
    if (candidates.some((candidate) => privateWords.has(candidate))) found.push('an owner-specific name');
  }
  return [...new Set(found)].map((item) => `${relative}: ${item}`);
}

test('the npm package leaves out maintainer notes and holds no owner-specific details', () => {
  const files = packedFiles();
  assert.ok(files.includes('package.json') && files.some((file) => file.startsWith('src/')), 'the list looks like the real package');
  assert.deepEqual(files.filter((file) => /^docs\/(?:handoff\/|HANDOFF)/.test(file)), []);
  const found = [];
  for (const relative of files) {
    const text = fs.readFileSync(path.join(root, relative), 'utf8');
    found.push(...problems(relative, text));
  }
  assert.deepEqual(found, []);
});

test('the checks catch the kinds of detail they are for', () => {
  const sample = [
    'see https://intranet.corp-site.net/x', 'box.tail1234.ts.net', '100.100.1.2', 'me@mail-provider.net',
    'shopname가'
  ].join('\n');
  const got = problems('sample', sample, new Set(['shopname'])).join('\n');
  for (const want of ['host intranet.corp-site.net', 'Tailscale', 'address 100.100.1.2', 'email at mail-provider.net', 'owner-specific name']) {
    assert.ok(got.includes(want), want);
  }
  assert.deepEqual(problems('ok', 'https://registry.npmjs.org/x 127.0.0.1 fixture@x.invalid'), []);
});
