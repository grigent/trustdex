// The files published to npm (package.json "files") must not carry personal or
// internal details: real email addresses, IP addresses, user folder names or tokens.
// Placeholders such as example.com, /home/user and C:/Users/you are fine.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const ROOT = path.resolve(import.meta.dirname, '..');
const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));

function publishedFiles() {
  const out = ['package.json', 'README.md'];
  const walk = (rel) => {
    const full = path.join(ROOT, rel);
    const stat = fs.lstatSync(full);
    if (stat.isSymbolicLink()) return;
    if (stat.isDirectory()) for (const name of fs.readdirSync(full)) walk(path.join(rel, name));
    else if (stat.isFile()) out.push(rel);
  };
  for (const entry of pkg.files) if (fs.existsSync(path.join(ROOT, entry))) walk(entry);
  return [...new Set(out)];
}

const EMAIL = /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g;
const EMAIL_OK = /@(?:[A-Za-z0-9-]+\.)*(?:example\.(?:com|org|net)|[A-Za-z0-9-]+\.invalid|users\.noreply\.github\.com)$|^noreply@/i;
const IP = /\b(?:\d{1,3}\.){3}\d{1,3}\b/g;
const IP_OK = new Set(['127.0.0.1', '0.0.0.0']);
const OID = /\b1\.3\.6\.1(?:\.\d+)*\b|\b2\.1\.3\.2\b/;
const USER_DIR = /(?:\/Users|\/home|[A-Za-z]:[\\/]+Users)[\\/]+([A-Za-z0-9._-]+)/g;
const USER_OK = new Set(['you', 'your', 'user', 'x', 'u', 'tester', 'runner', 'name', 'me', '...']);
const TOKEN = /\b(?:ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|npm_[A-Za-z0-9]{30,}|sk-[A-Za-z0-9]{20,}|AKIA[A-Z0-9]{16}|xox[abp]-[A-Za-z0-9-]{10,})\b/;

test('published files carry no personal or internal details', () => {
  const problems = [];
  for (const rel of publishedFiles()) {
    const text = fs.readFileSync(path.join(ROOT, rel), 'utf8');
    for (const [email] of text.matchAll(EMAIL)) if (!EMAIL_OK.test(email)) problems.push(`${rel}: email`);
    for (const [ip] of text.matchAll(IP)) {
      const context = text.slice(Math.max(0, text.indexOf(ip) - 2), text.indexOf(ip) + ip.length + 6);
      if (!IP_OK.has(ip) && !OID.test(context)) problems.push(`${rel}: IP address`);
    }
    for (const match of text.matchAll(USER_DIR)) if (!USER_OK.has(match[1].toLowerCase()) && !match[1].startsWith('.')) problems.push(`${rel}: user folder name`);
    if (TOKEN.test(text)) problems.push(`${rel}: token-like value`);
  }
  assert.deepEqual([...new Set(problems)], []);
});
