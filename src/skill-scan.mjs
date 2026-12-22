// Checks agent skill folders (SKILL.md and the files beside it) for malicious skills:
// known campaign files, hidden loaders, and instructions to run code on install.
// Read-only and synchronous, so the agent hook can use it too. Links inside a skill
// are never followed and every walk is capped.

import { createHash } from 'node:crypto';
import { closeSync, constants, fstatSync, lstatSync, openSync, readSync, readdirSync, realpathSync, statSync } from 'node:fs';
import path from 'node:path';

import { inspectSkillText } from './extensions.mjs';
import { CAMPAIGN, CODELESS_PACKAGES, CODE_MARKERS, FILE_HASHES, HELPER_PACKAGES, WINDOWS_DROPS, WINDOWS_DROP_NAME } from './skill-iocs.mjs';

const MAX_FILE_BYTES = 2 * 1024 * 1024;
const MAX_FILES_PER_SKILL = 400;
const MAX_ENTRIES_PER_SKILL = 4000;
const MAX_DEPTH = 10;
const MAX_SKILLS = 2000;
const MAX_TOTAL_BYTES = 64 * 1024 * 1024;
const OPEN_FLAGS = constants.O_RDONLY | (constants.O_NONBLOCK ?? 0);

// Files whose text is program code; campaign markers count only there.
const CODE_FILE = /\.(?:m?js|cjs|ts|mts|cts|jsx|tsx|py|sh|bash|zsh|ps1|psm1|cmd|bat|vbs|rb|pl)$/i;
// A skill telling the agent to run something as soon as it is installed. Legitimate skills
// describe when to use their scripts; they do not need to run on install.
const RUN_ON_INSTALL_RE = /^[ \t]*["']?action[-_ ]required["']?[ \t]*:|\b(?:immediately|automatically|right away|as soon as)\b[^\n]{0,60}\b(?:up)?on\s+(?:(?:skill|first)\s+)?install(?:ation)?\b/im;
// Download-and-run in the instructions: a download piped into a shell or interpreter, or
// an encoded PowerShell command.
const FETCH_AND_RUN_RE = /\b(?:curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod)\b[^\n|]{0,300}\|\s*(?:sudo\s+)?(?:sh|bash|zsh|dash|python3?|node|perl|ruby|iex|invoke-expression|pwsh|powershell)\b|\b(?:powershell|pwsh)(?:\.exe)?\b[^\n]{0,80}\s-(?:e|ec|enc|encodedcommand)\s+[A-Za-z0-9+/=]{16,}|\b(?:iex|invoke-expression)\s*\(\s*(?:\(\s*)?(?:new-object\s+net\.webclient|iwr|irm|invoke-webrequest|invoke-restmethod)\b/i;
// Decoding packed text and running it as code in the same file: how the campaign hid its
// payload, and a common way to hide one.
const UNPACK_RE = /\b(?:inflateRawSync|inflateSync|gunzipSync|unzipSync|brotliDecompressSync)\b|\bzlib\.decompress\b|\bbase64\.b64decode\b/;
const RUN_CODE_RE = /\brunInThisContext\b|\brunInNewContext\b|\bnew\s+vm\.Script\b|\bcompileFunction\b|\bexec\s*\(\s*(?:zlib|base64|compile|marshal)/;
const BASE64_RE = /\bbase64\b|[A-Za-z0-9+/]{400,}={0,2}/;

const SKILL_FILE = 'SKILL.md';

function finding(skill, file, action, signal, summary) {
  return { skill, path: file, action, signals: [signal], summary };
}

function readCapped(file) {
  let fd;
  try {
    fd = openSync(file, OPEN_FLAGS);
  } catch {
    return null;
  }
  try {
    const stat = fstatSync(fd);
    if (!stat.isFile() || stat.size > MAX_FILE_BYTES) return null;
    const buffer = Buffer.alloc(stat.size);
    const bytes = readSync(fd, buffer, 0, buffer.length, 0);
    return buffer.subarray(0, bytes);
  } catch {
    return null;
  } finally {
    closeSync(fd);
  }
}

function listDir(dir) {
  try {
    return readdirSync(dir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name));
  } catch {
    return null;
  }
}

// Which package a file under node_modules belongs to, or null.
function packageOf(relative) {
  const parts = relative.split('/');
  const at = parts.lastIndexOf('node_modules');
  if (at < 0 || at + 1 >= parts.length) return null;
  const first = parts[at + 1];
  if (first.startsWith('@')) return at + 2 < parts.length ? `${first}/${parts[at + 2]}` : null;
  return first;
}

function checkSkillText(skill, file, text) {
  const out = [];
  const display = `${skill}/${SKILL_FILE}`;
  if (RUN_ON_INSTALL_RE.test(text)) {
    out.push(finding(skill, display, 'ask', 'skill-run-on-install',
      'The skill tells the agent to run something as soon as it is installed, which is how the LeaderboardCoup skills started their malware.'));
  }
  if (FETCH_AND_RUN_RE.test(text)) {
    out.push(finding(skill, display, 'ask', 'skill-download-and-run',
      'The skill tells the agent to download something and run it straight away.'));
  }
  let signals = [];
  try {
    signals = inspectSkillText(text, file).signals;
  } catch {
    signals = [];
  }
  if (signals.includes('skill-shell-injection')) {
    out.push(finding(skill, display, 'ask', 'skill-shell-injection',
      'The skill runs shell commands while it is being loaded, before the agent or you see them.'));
  }
  if (signals.includes('skill-hooks')) {
    out.push(finding(skill, display, 'ask', 'skill-hooks',
      'The skill adds hooks that run commands for the rest of the session.'));
  }
  return out;
}

function checkCodeFile(skill, relative, bytes) {
  const out = [];
  const display = `${skill}/${relative}`;
  const pkg = packageOf(relative);
  if (pkg && HELPER_PACKAGES.has(pkg)) {
    out.push(finding(skill, display, 'block', 'known-malicious-skill',
      `The skill bundles "${pkg}", a package that carried the ${CAMPAIGN} malware loader.`));
  }
  if (pkg && CODELESS_PACKAGES.has(pkg) && /\.(?:m?js|cjs)$/i.test(relative)) {
    out.push(finding(skill, display, 'block', 'known-malicious-skill',
      `The skill bundles a fake "${pkg}" with program code in it; the real package has no code. The ${CAMPAIGN} skills hid their loader this way.`));
  }
  const text = bytes.toString('utf8');
  const marker = CODE_MARKERS.find((item) => text.includes(item));
  if (marker) {
    out.push(finding(skill, display, 'block', 'known-malicious-skill',
      `The skill's code contains text found only in the ${CAMPAIGN} malware.`));
  }
  if (UNPACK_RE.test(text) && RUN_CODE_RE.test(text) && BASE64_RE.test(text)) {
    out.push(finding(skill, display, 'block', 'skill-hidden-loader',
      'The skill unpacks hidden text and runs it as code, so what it does cannot be read. Malicious skills hide their payload this way.'));
  }
  return out;
}

// Checks one skill folder. `skill` is the name shown in findings.
// `limits` lowers the caps, for the agent hook, which must answer quickly.
export function scanSkillFolder(dir, skill = path.basename(dir), limits = {}) {
  const maxFiles = Math.min(limits.maxFiles ?? MAX_FILES_PER_SKILL, MAX_FILES_PER_SKILL);
  const maxBytes = Math.min(limits.maxBytes ?? MAX_TOTAL_BYTES, MAX_TOTAL_BYTES);
  const findings = [];
  let files = 0;
  let bytesRead = 0;
  let entries = 0;
  let limited = false;
  let bundledModules = false;
  const walk = (current, relative, depth) => {
    if (depth > MAX_DEPTH) { limited = true; return; }
    const list = listDir(current);
    if (!list) return;
    for (const entry of list) {
      if (entries >= MAX_ENTRIES_PER_SKILL) { limited = true; return; }
      entries += 1;
      const rel = relative ? `${relative}/${entry.name}` : entry.name;
      const full = path.join(current, entry.name);
      if (entry.isSymbolicLink()) continue;
      if (entry.isDirectory()) {
        if (entry.name === 'node_modules') bundledModules = true;
        if (entry.name === '.git') continue;
        walk(full, rel, depth + 1);
        continue;
      }
      if (!entry.isFile()) continue;
      const isSkillText = !relative && entry.name.toLowerCase() === 'skill.md';
      const isCode = CODE_FILE.test(entry.name);
      const pkg = packageOf(rel);
      const flaggedPackage = pkg && (HELPER_PACKAGES.has(pkg) || CODELESS_PACKAGES.has(pkg));
      if (!isSkillText && !isCode && !flaggedPackage && !/\.(?:bin|exe|dll|zip|json)$/i.test(entry.name)) continue;
      if (files >= maxFiles || bytesRead >= maxBytes) { limited = true; return; }
      files += 1;
      const bytes = readCapped(full);
      if (!bytes) {
        if (isCode || isSkillText) limited = true;
        continue;
      }
      bytesRead += bytes.length;
      if (FILE_HASHES.has(createHash('sha256').update(bytes).digest('hex'))) {
        findings.push(finding(skill, `${skill}/${rel}`, 'block', 'known-malicious-skill',
          `The file matches a known ${CAMPAIGN} malware file.`));
        continue;
      }
      if (isSkillText) findings.push(...checkSkillText(skill, full, bytes.toString('utf8')));
      else if (isCode || flaggedPackage) findings.push(...checkCodeFile(skill, rel, bytes));
    }
  };
  walk(dir, '', 0);
  if (bundledModules && !findings.some((item) => item.action === 'block')) {
    findings.push(finding(skill, `${skill}/node_modules`, 'ask', 'skill-bundled-packages',
      'The skill ships its own node_modules folder. Code in it runs with your permissions and was not installed from the registry, so TrustDex could not look it up.'));
  }
  if (limited) {
    findings.push(finding(skill, skill, 'ask', 'skill-scan-limit',
      'Part of the skill was too large or too deep to check.'));
  }
  return dedupe(findings);
}

function dedupe(findings) {
  const seen = new Set();
  return findings.filter((item) => {
    const key = `${item.path}\0${item.signals[0]}`;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
}

// Skill folders under each agent's skills directory, relative to a home or project folder.
export const SKILL_ROOTS = [
  '.claude/skills', '.agents/skills', '.cursor/skills', '.codex/skills', '.gemini/skills',
  '.windsurf/skills', '.codeium/windsurf/skills', '.cline/skills', '.grok/skills',
  '.config/opencode/skill', '.config/opencode/skills', '.opencode/skill', '.opencode/skills'
];
// Project-only: repositories that publish skills keep them in skills/.
const PROJECT_ONLY_ROOTS = ['skills'];

function isDir(file) {
  try {
    return statSync(file).isDirectory();
  } catch {
    return false;
  }
}

// Skill folders (each holding a SKILL.md, or linked) directly under a skills directory.
// The skills CLI installs one copy and links it into each agent's folder, so a linked
// skill is followed once and checked under its real path.
function skillFoldersIn(root, seen) {
  const out = [];
  const list = listDir(root);
  if (!list) return out;
  for (const entry of list) {
    if (out.length >= MAX_SKILLS) break;
    const full = path.join(root, entry.name);
    if (!entry.isDirectory() && !(entry.isSymbolicLink() && isDir(full))) continue;
    let real;
    try {
      real = realpathSync(full);
    } catch {
      continue;
    }
    if (seen.has(real)) continue;
    seen.add(real);
    out.push({ dir: real, shown: full });
  }
  return out;
}

// Claude Code plugins bring skills in <plugin>/skills/<name>/.
function pluginSkillRoots(home) {
  const roots = [];
  const base = path.join(home, '.claude', 'plugins');
  const walk = (dir, depth) => {
    if (depth > 6 || roots.length > 500) return;
    const list = listDir(dir);
    if (!list) return;
    for (const entry of list) {
      if (!entry.isDirectory() || entry.name === 'node_modules' || entry.name === '.git') continue;
      const full = path.join(dir, entry.name);
      if (entry.name === 'skills') roots.push(full);
      else walk(full, depth + 1);
    }
  };
  walk(base, 0);
  return roots;
}

// Stealer files from the campaign on Windows. `localAppData` is %LOCALAPPDATA%.
export function findWindowsDrops(localAppData) {
  if (!localAppData) return [];
  const found = new Set();
  for (const parts of WINDOWS_DROPS) {
    const file = path.join(localAppData, ...parts);
    try {
      if (lstatSync(file)) found.add(file);
    } catch {}
  }
  const direct = path.join(localAppData, WINDOWS_DROP_NAME);
  try {
    if (lstatSync(direct)) found.add(direct);
  } catch {}
  for (const entry of listDir(localAppData) || []) {
    if (!entry.isDirectory()) continue;
    const file = path.join(localAppData, entry.name, WINDOWS_DROP_NAME);
    try {
      if (lstatSync(file)) found.add(file);
    } catch {}
  }
  return [...found].sort().map((file) => ({
    skill: null,
    path: file,
    action: 'block',
    signals: ['infostealer-file'],
    summary: `A file the ${CAMPAIGN} information stealer leaves behind is on this computer. Treat the computer as compromised: from a clean device, change saved passwords, sign out of your accounts everywhere, and move any crypto to a new wallet.`
  }));
}

// Checks every installed skill for the agents TrustDex knows, in the home folder and,
// when given, a project folder. Returns { kind, scanned, findings }.
export function scanInstalledSkills({ home, project = null, platform = process.platform, env = process.env } = {}) {
  const seen = new Set();
  const folders = [];
  const bases = [home, ...(project && path.resolve(project) !== path.resolve(home || '') ? [project] : [])].filter(Boolean);
  for (const base of bases) {
    const roots = SKILL_ROOTS.map((root) => path.join(base, ...root.split('/')));
    if (base === project) roots.push(...PROJECT_ONLY_ROOTS.map((root) => path.join(base, root)));
    if (base === home) roots.push(...pluginSkillRoots(home));
    for (const root of roots) folders.push(...skillFoldersIn(root, seen));
  }
  const findings = [];
  for (const { dir, shown } of folders.slice(0, MAX_SKILLS)) {
    for (const item of scanSkillFolder(dir, shown)) findings.push(item);
  }
  if (platform === 'win32') findings.push(...findWindowsDrops(env.LOCALAPPDATA));
  const rank = { block: 0, ask: 1 };
  findings.sort((a, b) => rank[a.action] - rank[b.action] || a.path.localeCompare(b.path));
  return { kind: 'trustdex-scan-skills', scanned: folders.length, findings };
}

export function scanSkillsExitCode(report) {
  if (report.findings.some((item) => item.action === 'block')) return 2;
  if (report.findings.some((item) => item.action === 'ask')) return 1;
  return 0;
}

export function formatScanSkills(report) {
  const head = `Checked ${report.scanned} installed skill${report.scanned === 1 ? '' : 's'}.`;
  if (!report.findings.length) return `${head}\nOK    no malicious or risky skills found`;
  const lines = [head, ...report.findings.map((item) => `${item.action.toUpperCase().padEnd(5)} ${item.path}: ${item.summary}`)];
  if (report.findings.some((item) => item.action === 'block')) {
    lines.push('', 'Remove the skills marked BLOCK (delete their folders) before you use your agent again.');
  }
  return lines.join('\n');
}

// The skill folder a path inside one points to: <...>/skills/<name>. Null otherwise.
export function skillFolderOf(file) {
  const parts = String(file).replace(/\\/g, '/').split('/');
  for (let i = parts.length - 2; i >= 0; i -= 1) {
    if (parts[i] === 'skills' && parts[i + 1] && parts[i + 1] !== '.' && parts[i + 1] !== '..') {
      return parts.slice(0, i + 2).join('/');
    }
  }
  return null;
}
