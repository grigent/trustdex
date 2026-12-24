// Whole folders and globs that hold protected files.
//
// `cat ~/.ssh/id_ed25519` names a key; `cp -r ~/.ssh /tmp/x`, `tar czf k.tgz ~/.aws`,
// `grep -r . ~/.ssh` and `cat ~/.ssh/*` reach the same keys through the folder
// around them. Moving or deleting a folder that holds agent settings
// (`mv ~/.claude ~/.claude.bak`) removes the hook as surely as editing the file.

import nodePath from 'node:path';

import { canonicalGuardPath, toPosix } from './paths.mjs';

const path = nodePath.posix;

// Programs that read every file under a folder they are given.
const RECURSIVE_READERS = new Set([
  'cp', 'gcp', 'rsync', 'scp', 'sftp', 'rclone', 'tar', 'gtar', 'bsdtar', 'zip', '7z', '7za', '7zz', 'rar', 'ditto',
  'pax', 'cpio', 'rg', 'ag', 'ack', 'git', 'restic', 'borg', 'duplicity'
]);
// Readers that only recurse with a flag (grep -r).
const FLAG_RECURSIVE_READERS = new Set(['grep', 'egrep', 'fgrep', 'zgrep', 'cat', 'diff']);
// Programs that move, rename, or delete what they are given.
const REMOVERS = new Set(['mv', 'gmv', 'rm', 'grm', 'rmdir', 'unlink', 'trash', 'srm', 'shred', 'gio', 'rsync']);

// The literal folder a pattern lives under: "~/.ssh/id_*" -> "/home/u/.ssh/".
function literalPrefix(pattern) {
  const posix = toPosix(pattern);
  const star = posix.search(/[*?[]/);
  if (star < 0) return posix;
  return posix.slice(0, posix.lastIndexOf('/', star) + 1);
}

// The folder a word names, with any glob part removed: "~/.ssh/*" -> "~/.ssh".
// Returns null when the word has no glob and is not given as a folder.
function globFolder(word) {
  const value = String(word);
  const star = value.search(/[*?[]/);
  if (star < 0) return null;
  const slash = value.lastIndexOf('/', star);
  return slash <= 0 ? (slash === 0 ? '/' : '.') : value.slice(0, slash);
}

// Is `folder` (a path, already a folder) the same as or above any protected entry?
function holdsProtected(folder, patterns, pathOptions) {
  const resolved = canonicalGuardPath(folder, pathOptions).replace(/\/+$/, '');
  if (!path.isAbsolute(resolved)) return false;
  const base = resolved === '' ? '/' : `${resolved}/`;
  return patterns.some((pattern) => {
    const prefix = literalPrefix(pattern);
    return prefix.toLowerCase().startsWith(base.toLowerCase()) || `${prefix.replace(/\/+$/, '')}/`.toLowerCase() === base.toLowerCase();
  });
}

const CONFIG_FOLDER_NAMES = /(?:^|\/)\.(?:claude|codex|gemini|grok|cursor)\/?$/i;

// Calls in code that delete, move, or rename files and folders. Bare common
// words (remove, move, replace) are not enough: list and string methods and
// plain function names use them without touching the file system, so a call
// must be a known file-system name, qualified by its module, a path method,
// imported from a file-system module, fetched by name, or a shell removal
// handed to a process runner.
export const REMOVAL_CODE_RE = new RegExp([
  // The lone marker word the command collector adds for code it has checked.
  String.raw`(?:^|\s)rmSync(?:\s|$)`,
  String.raw`\b(?:rmtree|removedirs|rmSync|rmdirSync|unlinkSync|renameSync|cpSync|send2trash|delete_folder|rm_rf)\s*\(`,
  String.raw`\b(?:os|shutil|fs|fsp|pathlib)\s*\.\s*(?:remove|unlink|rmdir|removedirs|rename|replace|move|rm|rmtree)\s*\(`,
  String.raw`\.\s*(?:unlink|rmdir|rename)\s*\(`,
  String.raw`\bFileUtils\s*\.\s*rm_r\w*\s*\(`,
  String.raw`\bfrom\s+(?:os|shutil)\s+import\b[^\n;]*\b(?:remove|rename|replace|unlink|rmdir|removedirs|rmtree|move)\b`,
  String.raw`\bgetattr\s*\([^)]*['"](?:remove|rename|replace|unlink|rmdir|rmtree|move)['"]`,
  String.raw`\b(?:subprocess|os\.system|os\.popen|system|popen|execSync|execFile\w*|spawnSync|spawn)\b[^\n;]*\b(?:rm|mv|rmdir|unlink|shred)\b`,
  // Names that only ever mean a file-system removal, also when kept in a variable
  // and called later (d = fs.rmSync; d(p) / f = shutil.rmtree; f(p)).
  String.raw`\b(?:rmSync|rmdirSync|unlinkSync|renameSync|cpSync|rmtree|removedirs|send2trash|rm_rf|delete_folder)\b`,
  // A file-system method on any object: fs.promises.rm(p), (await import('fs/promises')).rm(p).
  String.raw`\.\s*(?:rm|rmdir|unlink|rename|cp)\s*\(`,
  String.raw`\bDeno\s*\.\s*(?:remove|rename)\s*\(`,
  // rm, rename and the like taken from a Node file-system module and called bare.
  String.raw`^(?=[\s\S]*(?:require|import)\b[^\n;]*['"](?:node:)?fs(?:\/promises)?['"])[\s\S]*\b(?:rm|rmdir|unlink|rename|cp)\s*\(`,
  // os or shutil under another name: import os as o; o.remove(p).
  String.raw`\bimport\s+(?:os|shutil)\s+as\s+(?<fsalias>\w+)[\s\S]*\b\k<fsalias>\s*\.\s*(?:remove|rename|replace|unlink|rmdir|removedirs|move|rmtree)\s*\(`
].join('|'), 'i');

// A word that names an agent settings folder itself (.claude, ~/.codex, ...).
export function folderConfigName(word) {
  return CONFIG_FOLDER_NAMES.test(toPosix(String(word)).replace(/^['"]|['"]$/g, ''));
}

export function readsWholeFolder(program, words) {
  if (RECURSIVE_READERS.has(program)) {
    // git only reads whole folders with add/commit/archive/bundle and similar.
    if (program === 'git') return /^(?:add|commit|archive|bundle|stash|diff)$/.test(words[1] || '') || words.includes('--no-index');
    return true;
  }
  if (FLAG_RECURSIVE_READERS.has(program)) return words.some((word) => /^-[A-Za-z]*[rR]|^--recursive$|^--dereference-recursive$/.test(word));
  if (program === 'find') return words.some((word) => /^-(?:exec|execdir|ok|okdir)$/.test(word));
  return false;
}

export function movesOrDeletes(program, words) {
  if (program === 'rsync') return words.some((word) => /^--(?:delete|remove-source-files)/.test(word));
  if (program === 'gio') return /^(?:trash|remove|move|rename)$/.test(words[1] || '');
  if (program === 'find') return words.some((word) => word === '-delete') ||
    words.some((word, i) => /^-(?:exec|execdir|ok|okdir)$/.test(word) && /^(?:rm|mv|unlink|shred)$/.test(String(words[i + 1] || '').split('/').pop()));
  return REMOVERS.has(program);
}

// Secret files reached through a folder or glob around them.
export function folderSecretReach(word, program, words, paths, pathOptions) {
  const folder = globFolder(word);
  if (folder !== null) return holdsProtected(folder, paths.secrets, pathOptions);
  if (!readsWholeFolder(program, words)) return false;
  return holdsProtected(word, paths.secrets, pathOptions);
}

// Agent settings removed or moved away through the folder around them.
export function folderConfigReach(word, paths, pathOptions) {
  const target = globFolder(word) ?? word;
  if (CONFIG_FOLDER_NAMES.test(toPosix(target))) return true;
  return holdsProtected(target, paths.config, pathOptions);
}

export { holdsProtected, globFolder };

// ------------------------------------------------------- copies and extraction into folders
//
// `cp -r x/. ~/.claude/`, `rsync -a x/ ~/`, `tar xzf a.tgz -C ~` or `unzip a.zip -d ~/.claude`
// write files under a folder without naming them, so the files a protected path
// names can be replaced through the folder around them.

const COPIERS = new Set(['cp', 'gcp', 'rsync', 'ditto', 'install', 'scp', 'rclone']);

function positionals(words, valueFlags = /^$/) {
  const out = [];
  let afterEnd = false;
  for (let i = 1; i < words.length; i += 1) {
    const word = words[i];
    if (!afterEnd && word === '--') { afterEnd = true; continue; }
    if (!afterEnd && word.startsWith('-')) {
      if (valueFlags.test(word)) i += 1;
      continue;
    }
    out.push(word);
  }
  return out;
}

function flagValue(words, short, long) {
  for (let i = 1; i < words.length; i += 1) {
    const word = words[i];
    if (word === short || word === long) return words[i + 1] ?? null;
    if (long && word.startsWith(`${long}=`)) return word.slice(long.length + 1);
    if (short && word.startsWith(short) && word.length > short.length && !word.startsWith('--')) return word.slice(short.length);
  }
  return null;
}

// Where a copy or extraction writes. Each entry: { target, word, folder }, where
// `folder` means files land anywhere under `target`, and `word` is the command
// word naming the destination.
export function copyDestinations(program, words, cwd = null) {
  const out = [];
  if (COPIERS.has(program)) {
    if (program === 'rclone' && !/^(?:copy|sync|move|copyto|moveto)$/.test(words[1] || '')) return out;
    const args = positionals(program === 'rclone' ? words.slice(1) : words, /^-(?:t|S|m|o|g|e|i|P|F|l)$|^--(?:target-directory|suffix|mode|owner|group|rsh|exclude|include|filter)$/);
    const targetDir = program === 'rclone' ? null : flagValue(words, '-t', '--target-directory');
    const dest = targetDir ?? (args.length >= 2 ? args[args.length - 1] : null);
    if (!dest || (/^(?:scp|rsync|rclone)$/.test(program) && /^[^/:\s]+:/.test(dest))) return out;
    const sources = targetDir ? args : args.slice(0, -1);
    const recursive = /^(?:rsync|ditto|rclone)$/.test(program) || words.some((word) => /^-[A-Za-z]*[rRa]|^--(?:recursive|archive)$/.test(word));
    const intoDir = targetDir !== null || /[\\/]$/.test(dest) || /^(?:~|\.|\.\.)$/.test(dest) || sources.length > 1;
    for (const source of sources) {
      const contents = /[\\/]\.?$/.test(source) && (program !== 'cp' || /[\\/]\.$/.test(source));
      const name = String(source).replace(/[\\/]+\.?$/, '').split(/[\\/]/).pop();
      if (!contents && name) out.push({ target: `${dest.replace(/[\\/]+$/, '')}/${name}`, word: dest, folder: recursive });
      if (contents || !intoDir) out.push({ target: dest, word: dest, folder: recursive });
    }
    return out;
  }
  const here = cwd || '.';
  if (/^(?:tar|gtar|bsdtar)$/.test(program)) {
    const mode = words[1] && !words[1].startsWith('-') ? words[1] : words.filter((word) => /^-[A-Za-z]+$/.test(word)).join('');
    if (!/x/.test(mode) && !words.includes('--extract') && !words.includes('--get')) return out;
    const dir = flagValue(words, '-C', '--directory');
    out.push({ target: dir ?? here, word: dir, folder: true });
  } else if (program === 'unzip') {
    if (words.some((word) => /^-[A-Za-z]*[lvtpz]/.test(word))) return out;
    const dir = flagValue(words, '-d', null);
    out.push({ target: dir ?? here, word: dir, folder: true });
  } else if (/^(?:7z|7za|7zz)$/.test(program) && /^[xe]$/.test(words[1] || '')) {
    const dir = flagValue(words, '-o', null);
    out.push({ target: dir ?? here, word: dir, folder: true });
  } else if (program === 'cpio' && words.some((word) => /^-[A-Za-z]*i|^--extract$/.test(word))) {
    out.push({ target: flagValue(words, '-D', '--directory') ?? here, word: null, folder: true });
  } else if (program === 'git' && words[1] === 'clone') {
    const args = positionals(words.slice(1), /^-(?:b|o|c|u|j)$|^--(?:branch|origin|config|depth|reference|template|upload-pack|jobs|separate-git-dir)$/);
    if (args.length >= 2) out.push({ target: args[args.length - 1], word: args[args.length - 1], folder: true });
  }
  return out;
}
