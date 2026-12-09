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

// Calls in code that delete, move, or rename files and folders.
export const REMOVAL_CODE_RE = /\b(?:rmSync|rmdirSync|rm|rmdir|unlinkSync|unlink|renameSync|rename|rmtree|removedirs|remove|move|replace|cpSync|trash|send2trash|delete_folder|FileUtils\.rm_r|rm_rf)\b/i;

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
