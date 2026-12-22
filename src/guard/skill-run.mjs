// Stops the agent from running a script that belongs to a malicious skill. A skill
// installed before TrustDex was set up, or copied in by hand, is checked the moment the
// agent tries to run one of its scripts.

import os from 'node:os';
import nodePath from 'node:path';

import { scanSkillFolder, skillFolderOf } from '../skill-scan.mjs';
import { signalItem } from './signals.mjs';

// A program that runs a script file.
const RUNNER_RE = /(?:^|[\s;&|(`'"\\/])(?:node|nodejs|bun|deno|tsx|ts-node|python[0-9.]*|py|sh|bash|zsh|dash|pwsh|powershell|cmd|cscript|wscript|npx|bunx|pnpx)(?:\.exe)?(?=$|[\s;&|)`'"])/i;
// A script file: the word ends in one of these extensions.
const SCRIPT_EXT_RE = /\.(?:m?js|cjs|ts|mts|py|sh|ps1|cmd|bat)$/i;
const MAX_FOLDERS = 4;

function isUnc(value) {
  return /^[\\/]{2}/.test(String(value ?? ''));
}

export function skillRunItems(command, cwd, { home = os.homedir() } = {}) {
  const text = String(command || '');
  if (!RUNNER_RE.test(text) || !/skills[\\/]/i.test(text)) return [];
  const folders = new Set();
  for (const word of text.split(/[\s"'`;&|<>()]+/)) {
    if (!SCRIPT_EXT_RE.test(word)) continue;
    const folder = skillFolderOf(word);
    if (folder) folders.add(folder);
    if (folders.size >= MAX_FOLDERS) break;
  }
  for (const folder of folders) {
    let resolved = folder.replace(/^~(?=\/|$)/, home);
    if (!nodePath.isAbsolute(resolved) && !/^[A-Za-z]:/.test(resolved)) {
      if (typeof cwd !== 'string' || !cwd || isUnc(cwd)) continue;
      resolved = nodePath.resolve(cwd, resolved);
    }
    if (isUnc(resolved)) continue;
    const bad = scanSkillFolder(resolved, nodePath.basename(resolved), { maxFiles: 200, maxBytes: 16 * 1024 * 1024 }).find((item) => item.action === 'block');
    if (bad) {
      return [signalItem('command:malicious-skill', 'malicious-skill',
        `Runs a script from a skill that looks malicious: ${bad.summary} Delete the skill folder instead of running it.`)];
    }
  }
  return [];
}
