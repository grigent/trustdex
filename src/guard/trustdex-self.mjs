// TrustDex self-protection: recognising TrustDex and `trustdex init` in a command.

import { READ_ONLY_PROGRAMS, SCRIPT_INTERPRETERS } from './command-words.mjs';
import { inlineCodeIsReadOnly } from './read-only.mjs';

// TrustDex itself: the wrapper, `trustdex.mjs`, the Windows `trustdex.cmd`,
// package specs such as `trustdex@0.22.0`, `npm:trustdex`, `github:grigent/trustdex`,
// or tarballs such as `trustdex-0.22.1.tgz`, plus names copied/linked from it in
// the same command.
function isTrustdexWord(word, aliases = null) {
  const raw = String(word);
  if (aliases && aliases.size) {
    const normalized = raw.replace(/\\/g, '/').replace(/^\.\//, '');
    if (aliases.has(raw) || aliases.has(normalized)) return true;
  }
  const cleaned = raw.replace(/^(?:npm|jsr|file):/i, '');
  const base = cleaned.split(/[\\/]/).pop().toLowerCase();
  return /^trustdex(?:\.(?:mjs|cjs|js|cmd|ps1|exe|bat|git))?(?:#[^\s]+)?$/.test(base) ||
    /^trustdex@[^\s@/\\]+$/.test(base) ||
    /^trustdex-[^\s/\\]+\.(?:tgz|tar\.gz|zip)$/.test(base);
}

// `gui` is matched with `init`: the screen can set up the hook too, and agents
// must not drive it.
function mentionsTrustdexInitInCode(code) {
  return (/\btrustdex\b/i.test(code) && /\b(?:init|gui)\b/i.test(code)) ||
    (/\b(?:import|require)\b/i.test(code) && /\btrustdex\.mjs\b/i.test(code));
}

function inlineCodeRunsTrustdexInit(program, words) {
  const kind = program.replace(/\d+(?:\.\d+)*$/, '');
  if (!SCRIPT_INTERPRETERS.has(kind) && kind !== 'bun' && kind !== 'deno') return false;
  if (inlineCodeIsReadOnly(program, words)) return false;
  for (let i = 1; i < words.length; i += 1) {
    const word = words[i];
    if (kind === 'deno' && word === 'eval' && typeof words[i + 1] === 'string') {
      if (mentionsTrustdexInitInCode(words[i + 1])) return true;
      i += 1;
    } else if (/^(?:-[A-Za-z]*[ceEpr]|--eval|--print)$/.test(word) && typeof words[i + 1] === 'string') {
      if (mentionsTrustdexInitInCode(words[i + 1])) return true;
      i += 1;
    }
  }
  return false;
}

function trustdexSubcommandRuns(argv, program, trustdexAliases, name) {
  if (READ_ONLY_PROGRAMS.has(program) || program === 'git') return false;
  for (let i = 0; i < argv.length; i += 1) {
    if (!isTrustdexWord(argv[i], trustdexAliases)) continue;
    const after = argv.slice(i + 1);
    const subcommand = after.find((word) => !word.startsWith('-'));
    if (String(subcommand || '').toLowerCase() !== name) continue;
    if (name !== 'init') return true;
    const dryRunOnly = after.includes('--dry-run') && !after.includes('--uninstall');
    if (!dryRunOnly) return true;
  }
  return false;
}

function runsTrustdexInit(argv, program, trustdexAliases) {
  return trustdexSubcommandRuns(argv, program, trustdexAliases, 'init');
}

// `trustdex gui` opens a local screen that can set up the hook; only a person uses it.
function runsTrustdexGui(argv, program, trustdexAliases) {
  return trustdexSubcommandRuns(argv, program, trustdexAliases, 'gui');
}

export { isTrustdexWord, mentionsTrustdexInitInCode, inlineCodeRunsTrustdexInit, runsTrustdexInit, runsTrustdexGui };
