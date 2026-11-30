// Whether a simple command only reads the files it names.

import { READ_ONLY_PROGRAMS, SHELLS, programName } from './command-words.mjs';

// ------------------------------------------------- read-only judgement

const READ_ONLY_SUBCOMMANDS = {
  launchctl: /^(?:print|print-cache|print-disabled|list|blame|dumpstate|managerpid|managername|error)$/,
  git: /^(?:status|log|diff|show|rev-parse|ls-files|ls-tree|blame|grep|cat-file|describe|shortlog)$/,
  defaults: /^(?:read|read-type|domains|find|export)$/,
  plutil: /^(?:-lint|-p|-help)$/,
  brew: /^(?:list|info|outdated|search|doctor|config)$/,
  security: /^(?:list-keychains|default-keychain|show-keychain-info)$/
};

// launchctl subcommands that stop or unload a job; they never add one.
const LAUNCHCTL_STOP = /^(?:unload|bootout|disable|remove|kill|stop)$/;

// One-line Python or Node code (python3 -c, node -e/-p) that only reads files,
// such as json.load(open(p)) or fs.readFileSync(p). Anything that may write,
// start another program, or hide what it calls keeps the code treated as a
// possible writer. This is deliberately strict: when in doubt, it is a writer.
const INLINE_CODE_FLAG = { python: /^-[A-Za-z]*c$/, node: /^(?:-e|-p|--eval|--print)$/ };
const INLINE_WRITE_RE = new RegExp([
  'write', 'dump\\b', 'append', 'unlink', 'remove', 'rename', 'replace', 'rmtree', '\\brm', '\\bcp\\b', 'cpsync',
  '\\bmove', 'copy', 'chmod', 'chown', 'utime', 'truncate', 'mkdir', 'makedirs', 'touch', 'symlink', 'hardlink', '\\blink',
  'system', 'popen', 'subprocess', 'spawn', 'exec', 'eval', 'compile', 'import\\s*\\(', '__', 'importlib', 'getattr',
  'setattr', 'globals', '\\bvars\\b', 'chr\\s*\\(', 'fromcharcode', '\\\\x', '\\\\u', 'base64', 'codecs', 'decode',
  'pickle', 'marshal', 'socket', 'urllib', 'requests', 'http', 'fetch', 'shutil', 'child_process', 'binding', 'dlopen',
  'ctypes', 'ffi', 'mode\\s*=', '\\bfunction\\s*\\(', 'constructor', '\\bvm\\b', 'worker', '\\bmodule\\b', 'reflect',
  'require\\s*\\(\\s*[^\'"\\s]', '\\b(?:fs|os|process|globalthis|global)\\s*\\[', '\\[[^\\]]*\\+'
].join('|'), 'i');

function inlineCodeIsReadOnly(program, words) {
  const kind = program.replace(/\d+(?:\.\d+)*$/, '');
  const flag = INLINE_CODE_FLAG[kind];
  if (!flag) return false;
  const index = words.findIndex((word, i) => i > 0 && flag.test(word));
  if (index < 0 || typeof words[index + 1] !== 'string') return false;
  const code = words[index + 1]
    // open(p, 'r') and open(p, mode='rb') read; any other second argument may write.
    .replace(/,\s*(?:encoding\s*=\s*|\{\s*encoding\s*:\s*)?['"]utf-?8['"]\s*\}?\s*\)/gi, ')')
    .replace(/,\s*(?:mode\s*=\s*)?['"]r[bt]?['"]\s*\)/g, ')');
  if (INLINE_WRITE_RE.test(code)) return false;
  // open() with a second argument, open passed around or called with *args,
  // openSync, or any short string that looks like a write mode ('w', "a+").
  if (/open\s*\([^)]*,|open(?!\s*\()|open\s*\(\s*\*/i.test(code)) return false;
  if (/(['"`])(?![rbt]{1,2}\1)[rwaxbt+]{1,3}\1/i.test(code)) return false;
  if (/\bos\.(?!path\.|environ\b|getenv\b|listdir\b|stat\b|getcwd\b|scandir\b)/.test(code)) return false;
  if (/\bfs\.(?!readFileSync\b|existsSync\b|statSync\b|lstatSync\b|readdirSync\b)/.test(code)) return false;
  return true;
}

// Is this simple command read-only for the files it names?
function commandIsReadOnly(words) {
  // Only variable assignments (S=~/.claude/settings.json): nothing is written.
  if (!words.length) return true;
  const program = programName(words[0] || '');
  if (READ_ONLY_PROGRAMS.has(program)) return true;
  if (program === 'launchctl' && LAUNCHCTL_STOP.test(words[1] || '')) return true;
  if (inlineCodeIsReadOnly(program, words)) return true;
  if (READ_ONLY_SUBCOMMANDS[program]) return READ_ONLY_SUBCOMMANDS[program].test(words[1] || '');
  if (program === 'sed' || program === 'awk') {
    return !words.some((word) => /^-[A-Za-z]*i|^--in-place|system\(|print\s*>|>\s*"/.test(word));
  }
  // A shell syntax check (bash -n) reads the script without running it.
  if (SHELLS.has(program)) return words.slice(1).some((word) => /^-[A-Za-z]*n[A-Za-z]*$/.test(word));
  if (program === 'find') return !words.some((word) => /^-(?:delete|exec|execdir|ok|okdir|fprint\w*)$/.test(word));
  return false;
}

export { inlineCodeIsReadOnly, commandIsReadOnly };
