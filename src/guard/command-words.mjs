// Command words: program names, wrappers, path candidates, and redirections.

const READ_ONLY_PROGRAMS = new Set([
  'cat', 'head', 'tail', 'less', 'more', 'grep', 'egrep', 'fgrep', 'rg', 'ls', 'stat', 'wc', 'jq',
  'diff', 'file', 'test', '[', 'echo', 'printf', 'true', 'cmp', 'shasum', 'sha256sum', 'md5',
  'cd', 'pwd', 'sort', 'uniq', 'cut', 'tr', 'basename', 'dirname', 'realpath', 'readlink', 'du', 'tree', 'nl', 'column'
]);
const EXISTENCE_PROGRAMS = new Set(['ls', 'stat', 'test', '[', 'true', 'echo', 'printf', 'cd', 'pwd']);
const SHELLS = new Set(['sh', 'bash', 'zsh', 'dash', 'ksh', 'ash', 'fish']);
const WRAPPERS = new Set([
  'sudo', 'doas', 'command', 'env', 'time', 'exec', 'nohup', 'nice', 'builtin', 'xargs',
  'timeout', 'gtimeout', 'ionice', 'stdbuf', 'setsid', 'caffeinate', 'arch', 'busybox'
]);
const WRAPPER_VALUE_OPTIONS = {
  sudo: new Set(['-u', '-g', '-C', '-h', '-p', '-r', '-t', '-U']),
  doas: new Set(['-u', '-C']),
  env: new Set(['-u', '-C', '-S', '--unset', '--chdir']),
  nice: new Set(['-n', '--adjustment']),
  timeout: new Set(['-k', '-s', '--kill-after', '--signal']),
  gtimeout: new Set(['-k', '-s', '--kill-after', '--signal']),
  ionice: new Set(['-c', '-n', '-p', '-P', '-u', '--class', '--classdata']),
  stdbuf: new Set(['-i', '-o', '-e', '--input', '--output', '--error']),
  caffeinate: new Set(['-t', '-w']),
  arch: new Set(['-arch']),
  xargs: new Set(['-n', '-P', '-I', '-L', '-d', '-E', '-s', '-a'])
};

// The last part of a path, with either separator: a quoted Windows path
// ("C:\Windows\System32\reg.exe") keeps its backslashes after lexing.
function programName(word) {
  return String(word).split(/[\\/]/).pop().toLowerCase();
}

const SCRIPT_INTERPRETERS = new Set(['python', 'node', 'perl', 'ruby', 'php', 'osascript', 'swift']);
const BODY_PATH_RE = /(?:~|\$HOME|\$\{HOME\}|\/)[^\s'"`,;()[\]{}<>|]*|\.(?:claude|mcp\.json|ssh|aws|npmrc|config)[^\s'"`,;()[\]{}<>|]*/g;

// git options whose value is free text written into the repository (a commit,
// tag or stash message, a trailer, an author name), not a file git reads. Such
// text often holds "~" ("steps 1~3") or " / ", which must not be read as paths.
// -F/--file (a message read from a file) stays a path.
const GIT_GLOBAL_VALUE_OPTIONS = /^(?:-C|-c|--git-dir|--work-tree|--namespace|--exec-path|--config-env|--super-prefix)$/;
const GIT_MESSAGE_SUBCOMMANDS = /^(?:commit|tag|merge|stash|notes)$/;
const GIT_TEXT_OPTIONS = /^--(?:message|trailer|author)$/;
const GIT_TEXT_OPTION_INLINE = /^--(?:message|trailer|author)=/;
// Short flags that take no value, followed by -m: -m, -am, -qam.
const GIT_SHORT_MESSAGE = /^-[aqvsn]*m$/;
const GIT_SHORT_MESSAGE_INLINE = /^-[aqvsn]*m./s;

// AI coding agents that are often run as workers by another agent, with the task
// given as a prompt argument (codex exec "...", gemini -p "...", claude -p "...").
const AGENT_CLIS = new Set(['codex', 'gemini', 'claude', 'devin', 'cursor-agent', 'opencode', 'qwen', 'grok', 'aider', 'amp', 'goose', 'copilot', 'crush', 'kiro', 'droid']);

// Indexes in `words` (wrappers removed) that are prompt text for an agent CLI: an
// argument with a space or line break in it is a sentence, not a file the command
// is given. A path given on its own (a flag value or a lone argument, such as
// codex exec -i ~/.ssh/id_rsa) is still a path and is still checked. What the prompt
// asks for is the worker agent's own action, which that agent's hook checks.
function agentPromptIndexes(words) {
  const out = new Set();
  if (!AGENT_CLIS.has(programName(words[0] || '').replace(/\.(?:exe|cmd|ps1)$/i, ''))) return out;
  for (let i = 1; i < words.length; i += 1) {
    const word = String(words[i]);
    const value = word.startsWith('-') && word.includes('=') ? word.slice(word.indexOf('=') + 1) : word;
    if (/\s/.test(value)) out.add(i);
  }
  return out;
}

// Indexes in `words` (a git command, wrappers removed) that are message text.
function gitMessageIndexes(words) {
  const out = new Set();
  if (programName(words[0] || '') !== 'git') return out;
  let i = 1;
  while (i < words.length && words[i].startsWith('-')) {
    i += GIT_GLOBAL_VALUE_OPTIONS.test(words[i]) ? 2 : 1;
  }
  if (!GIT_MESSAGE_SUBCOMMANDS.test(words[i] || '')) return out;
  for (i += 1; i < words.length; i += 1) {
    const word = words[i];
    if (word === '--') break;
    if (GIT_TEXT_OPTIONS.test(word) || GIT_SHORT_MESSAGE.test(word)) {
      if (i + 1 < words.length) out.add(i + 1);
      i += 1;
    } else if (GIT_TEXT_OPTION_INLINE.test(word) || GIT_SHORT_MESSAGE_INLINE.test(word)) {
      out.add(i);
    }
  }
  return out;
}

// Search tools (grep, egrep, fgrep, zgrep, rg) take a regex pattern argument before
// file paths. That pattern often contains "/" and ".*" (such as "/Users/u/Library.*xcresult"),
// which is text matched against another file, not a file path or shell glob.
// Fail closed: -f/--file and --exclude-from read files and are never skipped, and any
// unrecognized option stops skipping a positional pattern so a file path cannot shift into it.
const GREP_TOOLS = new Set(['grep', 'egrep', 'fgrep', 'zgrep']);
const GREP_SHORT_NO_VALUE = new Set([...'EFGPivwxcLloqsbHhnTZrRaIUzyOSpuJ']);
const GREP_SHORT_VALUE = new Set([...'mABCDd']);
const GREP_LONG_NO_VALUE = new Set([
  '--extended-regexp', '--fixed-strings', '--basic-regexp', '--perl-regexp',
  '--ignore-case', '--no-ignore-case', '--invert-match', '--word-regexp', '--line-regexp',
  '--count', '--files-without-match', '--files-with-matches', '--only-matching',
  '--quiet', '--silent', '--no-messages', '--byte-offset', '--with-filename', '--no-filename',
  '--line-number', '--initial-tab', '--null', '--recursive', '--dereference-recursive',
  '--text', '--binary', '--null-data', '--no-group-separator', '--line-buffered',
  '--color', '--colour', '--mmap'
]);
const GREP_LONG_VALUE = new Set([
  '--max-count', '--after-context', '--before-context', '--context',
  '--binary-files', '--devices', '--directories', '--label',
  '--include', '--exclude', '--exclude-dir', '--group-separator'
]);
const RG_SHORT_NO_VALUE = new Set([...'iFSwvcloqsbHhnzauLPN0I']);
const RG_SHORT_VALUE = new Set([...'mABCgtTr']);
const RG_LONG_NO_VALUE = new Set([
  '--fixed-strings', '--ignore-case', '--smart-case', '--case-sensitive', '--word-regexp',
  '--line-regexp', '--invert-match', '--count', '--count-matches', '--files-with-matches',
  '--files-without-match', '--only-matching', '--quiet', '--no-messages', '--byte-offset',
  '--with-filename', '--no-filename', '--line-number', '--no-line-number', '--heading',
  '--no-heading', '--hidden', '--no-ignore', '--multiline', '--multiline-dotall', '--pcre2',
  '--text', '--null', '--null-data', '--vimgrep', '--json', '--stats', '--trim', '--unrestricted'
]);
const RG_LONG_VALUE = new Set([
  '--max-count', '--after-context', '--before-context', '--context',
  '--glob', '--iglob', '--type', '--type-not', '--max-depth', '--max-filesize',
  '--replace', '--encoding', '--colors', '--color', '--sort', '--sortr', '--context-separator'
]);

function searchPatternIndexes(words) {
  const out = new Set();
  const prog = programName(words[0] || '').replace(/\.exe$/i, '');
  const isGrep = GREP_TOOLS.has(prog);
  const isRg = prog === 'rg';
  if (!isGrep && !isRg) return out;
  const shortNoVal = isGrep ? GREP_SHORT_NO_VALUE : RG_SHORT_NO_VALUE;
  const shortVal = isGrep ? GREP_SHORT_VALUE : RG_SHORT_VALUE;
  const longNoVal = isGrep ? GREP_LONG_NO_VALUE : RG_LONG_NO_VALUE;
  const longVal = isGrep ? GREP_LONG_VALUE : RG_LONG_VALUE;

  let hasExplicitPattern = false;
  let afterEnd = false;
  for (let i = 1; i < words.length; i += 1) {
    const word = String(words[i]);
    if (isRedirection(word)) {
      if (/^(\d*|&)(>>?|>\||<)&?$/.test(word)) i += 1;
      continue;
    }
    if (!afterEnd && word === '--') {
      afterEnd = true;
      continue;
    }
    if (!afterEnd && word.startsWith('--')) {
      const eq = word.indexOf('=');
      const name = eq >= 0 ? word.slice(0, eq) : word;
      if (name === '--regexp') {
        hasExplicitPattern = true;
        if (eq >= 0) out.add(i);
        else if (i + 1 < words.length) { out.add(i + 1); i += 1; }
        continue;
      }
      if (name === '--file') {
        // Reads patterns from a file: must still be checked as a path.
        hasExplicitPattern = true;
        if (eq < 0) i += 1;
        continue;
      }
      if (name === '--exclude-from' || name === '--ignore-file') {
        if (eq < 0) i += 1;
        continue;
      }
      if (longNoVal.has(name) || (eq >= 0 && (name === '--color' || name === '--colour' || longVal.has(name)))) continue;
      if (longVal.has(name)) { i += 1; continue; }
      return out;
    }
    if (!afterEnd && word.startsWith('-') && word.length > 1) {
      let unknown = false;
      for (let j = 1; j < word.length; j += 1) {
        const ch = word[j];
        if (ch === 'e') {
          hasExplicitPattern = true;
          if (j + 1 < word.length) out.add(i);
          else if (i + 1 < words.length) { out.add(i + 1); i += 1; }
          break;
        }
        if (ch === 'f') {
          // Reads patterns from a file: never skip it as a pattern.
          hasExplicitPattern = true;
          if (j + 1 === word.length) i += 1;
          break;
        }
        if (shortVal.has(ch)) {
          if (j + 1 === word.length) i += 1;
          break;
        }
        if (!shortNoVal.has(ch)) {
          unknown = true;
          break;
        }
      }
      if (unknown) return out;
      continue;
    }
    if (!hasExplicitPattern) out.add(i);
    break;
  }
  return out;
}

function stripWrappers(argv) {
  let i = 0;
  while (i < argv.length) {
    if (/^[A-Za-z_][A-Za-z0-9_]*=/.test(argv[i])) { i += 1; continue; }
    const wrapper = programName(argv[i]);
    if (WRAPPERS.has(wrapper)) {
      const valueOpts = WRAPPER_VALUE_OPTIONS[wrapper];
      i += 1;
      while (i < argv.length && argv[i].startsWith('-')) {
        const flag = argv[i];
        i += 1;
        if (flag === '--') break;
        if (valueOpts && valueOpts.has(flag) && i < argv.length) i += 1;
      }
      if ((wrapper === 'timeout' || wrapper === 'gtimeout') && i < argv.length && /^\d+(?:\.\d+)?[smhd]?$/i.test(argv[i])) {
        i += 1;
      }
      continue;
    }
    break;
  }
  return argv.slice(i);
}

function pathCandidates(word) {
  const out = [];
  // A Windows drive path (C:/Users/..., C:\Users\..., or /C:/Users/... as $HOME expands
  // to on Windows), whole or after "=": splitting at ":" below would drop the drive.
  for (const part of String(word).split(/[=,]/)) {
    const cleaned = part.replace(/^\d*[<>]+&?/, '').replace(/^[@"']|["']$/g, '');
    if (/^\/?[A-Za-z]:[\\/]/.test(cleaned)) out.push(cleaned);
  }
  for (const part of String(word).split(/[=:,]/)) {
    const cleaned = part.replace(/^\d*[<>]+&?/, '').replace(/^[@"']|["']$/g, '');
    if (!cleaned) continue;
    if (/^(?:~|\$HOME|\$\{HOME\}|\/|\.{1,2}\/)/.test(cleaned) || cleaned.includes('/') || /^\.[A-Za-z]/.test(cleaned)) out.push(cleaned);
  }
  // Paths embedded in code strings (python3 -c "open('~/.ssh/id_rsa')", node -e ...).
  for (const match of String(word).match(BODY_PATH_RE) || []) {
    if (!out.includes(match)) out.push(match);
  }
  return out;
}

const HARMLESS_REDIRECT = /^(?:\/dev\/(?:null|stdout|stderr|tty|fd\/\d+)|&?\d*|-)$/;
const REDIRECTION_RE = /^(\d*|&)(>>?|>\||<)(&?)(.*)$/s;

function isRedirection(word) {
  return REDIRECTION_RE.test(word);
}

// Files written by output redirections (>, >>, &>, 2>), skipping descriptor
// duplication (2>&1) and harmless targets such as /dev/null.
function redirectionTargets(argv) {
  const targets = [];
  for (let i = 0; i < argv.length; i += 1) {
    const match = REDIRECTION_RE.exec(argv[i]);
    if (!match || match[2] === '<') {
      if (match && !match[4]) i += 1;
      continue;
    }
    if (match[3] === '&' && /^\d*-?$/.test(match[4])) continue;
    let target = match[4];
    if (!target) {
      target = argv[i + 1];
      i += 1;
    }
    if (target && !HARMLESS_REDIRECT.test(target)) targets.push(target);
  }
  return targets;
}

// Files read through input redirection (< file, 0<file). The shell opens them and
// hands their content to the program, whatever the program is (cat, curl, ssh,
// an interpreter), so a protected file read this way is read. Here-documents,
// here-strings, process substitution and descriptor duplication are not files.
function inputRedirectionSources(argv) {
  const sources = [];
  for (let i = 0; i < argv.length; i += 1) {
    const match = REDIRECTION_RE.exec(argv[i]);
    if (!match || match[2] !== '<' || match[3] === '&') continue;
    let source = match[4];
    if (!source) {
      source = argv[i + 1];
      i += 1;
    }
    if (source && !/^[<(]/.test(source) && !HARMLESS_REDIRECT.test(source)) sources.push(source);
  }
  return sources;
}

export {
  READ_ONLY_PROGRAMS,
  EXISTENCE_PROGRAMS,
  SHELLS,
  SCRIPT_INTERPRETERS,
  BODY_PATH_RE,
  programName,
  stripWrappers,
  gitMessageIndexes,
  searchPatternIndexes,
  agentPromptIndexes,
  AGENT_CLIS,
  pathCandidates,
  isRedirection,
  redirectionTargets,
  inputRedirectionSources
};
