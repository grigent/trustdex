// Collecting the simple commands a command line runs: nested shells, here-documents, script files.

import os from 'node:os';
import nodePath from 'node:path';

import { lexShell, splitHeredocs } from '../install-command.mjs';
import { SHELLS, SCRIPT_INTERPRETERS, BODY_PATH_RE, inputRedirectionSources, isRedirection, programName, redirectionTargets, searchPatternIndexes, stripWrappers } from './command-words.mjs';
import { classifyPath, expandHome, toPosix } from './paths.mjs';
import { sshRemote, isLoopbackHost } from './ssh-host.mjs';
import { mentionsTrustdexInitInCode } from './trustdex-self.mjs';
import { REMOVAL_CODE_RE, holdsProtected } from './bulk.mjs';

const posixPath = nodePath.posix;

// Code that opens a pseudo-terminal can type into another program as if a person
// sat at the keyboard, which is how a terminal-only approval would be faked.
export const PTY_CODE_RE = /\bpty\s*\.\s*(?:spawn|fork|openpty)|\b(?:openpty|forkpty)\b|node-pty|\bpexpect\b|\bPTY\.spawn|\bIO\.pty\b|require\s*\(\s*['"]pty['"]|\bimport\s+pty\b|\bfrom\s+pty\s+import\b/;
// Marker word added to a checked script's tokens when its code opens a pseudo-terminal.
export const PTY_MARKER = '\u0000opens-pty';

// Extracts balanced $(...) and `...` command substitutions from a single shell word.
// Returns null when any substitution is unbalanced (fail closed).
export function extractCommandSubstitutions(word) {
  const text = String(word);
  const out = [];
  for (let i = 0; i < text.length; i += 1) {
    if (text[i] === '\\' && i + 1 < text.length) { i += 1; continue; }
    if (text[i] === '$' && text[i + 1] === '(') {
      let depth = 1;
      let quote = null;
      let j = i + 2;
      for (; j < text.length && depth > 0; j += 1) {
        const ch = text[j];
        if (quote === "'") {
          if (ch === "'") quote = null;
          continue;
        }
        if (ch === '\\' && j + 1 < text.length) { j += 1; continue; }
        if (quote === '"') {
          if (ch === '"') quote = null;
          continue;
        }
        if (ch === "'" || ch === '"') { quote = ch; continue; }
        if (ch === '(') depth += 1;
        else if (ch === ')') depth -= 1;
      }
      if (depth !== 0) return null;
      out.push({ start: i, end: j, inner: text.slice(i + 2, j - 1) });
      i = j - 1;
      continue;
    }
    if (text[i] === '`') {
      let j = i + 1;
      let closed = false;
      for (; j < text.length; j += 1) {
        if (text[j] === '\\' && j + 1 < text.length) { j += 1; continue; }
        if (text[j] === '`') { closed = true; j += 1; break; }
      }
      if (!closed) return null;
      out.push({ start: i, end: j, inner: text.slice(i + 1, j - 1) });
      i = j - 1;
    }
  }
  return out;
}

// Lex a command into simple commands, following `sh -c '...'`, `eval ...` and
// `$(...)` substitutions up to a fixed depth.
function collectCommands(fullText, depth = 0) {
  const commands = [];
  const { text, bodies } = splitHeredocs(fullText);
  const heredocCommands = [];
  for (const body of bodies) {
    const program = body.program.replace(/\d+(?:\.\d+)*$/, '');
    if (SHELLS.has(program) && depth < 4) heredocCommands.push(...collectCommands(body.text, depth + 1));
    else if (SCRIPT_INTERPRETERS.has(program)) {
      // Code we cannot follow: treat every path it mentions as touched by a program
      // that may write, so protected files are still recognised.
      const extra = [...(body.text.match(BODY_PATH_RE) || [])];
      if (mentionsTrustdexInitInCode(body.text)) extra.push('trustdex', 'init');
      // Lets the guard tell code that deletes or renames from code that only mentions paths.
      if (REMOVAL_CODE_RE.test(body.text)) extra.push('rmSync');
      if (PTY_CODE_RE.test(body.text)) extra.push(PTY_MARKER);
      heredocCommands.push([program, ...extra]);
    }
  }
  let current = [];
  // A command that reads its standard input from a pipe remembers the command
  // before it, so `cat x.sh | sh` can be judged by what x.sh contains.
  let pipedFrom = null;
  const flush = () => {
    if (current.length) {
      if (pipedFrom) Object.defineProperty(current, 'pipedFrom', { value: pipedFrom, enumerable: false });
      commands.push(current);
    }
    const previous = current.length ? current : null;
    current = [];
    return previous;
  };
  for (const token of lexShell(text)) {
    if (token.type === 'word') current.push(token.value);
    else {
      const previous = flush();
      pipedFrom = token.value === '|' || token.value === '|&' ? previous : null;
    }
  }
  flush();
  if (depth >= 4) return commands;
  const nested = [];
  for (const argv of commands) {
    const words = stripWrappers(argv);
    const program = programName(words[0] || '');
    if (SHELLS.has(program) || program === 'eval') {
      const index = words.findIndex((word) => /^-[A-Za-z]*c[A-Za-z]*$/.test(word));
      const script = program === 'eval' ? words.slice(1).join(' ') : index >= 0 ? words[index + 1] : null;
      if (script) nested.push(...collectCommands(script, depth + 1));
    } else if (program === 'cmd' || program === 'cmd.exe') {
      const index = words.findIndex((word, idx) => idx > 0 && /^\/{1,2}[ck]$/i.test(word));
      if (index >= 0 && index + 1 < words.length) {
        const rest = words.slice(index + 1);
        if (rest.length === 1 && /\s/.test(rest[0])) nested.push(...collectCommands(rest[0], depth + 1));
        else nested.push(rest);
      }
    }
    // ssh to this same computer runs the command here: check it like a local one.
    if (program === 'ssh') {
      const remote = sshRemote(words);
      if (remote && isLoopbackHost(remote.host) && remote.command.trim()) nested.push(...collectCommands(remote.command, depth + 1));
    }
    for (const word of argv) {
      const subs = extractCommandSubstitutions(word);
      if (subs && subs.length) {
        for (const sub of subs) nested.push(...collectCommands(sub.inner, depth + 1));
      } else if (subs === null) {
        const sub = /\$\(([^]*)\)/.exec(word) || /`([^`]*)`/.exec(word);
        if (sub) nested.push(...collectCommands(sub[1], depth + 1));
      }
    }
  }
  return [...commands, ...nested, ...heredocCommands];
}

// When a command runs a local script file (bash x.sh, python3 x.py, source x),
// read that file through options.readScript and check it like a here-document:
// shell scripts are parsed, other interpreters have their mentioned paths
// checked. A script that exists but is too large or cannot be read is reported
// as unchecked (see SCRIPT_UNCHECKED).
export const MAX_SCRIPT_BYTES = 1024 * 1024;

// Error code a readScript function throws for a script that exists but that it
// cannot or will not read (too large, not readable, on a network share). Any other
// failure, or a null result, means there is nothing to check (no such file).
export const SCRIPT_UNCHECKED = 'TRUSTDEX_SCRIPT_UNCHECKED';

// Programs whose output is the content of the files they name, so `cat x.sh | sh`
// runs x.sh.
const CONTENT_PRINTERS = new Set(['cat', 'tac', 'head', 'tail', 'more', 'less', 'nl', 'cut', 'tr', 'sed', 'awk', 'grep', 'egrep', 'fgrep', 'dd', 'tee']);

// Programs whose stdout can emit file paths or names without themselves reading
// secret file contents (so their output inside $(...) must remain checked by the outer command).
const PATH_EMITTERS = new Set(['echo', 'printf', 'ls', 'find', 'realpath', 'readlink', 'dirname', 'basename', 'pwd', 'stat', 'which', 'type', 'command']);

// Command words that are not redirections or their targets.
function withoutRedirections(words) {
  const out = [];
  for (let i = 0; i < words.length; i += 1) {
    if (isRedirection(words[i])) {
      if (/^(\d*|&)(>>?|>\||<)&?$/.test(words[i])) i += 1;
      continue;
    }
    out.push(words[i]);
  }
  return out;
}

// Text that echo or printf prints when every word is given literally. printf
// escapes (\\n, \\xHH, \\NNN) and %s arguments are decoded, so `printf '\\x63at ...' | sh`
// or `cat $(printf '%s/.ssh/id_rsa' "$HOME")` is read as the shell would run it.
// Returns null when the output cannot be known.
function literalOutput(argv) {
  const words = withoutRedirections(stripWrappers(argv));
  const program = programName(words[0] || '');
  if (program !== 'echo' && program !== 'printf') return null;
  const args = words.slice(1).filter((word) => !/^-[neE]+$/.test(word));
  if (args.some((word) => /[$`]/.test(word))) return null;
  let text;
  if (program === 'printf' && args.length >= 1 && /%/.test(args[0])) {
    const fmt = args[0];
    const rest = args.slice(1);
    let idx = 0;
    let unknown = false;
    text = fmt.replace(/%(%|s)/g, (whole, spec) => {
      if (spec === '%') return '%';
      return rest[idx++] ?? '';
    });
    if (/%[^%]/.test(fmt.replace(/%(?:%|s)/g, ''))) unknown = true;
    if (unknown) return null;
    if (idx < rest.length) text += rest.slice(idx).join('');
  } else {
    text = args.join(' ');
  }
  return text
    .replace(/\\x([0-9a-fA-F]{1,2})/g, (whole, hex) => String.fromCharCode(parseInt(hex, 16)))
    .replace(/\\0?([0-7]{1,3})/g, (whole, oct) => String.fromCharCode(parseInt(oct, 8)))
    .replace(/\\n/g, '\n').replace(/\\t/g, '\t');
}

// Decodes literal base64 input handed to `base64 -d/-D/--decode` via pipe or <<<.
function decodeLiteralBase64(innerCommands, substitute) {
  const last = innerCommands[innerCommands.length - 1];
  if (!last) return null;
  const words = stripWrappers(last.map(substitute));
  const prog = programName(words[0] || '');
  if (prog !== 'base64' || !words.slice(1).some((w) => /^-[A-Za-z]*[dD]|^--decode$/.test(w))) return null;
  let encoded = null;
  const hs = words.indexOf('<<<');
  if (hs >= 0 && typeof words[hs + 1] === 'string') encoded = words[hs + 1];
  else if (last.pipedFrom) encoded = literalOutput(last.pipedFrom.map(substitute));
  if (typeof encoded !== 'string') return null;
  const clean = encoded.replace(/\s+/g, '');
  if (!clean || !/^[A-Za-z0-9+/=_-]+$/.test(clean)) return null;
  try {
    return Buffer.from(clean, 'base64').toString('utf8').trim();
  } catch {
    return null;
  }
}

const SEARCH_TOOLS = new Set(['grep', 'egrep', 'fgrep', 'zgrep', 'rg']);
const SENSITIVE_PATTERN_SUFFIX_RE = /(?:keychain|cookie|login|cred|auth|token|secret|pass|vault|wallet|id_(?:rsa|ecdsa|ed25519|dsa)|\.pem$|_key$|\.env|settings|hooks|config|hosts|npmrc|yarnrc|pypirc|netrc|profile|plist|sqlite|db|json|toml|ya?ml|conf|cfg|cert|p12|pfx|jks|rc$|sh$)/i;

// Returns true when a regex pattern passed to grep/rg inside $(...) could emit a
// protected path to the outer command. Uses pure string/path checks (no dynamic RegExp).
function patternReachesProtected(pattern, paths, pathOptions) {
  if (!paths) return true;
  const text = String(pattern);
  const unescaped = text.replace(/\\([./_-])/g, '$1');
  if (classifyPath(unescaped, paths, pathOptions).length > 0) return true;
  for (const match of unescaped.match(BODY_PATH_RE) || []) {
    if (classifyPath(match, paths, pathOptions).length > 0) return true;
  }

  // Locate the first and last regex metacharacter (unescaped).
  let firstWild = -1;
  let lastWildEnd = -1;
  for (let i = 0; i < text.length; i += 1) {
    if (text[i] === '\\' && i + 1 < text.length) { i += 1; continue; }
    if (text[i] === '.' && /[*+?]/.test(text[i + 1] || '')) {
      if (firstWild < 0) firstWild = i;
      lastWildEnd = i + 2;
      i += 1;
      continue;
    }
    if (/[*+?[\](){}|]/.test(text[i])) {
      if (firstWild < 0) firstWild = i;
      lastWildEnd = i + 1;
    }
  }
  if (firstWild < 0) {
    // No wildcard: let the literal pattern itself be inspected by the outer command
    // if it looks like a path or sensitive filename (e.g. `cat ~/.ssh/$(grep -o id_rsa f)`).
    return /(?:[\/\\~]|\$HOME|\$\{HOME\})/.test(unescaped) || SENSITIVE_PATTERN_SUFFIX_RE.test(unescaped);
  }

  const before = text.slice(0, firstWild).replace(/\\([./_-])/g, '$1');
  const after = text.slice(lastWildEnd).replace(/\$$/, '').replace(/\\([./_-])/g, '$1');
  const allProtected = [...(paths.secrets || []), ...(paths.config || []), ...(paths.persistence || [])];

  // If the pattern does not start with a path prefix, fail closed when the suffix looks
  // like a secret/config file or there is no concrete suffix at all.
  if (!/(?:^~|^\$HOME|^\$\{HOME\}|\/)/.test(before)) {
    return !after || SENSITIVE_PATTERN_SUFFIX_RE.test(after) || SENSITIVE_PATTERN_SUFFIX_RE.test(before);
  }

  const beforeClean = before.replace(/\/+$/, '');
  const beforeFolder = beforeClean || '/';
  if (classifyPath(before, paths, pathOptions).length > 0 || classifyPath(`${beforeFolder}/`, paths, pathOptions).length > 0) {
    return true;
  }
  if (/(?:^|\/)\.(?:ssh|aws|kube|docker|gnupg|claude|codex|gemini|grok|cursor|config\/gh)(?:\/|$)/i.test(before)) {
    return true;
  }
  if (!holdsProtected(beforeFolder, allProtected, pathOptions)) {
    return false;
  }
  // `beforeFolder` is an ancestor of protected entries (such as ~ or ~/Library):
  // require a concrete, non-sensitive literal suffix after the wildcard; otherwise fail closed.
  if (!after || !/[A-Za-z0-9]{2,}$/.test(after)) return true;
  if (SENSITIVE_PATTERN_SUFFIX_RE.test(after)) return true;
  return false;
}

// Evaluates or neutralizes parsed $(...) / `...` substitutions for outer-command
// path inspection and variable tracking, while failing closed whenever the inner
// command can emit a secret path or cannot be parsed cleanly.
export function resolveSubstitutionsForOuter(word, substitute = (x) => x, paths = null, pathOptions = {}) {
  const text = String(word);
  if (!text.includes('$(') && !text.includes('`')) return text;
  const subs = extractCommandSubstitutions(text);
  if (!subs || !subs.length) return text;

  // Strip a leading VAR= prefix only when checking whether surrounding text is a path context.
  const assignMatch = /^([A-Za-z_][A-Za-z0-9_]*=)/.exec(text);
  const valueStart = assignMatch ? assignMatch[1].length : 0;

  let out = '';
  let cursor = 0;
  for (const sub of subs) {
    out += text.slice(cursor, sub.start);
    let innerCommands;
    try {
      innerCommands = collectCommands(sub.inner, 1);
    } catch {
      return text;
    }
    if (!innerCommands.length) return text;
    const decoded = decodeLiteralBase64(innerCommands, substitute);
    if (decoded !== null) {
      out += decoded;
      cursor = sub.end;
      continue;
    }
    if (innerCommands.length === 1) {
      const argv = innerCommands[0].map(substitute);
      const prog = programName(stripWrappers(argv)[0] || '');
      if (prog === 'echo' || prog === 'printf') {
        const lit = literalOutput(argv);
        if (lit !== null) {
          out += lit;
          cursor = sub.end;
          continue;
        }
        return text;
      }
    }
    const emitsPaths = innerCommands.some((argv) => PATH_EMITTERS.has(programName(stripWrappers(argv)[0] || '')));
    if (emitsPaths) return text;

    // A search tool inside $(...) can emit text matching its regex pattern to the outer
    // command. Fail closed whenever any pattern could match a protected path or filename.
    for (const innerArgv of innerCommands) {
      const innerWords = stripWrappers(innerArgv.map(substitute));
      const innerProg = programName(innerWords[0] || '').replace(/\.exe$/i, '');
      if (!SEARCH_TOOLS.has(innerProg)) continue;
      const patternIndexes = searchPatternIndexes(innerWords);
      if (!patternIndexes.size) return text;
      for (const idx of patternIndexes) {
        let pattern = String(innerWords[idx] ?? '');
        if (/^--regexp=/.test(pattern)) pattern = pattern.slice('--regexp='.length);
        else if (/^-[A-Za-z]*e./.test(pattern)) pattern = pattern.slice(pattern.indexOf('e') + 1);
        if (patternReachesProtected(pattern, paths, pathOptions)) return text;
      }
    }

    // Every command inside $(...) is already queued and checked on its own by guardBashCommand.
    // If the substitution is concatenated onto a path prefix (such as ~/.ssh/$(...)), replace
    // it with '*' so folderSecretReach still treats it as touching files under that folder.
    const before = text.slice(valueStart, sub.start);
    const after = text.slice(sub.end);
    const inPathContext = /[\/\\]/.test(before) || /^~|^\$HOME|^\$\{HOME\}/.test(before) || /[\/\\]/.test(after);
    out += inPathContext ? '*' : '';
    cursor = sub.end;
  }
  out += text.slice(cursor);
  return out;
}

// Code given as one command substitution, such as `sh -c "$(curl ...)"`: what runs is
// that command's output, which the line does not show unless it prints a local file.
function substitutionOnly(code) {
  return /^\s*(?:\$\([^]*\)|`[^`]*`)\s*$/.test(String(code));
}

// Files a piped-from command prints: `cat x.sh`, `head -n 50 x.sh`, `< x.sh cat`.
function printedFiles(argv) {
  if (!argv) return [];
  const words = stripWrappers(argv);
  const program = programName(words[0] || '');
  const files = [...inputRedirectionSources(words)];
  if (CONTENT_PRINTERS.has(program)) {
    for (const word of withoutRedirections(words).slice(1)) {
      if (!word.startsWith('-') && !/^\d+$/.test(word)) files.push(word.replace(/^if=/, ''));
    }
  }
  return files;
}

// Files named by $(cat f), $(< f) or `cat f` inside a word: `sh -c "$(cat x.sh)"`.
function substitutedFiles(word) {
  const files = [];
  for (const match of String(word).matchAll(/\$\(\s*(?:cat\s+|<\s*)([^()\s;|&]+)\s*\)|`\s*cat\s+([^`\s;|&]+)\s*`/g)) {
    files.push(match[1] || match[2]);
  }
  return files;
}

// Local files that one-line code loads and runs: exec(open('x.py').read()),
// runpy.run_path('x.py'), execfile('x.py'), require('./x'), import('./x'),
// load 'x.rb', do 'x.pl'.
const CODE_LOADS_RE = /(?:\bexec\s*\(\s*open|\brunpy\.run_path|\bexecfile|\brequire|\bimport|\bload|\brequire_relative|\bdo)\s*\(?\s*(['"])([^'"\s]+)\1/g;

function loadedFiles(code) {
  const files = [];
  for (const match of String(code).matchAll(CODE_LOADS_RE)) {
    const file = match[2];
    // Package names (require('fs')) are not local files.
    if (!/^(?:\.{0,2}\/|~\/|[A-Za-z]:[\\/])/.test(file) && !/\.(?:py|js|mjs|cjs|rb|pl|sh)$/.test(file)) continue;
    files.push(file);
  }
  return files;
}

// Files the command line creates and, when the line shows it, what they will
// contain: `cat > x.sh <<EOF ... EOF`, `printf '...' > x.sh`, `cp a.sh x.sh`.
// A script run later in the same line does not exist yet when the hook reads it.
function plannedFiles(commands, bodies = []) {
  const planned = new Map();
  for (const body of bodies) {
    const targets = redirectionTargets(body.args || []);
    if (body.program === 'tee') targets.push(...(body.args || []).filter((word) => !word.startsWith('-') && !isRedirection(word)));
    for (const target of targets) planned.set(target, { content: body.text });
  }
  for (const argv of commands) {
    const words = stripWrappers(argv);
    const program = programName(words[0] || '');
    const targets = redirectionTargets(words);
    const plain = withoutRedirections(words);
    if ((program === 'echo' || program === 'printf') && targets.length) {
      const text = plain.slice(1).filter((word) => !/^-[neE]+$/.test(word)).join(' ').replace(/\\n/g, '\n');
      for (const target of targets) planned.set(target, { content: text });
      continue;
    }
    if (['cp', 'mv', 'ln', 'install', 'ditto', 'rsync'].includes(program)) {
      const positional = plain.slice(1).filter((word) => !word.startsWith('-'));
      if (positional.length >= 2) {
        const dest = positional[positional.length - 1];
        planned.set(dest, { source: positional[0] });
      }
      continue;
    }
    for (const target of targets) if (!planned.has(target)) planned.set(target, { unknown: true });
    if (program === 'tee') for (const word of plain.slice(1)) if (!word.startsWith('-')) planned.set(word, { unknown: true });
    for (let i = 1; i < plain.length; i += 1) {
      if (/^(?:curl|wget)$/.test(program) && /^(?:-o|--output|-O|--output-document)$/.test(plain[i]) && plain[i + 1]) planned.set(plain[i + 1], { unknown: true });
    }
  }
  return planned;
}

// When a command runs a local script file (bash x.sh, python3 x.py, source x,
// sh < x.sh, cat x.sh | sh, sh -c "$(cat x.sh)", python3 -c "exec(open('x.py').read())"),
// read that file through options.readScript and check it like a here-document:
// shell scripts are parsed, other interpreters have their mentioned paths
// checked. A script that the same command line creates is checked by the content
// the line gives it, or by the file it is copied from. A script that runs but
// cannot be read at all is reported through options.unreadScripts, and one that
// exists but is too large or unreadable through options.uncheckedScripts.
function scriptFileCommands(commands, options, depth = 0, planned = null) {
  if (depth > 2) return [];
  const created = planned || plannedFiles(commands, options.heredocBodies || []);
  const extra = [];
  const homeVar = toPosix(options.home || os.homedir()).replace(/\/+$/, '');
  const vars = new Map([['HOME', homeVar], ['APPDATA', `${homeVar}/AppData/Roaming`], ['LOCALAPPDATA', `${homeVar}/AppData/Local`]]);
  const substitute = (word) => String(word).replace(/\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)/g,
    (whole, braced, bare) => (vars.has(braced || bare) ? vars.get(braced || bare) : whole));
  let scriptCwd = options.cwd ?? null;
  const readText = (file, cwd = scriptCwd) => {
    if (typeof options.readScript !== 'function') return null;
    try {
      const content = options.readScript(file, cwd, MAX_SCRIPT_BYTES);
      return typeof content === 'string' ? content : null;
    } catch (error) {
      if (error?.code === SCRIPT_UNCHECKED && Array.isArray(options.uncheckedScripts)) options.uncheckedScripts.push(file);
      return null;
    }
  };
  const scriptText = (file, cwd = scriptCwd) => {
    const resolved = substitute(file);
    const entry = created.get(file) ?? created.get(resolved);
    if (entry && typeof entry.content === 'string') return entry.content;
    const content = entry && entry.source ? scriptText(entry.source, cwd) : readText(resolved, cwd);
    if (content === null && entry && Array.isArray(options.unreadScripts)) options.unreadScripts.push(file);
    return content;
  };
  const check = (program, script, content, cwd = scriptCwd) => {
    if (typeof content !== 'string') return;
    const isShell = SHELLS.has(program) || program === 'source' || program === '.' || program === 'eval' || /\.(?:sh|bash|zsh)$/.test(script);
    if (isShell) {
      let nested;
      try {
        nested = collectCommands(content, 1);
      } catch {
        nested = [[program, ...(content.match(BODY_PATH_RE) || [])]];
      }
      extra.push(...nested, ...scriptFileCommands(nested, { ...options, cwd }, depth + 1, created));
    } else {
      const tokens = [...(content.match(BODY_PATH_RE) || [])];
      if (mentionsTrustdexInitInCode(content)) tokens.push('trustdex', 'init');
      if (/allow-once/i.test(content) && /trustdex/i.test(content)) tokens.push('trustdex', 'allow-once');
      if (/setup-code/i.test(content) && /trustdex/i.test(content)) tokens.push('trustdex', '--setup-code');
      if (/setup-passkey/i.test(content) && /trustdex/i.test(content)) tokens.push('trustdex', '--setup-passkey');
      if (REMOVAL_CODE_RE.test(content)) tokens.push('rmSync');
      if (PTY_CODE_RE.test(content)) tokens.push(PTY_MARKER);
      extra.push([program || 'script', ...tokens]);
      // Code that loads another local file runs that file too.
      for (const file of loadedFiles(content)) {
        if (file !== script) check(program, file, scriptText(file, cwd), cwd);
      }
    }
  };
  // Code whose content the line does not show: a pipe from a program other than one
  // printing local files or literal text, or a process substitution `<(...)`.
  const unseen = (what) => {
    if (Array.isArray(options.unreadScripts)) options.unreadScripts.push(what);
  };
  const processSubs = Array.isArray(options.processSubstitutions) ? options.processSubstitutions : [];
  // What a command reads from standard input, checked like a script.
  const checkStdin = (program, argv, words) => {
    for (const file of inputRedirectionSources(words)) check(program, file, scriptText(file));
    const hereString = words.indexOf('<<<');
    if (hereString >= 0 && typeof words[hereString + 1] === 'string') check(program, '', words[hereString + 1]);
    // `bash <(...)` and `sh < <(...)` lex to a lone `<`.
    if (words.slice(1).includes('<') && !inputRedirectionSources(words).length) {
      if (!processSubs.length) unseen('process-substitution');
      for (const inner of processSubs) {
        let innerCommands;
        try {
          innerCommands = collectCommands(inner, 1);
        } catch {
          innerCommands = [];
        }
        const files = innerCommands.length === 1 ? printedFiles(innerCommands[0]) : [];
        if (!files.length) unseen('process-substitution');
        for (const file of files) check(program, file, scriptText(file));
      }
    }
    const from = argv.pipedFrom;
    if (!from) return;
    const files = printedFiles(from);
    for (const file of files) check(program, file, scriptText(file));
    if (files.length) return;
    const literal = literalOutput(from);
    if (literal !== null) {
      check(program, '', literal);
      return;
    }
    const producer = programName(stripWrappers(from)[0] || '');
    const bodies = (options.heredocBodies || []).filter((body) => body.program === producer);
    if (CONTENT_PRINTERS.has(producer) && bodies.length) {
      for (const body of bodies) check(program, '', body.text);
      return;
    }
    unseen(`pipe:${producer}`);
  };
  for (const argv of commands) {
    const first = programName(argv[0] || '');
    const assignStart = first === 'export' || first === 'local' || first === 'declare' ? 1 : 0;
    for (const word of argv.slice(assignStart)) {
      const assignment = /^([A-Za-z_][A-Za-z0-9_]*)=(.*)$/s.exec(word);
      if (!assignment) break;
      if (!/\$\(|`/.test(assignment[2])) vars.set(assignment[1], substitute(assignment[2]));
    }
    const words = stripWrappers(argv);
    const program = programName(words[0] || '').replace(/\d+(?:\.\d+)*$/, '');
    if (program === 'cd') {
      const raw = words[1] && words[1] !== '-' ? substitute(words[1]) : homeVar;
      const expanded = expandHome(toPosix(raw), homeVar);
      if (!/\$|\$\(|`/.test(expanded)) {
        const next = posixPath.isAbsolute(expanded)
          ? posixPath.resolve(expanded)
          : (scriptCwd && posixPath.isAbsolute(toPosix(scriptCwd)) ? posixPath.resolve(toPosix(scriptCwd), expanded) : null);
        if (next) scriptCwd = next.replace(/^\/(?=[A-Za-z]:\/)/, '');
      }
      continue;
    }
    const plain = withoutRedirections(words);
    if (program === 'eval') {
      for (const file of plain.slice(1).flatMap(substitutedFiles)) check('eval', file, scriptText(file));
      if (plain.slice(1).some((word) => substitutionOnly(word) && !substitutedFiles(word).length)) unseen('substitution');
      continue;
    }
    if (program === 'source' || program === '.') {
      const script = plain[1];
      if (!script || /^\/dev\/(?:stdin|fd\/0)$/.test(script)) {
        checkStdin(program, argv, words);
      } else {
        check(program, script, scriptText(script));
      }
      continue;
    }
    if (SHELLS.has(program) || SCRIPT_INTERPRETERS.has(program)) {
      const args = plain.slice(1);
      const codeIndex = args.findIndex((word) => /^-[A-Za-z]*[ce]$/.test(word) || word === '--eval' || word === '-p' || word === '--print');
      if (codeIndex >= 0) {
        const code = args[codeIndex + 1] || '';
        if (substitutionOnly(code) && !substitutedFiles(code).length) unseen('substitution');
        for (const file of substitutedFiles(code)) check(SHELLS.has(program) ? program : 'eval', file, scriptText(file));
        if (!SHELLS.has(program)) for (const file of loadedFiles(code)) check(program, file, scriptText(file));
        continue;
      }
      if (args.some((word) => /^-[A-Za-z]*m$/.test(word))) continue;
      // bash -n only checks syntax; the script does not run.
      if (SHELLS.has(program) && args.some((word) => /^-[A-Za-z]*n[A-Za-z]*$/.test(word))) continue;
      const script = args.find((word) => !word.startsWith('-'));
      const readsStdin = !script || args.includes('-') || (SHELLS.has(program) && args.some((word) => /^-[A-Za-z]*s[A-Za-z]*$/.test(word)));
      if (readsStdin) checkStdin(program, argv, words);
      if (script && !(SHELLS.has(program) && args.some((word) => /^-[A-Za-z]*s[A-Za-z]*$/.test(word)))) {
        check(program, script, scriptText(script));
      }
      continue;
    }
    if (/^\.{0,2}\/|^\$[A-Za-z_]/.test(words[0] || '') && /\.(?:sh|bash|zsh|py|js|mjs|cjs|rb|pl)$/.test(words[0])) {
      check(program, words[0], scriptText(words[0]));
    }
  }
  return extra;
}

export { collectCommands, scriptFileCommands, plannedFiles };
