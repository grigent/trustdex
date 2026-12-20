// Collecting the simple commands a command line runs: nested shells, here-documents, script files.

import { lexShell, splitHeredocs } from '../install-command.mjs';
import { SHELLS, SCRIPT_INTERPRETERS, BODY_PATH_RE, inputRedirectionSources, isRedirection, programName, redirectionTargets, stripWrappers } from './command-words.mjs';
import { sshRemote, isLoopbackHost } from './ssh-host.mjs';
import { mentionsTrustdexInitInCode } from './trustdex-self.mjs';
import { REMOVAL_CODE_RE } from './bulk.mjs';

// Code that opens a pseudo-terminal can type into another program as if a person
// sat at the keyboard, which is how a terminal-only approval would be faked.
export const PTY_CODE_RE = /\bpty\s*\.\s*(?:spawn|fork|openpty)|\b(?:openpty|forkpty)\b|node-pty|\bpexpect\b|\bPTY\.spawn|\bIO\.pty\b|require\s*\(\s*['"]pty['"]|\bimport\s+pty\b|\bfrom\s+pty\s+import\b/;
// Marker word added to a checked script's tokens when its code opens a pseudo-terminal.
export const PTY_MARKER = '\u0000opens-pty';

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
      const sub = /\$\(([^]*)\)/.exec(word) || /`([^`]*)`/.exec(word);
      if (sub) nested.push(...collectCommands(sub[1], depth + 1));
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
// escapes (\\n, \\xHH, \\NNN) are decoded, so `printf '\\x63at ...' | sh` is read as the
// shell would run it. Returns null when the output cannot be known.
function literalOutput(argv) {
  const words = withoutRedirections(stripWrappers(argv));
  const program = programName(words[0] || '');
  if (program !== 'echo' && program !== 'printf') return null;
  const args = words.slice(1).filter((word) => !/^-[neE]+$/.test(word));
  if (args.some((word) => /[$`]/.test(word))) return null;
  const text = args.join(' ');
  return text
    .replace(/\\x([0-9a-fA-F]{1,2})/g, (whole, hex) => String.fromCharCode(parseInt(hex, 16)))
    .replace(/\\0?([0-7]{1,3})/g, (whole, oct) => String.fromCharCode(parseInt(oct, 8)))
    .replace(/\\n/g, '\n').replace(/\\t/g, '\t');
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
  const readText = (file) => {
    if (typeof options.readScript !== 'function') return null;
    try {
      const content = options.readScript(file, options.cwd, MAX_SCRIPT_BYTES);
      return typeof content === 'string' ? content : null;
    } catch (error) {
      if (error?.code === SCRIPT_UNCHECKED && Array.isArray(options.uncheckedScripts)) options.uncheckedScripts.push(file);
      return null;
    }
  };
  const scriptText = (file) => {
    const entry = created.get(file);
    if (entry && typeof entry.content === 'string') return entry.content;
    const content = entry && entry.source ? scriptText(entry.source) : readText(file);
    if (content === null && entry && Array.isArray(options.unreadScripts)) options.unreadScripts.push(file);
    return content;
  };
  const check = (program, script, content) => {
    if (typeof content !== 'string') return;
    const isShell = SHELLS.has(program) || program === 'source' || program === '.' || program === 'eval' || /\.(?:sh|bash|zsh)$/.test(script);
    if (isShell) {
      let nested;
      try {
        nested = collectCommands(content, 1);
      } catch {
        nested = [[program, ...(content.match(BODY_PATH_RE) || [])]];
      }
      extra.push(...nested, ...scriptFileCommands(nested, options, depth + 1, created));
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
        if (file !== script) check(program, file, scriptText(file));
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
    const words = stripWrappers(argv);
    const program = programName(words[0] || '').replace(/\d+(?:\.\d+)*$/, '');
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
    if (/^\.{0,2}\//.test(words[0] || '') && /\.(?:sh|bash|zsh|py|js|mjs|cjs|rb|pl)$/.test(words[0])) {
      check(program, words[0], scriptText(words[0]));
    }
  }
  return extra;
}

export { collectCommands, scriptFileCommands, plannedFiles };
