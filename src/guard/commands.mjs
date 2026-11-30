// Collecting the simple commands a command line runs: nested shells, here-documents, script files.

import { lexShell, splitHeredocs } from '../install-command.mjs';
import { SHELLS, SCRIPT_INTERPRETERS, BODY_PATH_RE, programName, stripWrappers } from './command-words.mjs';
import { sshRemote, isLoopbackHost } from './ssh-host.mjs';
import { mentionsTrustdexInitInCode } from './trustdex-self.mjs';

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
      heredocCommands.push([program, ...extra]);
    }
  }
  let current = [];
  const flush = () => { if (current.length) commands.push(current); current = []; };
  for (const token of lexShell(text)) {
    if (token.type === 'word') current.push(token.value);
    else flush();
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
      const index = words.findIndex((word, idx) => idx > 0 && /^\/[ck]$/i.test(word));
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
// checked. An unreadable or oversized script yields nothing extra.
const MAX_SCRIPT_BYTES = 1024 * 1024;

function scriptFileCommands(commands, options, depth = 0) {
  if (typeof options.readScript !== 'function' || depth > 2) return [];
  const extra = [];
  for (const argv of commands) {
    const words = stripWrappers(argv);
    const program = programName(words[0] || '').replace(/\d+(?:\.\d+)*$/, '');
    let script = null;
    if (program === 'source' || program === '.') script = words[1];
    else if (SHELLS.has(program) || SCRIPT_INTERPRETERS.has(program)) {
      if (words.slice(1).some((word) => /^-[A-Za-z]*[cem]$/.test(word) || word === '-')) continue;
      // bash -n only checks syntax; the script does not run.
      if (SHELLS.has(program) && words.slice(1).some((word) => /^-[A-Za-z]*n[A-Za-z]*$/.test(word))) continue;
      script = words.slice(1).find((word) => !word.startsWith('-'));
    } else if (/^\.{0,2}\//.test(words[0] || '') && /\.(?:sh|bash|zsh|py|js|mjs|cjs|rb|pl)$/.test(words[0])) {
      script = words[0];
    }
    if (!script) continue;
    let content;
    try {
      content = options.readScript(script, options.cwd, MAX_SCRIPT_BYTES);
    } catch {
      content = null;
    }
    if (typeof content !== 'string') continue;
    const isShell = SHELLS.has(program) || program === 'source' || program === '.' || /\.(?:sh|bash|zsh)$/.test(script);
    if (isShell) {
      let nested;
      try {
        nested = collectCommands(content, 1);
      } catch {
        nested = [[program, ...(content.match(BODY_PATH_RE) || [])]];
      }
      extra.push(...nested, ...scriptFileCommands(nested, options, depth + 1));
    } else {
      const tokens = [...(content.match(BODY_PATH_RE) || [])];
      if (mentionsTrustdexInitInCode(content)) tokens.push('trustdex', 'init');
      extra.push([program || 'script', ...tokens]);
    }
  }
  return extra;
}


export { collectCommands, scriptFileCommands };
