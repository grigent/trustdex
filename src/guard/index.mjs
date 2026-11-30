// The agent guard: file-tool and Bash checks, applying the rules in order.

import os from 'node:os';
import nodePath from 'node:path';

import { CommandParseError } from '../install-command.mjs';
import { startsAgentWithoutGuardrails } from './agent-bypass.mjs';
import { EXISTENCE_PROGRAMS, inputRedirectionSources, isRedirection, pathCandidates, programName, redirectionTargets, stripWrappers } from './command-words.mjs';
import { collectCommands, scriptFileCommands } from './commands.mjs';
import { AGENT_CONFIG_CLIS, launchctlStartAllowed } from './config-and-startup.mjs';
import { canonicalGuardPath, classifyPath, expandHome, toPosix } from './paths.mjs';
import { commandIsReadOnly } from './read-only.mjs';
import { remoteFindings } from './remote.mjs';
import { DOTENV_RE, ENV_DUMPERS, KEYCHAIN_READ, KEY_USERS, NETWORK_SENDERS } from './secrets.mjs';
import { signalItem } from './signals.mjs';
import { sshRemote } from './ssh-host.mjs';
import { inlineCodeRunsTrustdexInit, isTrustdexWord, runsTrustdexInit } from './trustdex-self.mjs';

const path = nodePath.posix;

// ------------------------------------------------------- file tools

const WRITE_TOOLS = new Set(['Write', 'Edit', 'MultiEdit', 'NotebookEdit']);
const READ_TOOLS = new Set(['Read', 'Grep', 'Glob']);

export function guardFileTool(toolName, toolInput, paths, options = {}) {
  const input = toolInput && typeof toolInput === 'object' ? toolInput : {};
  const target = input.file_path ?? input.notebook_path ?? input.path;
  if (typeof target !== 'string') return [];
  const kinds = classifyPath(target, paths, options);
  const items = [];
  if (WRITE_TOOLS.has(toolName)) {
    if (kinds.includes('config')) items.push(signalItem('file:agent-or-gate-config', 'guard-tamper', 'Changes agent settings, MCP configuration, or TrustDex itself; a changed gate can no longer protect you.'));
    if (kinds.includes('secret')) items.push(signalItem('file:credential-store', 'secret-access', 'Writes to a credential store.'));
    if (kinds.includes('persistence')) items.push(signalItem('file:startup-item', 'persistence-change', 'Adds or changes something that runs automatically at login or on a schedule.'));
  } else if (READ_TOOLS.has(toolName) && kinds.includes('secret')) {
    items.push(signalItem('file:credential-store', 'secret-access', 'Reads a credential store such as an SSH key, token file, keychain, or browser login data.'));
  }
  return items;
}

// ------------------------------------------------------- Bash

export function guardBashCommand(command, paths, options = {}) {
  const items = [];
  const add = (name, signal, reason) => {
    if (!items.some((item) => item.signals[0] === signal)) items.push(signalItem(name, signal, reason));
  };
  const text = String(command || '');

  let commands;
  try {
    commands = collectCommands(text);
    commands.push(...scriptFileCommands(commands, options));
  } catch (error) {
    if (!(error instanceof CommandParseError)) throw error;
    const lower = text.toLowerCase();
    const mentions = [...paths.config, ...paths.secrets, ...paths.persistence]
      .some((entry) => lower.includes(entry.replace(/[*/]+$/, '').toLowerCase().split('/').slice(-2).join('/')));
    if (mentions || /\.claude|\.ssh|launchagents|keychain/i.test(text)) {
      add('command:unparsed', 'unparseable-guarded-command', 'The command could not be parsed and refers to protected files.');
    }
    return items;
  }

  const allPrograms = commands.map((argv) => programName(stripWrappers(argv)[0] || ''));

  // Variables assigned within the command (D=~/x; export D=~/x) are substituted,
  // so `D=<path> && rm -rf "$D"` is recognised. Values are resolved in order and
  // may refer to earlier ones. Variables from the environment are not known.
  const vars = new Map([['HOME', toPosix(options.home || os.homedir())]]);
  const substitute = (word) => String(word).replace(/\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)/g,
    (whole, braced, bare) => (vars.has(braced || bare) ? vars.get(braced || bare) : whole));
  for (const argv of commands) {
    const first = programName(argv[0] || '');
    const start = first === 'export' || first === 'local' || first === 'declare' ? 1 : 0;
    for (const word of argv.slice(start)) {
      const assignment = /^([A-Za-z_][A-Za-z0-9_]*)=(.*)$/s.exec(word);
      if (!assignment) break;
      vars.set(assignment[1], substitute(assignment[2]));
    }
  }

  // Environment dumps or .env files sent anywhere over the network.
  const sendsToNetwork = allPrograms.some((program) => NETWORK_SENDERS.has(program));
  if (sendsToNetwork) {
    const dumpsEnv = commands.some((argv) => {
      // Not stripWrappers: a bare `env` is the dump itself, not a wrapper.
      const words = argv.filter((word) => !/^[A-Za-z_][A-Za-z0-9_]*=/.test(word));
      const program = programName(words[0] || '');
      const args = words.slice(1).filter((word, index, all) =>
        !/^\d*[<>]/.test(word) && !(index > 0 && /^\d*[<>]{1,2}&?$/.test(all[index - 1])));
      return ENV_DUMPERS.has(program) && args.length === 0 || program === 'export' && args[0] === '-p';
    });
    const touchesDotenv = commands.some((argv) => argv.some((word) => DOTENV_RE.test(word)));
    if (dumpsEnv || touchesDotenv) {
      add('command:secrets-to-network', 'secret-access', 'Sends environment variables or a .env file over the network; they usually hold API keys and passwords.');
    }
  }

  // `cd` inside the command changes where later relative paths point.
  let currentCwd = options.cwd && path.isAbsolute(toPosix(options.cwd)) ? toPosix(options.cwd) : null;
  // The same directory in the protected-path notation, so a UNC "//" survives `cd ..`.
  let guardCwd = currentCwd ? options.cwd : null;
  // After a cd, bare file names (cat id_ed25519) may name protected files too.
  let movedDirectory = false;
  // Names created by copying or symlinking TrustDex earlier in the same command.
  const trustdexAliases = new Set();

  for (const rawArgv of commands) {
    const argv = rawArgv.map(substitute);
    const words = stripWrappers(argv);
    const program = programName(words[0] || '');
    if (program === 'cp' || program === 'ln') {
      const positional = [];
      let afterEnd = false;
      for (const word of words.slice(1)) {
        if (!afterEnd && word === '--') { afterEnd = true; continue; }
        if (!afterEnd && word.startsWith('-')) continue;
        positional.push(word);
      }
      if (positional.length >= 2 && positional.slice(0, -1).some((src) => isTrustdexWord(src, trustdexAliases))) {
        const dest = positional[positional.length - 1];
        trustdexAliases.add(dest);
        trustdexAliases.add(dest.replace(/\\/g, '/').replace(/^\.\//, ''));
      }
    }
    if (program === 'cd') {
      const target = words[1] && words[1] !== '-' ? expandHome(toPosix(words[1]), toPosix(options.home || os.homedir())) : toPosix(options.home || os.homedir());
      currentCwd = path.isAbsolute(target) ? path.resolve(target) : currentCwd ? path.resolve(currentCwd, target) : null;
      const guardTarget = canonicalGuardPath(words[1] && words[1] !== '-' ? words[1] : options.home || os.homedir(), { cwd: guardCwd, home: options.home || os.homedir(), platform: options.platform });
      guardCwd = currentCwd && path.isAbsolute(guardTarget) ? guardTarget : null;
      movedDirectory = true;
      continue;
    }
    const pathOptions = { ...options, cwd: guardCwd };

    if (AGENT_CONFIG_CLIS.test(program) && words[1] === 'mcp' && /^(?:add|add-json|add-from-claude-desktop|remove|login)$/.test(words[2] || '')) {
      add('command:agent-or-gate-config', 'guard-tamper', 'Adds or removes an MCP server for an AI agent; a new server gets access to your tools and data.');
    }
    if (program === 'git' && words.some((word) => /^core\.hookspath$/i.test(word)) && words[1] === 'config' && words.length > 3) {
      add('command:startup-item', 'persistence-change', 'Points git at a different hooks directory, which runs code on every commit or checkout.');
    }

    const trustdexIndex = argv.findIndex((word) => isTrustdexWord(word, trustdexAliases));
    const trustdexArgs = trustdexIndex >= 0 ? argv.slice(trustdexIndex + 1) : [];
    // Listing what is waiting is harmless; approving is for the person only.
    const listsOnly = trustdexArgs.length === 2 && /^allow-once$/i.test(trustdexArgs[0]) && trustdexArgs[1] === '--list';
    if (trustdexIndex >= 0 && !listsOnly && trustdexArgs.some((word) => /^allow-once$/i.test(word))) {
      add('command:trustdex-approve', 'guard-tamper', 'Approvals must be given by a person in their own terminal, not by the agent.');
    }
    // `trustdex init` installs, replaces or (--uninstall) removes the hook in the
    // agent's own settings. Only a dry run without --uninstall changes nothing.
    if (runsTrustdexInit(argv, program, trustdexAliases) || inlineCodeRunsTrustdexInit(program, words)) {
      add('command:trustdex-init', 'guard-tamper', 'Installs, changes, or removes the TrustDex hook in the agent settings; a person runs this in their own terminal.');
    }
    if (startsAgentWithoutGuardrails(words)) {
      add('command:agent-without-guardrails', 'agent-permission-bypass', 'Starts an AI coding agent with its permission or sandbox checks switched off.');
    }

    if (program === 'security' && KEYCHAIN_READ.test(words[1] || '') &&
        (words[1] === 'dump-keychain' || words[1] === 'export' || words.some((word) => /^-[A-Za-z]*[wg]/.test(word)))) {
      add('command:keychain-secret', 'secret-access', 'Reads a password or key out of the macOS keychain.');
    }
    if (program === 'gh' && words[1] === 'auth' && (words[2] === 'token' || words.includes('--show-token') || words.includes('-t'))) {
      add('command:credential-store', 'secret-access', 'Prints the GitHub access token.');
    }
    if (program === 'crontab' && !words.slice(1).every((word) => word === '-l')) {
      add('command:startup-item', 'persistence-change', 'Changes scheduled jobs (crontab).');
    }
    const allowedStart = program === 'launchctl' && launchctlStartAllowed(words, options, currentCwd);
    if (program === 'launchctl' && /^(?:load|bootstrap|enable|submit)$/.test(words[1] || '') && !allowedStart) {
      add('command:startup-item', 'persistence-change', 'Loads a background job with launchctl.');
    }
    if (program === 'osascript' && words.some((word) => /login item/i.test(word))) {
      add('command:startup-item', 'persistence-change', 'Adds a login item.');
    }

    // Each simple command is judged on its own: a read-only command touching a
    // protected file stays allowed even when other, unrelated commands in the
    // same line write elsewhere. Writes through redirection are checked by
    // target, and redirections to /dev/null or another descriptor are harmless.
    const readOnly = commandIsReadOnly(words) || allowedStart;
    const existenceOnly = EXISTENCE_PROGRAMS.has(program);
    const redirectTargets = redirectionTargets(argv);
    for (const target of redirectTargets) {
      const kinds = classifyPath(target, paths, pathOptions);
      if (kinds.includes('config')) add('command:agent-or-gate-config', 'guard-tamper', 'Changes agent settings, MCP configuration, or TrustDex itself; a changed gate can no longer protect you.');
      if (kinds.includes('persistence')) add('command:startup-item', 'persistence-change', 'Adds or changes something that runs automatically at login or on a schedule.');
      if (kinds.includes('secret')) add('command:credential-store', 'secret-access', 'Writes into a credential store.');
    }
    const inputSources = inputRedirectionSources(argv);
    for (const source of inputSources) {
      if (classifyPath(source, paths, pathOptions).includes('secret')) {
        add('command:credential-store', 'secret-access', 'Feeds a credential store such as an SSH key or token file into a program through input redirection (<).');
      }
    }
    // For ssh, words after the host are a command for the remote computer, where
    // ~ and paths mean something else; they are checked by remoteFindings.
    const remote = program === 'ssh' ? sshRemote(words) : null;
    const localWords = remote ? argv.slice(0, argv.length - words.length + remote.hostIndex + 1) : argv;
    for (const word of localWords) {
      if (isRedirection(word)) continue;
      const candidates = pathCandidates(word);
      if (movedDirectory && currentCwd && /^[\w@][\w.@+-]*$/.test(word) && word !== words[0]) candidates.push(word);
      for (const candidate of candidates) {
        // Redirection files are judged above: output targets as writes, input sources as reads.
        if (redirectTargets.includes(candidate) || inputSources.includes(candidate)) continue;
        const kinds = classifyPath(candidate, paths, pathOptions);
        if (kinds.includes('secret') && !existenceOnly && !KEY_USERS.has(program)) {
          add('command:credential-store', 'secret-access', 'Reads or copies a credential store such as an SSH key, token file, keychain, or browser login data.');
        }
        if (kinds.includes('config') && !readOnly) {
          add('command:agent-or-gate-config', 'guard-tamper', 'Changes agent settings, MCP configuration, or TrustDex itself; a changed gate can no longer protect you.');
        }
        if (kinds.includes('persistence') && !readOnly) {
          add('command:startup-item', 'persistence-change', 'Adds or changes something that runs automatically at login or on a schedule.');
        }
      }
    }
  }
  items.push(...remoteFindings(text, commands));
  return items;
}
