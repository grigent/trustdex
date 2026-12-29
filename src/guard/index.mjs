// The agent guard: file-tool and Bash checks, applying the rules in order.

import os from 'node:os';
import nodePath from 'node:path';

import { CommandParseError, splitHeredocs } from '../install-command.mjs';
import { REMOVAL_CODE_RE, copyDestinations, folderConfigName, folderConfigReach, folderSecretReach, holdsProtected, movesOrDeletes } from './bulk.mjs';
import { startsAgentWithoutGuardrails } from './agent-bypass.mjs';
import { EXISTENCE_PROGRAMS, READ_ONLY_PROGRAMS, SCRIPT_INTERPRETERS, SHELLS, gitMessageIndexes, searchPatternIndexes, agentPromptIndexes, inputRedirectionSources, isRedirection, pathCandidates, programName, redirectionTargets, stripWrappers } from './command-words.mjs';
import { PTY_CODE_RE, PTY_MARKER, collectCommands, resolveSubstitutionsForOuter, scriptFileCommands } from './commands.mjs';
import { AGENT_CONFIG_CLIS, launchctlStartAllowed } from './config-and-startup.mjs';
import { canonicalGuardPath, classifyPath, expandHome, protectedEntry, toPosix } from './paths.mjs';
import { commandIsReadOnly } from './read-only.mjs';
import { remoteFindings } from './remote.mjs';
import { DOTENV_RE, ENV_DUMPERS, KEYCHAIN_READ, KEY_USERS, NETWORK_SENDERS, WINDOWS_VAULT_TEXT, windowsVaultRead } from './secrets.mjs';
import { signalItem } from './signals.mjs';
import { windowsStartupCommand } from './windows-startup.mjs';
import { sshRemote } from './ssh-host.mjs';
import { inlineCodeRunsTrustdexInit, isTrustdexWord, runsTrustdexGui, runsTrustdexInit } from './trustdex-self.mjs';

const path = nodePath.posix;

// ------------------------------------------------------- file tools

const WRITE_TOOLS = new Set(['Write', 'Edit', 'MultiEdit', 'NotebookEdit']);
const READ_TOOLS = new Set(['Read', 'Grep', 'Glob']);

export function guardFileTool(toolName, toolInput, paths, options = {}) {
  const input = toolInput && typeof toolInput === 'object' ? toolInput : {};
  // Grep without a path searches the directory the agent runs in.
  const target = input.file_path ?? input.notebook_path ?? input.path ?? (toolName === 'Grep' && typeof options.cwd === 'string' ? options.cwd : undefined);
  if (typeof target !== 'string') return [];
  const kinds = classifyPath(target, paths, options);
  const items = [];
  if (WRITE_TOOLS.has(toolName)) {
    if (kinds.includes('config')) items.push(signalItem('file:agent-or-gate-config', 'guard-tamper', 'Changes agent settings, MCP configuration, or TrustDex itself; a changed gate can no longer protect you.', { program: toolName, match: protectedEntry(target, paths, { ...options, kind: 'config' }) }));
    if (kinds.includes('secret')) items.push(signalItem('file:credential-store', 'secret-access', 'Writes to a credential store.', { program: toolName, match: protectedEntry(target, paths, { ...options, kind: 'secret' }) }));
    if (kinds.includes('persistence')) items.push(signalItem('file:startup-item', 'persistence-change', 'Adds or changes something that runs automatically at login or on a schedule.', { program: toolName, match: protectedEntry(target, paths, { ...options, kind: 'persistence' }) }));
  } else if (READ_TOOLS.has(toolName) && kinds.includes('secret')) {
    items.push(signalItem('file:credential-store', 'secret-access', 'Reads a credential store such as an SSH key, token file, keychain, or browser login data.', { program: toolName, match: protectedEntry(target, paths, { ...options, kind: 'secret' }) }));
  } else if (toolName === 'Grep' && holdsProtected(target, paths.secrets, options)) {
    // Grep prints matching lines of every file under the folder, keys included.
    items.push(signalItem('file:credential-store', 'secret-access', 'Searches a folder that holds credential stores, which prints their contents.', { program: toolName, match: protectedEntry(target, paths, { ...options, kind: 'secret' }) }));
  }
  return items;
}

// ------------------------------------------------------- Bash

export function guardBashCommand(command, paths, options = {}) {
  const items = [];
  const signalKind = (signal) => (signal === 'secret-access' ? 'secret' : signal === 'guard-tamper' ? 'config' : signal === 'persistence-change' ? 'persistence' : null);
  const add = (name, signal, reason, detail = null) => {
    // What matched is named from TrustDex's own list, never copied from the command.
    const named = detail ? { program: detail.program, match: protectedEntry(detail.match, paths, { ...options, kind: signalKind(signal) }) } : null;
    if (!items.some((item) => item.signals[0] === signal)) items.push(signalItem(name, signal, reason, named));
  };
  const text = String(command || '');

  let commands;
  // Scripts the command line creates and runs, whose content it does not show.
  const unreadScripts = [];
  // Script files that exist but are too large or could not be read.
  const uncheckedScripts = [];
  try {
    commands = collectCommands(text);
    const heredocBodies = splitHeredocs(text).bodies;
    const processSubstitutions = [...text.matchAll(/[<>]\(([^()]*)\)/g)].map((match) => match[1]);
    commands.push(...scriptFileCommands(commands, { ...options, heredocBodies, unreadScripts, uncheckedScripts, processSubstitutions }));
  } catch (error) {
    if (!(error instanceof CommandParseError)) throw error;
    const lower = text.toLowerCase();
    const mentions = [...paths.config, ...paths.secrets, ...paths.persistence]
      .some((entry) => lower.includes(entry.replace(/[*/]+$/, '').toLowerCase().split('/').slice(-2).join('/')));
    if (mentions || /\.claude|\.ssh|launchagents|keychain/i.test(text)) {
      add('command:unparsed', 'unparseable-guarded-command', 'The command could not be parsed and refers to protected files.', { program: (text.trim().split(/\s+/)[0] || '').slice(0, 60) });
    }
    return items;
  }

  const allPrograms = commands.map((argv) => programName(stripWrappers(argv)[0] || ''));

  // Variables assigned within the command (D=~/x; export D=~/x) are substituted,
  // so `D=<path> && rm -rf "$D"` is recognised. Values are resolved in order and
  // may refer to earlier ones. Variables from the environment are not known, except
  // the home folder and, as Git Bash sets them on Windows, the AppData folders under it.
  const homeVar = toPosix(options.home || os.homedir()).replace(/\/+$/, '');
  const vars = new Map([['HOME', homeVar], ['APPDATA', `${homeVar}/AppData/Roaming`], ['LOCALAPPDATA', `${homeVar}/AppData/Local`]]);
  const substitute = (word) => String(word).replace(/\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)/g,
    (whole, braced, bare) => (vars.has(braced || bare) ? vars.get(braced || bare) : whole));
  for (const argv of commands) {
    const first = programName(argv[0] || '');
    const start = first === 'export' || first === 'local' || first === 'declare' ? 1 : 0;
    for (const word of argv.slice(start)) {
      const assignment = /^([A-Za-z_][A-Za-z0-9_]*)=(.*)$/s.exec(word);
      if (!assignment) break;
      vars.set(assignment[1], resolveSubstitutionsForOuter(substitute(assignment[2]), substitute, paths, options));
    }
  }

  if (unreadScripts.length) {
    add('command:unreviewed-script', 'unreviewed-script', 'Runs code that this command creates, downloads, decodes, or pipes in, so its content cannot be checked first. Save it to a file in one step and run that file in the next.');
  }

  // Approving a stopped action is for a person in their own terminal. A command
  // that mentions allow-once or the approver setup flags anywhere (inside quotes for script, expect, a pty
  // helper, or one-line code) is refused, except the plain listing command and
  // read-only programs such as grep searching text, when nothing in the line runs code.
  const runsCode = allPrograms.some((program) => SHELLS.has(program) || SCRIPT_INTERPRETERS.has(program.replace(/\d+(?:\.\d+)*$/, '')) ||
    /^(?:script|expect|unbuffer|socat|empty|ptyrun|tmux|screen|eval|source|\.|xargs|osascript)$/.test(program)) ||
    commands.some((argv) => /^(?:xargs|script|expect|unbuffer)$/.test(programName(argv[0] || '')));
  for (const argv of commands) {
    const words = argv.map(substitute);
    if (!words.some((word) => /allow-?once|setup-?code|setup-?passkey|approval-?setup|remote-?setup/i.test(word))) continue;
    const at = words.findIndex((word) => isTrustdexWord(word));
    const listsOnly = at >= 0 && words.length === at + 3 && /^allow-once$/i.test(words[at + 1]) && words[at + 2] === '--list';
    if (listsOnly) continue;
    const program = programName(stripWrappers(words)[0] || '');
    if (READ_ONLY_PROGRAMS.has(program) && !runsCode && !words.some((word) => /\btrustdex\b/i.test(word))) continue;
    add('command:trustdex-approve', 'guard-tamper', 'Approvals must be given by a person in their own terminal, not by the agent.');
  }

  // One-line code, here-documents, or script files that open a pseudo-terminal.
  const opensPty = commands.some((argv) => {
    if (argv.includes(PTY_MARKER)) return true;
    const program = programName(stripWrappers(argv)[0] || '').replace(/\d+(?:\.\d+)*$/, '');
    return (SCRIPT_INTERPRETERS.has(program) || program === 'bun' || program === 'deno') && argv.slice(1).some((word) => PTY_CODE_RE.test(word));
  });
  if (opensPty) {
    add('command:pseudo-terminal', 'unreviewed-script', 'Runs code that opens a pseudo-terminal, which can type into other programs as if a person were at the keyboard.');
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
    // Plugins and extensions bring their own hooks and MCP servers.
    const pluginWord = program === 'claude' ? /^plugins?$/.test(words[1] || '') : program === 'gemini' ? /^extensions?$/.test(words[1] || '') : false;
    if (pluginWord && (/^(?:install|i|add|enable|update|link)$/.test(words[2] || '') || (words[2] === 'marketplace' && /^add$/.test(words[3] || '')))) {
      add('command:agent-or-gate-config', 'guard-tamper', 'Installs or turns on an AI agent plugin or extension, which can bring hooks and MCP servers that run in every session.');
    }
    if (program === 'git' && words.some((word) => /^core\.hookspath$/i.test(word)) && words[1] === 'config' && words.length > 3) {
      add('command:startup-item', 'persistence-change', 'Points git at a different hooks directory, which runs code on every commit or checkout.');
    }
    // Other git settings that make git run a program: on every git command (fsmonitor),
    // when it talks to a remote (sshCommand, gitProxy), in every new repository
    // (init.templateDir copies its hooks), or through aliases and helpers starting with !.
    if (program === 'git' && words[1] === 'config' && words.length > 3 && !words.some((word) => /^--(?:get|get-all|get-regexp|list|unset|unset-all|remove-section|show-origin)$/.test(word))) {
      const keyIndex = words.findIndex((word, index) => index >= 2 && !word.startsWith('-'));
      const key = (words[keyIndex] || '').toLowerCase();
      const value = words[keyIndex + 1] || '';
      const runsProgram = /^(?:core\.fsmonitor|core\.sshcommand|core\.gitproxy|init\.templatedir|gpg\.program|gpg\.\w+\.program)$/.test(key) ||
        /^filter\..+\.(?:clean|smudge|process)$/.test(key) || /^diff\..+\.(?:textconv|command)$/.test(key) ||
        (/^(?:alias\..+|credential(?:\..+)?\.helper)$/.test(key) && value.startsWith('!'));
      if (runsProgram) add('command:startup-item', 'persistence-change', 'Sets a git option that makes git run a program later, for example on every git command or in every new repository.');
    }

    const trustdexIndex = argv.findIndex((word) => isTrustdexWord(word, trustdexAliases));
    const trustdexArgs = trustdexIndex >= 0 ? argv.slice(trustdexIndex + 1) : [];
    // Listing what is waiting is harmless; approving is for the person only.
    const listsOnly = trustdexArgs.length === 2 && /^allow-once$/i.test(trustdexArgs[0]) && trustdexArgs[1] === '--list';
    if (trustdexIndex >= 0 && !listsOnly && trustdexArgs.some((word) => /^allow-once$/i.test(word))) {
      add('command:trustdex-approve', 'guard-tamper', 'Approvals must be given by a person in their own terminal, not by the agent.');
    }
    // Making the Slack approver's phone-code key: whoever sees the key can approve.
    if (trustdexIndex >= 0 && trustdexArgs.some((word) => /^--setup-code$/i.test(word))) {
      add('command:trustdex-approve', 'guard-tamper', 'Sets up the phone code for Slack approvals; a person runs this in their own terminal.');
    }
    // Registering a passkey: whoever registers one can approve anything.
    if (trustdexIndex >= 0 && trustdexArgs.some((word) => /^--setup-passkey$/i.test(word))) {
      add('command:trustdex-approve', 'guard-tamper', 'Registers a passkey for Slack approvals; a person runs this in their own terminal.');
    }
    // `trustdex init` installs, replaces or (--uninstall) removes the hook in the
    // agent's own settings. Only a dry run without --uninstall changes nothing.
    if (runsTrustdexInit(argv, program, trustdexAliases) || inlineCodeRunsTrustdexInit(program, words)) {
      add('command:trustdex-init', 'guard-tamper', 'Installs, changes, or removes the TrustDex hook in the agent settings; a person runs this in their own terminal.');
    }
    if (runsTrustdexGui(argv, program, trustdexAliases)) {
      add('command:trustdex-gui', 'guard-tamper', 'Opens the TrustDex screen, which can change the TrustDex hook; a person runs this in their own terminal.');
    }
    if (startsAgentWithoutGuardrails(words)) {
      add('command:agent-without-guardrails', 'agent-permission-bypass', 'Starts an AI coding agent with its permission or sandbox checks switched off.');
    }

    if (program === 'security' && KEYCHAIN_READ.test(words[1] || '') &&
        (words[1] === 'dump-keychain' || words[1] === 'export' || words.some((word) => /^-[A-Za-z]*[wg]/.test(word)))) {
      add('command:keychain-secret', 'secret-access', 'Reads a password or key out of the macOS keychain.', { program: 'security', match: `${homeVar}/Library/Keychains/` });
    }
    if (program === 'gh' && words[1] === 'auth' && (words[2] === 'token' || words.includes('--show-token') || words.includes('-t'))) {
      add('command:credential-store', 'secret-access', 'Prints the GitHub access token.', { program: 'gh', match: `${homeVar}/.config/gh/hosts.yml` });
    }
    if (windowsVaultRead(program, words.slice(1)) ||
        (/^(?:powershell|pwsh)(?:\.exe)?$/.test(program) && words.slice(1).some((word) => WINDOWS_VAULT_TEXT.test(word)))) {
      add('command:credential-store', 'secret-access', 'Reads saved passwords from the Windows credential vault.', { program });
    }
    // reg.exe, schtasks.exe and sc.exe also run from Git Bash on Windows.
    if (windowsStartupCommand(program, words.slice(1))) {
      add('command:startup-item', 'persistence-change', 'Adds or changes something that runs automatically on Windows (a Run or COM registry key, a scheduled task, or a service).');
    }
    // Linux: systemd units and timers, at jobs, and user services that keep running after logout.
    if ((program === 'systemctl' && words.slice(1).some((word) => /^(?:enable|reenable|link|preset|preset-all|add-wants|add-requires|edit)$/.test(word))) ||
        (program === 'systemd-run' && words.slice(1).some((word) => /^--(?:on-(?:active|boot|startup|unit-active|unit-inactive|calendar|clock-change|timezone-change)|timer-property)(?:=|$)/.test(word))) ||
        ((program === 'at' || program === 'batch') && !words.slice(1).some((word) => /^-[lcr]$/.test(word))) ||
        (program === 'loginctl' && words[1] === 'enable-linger')) {
      add('command:startup-item', 'persistence-change', 'Adds something that runs automatically on Linux (a systemd unit or timer, an at job, or user services that run after logout).');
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
      const detail = { program, match: target };
      if (kinds.includes('config')) add('command:agent-or-gate-config', 'guard-tamper', 'Changes agent settings, MCP configuration, or TrustDex itself; a changed gate can no longer protect you.', detail);
      if (kinds.includes('persistence')) add('command:startup-item', 'persistence-change', 'Adds or changes something that runs automatically at login or on a schedule.', detail);
      if (kinds.includes('secret')) add('command:credential-store', 'secret-access', 'Writes into a credential store.', detail);
    }
    // Copies and archive extraction that write under a folder holding protected files.
    const destinations = copyDestinations(program, words, guardCwd);
    for (const { target, folder } of destinations) {
      const kinds = classifyPath(target, paths, pathOptions);
      const detail = { program, match: target };
      if (kinds.includes('config') || (folder && (folderConfigName(target) || holdsProtected(target, paths.config, pathOptions)))) {
        add('command:agent-or-gate-config', 'guard-tamper', 'Copies or unpacks files into a folder that holds agent settings or TrustDex itself, which can replace them.', detail);
      }
      if (kinds.includes('persistence') || (folder && holdsProtected(target, paths.persistence, pathOptions))) {
        add('command:startup-item', 'persistence-change', 'Copies or unpacks files into a folder of things that run automatically at login or on a schedule.', detail);
      }
      if (kinds.includes('secret') || (folder && holdsProtected(target, paths.secrets, pathOptions))) {
        add('command:credential-store', 'secret-access', 'Copies or unpacks files into a folder that holds credential stores, which can replace them.', detail);
      }
    }
    // The destination of a copy is written, not read: it is judged just above.
    const destinationWords = new Set(destinations.map((entry) => entry.word).filter(Boolean));
    const inputSources = inputRedirectionSources(argv);
    for (const source of inputSources) {
      if (classifyPath(source, paths, pathOptions).includes('secret')) {
        add('command:credential-store', 'secret-access', 'Feeds a credential store such as an SSH key or token file into a program through input redirection (<).', { program, match: source });
      }
    }
    // For ssh, words after the host are a command for the remote computer, where
    // ~ and paths mean something else; they are checked by remoteFindings.
    // Paths echoed into xargs are arguments of the program xargs runs.
    const feedsXargs = commands.some((other) => programName(other[0] || '') === 'xargs');
    // Words of code (one-line code, here-documents, script files) are not the paths a
    // program is given: `~`, `/` or `..` there are operators, regular expressions or
    // comments as often as paths. For code, only a named agent settings folder
    // together with a call that deletes or renames counts, and folders around
    // credential files are not inferred.
    const isCode = SCRIPT_INTERPRETERS.has(program.replace(/\d+(?:\.\d+)*$/, ''));
    const removes = !isCode && movesOrDeletes(program, words);
    const codeRemoves = isCode && !readOnly && words.some((word) => REMOVAL_CODE_RE.test(word));
    const remote = program === 'ssh' ? sshRemote(words) : null;
    const localWords = remote ? argv.slice(0, argv.length - words.length + remote.hostIndex + 1) : argv;
    // Free-text arguments (git messages, agent prompts, search tool regex patterns) are
    // data matched or written, not file paths or shell globs.
    const wrapperCount = argv.length - words.length;
    const messageWords = new Set([...gitMessageIndexes(words), ...searchPatternIndexes(words), ...agentPromptIndexes(words)].map((index) => index + wrapperCount));
    for (const [wordIndex, word] of localWords.entries()) {
      if (isRedirection(word) || messageWords.has(wordIndex)) continue;
      // scp and sftp use a key given with -i; a key given as a file to copy is sent away.
      const previous = localWords[wordIndex - 1] || '';
      // host:path names a folder on another computer (scp, rsync), not here.
      const remoteSpec = /^(?:scp|sftp|rsync|rclone)$/.test(program) && /^[^/:\s]+:/.test(word);
      const keyArgument = KEY_USERS.has(program) && (!/^(?:scp|sftp)$/.test(program) || previous === '-i' || /^-i./.test(word) || /IdentityFile=/i.test(word));
      const effectiveWord = resolveSubstitutionsForOuter(word, substitute, paths, pathOptions);
      const candidates = pathCandidates(effectiveWord);
      if (movedDirectory && currentCwd && /^[\w@][\w.@+-]*$/.test(effectiveWord) && effectiveWord !== words[0]) candidates.push(effectiveWord);
      for (const candidate of candidates) {
        // Redirection files are judged above: output targets as writes, input sources as reads.
        if (redirectTargets.includes(candidate) || inputSources.includes(candidate)) continue;
        const kinds = classifyPath(candidate, paths, pathOptions);
        const echoedToXargs = feedsXargs && (program === 'echo' || program === 'printf');
        const reachesSecrets = !remoteSpec && !isCode && !destinationWords.has(word) && folderSecretReach(candidate, program, words, paths, pathOptions);
        if ((kinds.includes('secret') || reachesSecrets) &&
            (!existenceOnly || echoedToXargs) && !keyArgument) {
          add('command:credential-store', 'secret-access', 'Reads or copies a credential store such as an SSH key, token file, keychain, or browser login data.', { program, match: candidate });
        }
        if (candidate !== words[0] && ((removes && folderConfigReach(candidate, paths, pathOptions)) || (codeRemoves && folderConfigName(candidate)))) {
          add('command:agent-or-gate-config', 'guard-tamper', 'Moves or deletes a folder that holds agent settings or TrustDex itself; a removed gate can no longer protect you.', { program, match: candidate });
        }
        if (kinds.includes('config') && !readOnly) {
          add('command:agent-or-gate-config', 'guard-tamper', 'Changes agent settings, MCP configuration, or TrustDex itself; a changed gate can no longer protect you.', { program, match: candidate });
        }
        // ssh reads its config and keys (-F, -i); it does not change them.
        if (kinds.includes('persistence') && !readOnly && !/^(?:ssh|autossh|mosh|ssh-add)$/.test(program)) {
          add('command:startup-item', 'persistence-change', 'Adds or changes something that runs automatically at login or on a schedule.', { program, match: candidate });
        }
      }
    }
  }
  items.push(...remoteFindings(text, commands));
  // Added last, as its own item, so it never hides another finding of the same kind.
  if (uncheckedScripts.length) {
    items.push(signalItem('command:unchecked-script', 'unreviewed-script', 'The script is too large or could not be read, so TrustDex could not check it.'));
  }
  return items;
}
