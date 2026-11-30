// Commands run on another computer over SSH.

import { splitHeredocs } from '../install-command.mjs';
import { EXISTENCE_PROGRAMS, isRedirection, programName, redirectionTargets, stripWrappers } from './command-words.mjs';
import { collectCommands } from './commands.mjs';
import { commandIsReadOnly } from './read-only.mjs';
import { ENV_DUMPERS } from './secrets.mjs';
import { signalItem } from './signals.mjs';
import { normalizeHost, sshRemote } from './ssh-host.mjs';

// ------------------------------------------------------- SSH (remote)
//
// The local guards above know this computer's paths. Commands run on another
// computer over SSH (ssh host 'cmd', ssh host <<EOF, scp/rsync host:path) are
// checked by generic names instead: files that usually hold secrets, server
// settings under /etc, SSH authorized keys, shell startup files and scheduled
// jobs. The finding is scoped to the host, so approving work on one server
// does not cover another.

const REMOTE_SECRET_NAME = /(?:^|\/)(?:\.env(?:\.(?!example\b|sample\b|template\b|dist\b)[\w-]+)?|[\w.-]+\.env|id_(?:rsa|ecdsa|ed25519|dsa)|[\w.-]+\.(?:pem|key|p12|pfx|jks|keystore|kdbx)|\.netrc|\.npmrc|\.pypirc|\.pgpass|\.my\.cnf|\.git-credentials|credentials(?:\.[\w-]+)?|shadow|gshadow|[\w.-]*(?:secret|token|password|passwd|api[_-]?key)s?(?:\.[\w-]+)?)$/i;
const REMOTE_CONFIG_PATH = /^\/etc\/|(?:^|\/)\.ssh\/authorized_keys2?$|(?:^|\/)\.(?:bashrc|bash_profile|profile|zshrc|zshenv|zprofile)$|^\/var\/spool\/cron\//;
const REMOTE_METADATA_PROGRAMS = new Set([...EXISTENCE_PROGRAMS, 'chmod', 'chown', 'touch', 'du', 'wc', 'file', 'basename', 'dirname', 'realpath', 'readlink']);

function remotePathParts(word) {
  const out = [];
  for (const part of String(word).split(/[=,\s]/)) {
    const cleaned = part.replace(/^\d*[<>]+&?/, '').replace(/^[@"'(]+|["');]+$/g, '');
    if (cleaned) out.push(cleaned);
  }
  return out;
}

function remoteCommandFindings(text, host, add, depth = 0) {
  let commands;
  try {
    commands = collectCommands(text, 1);
  } catch {
    if (REMOTE_SECRET_NAME.test(text) || /\/etc\//.test(text)) add(host, 'remote-config-change', 'Runs a command on a remote server that could not be parsed and mentions secrets or server settings.');
    return;
  }
  for (const argv of commands) {
    const words = stripWrappers(argv);
    const program = programName(words[0] || '');
    if (program === 'ssh' && depth < 2) {
      const nested = sshRemote(words);
      if (nested) remoteCommandFindings(nested.command, nested.host, add, depth + 1);
      continue;
    }
    const readOnly = commandIsReadOnly(words);
    const metadataOnly = REMOTE_METADATA_PROGRAMS.has(program);
    const args = words.slice(1);
    // Not stripWrappers: a bare `env` is the dump itself, not a wrapper.
    const bare = argv.filter((word) => !/^[A-Za-z_][A-Za-z0-9_]*=/.test(word) && !isRedirection(word));
    const dumpsEnv = bare.length === 1 && ENV_DUMPERS.has(programName(bare[0])) || program === 'sudo' && bare.length === 2 && ENV_DUMPERS.has(programName(bare[1]));
    if (dumpsEnv ||
        program === 'docker' && args[0] === 'exec' && args.some((word, index) => index > 0 && ENV_DUMPERS.has(programName(word)) && index === args.length - 1) ||
        program === 'kubectl' && /^(?:get|describe|edit)$/.test(args[0] || '') && /^secrets?$/.test(args[1] || '')) {
      add(host, 'remote-secret-access', 'Prints secrets on a remote server (environment variables or stored secrets).');
    }
    if (program === 'crontab' && !args.every((word) => word === '-l')) {
      add(host, 'remote-config-change', 'Changes scheduled jobs on a remote server.');
    }
    for (const target of redirectionTargets(argv)) {
      if (REMOTE_SECRET_NAME.test(target) || REMOTE_CONFIG_PATH.test(target)) {
        add(host, 'remote-config-change', 'Writes a secret file or server setting on a remote server.');
      }
    }
    // kubectl names resources, not files.
    if (program === 'kubectl') continue;
    for (const word of argv) {
      if (isRedirection(word)) continue;
      for (const candidate of remotePathParts(word)) {
        const secret = REMOTE_SECRET_NAME.test(candidate) && candidate !== words[0];
        const config = REMOTE_CONFIG_PATH.test(candidate);
        if (secret && !metadataOnly) {
          if (readOnly) add(host, 'remote-secret-access', 'Reads a file that usually holds secrets (keys, tokens, passwords, .env) on a remote server.');
          else add(host, 'remote-config-change', 'Changes or copies a file that usually holds secrets on a remote server.');
        }
        if (config && !readOnly && !metadataOnly) {
          add(host, 'remote-config-change', 'Changes server settings, SSH authorized keys, or shell startup files on a remote server.');
        }
      }
    }
  }
}

function remoteFindings(text, commands) {
  const items = [];
  const add = (host, signal, reason) => {
    const name = `remote:${host}`;
    if (!items.some((item) => item.name === name && item.signals[0] === signal)) {
      items.push({ ...signalItem(name, signal, reason), scope: host });
    }
  };
  const { bodies } = splitHeredocs(text);
  for (const body of bodies) {
    if (body.program !== 'ssh') continue;
    const remote = sshRemote(['ssh', ...body.args]);
    remoteCommandFindings(body.text, remote ? remote.host : '?', add);
  }
  for (const argv of commands) {
    const words = stripWrappers(argv);
    const program = programName(words[0] || '');
    if (program === 'ssh') {
      const remote = sshRemote(words);
      if (remote && remote.command.trim()) remoteCommandFindings(remote.command, remote.host, add);
    } else if (program === 'scp' || program === 'rsync' || program === 'sftp') {
      const specs = words.slice(1).filter((word) => !word.startsWith('-') && /^[^/\s:]+:/.test(word));
      const last = words[words.length - 1];
      for (const spec of specs) {
        const remotePath = spec.slice(spec.indexOf(':') + 1);
        const host = normalizeHost(spec.slice(0, spec.indexOf(':')));
        if (spec === last && words.length > 2) {
          if (REMOTE_SECRET_NAME.test(remotePath) || REMOTE_CONFIG_PATH.test(remotePath) || /\/(?:etc|\.ssh)\/?$/.test(remotePath)) {
            add(host, 'remote-config-change', 'Copies a file over a secret file, server setting, or SSH key on a remote server.');
          }
        } else if (REMOTE_SECRET_NAME.test(remotePath)) {
          add(host, 'remote-secret-access', 'Copies a file that usually holds secrets off a remote server.');
        }
      }
    }
  }
  return items;
}

export { remoteFindings };
