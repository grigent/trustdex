import { closeSync, constants, fstatSync, openSync, readSync, statSync } from 'node:fs';
import { createHash } from 'node:crypto';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import process from 'node:process';

import { evaluateInstallCommand, overallAction, parseInstallPolicy } from '../install-check.mjs';
import { claudeHookFailure, claudeHookResponse } from '../claude-hook.mjs';
import { guardPaths } from '../agent-guard.mjs';
import { createApprovalStore, defaultStateDir } from '../approvals.mjs';
import { CODE_FILE_NAME, createCodeSecret, createSlackApprover, parseApproverConfig, readCodeSecret, readToken, slackClient } from '../slack-approver.mjs';
import { encodeQr, qrToTerminal } from '../qr.mjs';
import { TRUSTDEX_ROOT, readJson, getFlag, getFlags, hasFlag, label, setInspectExitCode } from './common.mjs';

export const MAX_HOOK_INPUT_BYTES = 1024 * 1024;

// Environment variables that AI coding agents set in the shells they run commands in.
export const AGENT_SHELL_VARIABLES = ['CLAUDECODE', 'CLAUDE_CODE_ENTRYPOINT', 'CODEX_SANDBOX', 'GEMINI_CLI'];

export function agentShellVariable(env) {
  return AGENT_SHELL_VARIABLES.find((name) => typeof env[name] === 'string' && env[name] !== '') || null;
}

export async function readStdin(limit) {
  const chunks = [];
  let size = 0;
  for await (const chunk of process.stdin) {
    size += chunk.length;
    if (size > limit) throw new Error('stdin input is too large.');
    chunks.push(chunk);
  }
  // Windows PowerShell 5.1 starts piped text with a byte order mark.
  return Buffer.concat(chunks).toString('utf8').replace(/^﻿/, '');
}

export async function loadInstallPolicy(args) {
  const file = getFlag(args, '--install-policy');
  return parseInstallPolicy(file ? await readJson(file) : undefined);
}

export function resolveLocalScript(file, cwd) {
  return path.resolve(typeof cwd === 'string' && path.isAbsolute(cwd) ? cwd : process.cwd(),
    String(file).replace(/^~(?=\/)/, process.env.HOME || '~'));
}

// SHA-256 of a whole script file, of any size, read through one descriptor.
// Approvals of commands that run local scripts are bound to it.
export function fingerprintLocalScript(file, cwd) {
  let fd;
  try {
    fd = openSync(resolveLocalScript(file, cwd), constants.O_RDONLY);
  } catch (error) {
    return error.code === 'ENOENT' ? 'missing' : 'unreadable';
  }
  try {
    if (!fstatSync(fd).isFile()) return 'not-a-file';
    const hash = createHash('sha256');
    const buffer = Buffer.alloc(1024 * 1024);
    let bytes;
    while ((bytes = readSync(fd, buffer, 0, buffer.length, null)) > 0) hash.update(buffer.subarray(0, bytes));
    return hash.digest('hex');
  } finally {
    closeSync(fd);
  }
}

export function readLocalScript(file, cwd, limit) {
  const resolved = resolveLocalScript(file, cwd);
  // Check and read through one descriptor so the file cannot change in between,
  // and never read more than the limit.
  const fd = openSync(resolved, constants.O_RDONLY);
  try {
    const stat = fstatSync(fd);
    if (!stat.isFile() || stat.size > limit) return null;
    const buffer = Buffer.alloc(Math.min(stat.size, limit));
    const bytes = readSync(fd, buffer, 0, buffer.length, 0);
    return buffer.subarray(0, bytes).toString('utf8');
  } finally {
    closeSync(fd);
  }
}

// Like npx, look for node_modules/.bin/<name> in the directory the command runs
// in (after any cd inside the command) and its parents.
export function localBinChecker(cwd) {
  if (typeof cwd !== 'string' || !path.isAbsolute(cwd)) return () => false;
  const home = process.env.HOME || '';
  return (name, dir = null) => {
    let current = cwd;
    if (typeof dir === 'string' && dir) {
      const expanded = dir.replace(/^~(?=\/|$)/, home);
      current = path.isAbsolute(expanded) ? expanded : path.resolve(cwd, expanded);
    }
    for (let depth = 0; depth < 32; depth += 1) {
      try {
        if (statSync(path.join(current, 'node_modules', '.bin', name)).isFile()) return true;
      } catch {
        // keep walking up
      }
      const parent = path.dirname(current);
      if (parent === current) break;
      current = parent;
    }
    return false;
  };
}

export async function checkInstallCommand(args) {
  const text = args[1];
  if (typeof text !== 'string' || !text.trim() || text.startsWith('--')) {
    throw new Error('check-install requires a quoted shell command.');
  }
  const policy = await loadInstallPolicy(args);
  const { items } = await evaluateInstallCommand(text, { policy, localBinExists: localBinChecker(process.cwd()) });
  if (hasFlag(args, '--json')) {
    console.log(JSON.stringify({ decision: items.length ? overallAction(items) : 'allow', items }, null, 2));
  } else if (!items.length) {
    console.log('No package installation detected.');
  } else {
    for (const item of items) {
      console.log(`${label(item.action).padEnd(5)} ${item.name}`);
      if (item.signals.length) console.log(`      signals: ${item.signals.join(', ')}`);
      for (const reason of item.reasons) console.log(`      - ${reason}`);
    }
  }
  setInspectExitCode(items);
  return;
}

export async function claudeHookCommand(args) {
  // A hook that crashes is treated by Claude Code as a non-blocking error, which
  // would let the action run unchecked; failures are denied instead.
  let response;
  let input = null;
  try {
    input = JSON.parse(await readStdin(MAX_HOOK_INPUT_BYTES));
    const onRisk = getFlag(args, '--on-risk') || 'deny';
    if (!['deny', 'ask'].includes(onRisk)) throw new Error('invalid --on-risk');
    const policy = await loadInstallPolicy(args);
    const policyPath = getFlag(args, '--install-policy');
    const stateDir = getFlag(args, '--state-dir') || defaultStateDir();
    // The Slack approver's phone-code key next to the policy must not be read or
    // replaced: an agent that knew it could approve anything.
    const codeFile = policyPath ? path.resolve(path.dirname(policyPath), CODE_FILE_NAME) : null;
    const paths = guardPaths({
      trustdexRoot: TRUSTDEX_ROOT,
      policyPath,
      stateDir,
      secretPaths: [...(policy.secretPaths || []), ...(codeFile ? [codeFile] : [])]
    });
    if (codeFile) paths.config.push(paths.secrets[paths.secrets.length - 1]);
    // The Slack approver config next to the policy decides who may approve, so it
    // is protected like the policy itself.
    const approverConfigs = policyPath ? [path.join(path.dirname(policyPath), 'slack-approver.json')] : [];
    for (const extra of [...approverConfigs, ...getFlags(args, '--protect')]) {
      const expanded = extra.replace(/^~(?=[\\/])/, process.env.HOME || os.homedir());
      // Keep POSIX absolute paths as written; resolve others natively.
      paths.config.push(expanded.startsWith('/') ? expanded : path.resolve(expanded));
    }
    response = await claudeHookResponse(input, {
      policy,
      onRisk,
      paths,
      approvals: createApprovalStore(stateDir),
      readScript: readLocalScript,
      fingerprintScript: fingerprintLocalScript,
      localBinExists: localBinChecker(input?.cwd)
    });
  } catch {
    response = claudeHookFailure(input);
  }
  if (response) console.log(JSON.stringify(response));
  return;
}

export async function slackApproverCommand(args) {
  const configPath = getFlag(args, '--config');
  if (!configPath) throw new Error('slack-approver requires --config <file>.');
  const config = parseApproverConfig(JSON.parse(await fs.readFile(configPath, 'utf8')));
  if (config.codeFile) {
    // The hook protects the code file only at this one place, next to the config
    // (and the install policy).
    const expected = path.resolve(path.dirname(path.resolve(configPath)), CODE_FILE_NAME);
    if (path.resolve(config.codeFile) !== expected) {
      throw new Error(`codeFile must be ${expected}, next to the approver config, where the hook protects it.`);
    }
  }
  if (hasFlag(args, '--setup-code')) {
    if (!config.codeFile) throw new Error('Add "codeFile" to the approver config first.');
    // The secret is shown once; an agent that saw it could approve anything.
    if (!process.stdin.isTTY || !process.stdout.isTTY) throw new Error('--setup-code must be run by a person in an interactive terminal.');
    const agentShell = agentShellVariable(process.env);
    if (agentShell) throw new Error(`--setup-code must be run in your own terminal app, not in a shell an AI agent started (${agentShell} is set).`);
    let secret;
    try {
      secret = createCodeSecret(config.codeFile, { replace: hasFlag(args, '--replace') });
    } catch (error) {
      if (error.code === 'EEXIST') throw new Error('A code file already exists. Add --replace to make a new one (the old phone entry stops working).');
      throw error;
    }
    const link = `otpauth://totp/TrustDex:approver?secret=${secret}&issuer=TrustDex&algorithm=SHA1&digits=6&period=30`;
    console.log('Scan this with your authenticator app (Google Authenticator, 1Password, ...):');
    console.log('');
    console.log(qrToTerminal(encodeQr(link)));
    console.log('');
    console.log('Or add it by hand as a time-based code:');
    console.log(`  Key: ${secret.replace(/(.{4})/g, '$1 ').trim()}`);
    console.log('');
    console.log('Then clear this terminal. Restart slack-approver so it loads the new key.');
    return;
  }
  const stateDir = getFlag(args, '--state-dir') || defaultStateDir();
  const store = createApprovalStore(stateDir);
  const log = (message) => console.error(`${new Date().toISOString()} ${message}`);
  const codeSecret = config.approveWith !== 'reaction' ? readCodeSecret(config.codeFile) : null;
  const approver = createSlackApprover({ store, slack: slackClient(readToken(config.tokenFile)), config, stateDir, codeSecret, log });
  await approver.start();
  if (hasFlag(args, '--once')) {
    await approver.tick();
    return;
  }
  log('slack-approver running');
  for (;;) {
    try {
      await approver.tick();
    } catch (error) {
      log(`tick failed: ${error.message}`);
    }
    await new Promise((resolve) => setTimeout(resolve, config.pollSeconds * 1000));
  }
}

export async function allowOnceCommand(args) {
  const stateDir = getFlag(args, '--state-dir') || defaultStateDir();
  const store = createApprovalStore(stateDir);
  if (hasFlag(args, '--list')) {
    const pending = store.listPending();
    if (!pending.length) console.log('No actions are waiting for approval.');
    for (const entry of pending) {
      console.log(`${entry.code}  (expires ${new Date(entry.expiresAt).toLocaleTimeString()})`);
      for (const item of entry.summary || []) console.log(`  - ${item.name}: ${(item.reasons || []).join(' ')}`);
    }
    return;
  }
  const code = String(args[1] || '').toUpperCase();
  if (!/^[2-9A-HJ-NP-Z]{8}$/.test(code)) throw new Error('allow-once requires the 8-character code shown when TrustDex stopped the action.');
  // Approval must come from a person. Agent shells are not interactive terminals.
  if (!process.stdin.isTTY || !process.stdout.isTTY) {
    throw new Error('allow-once must be run by a person in an interactive terminal.');
  }
  // A terminal can be faked (script, expect, a pty library), so also refuse inside a
  // shell that an AI coding agent started. This is a speed bump, not a proof: the
  // hook separately stops agent commands that mention allow-once.
  const agentShell = agentShellVariable(process.env);
  if (agentShell) {
    throw new Error(`allow-once must be run by a person in their own terminal app, not in a shell an AI agent started (${agentShell} is set).`);
  }
  const entry = store.findPending(code);
  if (!entry) throw new Error('No waiting action has this code (it may have expired after an hour).');
  console.log('TrustDex stopped this action:');
  for (const item of entry.summary || []) console.log(`  - ${item.name}: ${(item.reasons || []).join(' ')}`);
  console.log('');
  console.log('Approve only if you understand the risk and asked for this yourself.');
  const keys = Array.isArray(entry.itemKeys) ? entry.itemKeys : [];
  const itemScoped = keys.length > 0;
  const scope = [
    ...(keys.some((key) => !key.startsWith('signal:')) ? ['these exact package versions for 24 hours'] : []),
    ...(keys.includes('signal:persistence-change') ? ['startup-item and scheduled-job changes for 1 hour'] : []),
    ...(keys.some((key) => key.startsWith('signal:remote-'))
      ? [`reading secrets or changing settings over SSH on ${[...new Set(keys.filter((key) => key.startsWith('signal:remote-')).map((key) => key.split('@')[1]))].join(', ')} for 1 hour`]
      : [])
  ].join(' and ');
  process.stdout.write(itemScoped
    ? `Type "yes" to allow ${scope}: `
    : 'Type "yes" to allow this exact action once within an hour: ');
  const answer = await new Promise((resolve) => {
    process.stdin.setEncoding('utf8');
    process.stdin.once('data', (data) => resolve(String(data).trim()));
  });
  process.stdin.pause();
  if (answer.toLowerCase() !== 'yes') {
    console.log('Not approved.');
    process.exitCode = 1;
    return;
  }
  store.approve(code);
  console.log(itemScoped
    ? `Approved: ${scope}. Ask the agent to continue.`
    : 'Approved once. Ask the agent to run the same action again.');
  return;
}
