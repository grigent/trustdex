import { closeSync, constants, fstatSync, lstatSync as fs_lstat, openSync, readSync, statSync } from 'node:fs';
import crypto, { createHash } from 'node:crypto';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import process from 'node:process';

import { evaluateInstallCommand, overallAction, parseInstallPolicy } from '../install-check.mjs';
import { claudeHookFailure, claudeHookResponse } from '../claude-hook.mjs';
import { MAX_SCRIPT_BYTES, SCRIPT_UNCHECKED } from '../guard/commands.mjs';
import { GEMINI_HOOK_EVENT, geminiOutput } from '../gemini-hook.mjs';
import { cursorOutput } from '../cursor-hook.mjs';
import { guardPaths } from '../agent-guard.mjs';
import { createApprovalStore, defaultStateDir } from '../approvals.mjs';
import { CODE_FILE_NAME, TERMINAL_CODE_FAILURES_PER_HOUR, createCodeSecret, createSlackApprover, lastUsedCodeStep, matchTotp, parseApproverConfig, readCodeSecret, readTerminalCodeState, readToken, slackClient, writeTerminalCodeState } from '../slack-approver.mjs';
import { encodeQr, qrToTerminal } from '../qr.mjs';
import { createUpdater, newerInstalledEntry } from '../self-update.mjs';
import { findGitBash } from './init.mjs';
import {
  PASSKEY_FILE_NAME, b64url, newChallenge, newRequestId, passkeyRelay, readPasskeys, registrationLink, verifyRegistration, writePasskeys
} from '../passkey.mjs';
import { TERMINAL_TEXT, summaryLine, terminalLanguage } from './messages.mjs';
import { openApprovalWindow } from './approval-window.mjs';
import { startRemoteApproval } from './remote-approver.mjs';
import { REMOTE_CONFIG_NAME, REMOTE_PASSKEY_NAME, REMOTE_TOKEN_NAME } from '../remote-approver.mjs';
import { MAX_DISPLAY_NAME, displayText } from '../messages.mjs';
import { TRUSTDEX_ROOT, VERSION, readJson, getFlag, getFlags, hasFlag, label, setInspectExitCode } from './common.mjs';
import { parseJsonLimited } from '../safe-json.mjs';

export const MAX_HOOK_INPUT_BYTES = 1024 * 1024;

// Environment variables that AI coding agents set in the shells they run commands in.
export const AGENT_SHELL_VARIABLES = ['CLAUDECODE', 'CLAUDE_CODE_ENTRYPOINT', 'CODEX_SANDBOX', 'GEMINI_CLI'];

export function agentShellVariable(env) {
  return AGENT_SHELL_VARIABLES.find((name) => typeof env[name] === 'string' && env[name] !== '') || null;
}

// The phone-code key a standard install keeps next to its install policy. Found from
// the account's home folder (not $HOME, which the caller sets), so a changed
// environment cannot hide it.
export function terminalCodeFile(userInfo = os.userInfo) {
  let home = null;
  try {
    home = userInfo().homedir;
  } catch {
    home = null;
  }
  if (!home) home = os.homedir();
  return path.join(home, '.config', 'trustdex', CODE_FILE_NAME);
}

function codeKeyExists(file) {
  try {
    fs_lstat(file);
    return true;
  } catch (error) {
    // Only a missing file means no phone codes were set up; anything else asks for one.
    return error.code !== 'ENOENT';
  }
}

async function readLine() {
  return new Promise((resolve) => {
    process.stdin.setEncoding('utf8');
    process.stdin.once('data', (data) => resolve(String(data).trim()));
  });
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

// A Windows network path (//server/share or \\server\share). Opening or checking
// one would contact that server, so the hook never touches it while deciding.
export function isUncPath(value) {
  return /^[\\/]{2}/.test(String(value ?? '').trim());
}

function onNetworkShare(file, cwd) {
  const text = String(file);
  if (isUncPath(text)) return true;
  if (/^~(?=\/)/.test(text) && isUncPath(process.env.HOME)) return true;
  if (!path.isAbsolute(text) && typeof cwd === 'string' && isUncPath(cwd)) return true;
  return isUncPath(resolveLocalScript(file, cwd));
}

function uncheckedScript() {
  const error = new Error('The script was not checked.');
  error.code = SCRIPT_UNCHECKED;
  return error;
}

// Opening without blocking, so a named pipe cannot hold the hook waiting for a writer.
const OPEN_FLAGS = constants.O_RDONLY | (constants.O_NONBLOCK ?? 0);

// SHA-256 of a whole script file, read through one descriptor. Approvals of
// commands that run local scripts are bound to it. Nothing past the size limit is
// read: a larger file, or one on a network share, gets a marker instead of a hash,
// and such a script cannot be bound to an approval.
export function fingerprintLocalScript(file, cwd, limit = MAX_SCRIPT_BYTES) {
  if (onNetworkShare(file, cwd)) return 'unc-path';
  let fd;
  try {
    fd = openSync(resolveLocalScript(file, cwd), OPEN_FLAGS);
  } catch (error) {
    return error.code === 'ENOENT' ? 'missing' : 'unreadable';
  }
  try {
    const stat = fstatSync(fd);
    if (!stat.isFile()) return 'not-a-file';
    if (stat.size > limit) return 'too-large';
    const hash = createHash('sha256');
    const buffer = Buffer.alloc(Math.min(1024 * 1024, limit + 1));
    let total = 0;
    let bytes;
    while ((bytes = readSync(fd, buffer, 0, buffer.length, null)) > 0) {
      total += bytes;
      // The file grew after it was measured.
      if (total > limit) return 'too-large';
      hash.update(buffer.subarray(0, bytes));
    }
    return hash.digest('hex');
  } finally {
    closeSync(fd);
  }
}

// The text of a script the command runs, for the guard to check. A missing file
// throws as usual and a folder gives null: there is nothing to check. A script that
// is too large, cannot be read, or is on a network share throws SCRIPT_UNCHECKED,
// which the guard reports as a script it could not check.
export function readLocalScript(file, cwd, limit = MAX_SCRIPT_BYTES) {
  if (onNetworkShare(file, cwd)) throw uncheckedScript();
  const resolved = resolveLocalScript(file, cwd);
  // Check and read through one descriptor so the file cannot change in between,
  // and never read more than the limit.
  let fd;
  try {
    fd = openSync(resolved, OPEN_FLAGS);
  } catch (error) {
    if (error.code === 'ENOENT' || error.code === 'ENOTDIR') throw error;
    if (error.code === 'EISDIR') return null;
    throw uncheckedScript();
  }
  try {
    const stat = fstatSync(fd);
    if (stat.isDirectory()) return null;
    if (!stat.isFile() || stat.size > limit) throw uncheckedScript();
    const buffer = Buffer.alloc(stat.size);
    const bytes = readSync(fd, buffer, 0, buffer.length, 0);
    return buffer.subarray(0, bytes).toString('utf8');
  } finally {
    closeSync(fd);
  }
}

// Like npx, look for node_modules/.bin/<name> in the directory the command runs
// in (after any cd inside the command) and its parents.
export function localBinChecker(cwd) {
  if (typeof cwd !== 'string' || !path.isAbsolute(cwd) || isUncPath(cwd)) return () => false;
  const home = process.env.HOME || '';
  return (name, dir = null) => {
    let current = cwd;
    if (typeof dir === 'string' && dir) {
      const expanded = dir.replace(/^~(?=\/|$)/, home);
      // Network paths are not looked at.
      if (isUncPath(expanded)) return false;
      current = path.isAbsolute(expanded) ? expanded : path.resolve(cwd, expanded);
    }
    if (isUncPath(current)) return false;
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
  return runHook(args, 'claude');
}

// Codex PreToolUse hook: Claude Code's format, but Codex does not support "ask",
// so risky calls are denied with an approval code.
export async function codexHookCommand(args) {
  return runHook(args, 'codex');
}

// Gemini CLI BeforeTool hook: the same checks, answered in Gemini CLI's format.
// Gemini CLI has no "ask" answer here, so risky calls are denied with an approval code.
export async function geminiHookCommand(args) {
  return runHook(args, 'gemini');
}

// Cursor preToolUse hook: the same checks, answered in Cursor's format. Cursor does
// not enforce "ask" for preToolUse, so risky calls are denied with an approval code.
export async function cursorHookCommand(args) {
  return runHook(args, 'cursor');
}

// How long the hook may take to decide, below the 60-second hook timeout that init
// sets. An agent treats a hook that runs past its timeout as a non-blocking error
// and lets the action run, so a check that has not finished by then is denied.
export const HOOK_BUDGET_MS = 50_000;

// Test-only: TRUSTDEX_TEST_HOOK_BUDGET_MS lets the test suite use a short budget
// instead of waiting 50 seconds. It can only make the budget shorter.
export function hookBudgetMs(env = process.env) {
  const value = Number(env.TRUSTDEX_TEST_HOOK_BUDGET_MS);
  return Number.isFinite(value) && value > 0 && value < HOOK_BUDGET_MS ? value : HOOK_BUDGET_MS;
}

// The answer when the hook cannot decide: the agent's own deny format.
function hookFailure(agent, input) {
  if (agent === 'gemini' && (!input || input.hook_event_name !== GEMINI_HOOK_EVENT)) {
    return { decision: 'deny', reason: 'TrustDex could not read this Gemini CLI hook call, so it stopped the action. Tell the user; the TrustDex hook may be set up for the wrong event.' };
  }
  return claudeHookFailure(input, { agent });
}

function hookAnswerText(agent, response) {
  // Gemini CLI parses stdout as JSON when the hook exits 0.
  if (agent === 'gemini') return JSON.stringify(geminiOutput(response));
  // Cursor blocks a permission hook whose answer is missing or not valid JSON, so
  // every answer, an allow too, is printed.
  if (agent === 'cursor') return JSON.stringify(cursorOutput(response));
  return response ? JSON.stringify(response) : null;
}

async function runHook(args, agent) {
  // A hook that crashes is treated by Claude Code as a non-blocking error, which
  // would let the action run unchecked; failures are denied instead.
  let response;
  let input = null;
  let answered = false;
  // A check still running when the budget ends is denied, like a failure. A call
  // that a failure would let through is denied too, since its check did not finish.
  const watchdog = setTimeout(() => {
    if (answered) return;
    answered = true;
    let text;
    try {
      text = hookAnswerText(agent, hookFailure(agent, input) ?? claudeHookFailure(null, { agent }));
    } catch {
      text = hookAnswerText(agent, claudeHookFailure(null, { agent }));
    }
    // The failure path also answers and exits 0.
    process.stdout.write(`${text}\n`, () => process.exit(0));
  }, hookBudgetMs());
  // Never keeps a finished hook running.
  watchdog.unref();
  try {
    input = parseJsonLimited(await readStdin(MAX_HOOK_INPUT_BYTES));
    // A Gemini hook must get Gemini CLI input; anything else is denied below.
    if (agent === 'gemini' && (!input || input.hook_event_name !== GEMINI_HOOK_EVENT)) throw new Error('not a Gemini CLI BeforeTool event');
    const onRisk = agent === 'claude' ? getFlag(args, '--on-risk') || 'deny' : 'deny';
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
    // The registered passkeys decide whose Face ID can approve; an agent that added
    // its own key could approve anything, so the file is protected like the config.
    if (policyPath) paths.config.push(path.resolve(path.dirname(policyPath), PASSKEY_FILE_NAME));
    // The Slack approver config next to the policy decides who may approve, so it
    // is protected like the policy itself.
    // The remote approver's settings and phone passkeys decide who can approve from a
    // phone, so they are protected the same way; its relay token is a secret.
    const approverConfigs = policyPath ? ['slack-approver.json', REMOTE_CONFIG_NAME, REMOTE_PASSKEY_NAME].map((name) => path.join(path.dirname(policyPath), name)) : [];
    if (policyPath) paths.secrets.push(path.resolve(path.dirname(policyPath), REMOTE_TOKEN_NAME));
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
      onPending: (code) => {
        const remote = policyPath ? startRemoteApproval({ policyDir: path.dirname(policyPath), stateDir, code }) : false;
        const window = openApprovalWindow({ stateDir, lang: terminalLanguage() });
        return window || remote;
      },
      localBinExists: localBinChecker(input?.cwd),
      agent
    });
  } catch {
    response = hookFailure(agent, input);
  }
  if (answered) return;
  answered = true;
  clearTimeout(watchdog);
  const text = hookAnswerText(agent, response);
  if (text !== null) console.log(text);
  return;
}

export async function slackApproverCommand(args) {
  const configPath = getFlag(args, '--config');
  if (!configPath) throw new Error('slack-approver requires --config <file>.');
  const config = parseApproverConfig(JSON.parse((await fs.readFile(configPath, 'utf8')).replace(/^\uFEFF/, '')));
  if (config.codeFile) {
    // The hook protects the code file only at this one place, next to the config
    // (and the install policy).
    const expected = path.resolve(path.dirname(path.resolve(configPath)), CODE_FILE_NAME);
    if (path.resolve(config.codeFile) !== expected) {
      throw new Error(`codeFile must be ${expected}, next to the approver config, where the hook protects it.`);
    }
  }
  if (config.passkeyFile) {
    const expected = path.resolve(path.dirname(path.resolve(configPath)), PASSKEY_FILE_NAME);
    if (path.resolve(config.passkeyFile) !== expected) {
      throw new Error(`passkeyFile must be ${expected}, next to the approver config, where the hook protects it.`);
    }
  }
  if (hasFlag(args, '--setup-passkey')) {
    await setupPasskey(config, args);
    return;
  }
  if (hasFlag(args, '--setup-code')) {
    const t = TERMINAL_TEXT[terminalLanguage()];
    if (!config.codeFile) throw new Error(t.setupNeedsCodeFile);
    // The secret is shown once; an agent that saw it could approve anything.
    if (!process.stdin.isTTY || !process.stdout.isTTY) throw new Error(t.setupNotTerminal);
    const agentShell = agentShellVariable(process.env);
    if (agentShell) throw new Error(t.setupAgentShell(agentShell));
    let secret;
    try {
      secret = createCodeSecret(config.codeFile, { replace: hasFlag(args, '--replace') });
    } catch (error) {
      if (error.code === 'EEXIST') throw new Error(t.setupExists);
      throw error;
    }
    const link = `otpauth://totp/TrustDex:approver?secret=${secret}&issuer=TrustDex&algorithm=SHA1&digits=6&period=30`;
    console.log(t.setupScan);
    console.log('');
    console.log(qrToTerminal(encodeQr(link)));
    console.log('');
    console.log(t.setupByHand);
    console.log(`  ${t.setupKey}: ${secret.replace(/(.{4})/g, '$1 ').trim()}`);
    console.log('');
    console.log(t.setupDone);
    return;
  }
  const log = (message) => console.error(`${new Date().toISOString()} ${message}`);
  // Claude Code on Windows keeps its settings under %USERPROFILE%, as in init.
  const windows = process.platform === 'win32';
  const home = windows ? os.homedir() : process.env.HOME || os.homedir();
  const settingsPath = path.join(home, '.claude', 'settings.json');
  // When the hook already runs a newer installed copy (after an update), run that one.
  if (!hasFlag(args, '--once')) {
    const newer = newerInstalledEntry({ home, version: VERSION, settingsPath });
    if (newer) {
      log(`handing over to the installed ${newer}`);
      await handOver(newer);
      return;
    }
  }
  const stateDir = getFlag(args, '--state-dir') || defaultStateDir();
  const store = createApprovalStore(stateDir);
  const codeSecret = config.approveWith !== 'reaction' ? readCodeSecret(config.codeFile) : null;
  const passkeys = config.passkey ? readPasskeys(config.passkeyFile) : [];
  if (config.passkey && !passkeys.length) log('no passkeys registered yet; run --setup-passkey in your own terminal');
  const relay = config.passkey ? passkeyRelay(config.passkey.origin) : null;
  let updater = null;
  if (codeSecret && config.updates !== 'off') {
    try {
      const manifest = JSON.parse(await fs.readFile(path.join(TRUSTDEX_ROOT, 'package.json'), 'utf8'));
      updater = createUpdater({
        // Updates come only from the npm package named trustdex.
        home, version: VERSION, sourceRoot: TRUSTDEX_ROOT, packageName: 'trustdex',
        repository: manifest.repository?.url ?? manifest.repository, gitBash: windows ? findGitBash() : null, settingsPath, log
      });
    } catch (error) {
      log(`update offers are off: ${error.message}`);
    }
  }
  const approver = createSlackApprover({
    store, slack: slackClient(readToken(config.tokenFile)), config, stateDir, codeSecret, passkeys, relay, updater, log
  });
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
    if (approver.handoffEntry) {
      log(`updated; handing over to ${approver.handoffEntry}`);
      await handOver(approver.handoffEntry);
      return;
    }
    await new Promise((resolve) => setTimeout(resolve, config.pollSeconds * 1000));
  }
}

// Runs the approver from another installed copy with the same arguments and waits
// for it, so whatever started this one (a launch agent, a scheduled task) keeps
// one approver running and sees it stop when that one stops.
async function handOver(entry) {
  const { spawn } = await import('node:child_process');
  const child = spawn(process.execPath, [entry, ...process.argv.slice(2)], { stdio: 'inherit', windowsHide: true });
  const forward = (signal) => child.kill(signal);
  process.on('SIGINT', forward);
  process.on('SIGTERM', forward);
  const code = await new Promise((resolve) => {
    child.on('error', () => resolve(1));
    child.on('close', (status) => resolve(status ?? 1));
  });
  process.exitCode = code;
}

// Registers a phone passkey: shows a QR code for the setup page, waits for the
// phone to make the passkey with Face ID, checks it, and saves its public key.
async function setupPasskey(config, args, { fetchImpl = globalThis.fetch, waitMs = 5 * 60 * 1000 } = {}) {
  const t = TERMINAL_TEXT[terminalLanguage()];
  if (!config.passkey) throw new Error(t.passkeyNeedsConfig);
  // Whoever registers a passkey can approve anything, so a person does it.
  if (!process.stdin.isTTY || !process.stdout.isTTY) throw new Error(t.passkeyNotTerminal);
  const agentShell = agentShellVariable(process.env);
  if (agentShell) throw new Error(t.passkeyAgentShell(agentShell));
  const existing = readPasskeys(config.passkeyFile);
  const name = String(getFlag(args, '--name') || { darwin: 'Mac', win32: 'Windows' }[process.platform] || 'computer').replace(/[^\p{L}\p{N} ._-]/gu, '').slice(0, 30) || 'computer';
  const requestId = newRequestId();
  const challenge = newChallenge();
  const userId = b64url(crypto.randomBytes(16));
  const link = registrationLink(config.passkey.origin, { requestId, challenge, userId, name });
  console.log(t.passkeyScan);
  console.log('');
  console.log(qrToTerminal(encodeQr(link)));
  console.log('');
  console.log(t.passkeyWaiting);
  const relay = passkeyRelay(config.passkey.origin, fetchImpl);
  const deadline = Date.now() + waitMs;
  while (Date.now() < deadline) {
    await new Promise((resolve) => setTimeout(resolve, 3000));
    let result;
    try {
      result = await relay.fetchResult(requestId);
    } catch {
      continue;
    }
    if (!result) continue;
    const added = verifyRegistration(result, { challenge, origin: config.passkey.origin, rpId: config.passkey.rpId });
    if (existing.some((key) => key.credentialId === added.credentialId)) throw new Error(t.passkeyDuplicate);
    writePasskeys(config.passkeyFile, [...existing, { ...added, name, addedAt: Date.now() }]);
    console.log(t.passkeyDone(name));
    return;
  }
  throw new Error(t.passkeyTimeout);
}

export async function allowOnceCommand(args) {
  const t = TERMINAL_TEXT[terminalLanguage()];
  const stateDir = getFlag(args, '--state-dir') || defaultStateDir();
  const store = createApprovalStore(stateDir);
  if (hasFlag(args, '--list')) {
    const pending = store.listPending();
    if (!pending.length) console.log(t.noneWaiting);
    for (const entry of pending) {
      console.log(`${entry.code}  (${t.expires(new Date(entry.expiresAt).toLocaleTimeString())})`);
      for (const item of entry.summary || []) console.log(summaryLine(item, t));
    }
    return;
  }
  const code = String(args[1] || '').toUpperCase();
  if (!/^[2-9A-HJ-NP-Z]{8}$/.test(code)) throw new Error(t.badCode);
  // Approval must come from a person. Agent shells are not interactive terminals.
  if (!process.stdin.isTTY || !process.stdout.isTTY) {
    throw new Error(t.notTerminal);
  }
  // A terminal can be faked (script, expect, a pty library), so also refuse inside a
  // shell that an AI coding agent started. This is a speed bump, not a proof: the
  // hook separately stops agent commands that mention allow-once.
  const agentShell = agentShellVariable(process.env);
  if (agentShell) {
    throw new Error(t.agentShell(agentShell));
  }
  const entry = store.findPending(code);
  if (!entry) throw new Error(t.noSuchCode);
  console.log(t.stopped);
  for (const item of entry.summary || []) console.log(summaryLine(item, t));
  console.log('');
  console.log(t.warning);
  const keys = Array.isArray(entry.itemKeys) ? entry.itemKeys : [];
  const itemScoped = keys.length > 0;
  const scope = [
    ...(keys.some((key) => !key.startsWith('signal:')) ? [t.scope.packages] : []),
    ...(keys.includes('signal:persistence-change') ? [t.scope.persistence] : []),
    ...(keys.some((key) => key.startsWith('signal:remote-'))
      ? [t.scope.remote([...new Set(keys.filter((key) => key.startsWith('signal:remote-')).map((key) => displayText(key.split('@')[1], MAX_DISPLAY_NAME)))].join(', '))]
      : [])
  ].join(t.scope.join);
  // A terminal and the agent-shell check can both be faked by code the agent runs.
  // Once phone codes are set up, a terminal approval also needs the current code from
  // the person's phone, which the agent does not have.
  const codeFile = terminalCodeFile();
  if (codeKeyExists(codeFile)) {
    const secret = readCodeSecret(codeFile);
    const now = Date.now();
    const codeState = readTerminalCodeState(stateDir);
    codeState.failures = codeState.failures.filter((time) => time > now - 3_600_000);
    if (codeState.failures.length >= TERMINAL_CODE_FAILURES_PER_HOUR) throw new Error(t.codeLocked);
    process.stdout.write(itemScoped ? t.askCodeScoped(scope) : t.askCodeExact);
    const answer = (await readLine()).replace(/\s+/g, '');
    process.stdin.pause();
    const step = /^\d{6}$/.test(answer) ? matchTotp(secret, answer, now) : null;
    if (step === null || step <= lastUsedCodeStep(stateDir)) {
      codeState.failures.push(now);
      writeTerminalCodeState(stateDir, codeState);
      console.log(t.codeWrong);
      process.exitCode = 1;
      return;
    }
    codeState.lastCodeStep = step;
    writeTerminalCodeState(stateDir, codeState);
  } else {
    process.stdout.write(itemScoped ? t.askScoped(scope) : t.askExact);
    const answer = await readLine();
    process.stdin.pause();
    if (!t.yes.includes(answer.toLowerCase())) {
      console.log(t.notApproved);
      process.exitCode = 1;
      return;
    }
  }
  store.approve(code);
  console.log(itemScoped ? t.approvedScoped(scope) : t.approvedExact);
  return;
}
