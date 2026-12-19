import { constants, readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { randomUUID } from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';
import process from 'node:process';

import { parseStrictJson } from '../canonical.mjs';
import { getPolicyPack, mergePolicy, validatePolicyOverlay } from '../policy-packs.mjs';
import { parseTrustStore } from '../provenance.mjs';
import { createDecisionReport } from '../decisions.mjs';
import { parseEd25519PublicKeyPem, parseKeysetText } from '../keyset.mjs';

// Read the version from the package manifest so --version cannot drift from releases.
export const TRUSTDEX_ROOT = path.resolve(fileURLToPath(new URL('../..', import.meta.url)));

export const VERSION = JSON.parse(readFileSync(new URL('../../package.json', import.meta.url), 'utf8')).version;

// JSON.parse messages can quote part of the input, which may be a credential.
export class InvalidJsonError extends SyntaxError {}

// Inspected inputs are configuration files; a larger one is refused before it is read.
export const MAX_INPUT_BYTES = 16 * 1024 * 1024;

// Invalid UTF-8 is refused: decoding would turn it into U+FFFD and hide what another
// reader sees. A byte-order mark is kept so each format decides whether it is allowed.
export async function readInputText(file) {
  const handle = await fs.open(file, 'r');
  let bytes;
  try {
    if ((await handle.stat()).size > MAX_INPUT_BYTES) {
      throw new Error(`${path.basename(file)} is larger than 16 MiB; TrustDex does not inspect inputs this large.`);
    }
    // A pipe or device reports size 0, so the limit is also enforced while reading.
    const chunks = [];
    let total = 0;
    const chunk = Buffer.alloc(64 * 1024);
    for (;;) {
      let bytesRead;
      try {
        ({ bytesRead } = await handle.read(chunk, 0, chunk.length, null));
      } catch (error) {
        // macOS shares a non-blocking stdin descriptor through /dev/stdin.
        if (error.code !== 'EAGAIN') throw error;
        await new Promise((resolve) => setTimeout(resolve, 10));
        continue;
      }
      if (!bytesRead) break;
      total += bytesRead;
      if (total > MAX_INPUT_BYTES) {
        throw new Error(`${path.basename(file)} is larger than 16 MiB; TrustDex does not inspect inputs this large.`);
      }
      chunks.push(Buffer.from(chunk.subarray(0, bytesRead)));
    }
    bytes = Buffer.concat(chunks, total);
  } finally {
    await handle.close();
  }
  try {
    return new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes);
  } catch {
    throw new Error(`${path.basename(file)} is not valid UTF-8.`);
  }
}

export async function readJson(file) {
  // Windows PowerShell 5.1 writes UTF-8 files with a byte order mark.
  const text = (await readInputText(file)).replace(/^\uFEFF/, '');
  try {
    return parseStrictJson(text);
  } catch (error) {
    if (error instanceof SyntaxError) {
      const detail = error.message.startsWith('Unsupported JSON: ') ? `: ${error.message.slice('Unsupported JSON: '.length)}` : '.';
      throw new InvalidJsonError(`Invalid JSON in ${path.basename(file)}${detail}`);
    }
    throw error;
  }
}

export async function readJsonIfExists(file, fallback = null) {
  try {
    return await readJson(file);
  } catch (error) {
    if (error?.code === 'ENOENT') return fallback;
    throw error;
  }
}

// Check each parent independently: mkdir({recursive:true}) can traverse an
// attacker-controlled symlink before a later lstat() has a chance to reject it.
export async function ensureSafeOutputDirectory(directory) {
  const absolute = path.resolve(directory);
  const root = path.parse(absolute).root;
  let current = root;
  for (const component of absolute.slice(root.length).split(path.sep).filter(Boolean)) {
    current = path.join(current, component);
    try { await fs.mkdir(current); } catch (error) {
      if (error?.code !== 'EEXIST') throw error;
    }
    const entry = await fs.lstat(current);
    // macOS exposes /var and /tmp as OS-managed links into /private.
    // Allow only those exact system links, never symlinks inside a repository.
    const systemLink = process.platform === 'darwin' && entry.isSymbolicLink() &&
      ['/var', '/tmp'].includes(current) &&
      (await fs.realpath(current)) === `/private${current}`;
    if (!systemLink && (!entry.isDirectory() || entry.isSymbolicLink())) {
      throw new Error('Refusing a symlink or non-directory in the output path.');
    }
  }
}

export async function assertRegularOutputTarget(file) {
  try {
    const entry = await fs.lstat(file);
    if (!entry.isFile() || entry.isSymbolicLink()) {
      throw new Error('Refusing to overwrite a symlink or non-regular output file.');
    }
  } catch (error) {
    if (error?.code !== 'ENOENT') throw error;
  }
}

// Atomically replace a regular output file without truncating a pre-existing
// symlink or hardlink target. This preserves keygen's 0600 private-key mode.
export async function writeFileSafe(file, content, options = {}) {
  const resolved = path.resolve(file);
  const directory = path.dirname(resolved);
  await ensureSafeOutputDirectory(directory);
  await assertRegularOutputTarget(resolved);
  const temporary = path.join(directory, `.${path.basename(resolved)}.${randomUUID()}.tmp`);
  const flags = constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | (constants.O_NOFOLLOW || 0);
  let handle;
  try {
    handle = await fs.open(temporary, flags, options.mode ?? 0o644);
    await handle.writeFile(content, { encoding: options.encoding ?? 'utf8' });
    await handle.close();
    handle = null;
    await ensureSafeOutputDirectory(directory);
    await assertRegularOutputTarget(resolved);
    await fs.rename(temporary, resolved);
  } finally {
    if (handle) await handle.close();
    await fs.rm(temporary, { force: true });
  }
}

export function getFlag(args, name) {
  const index = args.indexOf(name);
  if (index < 0) return null;
  const value = args[index + 1];
  if (!value || value.startsWith('--')) throw new Error(`${name} requires a value.`);
  if (args.indexOf(name, index + 1) >= 0) throw new Error(`${name} may be given only once.`);
  return value;
}

export function getFlags(args, name) {
  const values = [];
  for (let index = 0; index < args.length; index += 1) {
    if (args[index] !== name) continue;
    const value = args[index + 1];
    if (!value || value.startsWith('--')) throw new Error(`${name} requires a file path.`);
    values.push(value);
  }
  return values;
}

export function hasFlag(args, name) {
  return args.includes(name);
}

export function getIntegerFlag(args, name, fallback = undefined) {
  const value = getFlag(args, name);
  if (value === null) return fallback;
  if (!/^\d+$/.test(value)) throw new Error(`${name} requires a non-negative integer.`);
  const parsed = Number(value);
  if (!Number.isSafeInteger(parsed)) throw new Error(`${name} exceeds the supported integer range.`);
  return parsed;
}

// Verifying commands take exactly one key source: a pinned --public PEM or a validated
// --keyset allowlist. Returns null when neither is given so callers can name the command.
export async function loadVerifier(args) {
  // "--keyset=x" and "--public=x" are not supported forms; rejecting them keeps a key
  // source from being silently ignored next to another one.
  if (args.some((arg) => /^--(?:keyset|public)=/.test(arg))) {
    throw new Error('Write --public and --keyset as separate arguments: --keyset <file>.');
  }
  const keysetPaths = getFlags(args, '--keyset');
  const publicPaths = getFlags(args, '--public');
  if (keysetPaths.length && publicPaths.length) throw new Error('Use either --public or --keyset, not both.');
  if (keysetPaths.length > 1) throw new Error('--keyset may be given only once.');
  if (publicPaths.length > 1) throw new Error('--public may be given only once.');
  if (keysetPaths.length) return parseKeysetText(await fs.readFile(keysetPaths[0], 'utf8'));
  if (!publicPaths.length) return null;
  // --public takes exactly one SPKI "PUBLIC KEY" block, as key-id and keysets do. Node would
  // derive a public key from a private-key PEM, which invites copying private keys to
  // verifiers, so anything else fails before verification. The error names only the file.
  const pem = await fs.readFile(publicPaths[0], 'utf8');
  parseEd25519PublicKeyPem(pem, path.basename(publicPaths[0]));
  return pem;
}

export function hasVerifier(verifier) {
  return verifier !== null && verifier !== undefined;
}

export function label(action) {
  if (action === 'allow') return 'ALLOW';
  if (action === 'ask') return 'ASK';
  return 'BLOCK';
}

export async function loadPolicy(args) {
  const pack = getPolicyPack(getFlag(args, '--pack') || 'strict');
  const policyPath = getFlag(args, '--policy');
  return policyPath ? mergePolicy(pack, validatePolicyOverlay(await readJson(policyPath))) : pack;
}

export async function loadTrustStore(args) {
  const file = getFlag(args, '--trust-store');
  return file ? parseTrustStore(await readJson(file)) : null;
}

export function printResults(results, asJson = false) {
  if (asJson) {
    console.log(JSON.stringify(results, null, 2));
    return;
  }

  for (const result of results) {
    console.log(`${label(result.action).padEnd(5)} ${result.name}`);
    console.log(`      source: ${JSON.stringify(result.source)}`);
    if (result.fingerprint) console.log(`      fingerprint: ${result.fingerprint}`);
    if (result.provenance) console.log(`      provenance: ${JSON.stringify(result.provenance)}`);
    if (result.signals?.length) console.log(`      signals: ${result.signals.join(', ')}`);
    for (const reason of result.reasons || []) console.log(`      - ${reason}`);
  }
}

// --decisions prints the versioned agent decision contract instead of human output,
// using the same policy object that produced the results.
export async function emitInspection(results, args, policy) {
  if (hasFlag(args, '--decisions')) {
    const report = createDecisionReport(results, { command: args[0], trustdexVersion: VERSION, policy });
    console.log(JSON.stringify(report, null, 2));
    process.exitCode = report.exitCode;
    return;
  }
  printResults(results, hasFlag(args, '--json'));
  setInspectExitCode(results);
}

export const DECISION_COMMANDS = new Set([
  'inspect', 'inspect-claude', 'inspect-devin', 'inspect-gemini', 'inspect-skill', 'inspect-plugin', 'inspect-codex',
  'inspect-claude-settings', 'inspect-claude-settings-stack',
  'inspect-codex-settings', 'inspect-codex-settings-stack', 'inspect-gemini-settings', 'inspect-devin-settings', 'inspect-ide-extensions'
]);

export function setInspectExitCode(results) {
  if (results.some((result) => result.action === 'block')) process.exitCode = 2;
  else if (results.some((result) => result.action === 'ask')) process.exitCode = 1;
}

export function shouldColor(args) {
  return process.env.NO_COLOR === undefined &&
    !args.includes('--no-color') &&
    (args.includes('--color') || (Boolean(process.stdout.isTTY) && process.env.TERM !== 'dumb'));
}
