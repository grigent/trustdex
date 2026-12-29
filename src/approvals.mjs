// One-time approvals for actions the hook stopped.
//
// A stopped action gets a short code. A person approves it with
// `trustdex allow-once <code>` in their own terminal; the CLI refuses to approve
// without an interactive terminal, so an agent's non-interactive shell cannot
// approve on the user's behalf, and the hook separately blocks agent commands
// that mention `trustdex allow-once` or touch this state directory.
//
// An approval is bound to the SHA-256 digest of the exact tool call, lasts an
// hour, and is consumed by its first use.

import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

export const PENDING_TTL_MS = 60 * 60 * 1000;
export const APPROVAL_TTL_MS = 60 * 60 * 1000;
export const ITEM_APPROVAL_TTL_MS = 24 * 60 * 60 * 1000;
export const SIGNAL_APPROVAL_TTL_MS = 60 * 60 * 1000;
const MAX_ENTRIES = 100;
const CODE_ALPHABET = '23456789ABCDEFGHJKLMNPQRSTUVWXYZ';
const CODE_RE = /^[2-9A-HJ-NP-Z]{8}$/;

// Signals that may never receive a reusable same-day approval.
const TODAY_DISALLOWED_SIGNALS = new Set([
  'guard-tamper',
  'unparseable-guarded-command',
  'known-malicious-release',
  'known-malicious-skill',
  'malicious-skill',
  'unreviewed-script'
]);

// Local midnight at the end of the calendar day containing timeMs.
export function endOfLocalDay(timeMs = Date.now()) {
  const date = new Date(timeMs);
  date.setHours(24, 0, 0, 0);
  return date.getTime();
}

export function canApproveToday(entry) {
  const items = Array.isArray(entry?.summary) ? entry.summary : [];
  if (!items.length) return false;
  return !items.some((item) => Array.isArray(item?.signals) && item.signals.some((signal) => TODAY_DISALLOWED_SIGNALS.has(signal)));
}

export function defaultStateDir(home = os.homedir()) {
  return path.join(home, '.config', 'trustdex', 'state');
}

function ensureDir(dir) {
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const stat = fs.lstatSync(dir);
  if (!stat.isDirectory() || stat.isSymbolicLink()) throw new Error('TrustDex state directory must be a real directory.');
  if ((stat.mode & 0o077) !== 0) fs.chmodSync(dir, 0o700);
}

// Open once (refusing symlinks where the platform supports it) and check and read
// through the same descriptor, so the file cannot be swapped between the check
// and the read.
function readEntries(file) {
  let fd;
  try {
    fd = fs.openSync(file, fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW ?? 0));
  } catch (error) {
    if (error.code === 'ENOENT') return [];
    if (error.code === 'ELOOP') throw new Error('TrustDex state file must be a regular file.');
    throw error;
  }
  try {
    if (!fs.fstatSync(fd).isFile()) throw new Error('TrustDex state file must be a regular file.');
    const parsed = JSON.parse(fs.readFileSync(fd, 'utf8'));
    if (!Array.isArray(parsed)) throw new Error('TrustDex state file is invalid.');
    return parsed.filter((entry) => entry && typeof entry === 'object' && typeof entry.digest === 'string');
  } finally {
    fs.closeSync(fd);
  }
}

function writeEntries(file, entries) {
  const temporary = `${file}.${process.pid}.${crypto.randomBytes(4).toString('hex')}.tmp`;
  fs.writeFileSync(temporary, `${JSON.stringify(entries.slice(-MAX_ENTRIES), null, 2)}\n`, { mode: 0o600, flag: 'wx' });
  fs.renameSync(temporary, file);
}

function newCode() {
  return Array.from({ length: 8 }, () => CODE_ALPHABET[crypto.randomInt(CODE_ALPHABET.length)]).join('');
}

export function actionDigest(toolName, toolInput) {
  const canonical = (value) => {
    if (Array.isArray(value)) return value.map(canonical);
    if (value && typeof value === 'object') {
      return Object.fromEntries(Object.keys(value).sort().map((key) => [key, canonical(value[key])]));
    }
    return value;
  };
  return crypto.createHash('sha256').update(JSON.stringify(canonical({ toolName, toolInput }))).digest('hex');
}

export function createApprovalStore(stateDir = defaultStateDir(), { now = () => Date.now() } = {}) {
  const pendingFile = path.join(stateDir, 'pending.json');
  const approvedFile = path.join(stateDir, 'approved.json');
  const live = (entries) => entries.filter((entry) => Number(entry.expiresAt) > now());

  return {
    stateDir,

    // Records a stopped action and returns its approval code. The summary holds
    // only item names and signals, never command text or file contents.
    // itemKeys, when given, make the approval cover those exact package versions
    // and signals for a day instead of one exact tool call.
    // context (optional): which agent asked and in which folder, shown on this computer only.
    recordPending(digest, summary, itemKeys = null, context = null) {
      ensureDir(stateDir);
      const entries = live(readEntries(pendingFile)).filter((entry) => entry.digest !== digest);
      const code = newCode();
      const keys = Array.isArray(itemKeys) && itemKeys.length ? [...new Set(itemKeys.map(String))].sort() : null;
      const where = context && typeof context === 'object' ? { ...(context.agent ? { agent: String(context.agent) } : {}), ...(context.cwd ? { cwd: String(context.cwd) } : {}) } : null;
      entries.push({ code, digest, summary, ...(keys ? { itemKeys: keys } : {}), ...(where && Object.keys(where).length ? { context: where } : {}), createdAt: now(), expiresAt: now() + PENDING_TTL_MS });
      writeEntries(pendingFile, entries);
      return code;
    },

    listPending() {
      return live(readEntries(pendingFile)).map(({ code, summary, expiresAt, context }) => ({ code, summary, expiresAt, ...(context ? { context } : {}) }));
    },

    findPending(code) {
      if (!CODE_RE.test(String(code))) return null;
      return live(readEntries(pendingFile)).find((entry) => entry.code === code) || null;
    },

    // Drops a stopped action without approving it, so it stays stopped.
    decline(code) {
      if (!CODE_RE.test(String(code))) return false;
      const pending = live(readEntries(pendingFile));
      const rest = pending.filter((entry) => entry.code !== code);
      if (rest.length === pending.length) return false;
      writeEntries(pendingFile, rest);
      return true;
    },

    approve(code, { scope = 'once' } = {}) {
      if (scope !== 'once' && scope !== 'today') return null;
      ensureDir(stateDir);
      const pending = live(readEntries(pendingFile));
      const entry = pending.find((candidate) => candidate.code === code);
      if (!entry) return null;
      if (scope === 'today' && !canApproveToday(entry)) return null;
      const at = now();
      const approved = live(readEntries(approvedFile)).filter((candidate) => candidate.digest !== entry.digest);
      let approvedExpiresAt;
      if (scope === 'today') {
        // Bound strictly to this exact digest (command, script content, and folder) until local midnight.
        approvedExpiresAt = endOfLocalDay(at);
        approved.push({ digest: entry.digest, summary: entry.summary, reusable: true, approvedAt: at, expiresAt: approvedExpiresAt });
      } else {
        const keys = Array.isArray(entry.itemKeys) ? entry.itemKeys : [];
        if (!keys.length) {
          approvedExpiresAt = at + APPROVAL_TTL_MS;
          approved.push({ digest: entry.digest, summary: entry.summary, approvedAt: at, expiresAt: approvedExpiresAt });
        }
        // Package versions are covered for a day; kinds of maintenance work
        // (signal:...) only for an hour.
        const packageKeys = keys.filter((key) => !key.startsWith('signal:'));
        const signalKeys = keys.filter((key) => key.startsWith('signal:'));
        if (packageKeys.length) {
          approvedExpiresAt = at + ITEM_APPROVAL_TTL_MS;
          approved.push({ digest: entry.digest, summary: entry.summary, itemKeys: packageKeys, approvedAt: at, expiresAt: approvedExpiresAt });
        }
        if (signalKeys.length) {
          approvedExpiresAt = approvedExpiresAt ? Math.min(approvedExpiresAt, at + SIGNAL_APPROVAL_TTL_MS) : at + SIGNAL_APPROVAL_TTL_MS;
          approved.push({ digest: entry.digest, summary: entry.summary, itemKeys: signalKeys, approvedAt: at, expiresAt: at + SIGNAL_APPROVAL_TTL_MS });
        }
      }
      writeEntries(approvedFile, approved);
      writeEntries(pendingFile, pending.filter((candidate) => candidate !== entry));
      return { ...entry, scope, approvedExpiresAt };
    },

    // Returns true when an approval covers this action: a same-day exact-call approval
    // stays valid until local midnight for that exact digest only; a one-time approval
    // is used up; package approvals stay valid for a day and cover any call whose
    // findings are all among the approved package versions and signals.
    consume(digest, itemKeys = []) {
      let approved;
      try {
        approved = live(readEntries(approvedFile));
      } catch {
        return false;
      }
      if (approved.some((entry) => entry.digest === digest && !entry.itemKeys && entry.reusable === true)) {
        return true;
      }
      const index = approved.findIndex((entry) => entry.digest === digest && !entry.itemKeys && !entry.reusable);
      if (index >= 0) {
        approved.splice(index, 1);
        writeEntries(approvedFile, approved);
        return true;
      }
      if (!Array.isArray(itemKeys) || !itemKeys.length) return false;
      const covered = new Set(approved.flatMap((entry) => (Array.isArray(entry.itemKeys) ? entry.itemKeys : [])));
      return itemKeys.every((key) => covered.has(key));
    }
  };
}
