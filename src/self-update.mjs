// Updates offered by the Slack approver, so a new TrustDex version can be set up
// without typing `trustdex init` in a terminal.
//
// The approver never takes instructions from Slack. It asks npm itself whether a
// newer TrustDex exists, and offers it only when npm's build provenance verifies
// (Sigstore, pinned trust root) and says the package was built from this
// package's own GitHub repository by its publish workflow. The owner approves with
// the phone code or a passkey, never with a reaction. Then the approver downloads
// that exact package, checks it against the registry digest, unpacks it, and runs
// that version's own `init --yes`, which is what `npx trustdex@<version> init` does.
//
// It also notices when the Claude Code hook no longer matches the running version
// (for example an older matcher) and offers to set it up again, the same way.

import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';
import crypto from 'node:crypto';
import { spawn } from 'node:child_process';

import { HOOK_MATCHER, planInit } from './init.mjs';
import { githubRepositorySlug, hasValidRegistryIntegrity, inspectNpmPackage, verifyArtifactBytes } from './provenance-online.mjs';
import { parseJsonLimited } from './safe-json.mjs';

export const UPDATE_WORKFLOW = '.github/workflows/publish.yml';
export const CHECK_EVERY_MS = 6 * 60 * 60 * 1000;
const MAX_TARBALL_BYTES = 20 * 1024 * 1024;
const MAX_UNPACKED_BYTES = 60 * 1024 * 1024;
const MAX_FILES = 2000;
const INIT_TIMEOUT_MS = 120_000;
const VERSION_RE = /^(\d+)\.(\d+)\.(\d+)$/;
const HOOK_MARKER = /trustdex\.mjs['"]?\s+claude-hook/;

export function compareVersions(a, b) {
  const x = VERSION_RE.exec(String(a));
  const y = VERSION_RE.exec(String(b));
  if (!x || !y) return null;
  for (let i = 1; i <= 3; i += 1) {
    const diff = Number(x[i]) - Number(y[i]);
    if (diff) return Math.sign(diff);
  }
  return 0;
}

// The TrustDex hooks in Claude Code settings, or null when the file cannot be read.
export function readTrustdexHooks(settingsPath) {
  let settings;
  try {
    settings = parseJsonLimited(fs.readFileSync(settingsPath, 'utf8'));
  } catch {
    return null;
  }
  const groups = Array.isArray(settings?.hooks?.PreToolUse) ? settings.hooks.PreToolUse : [];
  return groups.flatMap((group) => (Array.isArray(group?.hooks) ? group.hooks : [])
    .filter((hook) => HOOK_MARKER.test(String(hook?.command || '')))
    .map((hook) => ({ matcher: group.matcher, command: String(hook.command), shell: hook.shell ?? null })));
}

const slash = (value) => String(value).replace(/\\/g, '/');
const sameFile = (a, b, windows) => (windows ? slash(a).toLowerCase() === slash(b).toLowerCase() : slash(a) === slash(b));

// The versioned copy a TrustDex hook runs, when it is one that `init` made under home.
export function hookInstall(hook, { home, platform = process.platform }) {
  const match = /^'[^']*'\s+'([^']*)'\s+claude-hook\b/.exec(hook.command);
  if (!match) return null;
  const entry = match[1];
  const found = /[\\/]\.local[\\/]share[\\/]trustdex[\\/](\d+\.\d+\.\d+)[\\/]bin[\\/]trustdex\.mjs$/.exec(entry);
  if (!found) return null;
  const p = platform === 'win32' ? path.win32 : path.posix;
  const expected = p.join(home, '.local', 'share', 'trustdex', found[1], 'bin', 'trustdex.mjs');
  if (!sameFile(entry, expected, platform === 'win32')) return null;
  return { version: found[1], entry: expected, strict: /\s--on-risk\s+deny\b/.test(hook.command) };
}

// The newer installed copy the Claude Code hook already runs, so a running approver
// can hand over to it. Settings are protected from agents by the hook itself.
export function newerInstalledEntry({ home, version, platform = process.platform, settingsPath }) {
  const hooks = readTrustdexHooks(settingsPath) || [];
  if (hooks.length !== 1) return null;
  const install = hookInstall(hooks[0], { home, platform });
  if (!install || compareVersions(install.version, version) !== 1) return null;
  return fs.existsSync(install.entry) ? install.entry : null;
}

// Whether the one TrustDex hook is exactly what this version's init would write.
export function hookMatchesPlan(hook, plan) {
  return hook.matcher === HOOK_MATCHER && hook.command === plan.hookCommand && (hook.shell ?? null) === plan.hookShell;
}

// Reads a .tgz into { relative path -> Buffer } for the files under package/.
// Links, devices, absolute paths and .. are refused.
export function unpackTarball(gzipped) {
  const tar = zlib.gunzipSync(gzipped, { maxOutputLength: MAX_UNPACKED_BYTES });
  const files = new Map();
  let offset = 0;
  let longName = null;
  let paxPath = null;
  while (offset + 512 <= tar.length) {
    const header = tar.subarray(offset, offset + 512);
    if (header.every((byte) => byte === 0)) break;
    const field = (start, length) => header.subarray(start, start + length).toString('utf8').replace(/\0.*$/s, '');
    const size = parseInt(field(124, 12).trim() || '0', 8);
    if (!Number.isSafeInteger(size) || size < 0) throw new Error('Bad package archive.');
    const type = field(156, 1) || '0';
    const prefix = field(345, 155);
    const body = tar.subarray(offset + 512, offset + 512 + size);
    if (body.length !== size) throw new Error('Truncated package archive.');
    offset += 512 + Math.ceil(size / 512) * 512;
    if (type === 'L') {
      longName = body.toString('utf8').replace(/\0.*$/s, '');
      continue;
    }
    if (type === 'x') {
      const found = /(?:^|\n)\d+ path=([^\n]*)\n/.exec(body.toString('utf8'));
      paxPath = found ? found[1] : null;
      continue;
    }
    if (type === 'g') continue;
    const name = paxPath ?? longName ?? (prefix ? `${prefix}/${field(0, 100)}` : field(0, 100));
    longName = null;
    paxPath = null;
    if (type === '5') continue;
    if (type !== '0' && type !== '7') throw new Error('The package archive holds a link or special file.');
    const parts = name.split('/');
    if (parts[0] !== 'package' || parts.length < 2 || parts.some((part) => !part || part === '.' || part === '..' || part.includes('\\') || part.includes(':'))) {
      throw new Error('The package archive holds an unexpected path.');
    }
    files.set(parts.slice(1).join('/'), Buffer.from(body));
    if (files.size > MAX_FILES) throw new Error('The package archive holds too many files.');
  }
  return files;
}

// What init copies from a package into ~/.local/share/trustdex/<version>.
const COPIED = ['bin', 'src', 'package.json', 'LICENSE'];

// Whether a versioned copy holds exactly the package's copied files, byte for byte.
// init keeps a copy that already exists, and those folders are not protected from
// agents, so a copy left there earlier must not be taken for the verified package.
export function copyMatches(installDir, files) {
  const expected = new Map([...files].filter(([relative]) => COPIED.includes(relative.split('/')[0])));
  const found = [];
  const walk = (dir, prefix) => {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const relative = prefix ? `${prefix}/${entry.name}` : entry.name;
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) walk(full, relative);
      else if (entry.isFile()) found.push(relative);
      else throw new Error('link');
      if (found.length > MAX_FILES) throw new Error('too many files');
    }
  };
  try {
    walk(installDir, '');
    return found.length === expected.size &&
      found.every((relative) => expected.has(relative) && fs.readFileSync(path.join(installDir, ...relative.split('/'))).equals(expected.get(relative)));
  } catch {
    return false;
  }
}

async function download(url, fetchImpl) {
  const response = await fetchImpl(url, { redirect: 'error', signal: AbortSignal.timeout(60_000), headers: { 'User-Agent': 'trustdex' } });
  if (!response?.ok) throw new Error(`download failed (HTTP ${response?.status ?? 'unknown'})`);
  const declared = Number(response.headers?.get?.('content-length'));
  if (declared > MAX_TARBALL_BYTES) throw new Error('package is too large');
  const bytes = Buffer.from(await response.arrayBuffer());
  if (bytes.length > MAX_TARBALL_BYTES) throw new Error('package is too large');
  return bytes;
}

function runInit(entry, { strict, env, timeoutMs = INIT_TIMEOUT_MS }) {
  return new Promise((resolve) => {
    const child = spawn(process.execPath, [entry, 'init', '--yes', ...(strict ? ['--strict'] : [])], {
      stdio: ['ignore', 'ignore', 'pipe'], env, windowsHide: true
    });
    let stderr = '';
    child.stderr.on('data', (chunk) => { stderr = (stderr + chunk).slice(-400); });
    const timer = setTimeout(() => child.kill(), timeoutMs);
    child.on('error', (error) => { clearTimeout(timer); resolve({ ok: false, reason: error.message }); });
    child.on('close', (status) => {
      clearTimeout(timer);
      resolve(status === 0 ? { ok: true } : { ok: false, reason: stderr.trim().split('\n').pop() || `init exited with ${status}` });
    });
  });
}

// home, version, sourceRoot (the running copy), packageName, repository (owner/name),
// platform, gitBash, settingsPath.
export function createUpdater({
  home, version, sourceRoot, packageName, repository, platform = process.platform, gitBash = null,
  settingsPath = (platform === 'win32' ? path.win32 : path.posix).join(home, '.claude', 'settings.json'),
  fetchImpl = globalThis.fetch, inspect = inspectNpmPackage, init = runInit, env = process.env, log = () => {}
}) {
  const expectedRepository = githubRepositorySlug(repository);
  if (!expectedRepository) throw new Error('This TrustDex copy names no GitHub repository to check updates against.');

  // The one TrustDex hook, or null when there is none or several (then it is left to a person).
  function currentHook() {
    const hooks = readTrustdexHooks(settingsPath);
    return hooks && hooks.length === 1 ? hooks[0] : null;
  }

  return {
    repository: expectedRepository,

    async check() {
      const hook = currentHook();
      // No hook means init was never run here, or was undone on purpose.
      if (!hook) return null;
      const install = hookInstall(hook, { home, platform });
      const strict = install?.strict ?? /\s--on-risk\s+deny\b/.test(hook.command);

      let observation = null;
      try {
        observation = await inspect(packageName, { fetchImpl });
      } catch (error) {
        log(`update check failed: ${error.message}`);
      }
      const latest = observation?.evidence?.latestVersion;
      const provenance = observation?.evidence?.buildProvenance;
      const integrity = observation?.evidence?.artifact?.integrity;
      if (latest && compareVersions(latest, version) === 1) {
        if (provenance?.status === 'matched' && provenance.signatureVerified === true &&
            provenance.sourceRepository === expectedRepository && provenance.workflowPath === UPDATE_WORKFLOW &&
            hasValidRegistryIntegrity(integrity) && String(integrity).includes('sha512-')) {
          return { kind: 'update', version: latest, from: version, integrity: String(integrity), strict };
        }
        log(`v${latest} is on npm but its build provenance did not verify; not offering it`);
      }

      // Same version: offer to set the hook up again when it differs from what init writes.
      let plan;
      try {
        plan = planInit({ home, sourceRoot, version, nodePath: process.execPath, onRisk: strict ? 'deny' : 'ask', platform, gitBash });
      } catch {
        return null;
      }
      // Only from the copy init made, so the repair does not install a working tree.
      if (!sameFile(path.resolve(sourceRoot), plan.installDir, platform === 'win32')) return null;
      if (install && compareVersions(install.version, version) === 1) return null;
      if (hookMatchesPlan(hook, plan)) return null;
      return { kind: 'repair', version, from: install?.version ?? null, strict };
    },

    // Returns { ok, reason? }.
    async apply(offer) {
      if (offer.kind === 'repair') {
        if (offer.version !== version) return { ok: false, reason: 'version changed' };
        return init(path.join(sourceRoot, 'bin', 'trustdex.mjs'), { strict: offer.strict, env });
      }
      if (offer.kind !== 'update' || compareVersions(offer.version, version) !== 1) return { ok: false, reason: 'not a newer version' };
      const staging = path.join(home, '.local', 'share', 'trustdex', `.update-${offer.version}-${crypto.randomBytes(4).toString('hex')}`);
      try {
        const url = `https://registry.npmjs.org/${encodeURIComponent(packageName)}/-/${packageName}-${offer.version}.tgz`;
        const bytes = await download(url, fetchImpl);
        verifyArtifactBytes({ subject: packageName, evidence: { artifact: { registryType: 'npm', identifier: packageName, version: offer.version, integrity: offer.integrity } } }, bytes);
        const files = unpackTarball(bytes);
        const manifest = parseJsonLimited(files.get('package.json')?.toString('utf8') || '{}');
        if (manifest.name !== packageName || manifest.version !== offer.version || !files.has('bin/trustdex.mjs')) {
          return { ok: false, reason: 'the package does not match the offered version' };
        }
        const installDir = path.join(home, '.local', 'share', 'trustdex', offer.version);
        const differs = 'a copy of that version already on this computer differs from the npm package';
        if (fs.existsSync(installDir) && !copyMatches(installDir, files)) return { ok: false, reason: differs };
        for (const [relative, content] of files) {
          const target = path.join(staging, ...relative.split('/'));
          fs.mkdirSync(path.dirname(target), { recursive: true, mode: 0o700 });
          fs.writeFileSync(target, content, { mode: 0o600, flag: 'wx' });
        }
        const result = await init(path.join(staging, 'bin', 'trustdex.mjs'), { strict: offer.strict, env });
        if (!result.ok) return result;
        if (!copyMatches(installDir, files)) return { ok: false, reason: differs };
        const hook = currentHook();
        const installed = hook && hookInstall(hook, { home, platform });
        if (!installed || installed.version !== offer.version) return { ok: false, reason: 'the hook was not updated' };
        return { ok: true, entry: installed.entry };
      } catch (error) {
        return { ok: false, reason: String(error.message || error).slice(0, 200) };
      } finally {
        fs.rmSync(staging, { recursive: true, force: true });
      }
    }
  };
}
