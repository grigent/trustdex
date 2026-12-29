// Protected paths and path classification for the agent guard.

import fs from 'node:fs';
import os from 'node:os';
import nodePath from 'node:path';

// Shell commands and tool paths are matched with POSIX semantics on every
// platform. Windows paths (C:\Users\x) are first turned into /C:/Users/x so the
// same rules apply to them.
const path = nodePath.posix;

export function toPosix(value) {
  const forward = String(value).replace(/\\/g, '/');
  return /^[A-Za-z]:\//.test(forward) ? `/${forward}` : forward;
}

// ------------------------------------------------------------ paths

export function guardPaths({ home: rawHome = os.homedir(), trustdexRoot: rawRoot = null, policyPath: rawPolicy = null, stateDir: rawState = null, secretPaths = [], platform = process.platform } = {}) {
  const home = canonicalGuardPath(rawHome, { home: rawHome, platform });
  const absolute = (value) => canonicalGuardPath(value, { home: rawHome, cwd: process.cwd(), platform });
  const trustdexRoot = rawRoot ? absolute(rawRoot) : null;
  const policyPath = rawPolicy ? absolute(rawPolicy) : null;
  const stateDir = rawState ? absolute(rawState) : null;
  // Not path.join: it would fold the leading "//" of a UNC home into "/".
  const h = (rel) => `${home.replace(/\/+$/, '')}/${rel}`;
  return {
    config: [
      h('.claude/settings.json'), h('.claude/settings.local.json'), h('.claude.json'),
      h('.claude/hooks/'), h('.codex/config.toml'), h('.gemini/settings.json'), h('.cursor/mcp.json'),
      '/Library/Application Support/ClaudeCode/', '/etc/claude-code/', '/C:/Program Files/ClaudeCode/',
      // Grok Build: its config (MCP servers, `[compat.claude] hooks = false` turns off
      // the Claude hooks it loads), its own hooks, folder trust, and policy files.
      // It also loads Cursor hooks from ~/.cursor/hooks.json.
      h('.grok/config.toml'), h('.grok/hooks/'), h('.grok/trusted_folders.toml'),
      h('.grok/requirements.toml'), h('.grok/managed_config.toml'), '/etc/grok/', h('.cursor/hooks.json'),
      // Cursor's system-wide hooks, which run before the user's own.
      '/etc/cursor/hooks.json', '/Library/Application Support/Cursor/hooks.json', '/C:/ProgramData/Cursor/hooks.json',
      // Installed Claude Code plugins and Gemini CLI extensions bring their own hooks
      // and MCP servers, which load in every session.
      h('.claude/plugins/'), h('.gemini/extensions/'),
      // Codex and Devin CLI run the command hooks listed in these files.
      h('.codex/hooks.json'), '/etc/codex/', h('.config/devin/config.json'), h('AppData/Roaming/devin/config.json'),
      ...(trustdexRoot ? [trustdexRoot + path.sep] : []),
      ...(policyPath ? [policyPath] : []),
      ...(stateDir ? [stateDir + path.sep] : [])
    ],
    // Project-level files matched by name wherever they are.
    configNames: [/(^|\/)\.claude\/settings(\.local)?\.json$/i, /(^|\/)\.mcp\.json$/i, /(^|\/)\.claude\/hooks\//i, /(^|\/)\.codex\/config\.toml$/i,
      /(^|\/)\.grok\/config\.toml$/i, /(^|\/)\.grok\/hooks\//i, /(^|\/)\.cursor\/hooks\.json$/i,
      // Gemini CLI also loads a project's .gemini/settings.json, hooks included; worms
      // plant a SessionStart hook there next to the Claude one.
      /(^|\/)\.gemini\/settings\.json$/i, /(^|\/)\.gemini\/extensions\//i,
      /(^|\/)\.codex\/hooks\.json$/i, /(^|\/)\.devin\/(?:hooks\.v1|config|config\.local)\.json$/i],
    secrets: [
      h('.ssh/id_*'), h('.ssh/*.pem'), h('.ssh/*_key'), h('.aws/credentials'), h('.aws/sso/cache/'),
      h('.config/gh/hosts.yml'), h('.npmrc'), h('.yarnrc.yml'), h('.pypirc'), h('.netrc'), h('.git-credentials'),
      h('.docker/config.json'), h('.kube/config'), h('.config/gcloud/'), h('.azure/'), h('.gnupg/'),
      h('.cloudflared/'), h('.wrangler/config/'), h('.config/op/'), h('.claude/.credentials.json'),
      h('.codex/auth.json'), h('Library/Keychains/'), h('Library/Cookies/'),
      h('Library/Application Support/Google/Chrome/*/Login Data'), h('Library/Application Support/Google/Chrome/*/Cookies'),
      h('Library/Application Support/Firefox/Profiles/'), h('Library/Application Support/BraveSoftware/'),
      h('Library/Application Support/Microsoft Edge/'), h('Library/Safari/'),
      // Windows: browser logins and cookies, the credential vault, DPAPI keys,
      // and the GitHub CLI and gcloud credentials kept under AppData.
      h('AppData/Local/Google/Chrome/User Data/*/Login Data'), h('AppData/Local/Google/Chrome/User Data/*/Cookies'),
      h('AppData/Local/Google/Chrome/User Data/*/Network/Cookies'), h('AppData/Local/Google/Chrome/User Data/Local State'),
      h('AppData/Local/Microsoft/Edge/User Data/*/Login Data'), h('AppData/Local/Microsoft/Edge/User Data/*/Cookies'),
      h('AppData/Local/Microsoft/Edge/User Data/*/Network/Cookies'), h('AppData/Local/Microsoft/Edge/User Data/Local State'),
      h('AppData/Local/BraveSoftware/'), h('AppData/Roaming/Mozilla/Firefox/Profiles/'),
      h('AppData/Local/Microsoft/Credentials/'), h('AppData/Roaming/Microsoft/Credentials/'),
      h('AppData/Local/Microsoft/Vault/'), h('AppData/Roaming/Microsoft/Protect/'),
      h('AppData/Roaming/GitHub CLI/hosts.yml'), h('AppData/Roaming/gcloud/'),
      // AI agent logins: Gemini CLI OAuth tokens and GitHub Copilot sign-ins.
      h('.gemini/oauth_creds.json'), h('.gemini/google_accounts.json'), h('.gemini/mcp-oauth-tokens.json'),
      h('.config/github-copilot/hosts.json'), h('.config/github-copilot/apps.json'),
      h('AppData/Local/github-copilot/hosts.json'), h('AppData/Local/github-copilot/apps.json'),
      // Developer tokens: AWS profiles, Terraform, Cargo, RubyGems, hub, and the
      // Cloudflare (wrangler), Vercel and Netlify CLI logins on each platform.
      h('.aws/config'), h('.terraform.d/credentials.tfrc.json'), h('AppData/Roaming/terraform.d/credentials.tfrc.json'),
      h('.cargo/credentials'), h('.cargo/credentials.toml'), h('.gem/credentials'), h('.config/hub'),
      h('.config/.wrangler/config/'), h('Library/Preferences/.wrangler/config/'), h('AppData/Roaming/xdg.config/.wrangler/config/'),
      h('.vercel/auth.json'), h('.now/auth.json'), h('.local/share/com.vercel.cli/auth.json'),
      h('Library/Application Support/com.vercel.cli/auth.json'), h('AppData/Roaming/xdg.data/com.vercel.cli/auth.json'),
      h('.netlify/config.json'), h('.config/netlify/config.json'), h('Library/Preferences/netlify/config.json'),
      h('AppData/Roaming/netlify/Config/config.json'),
      ...secretPaths.map((entry) => absolute(entry) + (/[\\/]$/.test(entry) ? path.sep : ''))
    ],
    secretNames: [/(^|\/)\.codex[^/]*\/auth\.json$/i, /(^|\/)id_(rsa|ecdsa|ed25519|dsa)$/i],
    persistence: [
      h('Library/LaunchAgents/'), '/Library/LaunchAgents/', '/Library/LaunchDaemons/', '/etc/cron.d/',
      '/etc/crontab', '/etc/profile', '/etc/zshrc', '/etc/bashrc',
      ...['.zshrc', '.zshenv', '.zprofile', '.zlogin', '.bashrc', '.bash_profile', '.bash_login', '.profile', '.config/fish/config.fish', '.xprofile', '.xinitrc', '.xsession', '.xsessionrc'].map(h),
      h('.config/autostart/'), h('.config/systemd/user/'),
      // SSH runs ~/.ssh/rc at every login and ProxyCommand or LocalCommand from its
      // config; authorized_keys decides who can log in. Global git config can make git
      // run a program on every command.
      h('.ssh/authorized_keys'), h('.ssh/authorized_keys2'), h('.ssh/rc'), h('.ssh/config'),
      h('.gitconfig'), h('.config/git/config'), '/etc/gitconfig', '/etc/ssh/sshrc',
      // Windows: the Startup folders run their contents at every sign-in.
      h('AppData/Roaming/Microsoft/Windows/Start Menu/Programs/Startup/'),
      '/C:/ProgramData/Microsoft/Windows/Start Menu/Programs/StartUp/'
    ],
    // Git hooks run code on every commit, checkout or push. PowerShell profiles
    // (also under a OneDrive-redirected Documents folder) run in every new shell.
    // A VS Code workspace task can run when its folder is opened (runOn: folderOpen),
    // from .vscode/tasks.json or the "tasks" section of a .code-workspace file.
    persistenceNames: [/(^|\/)\.git\/hooks\/[^/]+$/i, /(^|\/)Documents\/(?:Windows)?PowerShell\/[^/]*profile\.ps1$/i,
      /(^|\/)\.vscode\/tasks\.json$/i, /\.code-workspace$/i,
      // A repository's own git config can also make git run a program (core.fsmonitor, hooksPath).
      /(^|\/)\.git\/config$/i]
  };
}

function expandHome(value, home) {
  return String(value)
    .replace(/^~(?=\/|$)/, home)
    .replace(/^\$HOME(?=\/|$)/, home)
    .replace(/^\$\{HOME\}(?=\/|$)/, home);
}

function globToRegExp(pattern) {
  const escaped = pattern.replace(/[.+^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '[^/]*');
  return new RegExp(`^${escaped}$`, 'i');
}

// The protected entry a path matched, written from the home folder (~/...), for the
// person deciding. It comes from TrustDex's own list, never from the command.
function matchedEntry(file, patterns, names = []) {
  const lower = file.toLowerCase();
  for (const rawPattern of patterns) {
    const pattern = toPosix(rawPattern);
    if (pattern.endsWith(path.sep)) {
      if (lower.startsWith(pattern.toLowerCase()) || `${lower}${path.sep}` === pattern.toLowerCase()) return pattern;
    } else if (pattern.includes('*')) {
      if (globToRegExp(pattern).test(file)) return pattern;
    } else if (lower === pattern.toLowerCase()) {
      return pattern;
    }
  }
  const name = names.find((re) => re.test(file));
  return name ? (/id_\(/.test(name.source) ? '~/.ssh/id_*' : '~/.codex/auth.json') : null;
}

function heldEntry(folder, patterns) {
  const clean = folder.replace(/\/+$/, '');
  if (!path.isAbsolute(clean)) return null;
  const base = clean === '' ? '/' : `${clean}/`;
  for (const rawPattern of patterns) {
    const posix = toPosix(rawPattern);
    const star = posix.search(/[*?[]/);
    const prefix = star < 0 ? posix : posix.slice(0, posix.lastIndexOf('/', star) + 1);
    if (prefix.toLowerCase().startsWith(base.toLowerCase()) || `${prefix.replace(/\/+$/, '')}/`.toLowerCase() === base.toLowerCase()) {
      return posix;
    }
  }
  return null;
}

export function protectedEntry(file, paths, { cwd = null, home = os.homedir(), platform = process.platform, kind = null } = {}) {
  if (typeof file !== 'string' || !file) return null;
  const resolved = canonicalGuardPath(file, { cwd, home, platform });
  const homePath = canonicalGuardPath(home, { home, platform }).replace(/\/+$/, '');
  const format = (entry) => (entry.toLowerCase().startsWith(`${homePath.toLowerCase()}/`) ? `~/${entry.slice(homePath.length + 1)}` : entry);
  const categories = {
    secret: [paths.secrets, paths.secretNames],
    config: [paths.config, paths.configNames],
    persistence: [paths.persistence, paths.persistenceNames || []]
  };
  const order = kind && categories[kind]
    ? [kind, ...Object.keys(categories).filter((k) => k !== kind)]
    : ['secret', 'config', 'persistence'];
  for (const key of order) {
    const [patterns, names] = categories[key];
    const entry = matchedEntry(resolved, patterns || [], names || []);
    if (entry) return format(entry);
  }
  const star = resolved.search(/[*?[]/);
  const folder = star < 0 ? resolved : (resolved.lastIndexOf('/', star) <= 0 ? '/' : resolved.slice(0, resolved.lastIndexOf('/', star)));
  for (const key of order) {
    const [patterns] = categories[key];
    const entry = heldEntry(folder, patterns || []);
    if (entry) return format(entry);
  }
  return null;
}

function matchesAny(file, patterns, names = []) {
  const lower = file.toLowerCase();
  for (const rawPattern of patterns) {
    const pattern = toPosix(rawPattern);
    if (pattern.endsWith(path.sep)) {
      if (lower.startsWith(pattern.toLowerCase()) || `${lower}${path.sep}` === pattern.toLowerCase()) return true;
    } else if (pattern.includes('*')) {
      if (globToRegExp(pattern).test(file)) return true;
    } else if (lower === pattern.toLowerCase()) {
      return true;
    }
  }
  return names.some((re) => re.test(file));
}

// Spellings that name the same file as a plain absolute path. Win32 namespace prefixes
// (\\?\C:\x, \\.\C:\x, \??\C:\x), \\?\UNC\host\share, and this computer's
// administrative shares (\\localhost\C$\x) become drive or UNC paths.
function windowsPath(value) {
  return value
    .replace(/^(?:\/\/[?.]\/|\/\?\?\/)(?=[A-Za-z]:(?:\/|$))/, '')
    .replace(/^(?:\/\/[?.]\/|\/\?\?\/)UNC\//i, '//')
    .replace(/^\/\/(?:localhost|127\.0\.0\.1|\[::1\]|::1)\/([A-Za-z])\$(?=\/|$)/i, '$1:');
}

// Windows ignores trailing dots and spaces in a name and reads "name::$DATA" as "name".
function windowsSegments(rest) {
  return rest.split('/').map((part) => (part === '.' || part === '..' ? part : part.replace(/:.*$/, '').replace(/[. ]+$/, ''))).join('/');
}

const HOME_PREFIX_RE = /^(?:~|\$HOME|\$\{HOME\}|%USERPROFILE%|\$env:USERPROFILE|\$\{env:USERPROFILE\}|%HOMEDRIVE%%HOMEPATH%|\$env:HOMEDRIVE\$env:HOMEPATH)(?=\/|$)/i;

// Git Bash, MSYS2 and Cygwin spell drive C: as /c or /cygdrive/c. On Windows these
// name the same files as C:\, so they are folded into the drive notation.
const MSYS_DRIVE_RE = /^\/(?:cygdrive\/)?([A-Za-z])(?=\/|$)/;

// Windows path rules apply on Windows, and wherever the home directory is a
// Windows drive path (for example when a Windows tool call is checked elsewhere).
export function usesWindowsPaths(home, platform = process.platform) {
  return platform === 'win32' || /^\/?[A-Za-z]:(?:[\\/]|$)/.test(toPosix(String(home ?? '')).replace(/^\//, ''));
}

// One absolute POSIX-style spelling for a tool path: home notation expanded, Windows
// prefixes and drive letters normalized (including Git Bash /c/... on Windows), `.` and
// `..` resolved without leaving a drive, and kernel or firmlink aliases (/proc/self/root,
// /private/etc, /System/Volumes/Data) removed. Symbolic links are resolved separately,
// against the file system.
export function canonicalGuardPath(file, { cwd: rawCwd = null, home: rawHome = os.homedir(), platform = process.platform } = {}) {
  const windows = usesWindowsPaths(rawHome, platform);
  const msys = (value) => (windows ? value.replace(MSYS_DRIVE_RE, '/$1:') : value);
  const home = msys(toPosix(windowsPath(toPosix(rawHome)).replace(/^\/(?=[A-Za-z]:)/, '')));
  // A leading "//" is a UNC share only in Windows notation; on POSIX it is "/".
  // A "//" home is a UNC share when written with backslashes, or on Windows.
  const uncHome = home.startsWith('//') && (!/^\/\//.test(String(rawHome).trim()) || process.platform === 'win32');
  const unc = /^\\\\/.test(String(file).trim()) || /^\/[A-Za-z]:/.test(home) || uncHome;
  const cwd = rawCwd ? canonicalGuardPath(rawCwd, { home: rawHome, platform }) : null;
  let value = windowsPath(String(file).trim().replace(/\\/g, '/'));
  const user = path.basename(home);
  value = value.replace(HOME_PREFIX_RE, home);
  if (user && value.toLowerCase().startsWith(`~${user.toLowerCase()}`) && /^(?:\/|$)/.test(value.slice(user.length + 1))) {
    value = home + value.slice(user.length + 1);
  }
  value = msys(toPosix(value));
  let drive = value.match(/^\/([A-Za-z]):(\/.*|)$/);
  const relativeDrive = value.match(/^([A-Za-z]):(?!\/)(.*)$/);
  if (relativeDrive) {
    // "C:x" is relative to the current directory on drive C:, or to its root.
    const base = cwd?.match(/^\/([A-Za-z]):(\/.*|)$/);
    const root = base && base[1].toLowerCase() === relativeDrive[1].toLowerCase() ? base[2] || '/' : '/';
    drive = [null, relativeDrive[1], path.join(root, relativeDrive[2])];
  } else if (!drive && !path.isAbsolute(value)) {
    if (!cwd) return value;
    value = cwd.endsWith('/') ? cwd + value : `${cwd}/${value}`;
    drive = value.match(/^\/([A-Za-z]):(\/.*|)$/);
  }
  if (drive) return `/${drive[1].toUpperCase()}:${path.resolve('/', windowsSegments(drive[2] || '/'))}`;
  if (unc && value.startsWith('//')) return `//${windowsSegments(path.resolve('/', value.slice(2))).slice(1)}`;
  // Aliases are removed before `..` is resolved: /proc/self/cwd/.. is the parent of cwd.
  let aliased = value.replace(/\/{2,}/g, '/');
  if (cwd) aliased = aliased.replace(/^\/proc\/(?:self|thread-self)\/cwd(?=\/|$)/, () => cwd);
  aliased = aliased
    .replace(/^\/proc\/(?:self|thread-self|\d+)\/root(?=\/|$)/, '')
    .replace(/^\/private(?=\/(?:etc|var|tmp)(?:\/|$))/, '')
    .replace(/^\/System\/Volumes\/Data(?=\/|$)/, '');
  return path.resolve('/', aliased);
}

// The same path with symbolic links resolved through its deepest existing ancestor, in
// the notation of the configured home, or null when it cannot be resolved here.
// UNC paths are never resolved: on Windows that would contact the named server (and can
// send it the user's credentials) before the guard has decided.
function realGuardPath(resolved, home) {
  const native = /^\/[A-Za-z]:\//.test(resolved) ? resolved.slice(1) : resolved;
  if (!nodePath.isAbsolute(native) || native.startsWith('//')) return null;
  const real = (target) => {
    let dir = target;
    const rest = [];
    for (;;) {
      try {
        return path.join(toPosix(fs.realpathSync.native(dir)), ...rest);
      } catch {
        const parent = nodePath.dirname(dir);
        if (parent === dir) return null;
        rest.unshift(nodePath.basename(dir));
        dir = parent;
      }
    }
  };
  const target = real(native);
  if (!target) return null;
  const realHome = home.startsWith('//') ? null : real(/^\/[A-Za-z]:\//.test(home) ? home.slice(1) : home);
  const inHome = realHome && realHome !== home && (target === realHome || target.startsWith(`${realHome}/`));
  return inHome ? home + target.slice(realHome.length) : target;
}

export function classifyPath(file, paths, { cwd = null, home = os.homedir(), platform = process.platform } = {}) {
  if (typeof file !== 'string' || !file) return [];
  const resolved = canonicalGuardPath(file, { cwd, home, platform });
  const candidates = [resolved];
  if (path.isAbsolute(resolved)) {
    const real = realGuardPath(resolved, canonicalGuardPath(home, { home, platform }));
    if (real && real !== resolved) candidates.push(real);
  }
  const kinds = [];
  const matches = (patterns, names) => candidates.some((candidate) => matchesAny(candidate, patterns, names));
  if (matches(paths.secrets, paths.secretNames)) kinds.push('secret');
  if (matches(paths.config, paths.configNames)) kinds.push('config');
  if (matches(paths.persistence, paths.persistenceNames || [])) kinds.push('persistence');
  return kinds;
}

export { expandHome };
