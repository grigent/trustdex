// Agent configuration and startup-item rules used by the Bash guard.

import os from 'node:os';
import nodePath from 'node:path';

import { expandHome, toPosix } from './paths.mjs';

const path = nodePath.posix;

const AGENT_CONFIG_CLIS = /^(?:claude|codex[\w.-]*|gemini|cursor-agent|amp|q)$/;

// launchd labels allowed by the install policy (allowStartupItems).
function startupLabelAllowed(label, patterns) {
  return patterns.some((pattern) => (pattern.endsWith('.*')
    ? label.length > pattern.length - 1 && label.startsWith(pattern.slice(0, -1))
    : label === pattern));
}

// Starting one of the user's own launchd jobs that the policy lists:
// `launchctl enable gui/<uid>/<label>`, or `launchctl load|bootstrap` of
// plists in ~/Library/LaunchAgents whose file name is an allowed label. Writing
// into ~/Library/LaunchAgents is still checked, so an agent cannot plant a new
// job under an allowed name without the user's approval.
function launchctlStartAllowed(words, options, cwd) {
  const patterns = Array.isArray(options.allowStartupItems) ? options.allowStartupItems : [];
  if (!patterns.length) return false;
  const sub = words[1];
  const args = words.slice(2);
  if (sub === 'enable') {
    const match = /^(?:gui|user)\/\d+\/([^/]+)$/.exec(args[0] || '');
    return args.length === 1 && !!match && startupLabelAllowed(match[1], patterns);
  }
  if (sub !== 'load' && sub !== 'bootstrap') return false;
  let rest = args;
  if (sub === 'bootstrap') {
    if (!/^(?:gui|user)\/\d+$/.test(rest[0] || '')) return false;
    rest = rest.slice(1);
  } else {
    rest = rest.filter((word) => word !== '-w' && word !== '-F');
  }
  if (!rest.length) return false;
  const home = toPosix(options.home || os.homedir());
  const agentsDir = path.join(home, 'Library', 'LaunchAgents');
  return rest.every((word) => {
    if (word.startsWith('-')) return false;
    let resolved = expandHome(toPosix(word), home);
    if (!path.isAbsolute(resolved)) {
      if (!cwd) return false;
      resolved = path.resolve(cwd, resolved);
    } else {
      resolved = path.resolve(resolved);
    }
    const base = path.basename(resolved);
    return path.dirname(resolved) === agentsDir && base.endsWith('.plist') &&
      startupLabelAllowed(base.slice(0, -'.plist'.length), patterns);
  });
}

export { AGENT_CONFIG_CLIS, launchctlStartAllowed };
