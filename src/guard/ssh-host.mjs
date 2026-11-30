// The host and remote command of an ssh invocation.

import os from 'node:os';

const SSH_VALUE_OPTIONS = new Set('BbcDEeFIiJLlmOoPpQRSWw'.split(''));

// The command an `ssh` invocation runs remotely, and the host it runs on.
export function sshRemote(words) {
  let i = 1;
  while (i < words.length && words[i].startsWith('-') && words[i] !== '--') {
    const flags = words[i].slice(1);
    const at = [...flags].findIndex((flag) => SSH_VALUE_OPTIONS.has(flag));
    i += at >= 0 && at === flags.length - 1 ? 2 : 1;
  }
  if (words[i] === '--') i += 1;
  const host = words[i];
  if (!host) return null;
  return { host: normalizeHost(host), hostIndex: i, command: words.slice(i + 1).join(' ') };
}

function isLoopbackHost(host) {
  const names = new Set(['localhost', '127.0.0.1', '::1', '[::1]', '0.0.0.0', '?']);
  try {
    const own = os.hostname().toLowerCase();
    names.add(own);
    names.add(own.split('.')[0]);
    names.add(own.replace(/\.local$/, ''));
  } catch { /* hostname unavailable */ }
  return names.has(host) || /^127\./.test(host) || /^\$|`/.test(host);
}

function normalizeHost(host) {
  return String(host).replace(/^ssh:\/\//i, '').replace(/^[^@]*@/, '').replace(/[:/].*$/, '').toLowerCase() || '?';
}

export { isLoopbackHost, normalizeHost };
