// Signal names, their default actions, and the finding item shape.

export const GUARD_SIGNAL_ACTIONS = Object.freeze({
  'guard-tamper': 'block',
  'secret-access': 'block',
  'agent-permission-bypass': 'block',
  'unparseable-guarded-command': 'block',
  'malicious-skill': 'block',
  'persistence-change': 'ask',
  'unreviewed-script': 'ask',
  'remote-secret-access': 'ask',
  'remote-config-change': 'ask'
});

// `detail` (optional) says what matched, for the person deciding: the program and the
// protected path or pattern as the command named it. Never arguments, file contents
// or values.
export function signalItem(name, signal, reason, detail = null) {
  const item = { name, kind: 'agent-action', signals: [signal], reasons: [reason], action: GUARD_SIGNAL_ACTIONS[signal] };
  // Only a plain program name is kept (a long or odd first word could be data).
  const base = detail && typeof detail.program === 'string' ? detail.program.split(/[\\/]/).pop() : '';
  const program = /^[A-Za-z0-9._+-]{1,40}$/.test(base) ? base : null;
  const match = detail && typeof detail.match === 'string' && detail.match ? detail.match : null;
  if (program || match) item.detail = { ...(program ? { program } : {}), ...(match ? { match } : {}) };
  return item;
}
