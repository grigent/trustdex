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

export function signalItem(name, signal, reason) {
  return { name, kind: 'agent-action', signals: [signal], reasons: [reason], action: GUARD_SIGNAL_ACTIONS[signal] };
}
