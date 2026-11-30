// Agent permission bypass: starting an AI coding CLI with its checks switched off.

import { programName } from './command-words.mjs';

const AGENT_PROGRAMS = /^(?:claude|claude-code|@anthropic-ai\/claude-code(?:@.*)?|codex[\w.-]*|@openai\/codex(?:@.*)?|gemini|@google\/gemini-cli(?:@.*)?|cursor-agent|aider|amp|@sourcegraph\/amp(?:@.*)?|q|opencode|goose|qwen)$/i;
const BYPASS_FLAGS = new Set([
  '--dangerously-skip-permissions', '--allow-dangerously-skip-permissions',
  '--dangerously-bypass-approvals-and-sandbox', '--yolo', '--yes-always', '--trust-all-tools',
  '--dangerously-allow-all', '--sandbox=danger-full-access', '--permission-mode=bypasspermissions',
  '--approval-mode=yolo', 'sandbox_mode=danger-full-access', 'sandbox_mode="danger-full-access"',
  'approval_policy=never', 'approval_policy="never"'
]);
const BYPASS_VALUE_FLAGS = new Set(['--permission-mode', '--approval-mode', '-s', '--sandbox']);
const BYPASS_VALUES = new Set(['bypasspermissions', 'yolo', 'danger-full-access']);

export function startsAgentWithoutGuardrails(words) {
  const agentIndex = words.findIndex((word) => AGENT_PROGRAMS.test(programName(word)) || AGENT_PROGRAMS.test(word));
  if (agentIndex < 0) return false;
  const agent = programName(words[agentIndex]);
  const args = words.slice(agentIndex + 1).map((word) => word.toLowerCase());
  return args.some((arg, index) =>
    BYPASS_FLAGS.has(arg) ||
    BYPASS_VALUE_FLAGS.has(arg) && BYPASS_VALUES.has(args[index + 1]) ||
    agent === 'gemini' && arg === '-y' ||
    agent === 'cursor-agent' && (arg === '--force' || arg === '-f'));
}
