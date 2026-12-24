#!/usr/bin/env node
import process from 'node:process';

import { createDecisionError } from '../src/decisions.mjs';
import { DECISION_COMMANDS, InvalidJsonError, VERSION, hasFlag } from '../src/cli/common.mjs';
import { usage } from '../src/cli/usage.mjs';
import {
  policyCommand,
  inspectIdeExtensionsCommand,
  inspectMcpCommand,
  inspectSkillCommand,
  inspectPluginCommand,
  inspectClaudeSettingsCommand,
  inspectClaudeSettingsStackCommand,
  inspectCodexCommand,
  inspectCodexSettingsCommand,
  inspectDevinSettingsCommand,
  inspectGeminiSettingsCommand,
  inspectCodexSettingsStackCommand,
  scanRepoCommand,
  scanSkillsCommand
} from '../src/cli/inspect.mjs';
import { approvalSetupCommand, approvalWindowCommand } from '../src/cli/approval-window.mjs';
import { remoteApprovalCommand, remoteSetupCommand } from '../src/cli/remote-approver.mjs';
import {
  snapshotSettingsCommand,
  snapshotClaudeBindingsCommand,
  snapshotCodexBindingsCommand,
  diffPermissionsCommand,
  diffBindingsCommand,
  approveCommand,
  recheckCommand,
  snapshotCommand,
  diffCommand
} from '../src/cli/snapshot.mjs';
import {
  inventoryClaudeInitCommand,
  inventoryCodexMcpStatusCommand,
  snapshotRuntimeToolsCommand,
  signRuntimeInventoryCommand,
  verifyRuntimeInventoryCommand,
  diffRuntimeToolsCommand
} from '../src/cli/runtime.mjs';
import {
  gateCodexCommand,
  gateCommand
} from '../src/cli/gate.mjs';
import {
  checkInstallCommand,
  claudeHookCommand, codexHookCommand, cursorHookCommand, geminiHookCommand,
  slackApproverCommand,
  allowOnceCommand
} from '../src/cli/hook.mjs';
import {
  initCommand
} from '../src/cli/init.mjs';
import { doctorCommand } from '../src/cli/doctor.mjs';
import { guiCommand } from '../src/cli/gui.mjs';
import {
  provenanceCommand,
  trustSourceCommand,
  keygenCommand,
  signCommand,
  verifyCommand,
  keyIdCommand
} from '../src/cli/keys-provenance.mjs';

const COMMANDS = new Map([
  ['policy', policyCommand],
  ['inspect-ide-extensions', inspectIdeExtensionsCommand],
  ['inspect', inspectMcpCommand],
  ['inspect-claude', inspectMcpCommand],
  ['inspect-devin', inspectMcpCommand],
  ['inspect-gemini', inspectMcpCommand],
  ['inspect-skill', inspectSkillCommand],
  ['inspect-plugin', inspectPluginCommand],
  ['inspect-claude-settings', inspectClaudeSettingsCommand],
  ['inspect-claude-settings-stack', inspectClaudeSettingsStackCommand],
  ['inspect-codex', inspectCodexCommand],
  ['inspect-codex-settings', inspectCodexSettingsCommand],
  ['inspect-devin-settings', inspectDevinSettingsCommand],
  ['inspect-gemini-settings', inspectGeminiSettingsCommand],
  ['inspect-codex-settings-stack', inspectCodexSettingsStackCommand],
  ['scan-repo', scanRepoCommand],
  ['scan-skills', scanSkillsCommand],
  ['approval-window', approvalWindowCommand],
  ['approval-setup', approvalSetupCommand],
  ['remote-approval', remoteApprovalCommand],
  ['remote-setup', remoteSetupCommand],
  ['snapshot-claude-settings', snapshotSettingsCommand],
  ['snapshot-codex-settings', snapshotSettingsCommand],
  ['snapshot-claude-settings-stack', snapshotSettingsCommand],
  ['snapshot-codex-settings-stack', snapshotSettingsCommand],
  ['snapshot-claude-bindings', snapshotClaudeBindingsCommand],
  ['snapshot-codex-bindings', snapshotCodexBindingsCommand],
  ['inventory-claude-init', inventoryClaudeInitCommand],
  ['inventory-codex-mcp-status', inventoryCodexMcpStatusCommand],
  ['snapshot-runtime-tools', snapshotRuntimeToolsCommand],
  ['sign-runtime-inventory', signRuntimeInventoryCommand],
  ['verify-runtime-inventory', verifyRuntimeInventoryCommand],
  ['diff-permissions', diffPermissionsCommand],
  ['diff-bindings', diffBindingsCommand],
  ['diff-runtime-tools', diffRuntimeToolsCommand],
  ['gate-codex', gateCodexCommand],
  ['check-install', checkInstallCommand],
  ['claude-hook', claudeHookCommand],
  ['gemini-hook', geminiHookCommand],
  ['codex-hook', codexHookCommand],
  ['cursor-hook', cursorHookCommand],
  ['init', initCommand],
  ['doctor', doctorCommand],
  ['gui', guiCommand],
  ['slack-approver', slackApproverCommand],
  ['allow-once', allowOnceCommand],
  ['provenance', provenanceCommand],
  ['trust-source', trustSourceCommand],
  ['gate', gateCommand],
  ['gate-claude', gateCommand],
  ['gate-devin', gateCommand],
  ['gate-gemini', gateCommand],
  ['approve', approveCommand],
  ['approve-claude', approveCommand],
  ['approve-devin', approveCommand],
  ['approve-gemini', approveCommand],
  ['approve-codex', approveCommand],
  ['approve-ide-extensions', approveCommand],
  ['recheck', recheckCommand],
  ['recheck-claude', recheckCommand],
  ['recheck-devin', recheckCommand],
  ['recheck-gemini', recheckCommand],
  ['recheck-codex', recheckCommand],
  ['recheck-ide-extensions', recheckCommand],
  ['snapshot', snapshotCommand],
  ['snapshot-claude', snapshotCommand],
  ['snapshot-devin', snapshotCommand],
  ['snapshot-gemini', snapshotCommand],
  ['snapshot-codex', snapshotCommand],
  ['snapshot-ide-extensions', snapshotCommand],
  ['diff', diffCommand],
  ['keygen', keygenCommand],
  ['sign', signCommand],
  ['verify', verifyCommand],
  ['key-id', keyIdCommand]
]);

async function main() {
  const args = process.argv.slice(2);
  const command = args[0];

  if (hasFlag(args, '--decisions') && !DECISION_COMMANDS.has(command)) {
    throw new Error(`--decisions is supported only by inspection commands, not ${command || 'no command'}.`);
  }

  if (!command || command === '-h' || command === '--help') {
    usage();
    return;
  }

  if (command === '--version' || command === '-V') {
    console.log(VERSION);
    return;
  }

  const handler = COMMANDS.get(command);
  if (!handler) throw new Error(`Unknown command: ${command}`);
  await handler(args, command);
}

main().catch((error) => {
  if (process.argv.includes('--decisions')) {
    console.log(JSON.stringify(createDecisionError({ command: process.argv[2], trustdexVersion: VERSION }), null, 2));
  }
  const message = error instanceof SyntaxError && !(error instanceof InvalidJsonError)
    ? 'Invalid input syntax.'
    : error.message;
  console.error(`trustdex: ${message}`);
  process.exitCode = 2;
});
