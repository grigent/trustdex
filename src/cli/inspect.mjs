import { inspectGeminiSettings } from '../gemini-settings.mjs';
import { inspectDevinSettings } from '../devin-settings.mjs';
import { inspectSkillText, inspectPluginManifest } from '../extensions.mjs';
import { getPolicyPack } from '../policy-packs.mjs';
import { readInputText, readJson, emitInspection } from './common.mjs';
import {
  evaluateMcp,
  evaluateCodex,
  evaluateIdeExtensions,
  inspectSingle,
  evaluateClaudeSettings,
  evaluateCodexSettings,
  evaluateClaudeSettingsStack,
  evaluateCodexSettingsStack
} from './evaluate.mjs';

export async function policyCommand(args) {
  console.log(JSON.stringify(getPolicyPack(args[1] || 'strict'), null, 2));
  return;
}

export async function inspectIdeExtensionsCommand(args) {
  const directory = args[1];
  if (!directory) throw new Error('inspect-ide-extensions requires an extensions directory.');
  const { policy, results } = await evaluateIdeExtensions(directory, args);
  await emitInspection(results, args, policy);
  return;
}

export async function inspectMcpCommand(args) {
  const configPath = args[1];
  if (!configPath) throw new Error('inspect requires a path to an MCP JSON file.');

  const { policy, results } = await evaluateMcp(configPath, args);
  await emitInspection(results, args, policy);
  return;
}

export async function inspectSkillCommand(args) {
  const skillPath = args[1];
  if (!skillPath) throw new Error('inspect-skill requires a path to SKILL.md.');
  await inspectSingle(inspectSkillText(await readInputText(skillPath), skillPath), args);
  return;
}

export async function inspectPluginCommand(args) {
  const pluginPath = args[1];
  if (!pluginPath) throw new Error('inspect-plugin requires a path to plugin.json.');
  await inspectSingle(inspectPluginManifest(await readJson(pluginPath), pluginPath), args);
  return;
}

export async function inspectClaudeSettingsCommand(args) {
  const settingsPath = args[1];
  if (!settingsPath) throw new Error('inspect-claude-settings requires a path to Claude settings JSON.');
  const { policy, result } = await evaluateClaudeSettings(settingsPath, args);
  await emitInspection([result], args, policy);
  return;
}

export async function inspectClaudeSettingsStackCommand(args) {
  const { policy, result } = await evaluateClaudeSettingsStack(args);
  await emitInspection([result], args, policy);
  return;
}

export async function inspectCodexCommand(args) {
  const configPath = args[1];
  if (!configPath) throw new Error('inspect-codex requires a path to Codex config.toml.');
  const { policy, results } = await evaluateCodex(configPath, args);
  await emitInspection(results, args, policy);
  return;
}

export async function inspectCodexSettingsCommand(args) {
  const configPath = args[1];
  if (!configPath) throw new Error('inspect-codex-settings requires a path to Codex config.toml.');
  const { policy, result } = await evaluateCodexSettings(configPath, args);
  await emitInspection([result], args, policy);
  return;
}

export async function inspectDevinSettingsCommand(args) {
  const settingsPath = args[1];
  if (!settingsPath) throw new Error('inspect-devin-settings requires a path to a Devin CLI config.json.');
  let settings;
  try { settings = await readJson(settingsPath); } catch (error) {
    if (error instanceof SyntaxError) throw new Error('Invalid Devin config JSON.');
    throw error;
  }
  await inspectSingle(inspectDevinSettings(settings, settingsPath), args);
  return;
}

export async function inspectGeminiSettingsCommand(args) {
  const settingsPath = args[1];
  if (!settingsPath) throw new Error('inspect-gemini-settings requires a path to Gemini settings.json.');
  let settings;
  try { settings = await readJson(settingsPath); } catch (error) {
    if (error instanceof SyntaxError) throw new Error('Invalid Gemini settings JSON.');
    throw error;
  }
  await inspectSingle(inspectGeminiSettings(settings, settingsPath), args);
  return;
}

export async function inspectCodexSettingsStackCommand(args) {
  const { policy, result } = await evaluateCodexSettingsStack(args);
  await emitInspection([result], args, policy);
  return;
}
