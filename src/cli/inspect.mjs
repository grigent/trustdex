import os from 'node:os';
import path from 'node:path';
import process from 'node:process';

import { inspectGeminiSettings } from '../gemini-settings.mjs';
import { inspectDevinSettings } from '../devin-settings.mjs';
import { inspectSkillText, inspectPluginManifest } from '../extensions.mjs';
import { getPolicyPack } from '../policy-packs.mjs';
import { formatScanRepo, scanRepoExitCode, scanRepository } from '../scan-repo.mjs';
import { formatScanSkills, scanInstalledSkills, scanSkillsExitCode } from '../skill-scan.mjs';
import { readInputText, readJson, emitInspection, hasFlag } from './common.mjs';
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

export async function scanRepoCommand(args) {
  const unknown = args.slice(1).filter((arg) => arg.startsWith('-') && arg !== '--json');
  if (unknown.length) throw new Error('scan-repo accepts only a directory and --json.');
  const directories = args.slice(1).filter((arg) => !arg.startsWith('-'));
  if (directories.length > 1) throw new Error('scan-repo takes one directory.');
  const report = await scanRepository(directories[0] || '.');
  console.log(hasFlag(args, '--json') ? JSON.stringify(report, null, 2) : formatScanRepo(report));
  process.exitCode = scanRepoExitCode(report);
}

// `trustdex scan-skills [project-dir] [--json]`: every skill installed for the agents
// TrustDex knows, in the home folder and the project folder, plus, on Windows, the files
// the LeaderboardCoup stealer leaves behind.
export async function scanSkillsCommand(args) {
  const unknown = args.slice(1).filter((arg) => arg.startsWith('-') && arg !== '--json');
  if (unknown.length) throw new Error('scan-skills accepts only a project directory and --json.');
  const directories = args.slice(1).filter((arg) => !arg.startsWith('-'));
  if (directories.length > 1) throw new Error('scan-skills takes one project directory.');
  const home = process.platform === 'win32' ? os.homedir() : process.env.HOME || os.homedir();
  const report = scanInstalledSkills({ home, project: path.resolve(directories[0] || '.') });
  console.log(hasFlag(args, '--json') ? JSON.stringify(report, null, 2) : formatScanSkills(report));
  process.exitCode = scanSkillsExitCode(report);
}
