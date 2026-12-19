import { statSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import process from 'node:process';

import { AGENTS, agentSettingsPath, applyInit, applyUninstall, describePlan, detectAgents, planInit } from '../init.mjs';
import { TRUSTDEX_ROOT, VERSION, getFlag, hasFlag } from './common.mjs';

// Git Bash, which Claude Code uses to run hooks on Windows: the path Claude Code
// is told to use, then the standard Git for Windows locations.
export function findGitBash(env = process.env) {
  const candidates = [
    env.CLAUDE_CODE_GIT_BASH_PATH,
    env.ProgramFiles && path.win32.join(env.ProgramFiles, 'Git', 'bin', 'bash.exe'),
    env['ProgramFiles(x86)'] && path.win32.join(env['ProgramFiles(x86)'], 'Git', 'bin', 'bash.exe'),
    env.LOCALAPPDATA && path.win32.join(env.LOCALAPPDATA, 'Programs', 'Git', 'bin', 'bash.exe')
  ].filter(Boolean);
  return candidates.find((candidate) => {
    try {
      return statSync(candidate).isFile();
    } catch {
      return false;
    }
  }) || null;
}

export async function initCommand(args) {
  // Claude Code on Windows keeps its settings under %USERPROFILE%, even in Git
  // Bash where HOME is /c/Users/<name>.
  const windows = process.platform === 'win32';
  const home = windows ? os.homedir() : process.env.HOME || os.homedir();
  const agent = getFlag(args, '--agent') || 'claude';
  if (agent === 'all') return initAll(args, home, windows);
  if (!Object.hasOwn(AGENTS, agent)) throw new Error(`Unknown --agent "${agent}"; use claude, codex, gemini, or all.`);
  const agentName = AGENTS[agent].name;
  // Both installing and removing the hook change Claude Code settings, so both
  // need a person at a terminal (or --yes); --dry-run never writes anything.
  const confirmed = (what) => confirm(args, `${what} changes ${agentName} settings`);
  if (hasFlag(args, '--uninstall')) {
    const settingsPath = agentSettingsPath(agent, home);
    const event = AGENTS[agent].event;
    const found = applyUninstall({ settingsPath, dryRun: true, event }).removed;
    if (!found) {
      console.log(`No TrustDex hook was found in ${agentName} settings.`);
      return;
    }
    console.log(`TrustDex will remove its hook from ${settingsPath} (backed up first; other settings and hooks are kept).`);
    if (hasFlag(args, '--dry-run') || !(await confirmed('init --uninstall'))) return;
    const result = applyUninstall({ settingsPath, event });
    console.log(`Removed the TrustDex hook from ${agentName} settings (backup: ${result.backupPath}). The copied files under ~/.local/share/trustdex are left in place.`);
    return;
  }
  const plan = planInit({
    home, sourceRoot: TRUSTDEX_ROOT, version: VERSION, nodePath: process.execPath,
    onRisk: hasFlag(args, '--strict') ? 'deny' : 'ask',
    gitBash: windows && agent === 'claude' ? findGitBash() : null,
    agent
  });
  console.log(describePlan(plan));
  if (hasFlag(args, '--dry-run')) return;
  if (!(await confirmed('init'))) return;
  const result = applyInit(plan);
  console.log([
    '',
    `Done. Start a new ${agentName} session for the hook to take effect.`,
    ...(agent === 'codex' ? ['Codex runs a new hook only after you trust it: type /hooks in Codex and trust the TrustDex hook.'] : []),
    result.backupPath ? `Previous settings: ${result.backupPath}` : `Created ${plan.settingsPath}.`,
    result.policyCreated ? `Created ${plan.policyPath}.` : `Kept your existing ${plan.policyPath}.`,
    `Make sure ${path.dirname(plan.wrapper)} is on your PATH to use "trustdex allow-once".`,
    ...(windows ? [
      'In PowerShell you can add it for your account with:',
      `  [Environment]::SetEnvironmentVariable('Path', [Environment]::GetEnvironmentVariable('Path', 'User') + ';${path.dirname(plan.wrapper)}', 'User')`,
      'then open a new terminal.'
    ] : []),
    `Undo with: trustdex init${agent === 'claude' ? '' : ` --agent ${agent}`} --uninstall`
  ].join('\n'));
  return;
}

async function confirm(args, what) {
  if (hasFlag(args, '--yes')) return true;
  if (!process.stdin.isTTY || !process.stdout.isTTY) {
    throw new Error(`${what}; run it yourself in a terminal, or pass --yes.`);
  }
  process.stdout.write('\nType "yes" to continue: ');
  const answer = await new Promise((resolve) => {
    process.stdin.setEncoding('utf8');
    process.stdin.once('data', (data) => resolve(String(data).trim()));
  });
  process.stdin.pause();
  if (answer.toLowerCase() === 'yes') return true;
  console.log('Nothing was changed.');
  process.exitCode = 1;
  return false;
}

// `init --agent all`: set up (or with --uninstall remove) the hook for every agent
// found on this computer, after one "yes".
async function initAll(args, home, windows) {
  const found = detectAgents(home);
  const skipped = windows ? found.filter((agent) => agent !== 'claude') : [];
  const agents = found.filter((agent) => !skipped.includes(agent));
  const names = (list) => list.map((agent) => AGENTS[agent].name).join(', ');
  if (skipped.length) console.log(`Skipped on Windows (not supported yet): ${names(skipped)}.`);
  if (hasFlag(args, '--uninstall')) {
    const targets = agents
      .map((agent) => ({ agent, settingsPath: agentSettingsPath(agent, home), event: AGENTS[agent].event }))
      .filter((target) => applyUninstall({ ...target, dryRun: true }).removed > 0);
    if (!targets.length) {
      console.log('No TrustDex hook was found.');
      return;
    }
    for (const target of targets) console.log(`TrustDex will remove its hook from ${target.settingsPath} (backed up first; other settings and hooks are kept).`);
    if (hasFlag(args, '--dry-run') || !(await confirm(args, `init --agent all --uninstall changes ${names(targets.map((target) => target.agent))} settings`))) return;
    for (const target of targets) {
      const result = applyUninstall(target);
      console.log(`Removed the TrustDex hook from ${AGENTS[target.agent].name} settings (backup: ${result.backupPath}).`);
    }
    return;
  }
  const plans = agents.map((agent) => planInit({
    home, sourceRoot: TRUSTDEX_ROOT, version: VERSION, nodePath: process.execPath,
    onRisk: hasFlag(args, '--strict') ? 'deny' : 'ask',
    gitBash: windows && agent === 'claude' ? findGitBash() : null,
    agent
  }));
  console.log(`Found: ${names(agents)}.`);
  for (const plan of plans) console.log(`\n${plan.agentName}\n${describePlan(plan)}`);
  if (hasFlag(args, '--dry-run')) return;
  if (!(await confirm(args, `init --agent all changes ${names(agents)} settings`))) return;
  for (const plan of plans) {
    const result = applyInit(plan);
    console.log(`${plan.agentName}: done (${result.backupPath ? `previous settings: ${result.backupPath}` : `created ${plan.settingsPath}`}).`);
  }
  console.log([
    'Start new sessions of these agents for the hooks to take effect.',
    ...(agents.includes('codex') ? ['Codex runs a new hook only after you trust it: type /hooks in Codex and trust the TrustDex hook.'] : []),
    `Make sure ${path.dirname(plans[0].wrapper)} is on your PATH to use "trustdex allow-once".`,
    'Undo with: trustdex init --agent all --uninstall'
  ].join('\n'));
}
