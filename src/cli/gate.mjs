import process from 'node:process';

import { gateCodexToml } from '../codex-config.mjs';
import { gateMcpConfig } from '../gate.mjs';
import { writeFileSafe, getFlag, hasFlag } from './common.mjs';
import { evaluateMcp, evaluateCodex } from './evaluate.mjs';

export async function gateCodexCommand(args) {
  const configPath = args[1];
  const out = getFlag(args, '--out');
  if (!configPath || !out) throw new Error('gate-codex requires <config.toml> and --out <gated.toml>.');
  const { text, results } = await evaluateCodex(configPath, args);
  const gated = gateCodexToml(text, results, { includeAsk: hasFlag(args, '--include-ask') });
  await writeFileSafe(out, gated);
  console.log(`Wrote ${out}`);
  const allowed = results.filter((result) => result.action === 'allow').map((result) => result.name);
  const review = results.filter((result) => result.action === 'ask').map((result) => result.name);
  const blocked = results.filter((result) => result.action === 'block').map((result) => result.name);
  console.log(`Allowed: ${allowed.length ? allowed.join(', ') : 'none'}`);
  if (review.length) console.log(`Needs review: ${review.join(', ')}`);
  if (blocked.length) console.log(`Blocked: ${blocked.join(', ')}`);
  if (review.length && !hasFlag(args, '--include-ask')) process.exitCode = 1;
  return;
}

export async function gateCommand(args) {
  const configPath = args[1];
  const out = getFlag(args, '--out');
  if (!configPath || !out) throw new Error('gate requires <mcp.json> and --out <gated.json>.');

  const { config, results } = await evaluateMcp(configPath, args);
  const gated = gateMcpConfig(config, results, { includeAsk: hasFlag(args, '--include-ask') });
  await writeFileSafe(out, `${JSON.stringify(gated.config, null, 2)}\n`);

  if (hasFlag(args, '--json')) console.log(JSON.stringify(gated.summary, null, 2));
  else {
    console.log(`Wrote ${out}`);
    console.log(`Exposed ${gated.summary.exposed}/${gated.summary.total} MCP servers.`);
    if (gated.summary.needsReview.length) console.log(`Needs review: ${gated.summary.needsReview.join(', ')}`);
    if (gated.summary.blocked.length) console.log(`Blocked: ${gated.summary.blocked.join(', ')}`);
  }

  if (gated.summary.needsReview.length && !hasFlag(args, '--include-ask')) process.exitCode = 1;
  return;
}
