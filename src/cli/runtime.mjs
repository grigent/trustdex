import fs from 'node:fs/promises';
import process from 'node:process';

import { renderRuntimeDiff } from '../diff-view.mjs';
import { createEffectiveRuntimeEvidence, diffEffectiveRuntimeEvidence } from '../runtime-evidence.mjs';
import { claudeInitToRuntimeInventory } from '../claude-runtime-inventory.mjs';
import { codexMcpStatusToRuntimeInventory } from '../codex-runtime-inventory.mjs';
import { createRuntimeInventoryAttestation, verifyRuntimeInventoryAttestation } from '../runtime-attestation.mjs';
import {
  readJson,
  writeFileSafe,
  getFlag,
  hasFlag,
  getIntegerFlag,
  loadVerifier,
  hasVerifier,
  shouldColor
} from './common.mjs';

export function printRuntimeEvidenceDiff(diff, color = false) {
  console.log(renderRuntimeDiff(diff, color));
}

export async function inventoryClaudeInitCommand(args) {
  const streamPath = args[1];
  const out = getFlag(args, '--out');
  if (!streamPath || !out) {
    throw new Error('inventory-claude-init requires <stream.jsonl> and --out <inventory.json>.');
  }
  const inventory = claudeInitToRuntimeInventory(await fs.readFile(streamPath, 'utf8'));
  await writeFileSafe(out, `${JSON.stringify(inventory, null, 2)}\n`);
  const toolCount = inventory.servers.reduce((total, server) => total + server.toolCount, 0);
  console.log(`Wrote ${out}\nServers: ${inventory.servers.length}\nMCP tools: ${toolCount}`);
  return;
}

export async function inventoryCodexMcpStatusCommand(args) {
  const responsesPath = args[1];
  const out = getFlag(args, '--out');
  if (!responsesPath || !out) {
    throw new Error('inventory-codex-mcp-status requires <exchange.jsonl> and --out <inventory.json>.');
  }
  const inventory = codexMcpStatusToRuntimeInventory(await fs.readFile(responsesPath, 'utf8'));
  await writeFileSafe(out, `${JSON.stringify(inventory, null, 2)}\n`);
  const toolCount = inventory.servers.reduce((total, server) => total + server.toolCount, 0);
  console.log(`Wrote ${out}\nServers: ${inventory.servers.length}\nMCP tools: ${toolCount}`);
  return;
}

export async function snapshotRuntimeToolsCommand(args) {
  const bindingsPath = args[1];
  const inventoryPath = args[2];
  const out = getFlag(args, '--out');
  if (!bindingsPath || !inventoryPath || !out) {
    throw new Error('snapshot-runtime-tools requires <bindings.json> <inventory.json> and --out <runtime.json>.');
  }
  const inventory = await readJson(inventoryPath);
  const attestationPath = getFlag(args, '--attestation');
  const verifier = await loadVerifier(args);
  if (Boolean(attestationPath) !== hasVerifier(verifier)) {
    throw new Error('Runtime inventory authentication requires both --attestation and --public (or --keyset).');
  }
  if (!attestationPath && getFlag(args, '--max-age-seconds') !== null) {
    throw new Error('--max-age-seconds requires --attestation and --public (or --keyset).');
  }
  let authentication = null;
  if (attestationPath && hasVerifier(verifier)) {
    const verification = verifyRuntimeInventoryAttestation(
      inventory,
      await readJson(attestationPath),
      verifier,
      { maxAgeSeconds: getIntegerFlag(args, '--max-age-seconds') }
    );
    if (!verification.valid) {
      throw new Error(`Runtime inventory attestation verification failed: ${verification.reason}`);
    }
    authentication = verification;
  } else if (hasFlag(args, '--require-authenticated')) {
    throw new Error('Authenticated runtime inventory evidence is required.');
  }
  const snapshot = createEffectiveRuntimeEvidence(
    await readJson(bindingsPath),
    inventory,
    authentication
  );
  await writeFileSafe(out, `${JSON.stringify(snapshot, null, 2)}\n`);
  console.log(`Wrote ${out}\nStatus: ${snapshot.status}\nDigest: ${snapshot.digest}`);
  return;
}

export async function signRuntimeInventoryCommand(args) {
  const inventoryPath = args[1];
  const privatePath = getFlag(args, '--private');
  const out = getFlag(args, '--out');
  if (!inventoryPath || !privatePath || !out) {
    throw new Error('sign-runtime-inventory requires <inventory.json>, --private <key.pem>, and --out <attestation.json>.');
  }
  const attestation = createRuntimeInventoryAttestation(
    await readJson(inventoryPath),
    await fs.readFile(privatePath, 'utf8'),
    { ttlSeconds: getIntegerFlag(args, '--ttl-seconds', 300) }
  );
  await writeFileSafe(out, `${JSON.stringify(attestation, null, 2)}\n`);
  console.log(`Wrote ${out}\nProducer key: ${attestation.producerKeyId}\nExpires: ${attestation.expiresAt}`);
  return;
}

export async function verifyRuntimeInventoryCommand(args) {
  const inventoryPath = args[1];
  const attestationPath = getFlag(args, '--attestation');
  const verifier = await loadVerifier(args);
  if (!inventoryPath || !attestationPath || !hasVerifier(verifier)) {
    throw new Error('verify-runtime-inventory requires <inventory.json>, --attestation <file>, and --public <key.pem> or --keyset <keyset.json>.');
  }
  const verification = verifyRuntimeInventoryAttestation(
    await readJson(inventoryPath),
    await readJson(attestationPath),
    verifier,
    { maxAgeSeconds: getIntegerFlag(args, '--max-age-seconds') }
  );
  if (hasFlag(args, '--json')) console.log(JSON.stringify(verification, null, 2));
  else if (verification.valid) console.log(`VERIFIED ${verification.producerKeyId}`);
  else console.log(`INVALID: ${verification.reason}`);
  if (!verification.valid) process.exitCode = 2;
  return;
}

export async function diffRuntimeToolsCommand(args) {
  const beforePath = args[1];
  const afterPath = args[2];
  if (!beforePath || !afterPath) {
    throw new Error('diff-runtime-tools requires <before.json> <after.json>.');
  }
  const diff = diffEffectiveRuntimeEvidence(
    await readJson(beforePath),
    await readJson(afterPath)
  );
  if (hasFlag(args, '--json')) console.log(JSON.stringify(diff, null, 2));
  else printRuntimeEvidenceDiff(diff, shouldColor(args));
  if (diff.status === 'needs-review') process.exitCode = 1;
  return;
}
