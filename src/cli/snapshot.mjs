import fs from 'node:fs/promises';
import path from 'node:path';
import process from 'node:process';

import { inspectClaudeMcpPermissionBindings } from '../claude-settings.mjs';
import { createSnapshot, diffSnapshots } from '../snapshot.mjs';
import { renderSnapshotChanges, renderPermissionDiff, renderBindingDiff } from '../diff-view.mjs';
import { createPermissionPostureSnapshot, diffPermissionPostureSnapshots } from '../posture.mjs';
import {
  codexAutomaticGrantProjection,
  createToolPermissionBindingSnapshot,
  diffToolPermissionBindingSnapshots
} from '../bindings.mjs';
import { assessReview } from '../review.mjs';
import { createTrustRecord } from '../trust-record.mjs';
import {
  readJson,
  readJsonIfExists,
  writeFileSafe,
  getFlag,
  hasFlag,
  loadVerifier,
  hasVerifier,
  shouldColor
} from './common.mjs';
import {
  evaluateMcp,
  evaluateCodex,
  evaluateForReview,
  evaluateClaudeSettings,
  evaluateCodexSettings,
  evaluateClaudeSettingsStack,
  evaluateCodexSettingsStack,
  loadClaudeBindingLayers
} from './evaluate.mjs';

export function printChanges(changes, color = false) {
  console.log(renderSnapshotChanges(changes, color));
}

export function printPermissionPostureDiff(diff, color = false) {
  console.log(renderPermissionDiff(diff, color));
}

export function printBindingDiff(diff, color = false) {
  console.log(renderBindingDiff(diff, color));
}

export async function snapshotSettingsCommand(args, command) {
  const isStack = command.endsWith('-stack');
  const configPath = isStack ? null : args[1];
  const out = getFlag(args, '--out');
  if ((!isStack && !configPath) || !out) {
    throw new Error(isStack
      ? `${command} requires source flags and --out <posture.json>.`
      : `${command} requires a settings path and --out <posture.json>.`);
  }
  let evaluated;
  if (command === 'snapshot-claude-settings') evaluated = await evaluateClaudeSettings(configPath, args);
  else if (command === 'snapshot-codex-settings') evaluated = await evaluateCodexSettings(configPath, args);
  else if (command === 'snapshot-claude-settings-stack') evaluated = await evaluateClaudeSettingsStack(args);
  else evaluated = await evaluateCodexSettingsStack(args);
  const { policy, result } = evaluated;
  const snapshot = createPermissionPostureSnapshot(result, policy);
  await writeFileSafe(out, `${JSON.stringify(snapshot, null, 2)}\n`);
  console.log(`Wrote ${out}\nDigest: ${snapshot.digest}`);
  return;
}

export async function snapshotClaudeBindingsCommand(args) {
  const configPath = args[1];
  const out = getFlag(args, '--out');
  if (!configPath || !out) {
    throw new Error('snapshot-claude-bindings requires <.mcp.json>, settings sources, and --out <bindings.json>.');
  }
  const { policy, store, results } = await evaluateMcp(configPath, args, { claude: true });
  const projection = inspectClaudeMcpPermissionBindings(
    await loadClaudeBindingLayers(args),
    results.map((result) => result.name)
  );
  const snapshot = createToolPermissionBindingSnapshot({
    runtime: 'claude',
    results,
    grants: projection.grants,
    policy,
    trustStore: store,
    unboundAutomaticGrantCount: projection.unboundAllowRuleCount,
    ambiguousAutomaticGrantCount: projection.ambiguousAllowRuleCount
  });
  await writeFileSafe(out, `${JSON.stringify(snapshot, null, 2)}\n`);
  console.log(`Wrote ${out}\nStatus: ${snapshot.status}\nDigest: ${snapshot.digest}`);
  return;
}

export async function snapshotCodexBindingsCommand(args) {
  const configPath = args[1];
  const out = getFlag(args, '--out');
  if (!configPath || !out) {
    throw new Error('snapshot-codex-bindings requires <config.toml> and --out <bindings.json>.');
  }
  const { policy, store, results } = await evaluateCodex(configPath, args);
  const snapshot = createToolPermissionBindingSnapshot({
    runtime: 'codex',
    results,
    grants: codexAutomaticGrantProjection(results),
    policy,
    trustStore: store
  });
  await writeFileSafe(out, `${JSON.stringify(snapshot, null, 2)}\n`);
  console.log(`Wrote ${out}\nStatus: ${snapshot.status}\nDigest: ${snapshot.digest}`);
  return;
}

export async function diffPermissionsCommand(args) {
  const beforePath = args[1];
  const afterPath = args[2];
  if (!beforePath || !afterPath) {
    throw new Error('diff-permissions requires <before.json> <after.json>.');
  }
  const diff = diffPermissionPostureSnapshots(
    await readJson(beforePath),
    await readJson(afterPath)
  );
  if (hasFlag(args, '--json')) console.log(JSON.stringify(diff, null, 2));
  else printPermissionPostureDiff(diff, shouldColor(args));
  if (diff.status === 'needs-review') process.exitCode = 1;
  return;
}

export async function diffBindingsCommand(args) {
  const beforePath = args[1];
  const afterPath = args[2];
  if (!beforePath || !afterPath) {
    throw new Error('diff-bindings requires <before.json> <after.json>.');
  }
  const diff = diffToolPermissionBindingSnapshots(
    await readJson(beforePath),
    await readJson(afterPath)
  );
  if (hasFlag(args, '--json')) console.log(JSON.stringify(diff, null, 2));
  else printBindingDiff(diff, shouldColor(args));
  if (diff.status === 'needs-review') process.exitCode = 1;
  return;
}

export async function approveCommand(args, command) {
  const configPath = args[1];
  const privatePath = getFlag(args, '--private');
  const reviewDir = getFlag(args, '--dir');
  if (!configPath || !privatePath || !reviewDir) {
    throw new Error('approve requires <mcp.json>, --private <key.pem>, and --dir <review-directory>.');
  }

  const { policy, store, results } = await evaluateForReview(command, configPath, args);
  if (results.some((result) => result.action === 'block')) {
    throw new Error('Refusing to approve a configuration containing BLOCK decisions. Fix the policy or source first.');
  }

  const snapshot = createSnapshot(results);
  const record = createTrustRecord(snapshot, await fs.readFile(privatePath, 'utf8'), {
    policy,
    sourceRef: path.resolve(configPath)
  });

  await writeFileSafe(path.join(reviewDir, 'snapshot.json'), `${JSON.stringify(snapshot, null, 2)}\n`);
  await writeFileSafe(path.join(reviewDir, 'trust-record.json'), `${JSON.stringify(record, null, 2)}\n`);
  await writeFileSafe(path.join(reviewDir, 'effective-policy.json'), `${JSON.stringify(policy, null, 2)}\n`);
  if (store) {
    await writeFileSafe(path.join(reviewDir, 'trust-store.json'), `${JSON.stringify(store, null, 2)}\n`);
  }

  console.log(`APPROVED ${configPath}`);
  console.log(`Digest: ${snapshot.digest}`);
  console.log(`Review bundle: ${reviewDir}`);
  return;
}

export async function recheckCommand(args, command) {
  const configPath = args[1];
  const reviewDir = getFlag(args, '--review-dir');
  const verifier = await loadVerifier(args);
  if (!configPath || !reviewDir || !hasVerifier(verifier)) {
    throw new Error('recheck requires <mcp.json>, --review-dir <directory>, and --public <key.pem> or --keyset <keyset.json>.');
  }

  const baseline = await readJson(path.join(reviewDir, 'snapshot.json'));
  const record = await readJson(path.join(reviewDir, 'trust-record.json'));
  const policy = await readJson(path.join(reviewDir, 'effective-policy.json'));
  const storedTrustStore = path.join(reviewDir, 'trust-store.json');
  const trustStoreExists = await readJsonIfExists(storedTrustStore, null);

  const evalArgs = [...args, '--policy', path.join(reviewDir, 'effective-policy.json')];
  if (trustStoreExists && !getFlag(args, '--trust-store')) {
    evalArgs.push('--trust-store', storedTrustStore);
  }
  const { results } = await evaluateForReview(command, configPath, evalArgs);
  const current = createSnapshot(results);
  const verdict = assessReview({
    record,
    publicKey: verifier,
    baseline,
    current,
    policy
  });

  if (hasFlag(args, '--json')) {
    console.log(JSON.stringify({ ...verdict, currentDigest: current.digest, approvedDigest: baseline.digest }, null, 2));
  } else if (verdict.status === 'approved') {
    console.log('APPROVED: current state matches the signed review.');
    console.log(`Digest: ${current.digest}`);
    if (verdict.keyId) console.log(`Signing key: ${verdict.keyId}`);
  } else if (verdict.status === 'needs-review') {
    console.log('NEEDS_REVIEW: trust-relevant state changed.');
    printChanges(verdict.changes, shouldColor(args));
  } else {
    console.log(`INVALID: ${verdict.reason}`);
  }

  if (verdict.status === 'needs-review') process.exitCode = 1;
  if (verdict.status === 'invalid') process.exitCode = 2;
  return;
}

export async function snapshotCommand(args, command) {
  const configPath = args[1];
  const out = getFlag(args, '--out');
  if (!configPath || !out) throw new Error('snapshot requires <mcp.json> and --out <snapshot.json>.');

  const { results } = await evaluateForReview(command, configPath, args);
  const snapshot = createSnapshot(results);
  await writeFileSafe(out, `${JSON.stringify(snapshot, null, 2)}\n`);
  console.log(`Wrote ${out}\nDigest: ${snapshot.digest}`);
  return;
}

export async function diffCommand(args) {
  const beforePath = args[1];
  const afterPath = args[2];
  if (!beforePath || !afterPath) throw new Error('diff requires <before.json> <after.json>.');

  const changes = diffSnapshots(await readJson(beforePath), await readJson(afterPath));
  if (hasFlag(args, '--json')) console.log(JSON.stringify(changes, null, 2));
  else if (!changes.length) console.log('No trust-relevant changes detected.');
  else printChanges(changes, shouldColor(args));

  if (changes.some((change) =>
    ['server-added', 'signals-added', 'decision-changed', 'source-changed', 'provenance-changed', 'fingerprint-changed'].includes(change.type)
  )) process.exitCode = 1;
  return;
}
