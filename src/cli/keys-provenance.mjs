import fs from 'node:fs/promises';
import path from 'node:path';
import process from 'node:process';

import { parseTrustStore } from '../provenance.mjs';
import {
  inspectGitHubRepository,
  inspectNpmPackage,
  inspectGitHubReleaseSignature,
  inspectMcpRegistryServer,
  provenanceObservationToClaim,
  upsertTrustStoreClaim,
  verifyArtifactBytes
} from '../provenance-online.mjs';
import { parseEd25519PublicKeyPem, spkiKeyId } from '../keyset.mjs';
import { generateTrustKeyPair, createTrustRecord, verifyTrustRecord } from '../trust-record.mjs';
import { readJson, readJsonIfExists, writeFileSafe, getFlag, hasFlag, loadVerifier, hasVerifier } from './common.mjs';

export function describeBuildProvenance(build) {
  const repo = (slug) => (slug ? `github.com/${slug}` : 'no GitHub repository');
  const refuse = ' trust-source refuses this version.';
  switch (build.status) {
    case 'matched':
      return `built by ${repo(build.sourceRepository)}${build.workflowPath ? ` (${build.workflowPath})` : ''}, matching the declared repository. Sigstore signature verified offline against the pinned trust root.`;
    case 'absent':
      return 'none published.';
    case 'dropped':
      return `missing, although earlier versions had it.${refuse}`;
    case 'mismatch':
      return `built by ${repo(build.sourceRepository)}, but the package declares ${repo(build.declaredRepository)}${build.previousRepository && build.previousRepository !== build.declaredRepository ? ` (earlier versions: ${repo(build.previousRepository)})` : ''}.${refuse}`;
    default:
      if (build.reason === 'inclusion-proof-missing') {
        return `could not be checked (inclusion-proof-missing): the Sigstore log entry has no inclusion proof, and only bundles logged before 2024 may omit it. The signature and certificate are not the reported failure.${refuse}`;
      }
      return `could not be checked (${build.reason || 'unknown'}).${refuse}`;
  }
}

export function printObservation(observation, asJson) {
  if (asJson) {
    console.log(JSON.stringify(observation, null, 2));
    return;
  }
  console.log(`${observation.adapter.toUpperCase()} ${observation.subject}`);
  console.log(`Publisher hint: ${observation.publisherHint || 'none'}`);
  console.log(`Evidence: ${observation.evidence.kind} ${observation.evidence.reference}`);
  const build = observation.evidence.buildProvenance;
  if (build) console.log(`Build provenance: ${describeBuildProvenance(build)}`);
  console.log('Observation only. Nothing is trusted until you explicitly create a trust-store claim.');
}

export async function lookupProvenance(adapter, subject) {
  if (adapter === 'github') return inspectGitHubRepository(subject);
  if (adapter === 'github-release') return inspectGitHubReleaseSignature(subject);
  if (adapter === 'npm') return inspectNpmPackage(subject);
  if (adapter === 'mcp') return inspectMcpRegistryServer(subject);
  throw new Error('provenance adapter must be "github", "github-release", "npm", or "mcp".');
}

export async function provenanceCommand(args) {
  const adapter = args[1];
  const subject = args[2];
  if (!adapter || !subject) throw new Error('provenance requires <github|github-release|npm|mcp> <subject>.');
  printObservation(await lookupProvenance(adapter, subject), hasFlag(args, '--json'));
  return;
}

export async function trustSourceCommand(args) {
  const adapter = args[1];
  const subject = args[2];
  const publisher = getFlag(args, '--publisher');
  const out = getFlag(args, '--out');
  if (!adapter || !subject || !publisher || !out) {
    throw new Error('trust-source requires <github|github-release|npm|mcp> <subject>, --publisher <name>, and --out <trust-store.json>.');
  }

  const observation = await lookupProvenance(adapter, subject);
  const artifactPath = getFlag(args, '--artifact');
  const artifactVerification = artifactPath
    ? verifyArtifactBytes(observation, await fs.readFile(artifactPath))
    : null;
  const claim = provenanceObservationToClaim(observation, publisher, { artifactVerification });
  const existing = await readJsonIfExists(out, { version: 1, claims: [] });
  const store = upsertTrustStoreClaim(existing, claim);
  parseTrustStore(store);
  await writeFileSafe(out, `${JSON.stringify(store, null, 2)}\n`);
  console.log(`Trusted ${claim.type} ${claim.subject} as "${claim.publisher}" using ${claim.evidence.kind} evidence.`);
  if (artifactVerification) {
    console.log(`Verified artifact integrity: ${artifactVerification.algorithm} ${artifactVerification.digest}`);
  }
  console.log(`Wrote ${out}`);
  return;
}

export async function keygenCommand(args) {
  const privatePath = getFlag(args, '--private');
  const publicPath = getFlag(args, '--public');
  if (!privatePath || !publicPath) throw new Error('keygen requires --private <file> and --public <file>.');

  const keys = generateTrustKeyPair();
  await writeFileSafe(privatePath, keys.privateKey, { mode: 0o600 });
  await writeFileSafe(publicPath, keys.publicKey);
  console.log(`Wrote ${privatePath} and ${publicPath}`);
  return;
}

export async function signCommand(args) {
  const snapshotPath = args[1];
  const privatePath = getFlag(args, '--private');
  const out = getFlag(args, '--out');
  if (!snapshotPath || !privatePath || !out) {
    throw new Error('sign requires <snapshot.json>, --private <key.pem>, and --out <record.json>.');
  }

  const policyPath = getFlag(args, '--policy');
  const record = createTrustRecord(
    await readJson(snapshotPath),
    await fs.readFile(privatePath, 'utf8'),
    {
      policy: policyPath ? await readJson(policyPath) : null,
      sourceRef: getFlag(args, '--source-ref')
    }
  );
  await writeFileSafe(out, `${JSON.stringify(record, null, 2)}\n`);
  console.log(`Wrote ${out}`);
  return;
}

export async function verifyCommand(args) {
  const recordPath = args[1];
  const verifier = await loadVerifier(args);
  if (!recordPath || !hasVerifier(verifier)) {
    throw new Error('verify requires <record.json> and --public <key.pem> or --keyset <keyset.json>.');
  }

  const snapshotPath = getFlag(args, '--snapshot');
  const policyPath = getFlag(args, '--policy');
  const verdict = verifyTrustRecord(
    await readJson(recordPath),
    verifier,
    {
      snapshot: snapshotPath ? await readJson(snapshotPath) : null,
      policy: policyPath ? await readJson(policyPath) : null
    }
  );
  console.log(verdict.valid ? 'VALID' : `INVALID: ${verdict.reason}`);
  if (verdict.valid && verdict.keyId) console.log(`Signing key: ${verdict.keyId}`);
  if (!verdict.valid) process.exitCode = 2;
  return;
}

export async function keyIdCommand(args) {
  const publicPath = args[1];
  if (!publicPath || publicPath.startsWith('--')) throw new Error('key-id requires <public.pem>.');
  const key = parseEd25519PublicKeyPem(await fs.readFile(publicPath, 'utf8'), path.basename(publicPath));
  console.log(spkiKeyId(key));
  return;
}
