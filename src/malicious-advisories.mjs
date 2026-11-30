import fs from 'node:fs';
import { parseStrictJson } from './canonical.mjs';
import { normalizePypiName } from './install-command.mjs';

export const DEFAULT_ADVISORIES_URL = new URL('./malicious-advisories.jsonl', import.meta.url);

const ALLOWED_ECOSYSTEMS = new Set(['npm', 'pypi']);
const ALLOWED_KEYS = new Set(['ecosystem', 'package', 'versions', 'source']);
const GHSA_ID_RE = /^GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}$/i;

function resolveSourceUrl(source, lineNumber) {
  if (typeof source !== 'string' || !source.trim() || source !== source.trim()) {
    throw new Error(`Malicious advisories line ${lineNumber}: source must be a non-empty GHSA ID or https URL.`);
  }
  if (GHSA_ID_RE.test(source)) {
    return `https://github.com/advisories/${source}`;
  }
  let parsed;
  try {
    parsed = new URL(source);
  } catch {
    throw new Error(`Malicious advisories line ${lineNumber}: source must be a GHSA ID or https URL.`);
  }
  if (parsed.protocol !== 'https:' || !parsed.hostname || parsed.username || parsed.password || parsed.search || parsed.hash) {
    throw new Error(`Malicious advisories line ${lineNumber}: source URL must be a plain https URL without credentials, query parameters, or fragments.`);
  }
  return source;
}

export function parseMaliciousAdvisories(text) {
  if (typeof text !== 'string') {
    throw new Error('Malicious advisories data must be a string.');
  }

  const npmAllVersions = new Map();
  const npmVersions = new Map();
  const pypiVersions = new Map();
  const entries = [];
  const lines = text.split(/\r?\n/);

  for (let index = 0; index < lines.length; index += 1) {
    const rawLine = lines[index];
    if (!rawLine.trim()) continue;
    const lineNumber = index + 1;

    let entry;
    try {
      entry = parseStrictJson(rawLine);
    } catch (error) {
      throw new Error(`Malicious advisories line ${lineNumber}: invalid JSON (${error.message}).`);
    }

    if (!entry || typeof entry !== 'object' || Array.isArray(entry)) {
      throw new Error(`Malicious advisories line ${lineNumber}: entry must be a JSON object.`);
    }

    const keys = Object.keys(entry);
    for (const key of keys) {
      if (!ALLOWED_KEYS.has(key)) {
        throw new Error(`Malicious advisories line ${lineNumber}: unsupported key "${key}".`);
      }
    }
    for (const key of ALLOWED_KEYS) {
      if (!Object.hasOwn(entry, key)) {
        throw new Error(`Malicious advisories line ${lineNumber}: missing required key "${key}".`);
      }
    }

    const { ecosystem, package: pkg, versions, source } = entry;
    if (typeof ecosystem !== 'string' || !ALLOWED_ECOSYSTEMS.has(ecosystem)) {
      throw new Error(`Malicious advisories line ${lineNumber}: unsupported ecosystem "${ecosystem}".`);
    }
    if (typeof pkg !== 'string' || !pkg.trim() || pkg !== pkg.trim() || /\s/.test(pkg)) {
      throw new Error(`Malicious advisories line ${lineNumber}: package name must be a non-empty string without whitespace.`);
    }
    if (ecosystem === 'pypi' && normalizePypiName(pkg) !== pkg) {
      throw new Error(`Malicious advisories line ${lineNumber}: PyPI package "${pkg}" must be normalized.`);
    }
    if (!Array.isArray(versions) || versions.length === 0) {
      throw new Error(`Malicious advisories line ${lineNumber}: versions must be a non-empty array.`);
    }

    const url = resolveSourceUrl(source, lineNumber);
    const hasWildcard = versions.includes('*');
    if (hasWildcard) {
      if (versions.length !== 1) {
        throw new Error(`Malicious advisories line ${lineNumber}: wildcard "*" cannot be combined with specific versions.`);
      }
      if (ecosystem !== 'npm') {
        throw new Error(`Malicious advisories line ${lineNumber}: wildcard "*" is only supported for npm advisories.`);
      }
      if (npmAllVersions.has(pkg) || npmVersions.has(pkg)) {
        throw new Error(`Malicious advisories line ${lineNumber}: duplicate advisory for npm:${pkg}.`);
      }
      npmAllVersions.set(pkg, url);
      entries.push(Object.freeze({ ecosystem, package: pkg, versions: Object.freeze(['*']), source, url }));
      continue;
    }

    if (ecosystem === 'npm' && npmAllVersions.has(pkg)) {
      throw new Error(`Malicious advisories line ${lineNumber}: duplicate advisory for npm:${pkg}.`);
    }

    const targetMap = ecosystem === 'npm' ? npmVersions : pypiVersions;
    let packageMap = targetMap.get(pkg);
    if (!packageMap) {
      packageMap = new Map();
      targetMap.set(pkg, packageMap);
    }

    const cleanVersions = [];
    for (const version of versions) {
      if (typeof version !== 'string' || !version.trim() || version !== version.trim() || /\s/.test(version)) {
        throw new Error(`Malicious advisories line ${lineNumber}: each version must be a non-empty string without whitespace.`);
      }
      if (packageMap.has(version)) {
        throw new Error(`Malicious advisories line ${lineNumber}: duplicate advisory for ${ecosystem}:${pkg}@${version}.`);
      }
      packageMap.set(version, url);
      cleanVersions.push(version);
    }

    entries.push(Object.freeze({ ecosystem, package: pkg, versions: Object.freeze(cleanVersions), source, url }));
  }

  if (entries.length === 0) {
    throw new Error('Malicious advisories file must contain at least one entry.');
  }

  return { entries, npmAllVersions, npmVersions, pypiVersions };
}

export function loadMaliciousAdvisories(filePath = DEFAULT_ADVISORIES_URL) {
  let text;
  try {
    text = fs.readFileSync(filePath, 'utf8');
  } catch (error) {
    throw new Error(`Failed to read malicious advisories file: ${error.message}`);
  }
  return parseMaliciousAdvisories(text);
}
