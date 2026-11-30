import { inspectMcpConfig } from '../inspect.mjs';
import { parseCodexMcpToml } from '../codex-config.mjs';
import { inspectCodexSettingsStack, inspectCodexSettingsText } from '../codex-settings.mjs';
import { parseClaudeMcpConfig } from '../claude-config.mjs';
import { parseDevinMcpConfig } from '../devin-config.mjs';
import { parseGeminiMcpConfig } from '../gemini-config.mjs';
import { inspectClaudeSettings, inspectClaudeSettingsStack } from '../claude-settings.mjs';
import { inspectIdeExtensionsDir } from '../ide-extensions.mjs';
import { evaluateAll } from '../policy.mjs';
import { attachProvenanceAll } from '../provenance.mjs';
import { readInputText, readJson, getFlag, getFlags, loadPolicy, loadTrustStore, emitInspection } from './common.mjs';

export async function evaluateMcp(configPath, args, options = {}) {
  const isClaude = options.claude === true || args[0].endsWith('-claude');
  const isDevin = args[0].endsWith('-devin');
  const isGemini = args[0].endsWith('-gemini');
  let config;
  try { config = await readJson(configPath); } catch (error) {
    if (isClaude && error instanceof SyntaxError) throw new Error('Invalid Claude MCP JSON.');
    if (isDevin && error instanceof SyntaxError) throw new Error('Invalid Devin MCP JSON.');
    if (isGemini && error instanceof SyntaxError) throw new Error('Invalid Gemini MCP JSON.');
    throw error;
  }
  const inspectionConfig = isClaude ? parseClaudeMcpConfig(config) : isDevin ? parseDevinMcpConfig(config)
    : isGemini ? parseGeminiMcpConfig(config) : config;
  const inspected = inspectMcpConfig(inspectionConfig, { generic: !isClaude && !isDevin && !isGemini });
  const store = await loadTrustStore(args);
  const withProvenance = store ? attachProvenanceAll(inspected, store) : inspected;
  const policy = await loadPolicy(args);
  return {
    config,
    policy,
    store,
    results: evaluateAll(withProvenance, policy)
  };
}

export async function evaluateCodex(configPath, args) {
  const text = await readInputText(configPath);
  const config = parseCodexMcpToml(text);
  const inspected = inspectMcpConfig(config);
  const store = await loadTrustStore(args);
  const withProvenance = store ? attachProvenanceAll(inspected, store) : inspected;
  const policy = await loadPolicy(args);
  return {
    text,
    config,
    policy,
    store,
    results: evaluateAll(withProvenance, policy)
  };
}

export async function evaluateIdeExtensions(directory, args) {
  if (getFlag(args, '--trust-store')) {
    throw new Error('IDE extension commands do not accept --trust-store; pin exact versions with trustedIdeExtensions.');
  }
  const policy = await loadPolicy(args);
  return {
    policy,
    store: null,
    results: evaluateAll(await inspectIdeExtensionsDir(directory), policy)
  };
}

// Signed snapshot, approve, and recheck share one engine; the command suffix picks the adapter.
export async function evaluateForReview(command, input, args) {
  if (command.endsWith('-ide-extensions')) return evaluateIdeExtensions(input, args);
  if (command.endsWith('-codex')) return evaluateCodex(input, args);
  return evaluateMcp(input, args);
}

export async function inspectSingle(item, args) {
  const policy = await loadPolicy(args);
  const results = evaluateAll([item], policy);
  await emitInspection(results, args, policy);
}

export async function evaluateClaudeSettings(settingsPath, args) {
  let settings;
  try { settings = await readJson(settingsPath); } catch (error) {
    if (error instanceof SyntaxError) throw new Error('Invalid Claude settings JSON.');
    throw error;
  }
  const policy = await loadPolicy(args);
  const [result] = evaluateAll([inspectClaudeSettings(settings, settingsPath)], policy);
  return { policy, result };
}

export async function evaluateCodexSettings(configPath, args) {
  const policy = await loadPolicy(args);
  const [result] = evaluateAll([
    inspectCodexSettingsText(await readInputText(configPath), configPath)
  ], policy);
  return { policy, result };
}

export async function evaluateClaudeSettingsStack(args) {
  const scopes = ['user', 'project', 'local', 'session', 'managed'];
  const valueFlags = new Set(['--pack', '--policy', ...scopes.map((scope) => `--${scope}`)]);
  const switchFlags = new Set();
  if (args[0] === 'snapshot-claude-settings-stack') valueFlags.add('--out');
  else {
    switchFlags.add('--json');
    switchFlags.add('--decisions');
  }
  for (let index = 1; index < args.length; index += 1) {
    const flag = args[index];
    if (switchFlags.has(flag)) continue;
    if (!valueFlags.has(flag)) throw new Error('Unexpected argument for Claude settings stack.');
    const value = args[++index];
    if (!value || value.startsWith('--')) throw new Error(`${flag} requires a value.`);
  }
  const layers = [];
  for (const scope of scopes) {
    for (const file of getFlags(args, `--${scope}`)) {
      let settings;
      try { settings = await readJson(file); } catch (error) {
        if (error instanceof SyntaxError) throw new Error(`Invalid Claude ${scope} settings JSON.`);
        throw error;
      }
      layers.push({ scope, settings });
    }
  }
  if (!layers.length) throw new Error('Claude settings stack requires at least one source flag.');
  const policy = await loadPolicy(args);
  const [result] = evaluateAll([inspectClaudeSettingsStack(layers)], policy);
  return { policy, result };
}

export async function evaluateCodexSettingsStack(args) {
  const layers = [];
  for (const scope of ['system', 'managed', 'user', 'profile', 'project', 'cli', 'legacy-managed']) {
    for (const file of getFlags(args, `--${scope}`)) {
      layers.push({ scope, text: await readInputText(file) });
    }
  }
  if (!layers.length) throw new Error('Codex settings stack requires at least one source flag.');
  const policy = await loadPolicy(args);
  const [result] = evaluateAll([inspectCodexSettingsStack(layers)], policy);
  return { policy, result };
}

export async function loadClaudeBindingLayers(args) {
  const single = getFlags(args, '--settings');
  const stackScopes = ['user', 'project', 'local', 'session', 'managed'];
  const hasStack = stackScopes.some((scope) => getFlags(args, `--${scope}`).length);
  if (single.length > 1 || (single.length && hasStack)) {
    throw new Error('Claude bindings accept one --settings file or stack source flags, not both.');
  }
  if (single.length) {
    let settings;
    try { settings = await readJson(single[0]); } catch (error) {
      if (error instanceof SyntaxError) throw new Error('Invalid Claude settings JSON.');
      throw error;
    }
    return [{ scope: 'session', settings }];
  }

  const layers = [];
  for (const scope of stackScopes) {
    for (const file of getFlags(args, `--${scope}`)) {
      let settings;
      try { settings = await readJson(file); } catch (error) {
        if (error instanceof SyntaxError) throw new Error(`Invalid Claude ${scope} settings JSON.`);
        throw error;
      }
      layers.push({ scope, settings });
    }
  }
  if (!layers.length) throw new Error('Claude bindings require --settings or stack source flags.');
  return layers;
}
