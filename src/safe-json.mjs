// JSON.parse for text TrustDex does not control: hook input, repository files, agent
// settings and registry responses. Some Node.js releases mishandle very deeply nested
// malformed JSON inside JSON.parse (GHSA-x786-6gw9-p85p), so nesting is counted first,
// with a plain linear scan, and a document that nests too deeply is refused before
// JSON.parse sees it. Callers treat that refusal exactly like invalid JSON.

export const DEFAULT_MAX_JSON_DEPTH = 256;

/** True when [ and { nest deeper than maxDepth outside strings. Never throws. */
export function jsonNestingExceeds(text, maxDepth = DEFAULT_MAX_JSON_DEPTH) {
  const source = String(text ?? '');
  let depth = 0;
  let inString = false;
  for (let i = 0; i < source.length; i += 1) {
    const char = source.charCodeAt(i);
    if (inString) {
      if (char === 0x5c) i += 1; // backslash: skip the escaped character
      else if (char === 0x22) inString = false;
    } else if (char === 0x22) {
      inString = true;
    } else if (char === 0x5b || char === 0x7b) {
      depth += 1;
      if (depth > maxDepth) return true;
    } else if ((char === 0x5d || char === 0x7d) && depth > 0) {
      depth -= 1;
    }
  }
  return false;
}

/** JSON.parse that first refuses documents nested deeper than maxDepth with a SyntaxError. */
export function parseJsonLimited(text, { maxDepth = DEFAULT_MAX_JSON_DEPTH } = {}) {
  if (jsonNestingExceeds(text, maxDepth)) throw new SyntaxError('JSON is nested too deeply');
  return JSON.parse(text);
}

/** Reads a fetch() response body as JSON through parseJsonLimited. */
export async function responseJsonLimited(response, options) {
  // A real fetch() response always has text(); minimal stand-ins may offer only json().
  if (typeof response?.text !== 'function') return response.json();
  return parseJsonLimited(await response.text(), options);
}
