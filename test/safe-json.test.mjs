import test from 'node:test';
import assert from 'node:assert/strict';

import { DEFAULT_MAX_JSON_DEPTH, jsonNestingExceeds, parseJsonLimited } from '../src/safe-json.mjs';

const nested = (depth, open = '[', close = ']') => `${open.repeat(depth)}${close.repeat(depth)}`;

test('a document nested past the limit is refused with a SyntaxError', () => {
  assert.equal(DEFAULT_MAX_JSON_DEPTH, 256);
  assert.throws(() => parseJsonLimited(nested(257)), (error) => error instanceof SyntaxError && /nested too deeply/.test(error.message));
  assert.throws(() => parseJsonLimited(nested(5), { maxDepth: 4 }), /nested too deeply/);
  // Mixed objects and arrays count together.
  assert.throws(() => parseJsonLimited('{"a":[{"b":[1]}]}', { maxDepth: 3 }), /nested too deeply/);
  // Malformed input that only opens brackets is refused before JSON.parse runs.
  assert.throws(() => parseJsonLimited('['.repeat(100_000)), /nested too deeply/);
});

test('nesting exactly at the limit is parsed', () => {
  assert.equal(parseJsonLimited(nested(256)).length, 1);
  assert.deepEqual(parseJsonLimited('{"a":[{"b":[1]}]}', { maxDepth: 4 }), { a: [{ b: [1] }] });
  assert.equal(jsonNestingExceeds(nested(4), 4), false);
  assert.equal(jsonNestingExceeds(nested(5), 4), true);
});

test('brackets inside strings are not counted', () => {
  const text = JSON.stringify({ s: '['.repeat(1000) + '{'.repeat(1000) });
  assert.equal(parseJsonLimited(text, { maxDepth: 1 }).s.length, 2000);
});

test('escaped quotes and backslashes do not end a string early', () => {
  const value = { s: `a\\"${'['.repeat(50)}`, t: 'b\\', u: '"[[[' };
  const text = JSON.stringify(value);
  assert.deepEqual(parseJsonLimited(text, { maxDepth: 1 }), value);
  // After an escaped backslash the string really ends, so the brackets that follow count.
  assert.throws(() => parseJsonLimited(`["\\\\",${nested(3)}]`, { maxDepth: 3 }), /nested too deeply/);
});

test('ordinary documents parse exactly as JSON.parse does', () => {
  for (const text of ['{}', '[]', '1', '"x"', 'null', '{"a":1,"b":[true,false,null],"c":{"d":"e"}}', ' {"k": "v"} ']) {
    assert.deepEqual(parseJsonLimited(text), JSON.parse(text));
  }
  // Invalid JSON within the limit fails the way JSON.parse does.
  assert.throws(() => parseJsonLimited('{"a":'), SyntaxError);
  assert.throws(() => parseJsonLimited('not json'), SyntaxError);
});
