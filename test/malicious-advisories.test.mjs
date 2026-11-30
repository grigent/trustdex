import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import {
  DEFAULT_ADVISORIES_URL,
  loadMaliciousAdvisories,
  parseMaliciousAdvisories
} from '../src/malicious-advisories.mjs';

test('bundled malicious advisories data file loads synchronously and populates lookup maps', () => {
  const loaded = loadMaliciousAdvisories(DEFAULT_ADVISORIES_URL);
  assert.ok(loaded.entries.length > 0);
  assert.equal(loaded.pypiVersions.get('graphflux')?.get('3.4.2'), 'https://github.com/advisories/GHSA-cr38-xhg9-87xm');
  assert.equal(loaded.npmAllVersions.get('@zervonex/baileys'), 'https://github.com/advisories/GHSA-j2m6-4cjj-vv5m');
  assert.equal(loaded.npmVersions.get('vant')?.get('4.9.14'), 'https://github.com/youzan/vant/discussions/13273');
});

test('missing advisories file fails closed', () => {
  assert.throws(
    () => loadMaliciousAdvisories(path.join('/nonexistent', 'malicious-advisories.jsonl')),
    /Failed to read malicious advisories file/
  );
});

test('empty or malformed advisories data fails closed', () => {
  assert.throws(() => parseMaliciousAdvisories(''), /at least one entry/);
  assert.throws(() => parseMaliciousAdvisories('\n   \n'), /at least one entry/);
  assert.throws(() => parseMaliciousAdvisories('{not json}\n'), /invalid JSON/);
  assert.throws(() => parseMaliciousAdvisories('[]\n'), /must be a JSON object/);
  assert.throws(
    () => parseMaliciousAdvisories('{"ecosystem":"npm","ecosystem":"npm","package":"a","versions":["1.0.0"],"source":"GHSA-aaaa-bbbb-cccc"}\n'),
    /invalid JSON/
  );
  assert.throws(
    () => parseMaliciousAdvisories('{"ecosystem":"npm","package":"a","versions":["1.0.0"],"source":"GHSA-aaaa-bbbb-cccc","extra":true}\n'),
    /unsupported key/
  );
  assert.throws(
    () => parseMaliciousAdvisories('{"ecosystem":"npm","package":"a","versions":["1.0.0"]}\n'),
    /missing required key "source"/
  );
});

test('unknown ecosystem, empty versions, and invalid sources are rejected', () => {
  assert.throws(
    () => parseMaliciousAdvisories('{"ecosystem":"cargo","package":"a","versions":["1.0.0"],"source":"GHSA-aaaa-bbbb-cccc"}\n'),
    /unsupported ecosystem/
  );
  assert.throws(
    () => parseMaliciousAdvisories('{"ecosystem":"npm","package":"a","versions":[],"source":"GHSA-aaaa-bbbb-cccc"}\n'),
    /non-empty array/
  );
  assert.throws(
    () => parseMaliciousAdvisories('{"ecosystem":"npm","package":"a","versions":[""],"source":"GHSA-aaaa-bbbb-cccc"}\n'),
    /each version must be a non-empty string/
  );
  assert.throws(
    () => parseMaliciousAdvisories('{"ecosystem":"npm","package":"a","versions":["*","1.0.0"],"source":"GHSA-aaaa-bbbb-cccc"}\n'),
    /wildcard "\*" cannot be combined/
  );
  assert.throws(
    () => parseMaliciousAdvisories('{"ecosystem":"pypi","package":"a","versions":["*"],"source":"GHSA-aaaa-bbbb-cccc"}\n'),
    /only supported for npm/
  );
  assert.throws(
    () => parseMaliciousAdvisories('{"ecosystem":"pypi","package":"Agent_Framework","versions":["1.0.0"],"source":"GHSA-aaaa-bbbb-cccc"}\n'),
    /must be normalized/
  );
  assert.throws(
    () => parseMaliciousAdvisories('{"ecosystem":"npm","package":"a","versions":["1.0.0"],"source":""}\n'),
    /source must be/
  );
  assert.throws(
    () => parseMaliciousAdvisories('{"ecosystem":"npm","package":"a","versions":["1.0.0"],"source":"http://example.com/advisory"}\n'),
    /plain https URL/
  );
  assert.throws(
    () => parseMaliciousAdvisories('{"ecosystem":"npm","package":"a","versions":["1.0.0"],"source":"https://user:pass@example.com/advisory"}\n'),
    /plain https URL/
  );
  assert.throws(
    () => parseMaliciousAdvisories('{"ecosystem":"npm","package":"a","versions":["1.0.0"],"source":"https://example.com/advisory?token=secret"}\n'),
    /plain https URL/
  );
  assert.throws(
    () => parseMaliciousAdvisories('{"ecosystem":"npm","package":"a","versions":["1.0.0"],"source":"https://example.com/advisory#frag"}\n'),
    /plain https URL/
  );
  assert.throws(
    () => parseMaliciousAdvisories('{"ecosystem":"npm","package":"a","versions":["1.0.0"],"source":"not-a-ghsa"}\n'),
    /GHSA ID or https URL/
  );
});

test('duplicate advisories are rejected', () => {
  assert.throws(
    () => parseMaliciousAdvisories('{"ecosystem":"npm","package":"a","versions":["1.0.0","1.0.0"],"source":"GHSA-aaaa-bbbb-cccc"}\n'),
    /duplicate advisory/
  );
  assert.throws(
    () => parseMaliciousAdvisories(
      '{"ecosystem":"npm","package":"a","versions":["1.0.0"],"source":"GHSA-aaaa-bbbb-cccc"}\n' +
      '{"ecosystem":"npm","package":"a","versions":["1.0.0"],"source":"GHSA-dddd-eeee-ffff"}\n'
    ),
    /duplicate advisory/
  );
  assert.throws(
    () => parseMaliciousAdvisories(
      '{"ecosystem":"npm","package":"a","versions":["*"],"source":"GHSA-aaaa-bbbb-cccc"}\n' +
      '{"ecosystem":"npm","package":"a","versions":["1.0.0"],"source":"GHSA-dddd-eeee-ffff"}\n'
    ),
    /duplicate advisory/
  );
  assert.throws(
    () => parseMaliciousAdvisories(
      '{"ecosystem":"npm","package":"a","versions":["1.0.0"],"source":"GHSA-aaaa-bbbb-cccc"}\n' +
      '{"ecosystem":"npm","package":"a","versions":["*"],"source":"GHSA-dddd-eeee-ffff"}\n'
    ),
    /duplicate advisory/
  );
  assert.throws(
    () => parseMaliciousAdvisories(
      '{"ecosystem":"pypi","package":"a","versions":["1.0.0"],"source":"GHSA-aaaa-bbbb-cccc"}\n' +
      '{"ecosystem":"pypi","package":"a","versions":["1.0.0"],"source":"GHSA-dddd-eeee-ffff"}\n'
    ),
    /duplicate advisory/
  );
});
