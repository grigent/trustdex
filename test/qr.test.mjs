import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';

import { encodeQr, qrToTerminal } from '../src/qr.mjs';

const digest = (modules) => crypto.createHash('sha256').update(modules.map((row) => row.map((dark) => (dark ? 1 : 0)).join('')).join('\n')).digest('hex');

// Golden outputs were checked by decoding them with an independent QR reader (OpenCV).
test('QR codes match outputs a QR reader decoded', () => {
  const hello = encodeQr('hello');
  assert.equal(hello.length, 21);
  assert.equal(digest(hello), '683921f56b2988dd454e5f08cc85d949682bd846d510fe13aa028a95d1427918');
  const link = encodeQr('otpauth://totp/TrustDex:approver?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=TrustDex&algorithm=SHA1&digits=6&period=30');
  assert.equal(link.length, 45, 'version 7, with version information');
  assert.equal(digest(link), '3b1fc1a39f801f304c936cd8b9a8036f8ef78e694807315ee918d2e4351fc67b');
});

test('QR codes have finder patterns, refuse text that does not fit, and print in half blocks', () => {
  const modules = encodeQr('x'.repeat(100));
  const size = modules.length;
  for (const [x, y] of [[0, 0], [size - 7, 0], [0, size - 7]]) {
    assert.equal(modules[y][x], true);
    assert.equal(modules[y + 1][x + 1], false);
    assert.equal(modules[y + 3][x + 3], true);
  }
  assert.throws(() => encodeQr('x'.repeat(400)), /too long/);
  const text = qrToTerminal(encodeQr('hello'));
  assert.equal(text.split('\n').length, Math.ceil((21 + 4) / 2));
  assert.match(text, /[█▀▄]/);
});
