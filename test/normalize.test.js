// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Techfunder World AG
'use strict';
const test = require('node:test');
const assert = require('node:assert');
const { normalize } = require('../src/check');

test('normalize accepts and normalizes public domain inputs', () => {
  // scheme and port are stripped, case folded
  assert.strictEqual(normalize('https://Example.COM:443/'), 'example.com');
  // credentials and path removed, hostname preserved and lower-cased
  assert.strictEqual(normalize('user:pass@Sub.Example.COM:8080/path'), 'sub.example.com');
  // trailing dot and www are handled
  assert.strictEqual(normalize('www.Example.com.'), 'example.com');
  // www is removed only when it looks like a hostname with at least one dot after
  assert.strictEqual(normalize('www.localhost'), null);
});

test('normalize rejects IPs, localhost and internal-like names', () => {
  assert.strictEqual(normalize('127.0.0.1'), null);
  assert.strictEqual(normalize('[::1]'), null);
  assert.strictEqual(normalize('localhost'), null);
  assert.strictEqual(normalize('intranet.local'), null);
});

test('normalize rejects bare single-label names and overly long input', () => {
  assert.strictEqual(normalize('example'), null);
  // very long string is rejected
  const long = 'a'.repeat(400) + '.com';
  assert.strictEqual(normalize(long), null);
});