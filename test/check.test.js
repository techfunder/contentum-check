// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Techfunder World AG
'use strict';
const test = require('node:test'); const assert = require('node:assert');
const { normalize, v4public, v6public, WEIGHTS, GROUP, mtaStsRecord, tlsRptRecord } = require('../src/check');
test('normalize accepts public names and strips noise', () => {
  assert.strictEqual(normalize('https://www.Example.com/path?x=1'), 'example.com');
  assert.strictEqual(normalize('user@example.org'), 'example.org');
});
test('normalize rejects IPs, local and internal names', () => {
  for (const x of ['127.0.0.1', 'localhost', 'a.local', 'foo.internal', 'x.test', '', '[::1]']) assert.strictEqual(normalize(x), null, x);
});
test('private and special ranges are never contacted', () => {
  for (const ip of ['10.0.0.1', '127.0.0.1', '192.168.1.1', '172.16.0.1', '169.254.1.1', '100.64.0.1', '224.0.0.1']) assert.strictEqual(v4public(ip), false, ip);
  assert.strictEqual(v4public('93.184.216.34'), true);
  for (const ip of ['::1', 'fd00::1', 'fe80::1', '2001:db8::1']) assert.strictEqual(v6public(ip), false, ip);
});
test('every weighted check has a group', () => { for (const k of Object.keys(WEIGHTS)) assert.ok(GROUP[k], k); });
test('MTA-STS record parsing', () => {
  assert.deepStrictEqual(mtaStsRecord([['v=STSv1; id=20240101T000000']]), { found: true, id: true });
  assert.deepStrictEqual(mtaStsRecord([['v=STSv1;'], ['other']]), { found: true, id: false });
  assert.deepStrictEqual(mtaStsRecord([['v=spf1 -all']]), { found: false });
  assert.deepStrictEqual(mtaStsRecord([]), { found: false });
  assert.deepStrictEqual(mtaStsRecord([['v=STSv1; id=', 'abc123']]), { found: true, id: true });
});
test('TLS-RPT record parsing', () => {
  assert.deepStrictEqual(tlsRptRecord([['v=TLSRPTv1; rua=mailto:tls@example.org']]), { found: true, rua: true });
  assert.deepStrictEqual(tlsRptRecord([['v=TLSRPTv1; rua=https://r.example.org/x']]), { found: true, rua: true });
  assert.deepStrictEqual(tlsRptRecord([['v=TLSRPTv1;']]), { found: true, rua: false });
  assert.deepStrictEqual(tlsRptRecord(undefined), { found: false });
});
