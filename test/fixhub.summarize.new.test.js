// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Techfunder World AG
'use strict';
// Extra tests for src/fixhub.summarizeReport: verify behavior on empty input and a typical report.
const test = require('node:test'); const assert = require('node:assert');
const { summarizeReport } = require('../src/fixhub');

test('summarizeReport handles null or missing report gracefully', () => {
  const s = summarizeReport(null);
  assert.deepStrictEqual(s, { open: [], ids: [], groups: [], count: 0 });
  const s2 = summarizeReport(undefined);
  assert.deepStrictEqual(s2, { open: [], ids: [], groups: [], count: 0 });
});

test('summarizeReport extracts open findings, ids, unique groups and count', () => {
  const report = {
    domain: 'example.com',
    findings: [
      { id: 'tls_cert', group: 'tls', status: 'fail', explanation: 'bad' },
      { id: 'dmarc', group: 'mail', status: 'pass', explanation: 'ok' },
      { id: 'hsts', group: 'headers', status: 'warn', explanation: 'short' },
      { id: 'another_tls', group: 'tls', status: 'warn', explanation: 'warn' }
    ]
  };
  const s = summarizeReport(report);
  // open should be the findings that are not 'pass'
  assert.strictEqual(s.count, 3);
  assert.deepStrictEqual(s.ids.sort(), ['another_tls', 'hsts', 'tls_cert'].sort());
  // groups should be unique and include tls, headers (mail is pass so not included)
  assert.deepStrictEqual(s.groups.sort(), ['headers', 'tls'].sort());
  assert.strictEqual(s.open.length, 3);
  // ensure each open finding is one of the expected ids
  for (const f of s.open) assert.ok(['tls_cert', 'hsts', 'another_tls'].includes(f.id));
});