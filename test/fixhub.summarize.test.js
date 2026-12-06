// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Techfunder World AG
'use strict';
// Tests for fixhub.summarizeReport: small, structured summaries of open findings used when building
// hand-off payloads or links. Covers empty input, a single open finding and group deduplication.

const test = require('node:test');
const assert = require('node:assert');
const { summarizeReport } = require('../src/fixhub');

test('summarizeReport returns empty summary for missing or malformed report', () => {
  assert.deepStrictEqual(summarizeReport(null), { open: [], ids: [], groups: [], count: 0 });
  assert.deepStrictEqual(summarizeReport({}), { open: [], ids: [], groups: [], count: 0 });
  assert.deepStrictEqual(summarizeReport({ findings: null }), { open: [], ids: [], groups: [], count: 0 });
});

test('summarizeReport finds open findings and returns ids and groups', () => {
  const r = {
    findings: [
      { id: 'dmarc', group: 'mail', status: 'fail' },
      { id: 'tls_cert', group: 'tls', status: 'pass' }
    ]
  };
  const s = summarizeReport(r);
  assert.strictEqual(s.count, 1);
  assert.deepStrictEqual(s.ids, ['dmarc']);
  assert.deepStrictEqual(s.groups, ['mail']);
  assert.strictEqual(s.open.length, 1);
  assert.strictEqual(s.open[0].id, 'dmarc');
});

test('summarizeReport deduplicates groups and preserves open findings list order', () => {
  const r = {
    findings: [
      { id: 'hsts', group: 'headers', status: 'fail' },
      { id: 'csp', group: 'headers', status: 'warn' },
      { id: 'spf', group: 'mail', status: 'pass' }
    ]
  };
  const s = summarizeReport(r);
  assert.strictEqual(s.count, 2);
  // ids preserve order of open findings
  assert.deepStrictEqual(s.ids, ['hsts', 'csp']);
  // groups are unique
  assert.deepStrictEqual(new Set(s.groups), new Set(['headers']));
  // open findings are the original objects (not stringified)
  assert.strictEqual(s.open[0].id, 'hsts');
  assert.strictEqual(s.open[1].id, 'csp');
});
