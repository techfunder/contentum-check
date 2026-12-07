// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Techfunder World AG
'use strict';

const test = require('node:test');
const assert = require('node:assert');
const { summarizeReport } = require('../src/fixhub');

test('summarizeReport handles null and missing findings', () => {
  assert.deepStrictEqual(summarizeReport(null), { open: [], ids: [], groups: [], count: 0 });
  assert.deepStrictEqual(summarizeReport({}), { open: [], ids: [], groups: [], count: 0 });
  assert.deepStrictEqual(summarizeReport({ findings: null }), { open: [], ids: [], groups: [], count: 0 });
});

test('summarizeReport returns open findings, ids and deduplicated groups', () => {
  const report = {
    domain: 'example.com',
    findings: [
      { id: 'a', group: 'mail', status: 'fail' },
      { id: 'b', group: 'mail', status: 'warn' },
      { id: 'c', group: 'headers', status: 'pass' },
      { id: 'd', group: 'org', status: 'warn' }
    ]
  };
  const s = summarizeReport(report);
  // open should contain only non-pass findings in the original order
  assert.strictEqual(s.count, 3);
  assert.deepStrictEqual(s.ids, ['a', 'b', 'd']);
  // groups should be deduplicated and keep insertion order
  assert.deepStrictEqual(s.groups, ['mail', 'org']);
  assert.strictEqual(Array.isArray(s.open) && s.open.length, 3);
  assert.strictEqual(s.open[0].id, 'a');
  assert.strictEqual(s.open[1].id, 'b');
  assert.strictEqual(s.open[2].id, 'd');
});

test('summarizeReport ignores malformed findings entries', () => {
  const report = { findings: [null, undefined, { id: 'x', group: null, status: 'fail' }] };
  const s = summarizeReport(report);
  assert.strictEqual(s.count, 1);
  assert.deepStrictEqual(s.ids, ['x']);
  assert.deepStrictEqual(s.groups, []);
});
