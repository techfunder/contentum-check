// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Techfunder World AG
'use strict';
// Tests for the small fixhub summarize helper
const test = require('node:test');
const assert = require('node:assert');
const fixhub = require('../src/fixhub');
const findings = require('../src/findings');
const { raw, mk } = require('./helpers/fixtures');

test('summarizeReport extracts open findings, ids, groups and count', () => {
  // build a minimal raw run and convert to the stable report format
  const run = raw('example.org', [ mk('dmarc', 'fail'), mk('spf', 'pass') ]);
  const report = findings.report(run);
  const s = fixhub.summarizeReport(report);
  assert.strictEqual(s.count, 1);
  assert.deepStrictEqual(s.ids, ['dmarc']);
  assert.deepStrictEqual(s.groups, ['mail']);
  assert.ok(Array.isArray(s.open) && s.open.length === 1);
});
