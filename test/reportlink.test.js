// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Techfunder World AG
'use strict';
// Tests for the fixhub reportLink helper: ensure the generated URL is stable and correctly formed.
const test = require('node:test');
const assert = require('node:assert');
const { reportLink, reportUrl } = require('../src/fixhub');

test('reportLink builds a /fix URL with expected query parameters (base with trailing slash)', () => {
  const base = reportUrl('https://fix.example/');
  const r = {
    domain: 'example.com',
    findings: [
      { id: 'dmarc', group: 'mail', status: 'fail' },
      { id: 'hsts', group: 'tls', status: 'pass' }
    ]
  };
  const url = reportLink(base, r);
  assert.strictEqual(url, 'https://fix.example/fix?domain=example.com&findings=dmarc&groups=mail&source=contentum-check-report');
});

test('reportLink builds the same /fix URL when base has no trailing slash', () => {
  const base = reportUrl('https://fix.example');
  const r = {
    domain: 'example.com',
    findings: [
      { id: 'spf', group: 'mail', status: 'warn' },
      { id: 'dmarc', group: 'mail', status: 'fail' },
      { id: 'xfo', group: 'headers', status: 'warn' }
    ]
  };
  const url = reportLink(base, r);
  // findings are only the non-pass ones, ordered by the array; groups are deduplicated and joined
  assert.strictEqual(url, 'https://fix.example/fix?domain=example.com&findings=spf%2Cdmarc%2Cxfo&groups=mail%2Cheaders&source=contentum-check-report');
});
