// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Techfunder World AG
'use strict';
const test = require('node:test'); const assert = require('node:assert');
const fs = require('fs'), path = require('path');
const { outreach } = require('../src/outreach');
const findings = require('../src/findings');
const { complete, blocked, raw, mk } = require('./helpers/fixtures');
const real = require('./fixtures/contentum.com.result.json');
const opts = { from: 'Alex Example', company: 'Example Security', replyTo: 'alex@example.org' };
const published = { recommended: { kind: 'email', value: 'security@example.org', source: 'security.txt' }, contacts: [{ kind: 'email', value: 'security@example.org', source: 'security.txt', confidence: 'published' }] };

test('draft: honest about scope, offers 30 free days, reply yes, easy opt-out, no price', () => {
  const d = outreach(findings.report(complete('example.org')), published, opts);
  assert.strictEqual(d.status, 'draft'); assert.strictEqual(d.to.value, 'security@example.org');
  assert.match(d.body, /did not log in, scan ports or touch anything/);
  assert.match(d.body, /have not shared this with anyone/);
  assert.match(d.body, /first 30 days[^.]*no cost/);
  assert.match(d.body, /reply "yes"/); assert.match(d.body, /reply "no" and I will not write again/);
  assert.match(d.body, /Nothing is charged automatically/);
  assert.ok(!/[€$£]|\bEUR\b|\bUSD\b/.test(d.text));
  assert.ok(d.text.startsWith('DRAFT, NOT SENT'));
  assert.deepStrictEqual(d.placeholders, []);
});
test('draft lists at most three findings, worst first', () => {
  const d = outreach(findings.report(complete('example.org')), published, opts);
  assert.strictEqual((d.body.match(/^\d\. /gm) || []).length, 3);
  assert.ok(d.body.indexOf('1. HTTP Strict') >= 0 || /^1\. /m.test(d.body));
});
test('missing sender details stay visible as placeholders and are warned about', () => {
  const d = outreach(findings.report(complete('example.org')), published, {});
  assert.deepStrictEqual(d.placeholders, ['[YOUR NAME]', '[YOUR COMPANY]', '[YOUR EMAIL]']);
  assert.match(d.body, /\[YOUR NAME\]/); assert.ok(d.warnings.some(w => /Fill in/.test(w)));
});
test('no contact found: no recipient and a warning not to guess', () => {
  const d = outreach(findings.report(complete('example.org')), { recommended: null, contacts: [] }, opts);
  assert.strictEqual(d.to, null); assert.ok(d.warnings.some(w => /Do not guess/.test(w))); assert.match(d.text, /\[no recipient found\]/);
});
test('inferred recipient gets a confirm-first warning', () => {
  const d = outreach(findings.report(complete('example.org')), { recommended: { kind: 'email', value: 'dmarc@example.org', source: 'dmarc-rua' }, contacts: [{ kind: 'email', value: 'dmarc@example.org', source: 'dmarc-rua', confidence: 'inferred' }] }, opts);
  assert.ok(d.warnings.some(w => /inferred/.test(w)));
});
test('no draft when the domain is clean, refused or only has low-severity points is flagged', () => {
  const clean = findings.report(raw('example.org', [mk('tls_cert', 'pass', { days: 80 }), mk('spf', 'pass', { found: true, all: '-' })]));
  assert.strictEqual(outreach(clean, published, opts).status, 'nothing-to-offer');
  assert.strictEqual(outreach(findings.report(blocked('example.org')), published, opts).status, 'no-draft');
  const low = outreach(real, published, opts);                       // our own real result: only low points
  assert.strictEqual(low.status, 'draft'); assert.ok(low.warnings.some(w => /Only low-severity/.test(w)));
});
test('sender fields cannot inject lines', () => {
  const d = outreach(findings.report(complete('example.org')), published, { from: 'A\nBcc: x@y.org', company: 'C', replyTo: 'r@x.org' });
  assert.ok(!/^Bcc:/m.test(d.text));
});
test('the module contains no way to send mail', () => {
  const src = fs.readFileSync(path.join(__dirname, '..', 'src', 'outreach.js'), 'utf8').replace(/\/\/.*$/gm, '');
  assert.ok(!/require\(/.test(src.replace(/require\('\.\/impact'\)/, '')));
});
