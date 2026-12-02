// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Techfunder World AG
'use strict';
const test = require('node:test'); const assert = require('node:assert');
const { ownerReport, model } = require('../src/ownerreport');
const { IMPACT } = require('../src/impact');
const findings = require('../src/findings');
const { complete, blocked, raw, mk } = require('./helpers/fixtures');
const real = require('./fixtures/contentum.com.result.json');   // real scan of our own domain, 2 Dec 2026

test('every catalog check has a business impact with why, worst case and cash', () => {
  for (const id of Object.keys(findings.CATALOG)) for (const k of ['why', 'worst', 'cash']) assert.ok(IMPACT[id] && IMPACT[id][k].length > 20, id + k);
  for (const id of Object.keys(IMPACT)) assert.ok(findings.CATALOG[id], 'no catalog entry for ' + id);
});
test('impact texts carry no invented figures or prices', () => {
  for (const v of Object.values(IMPACT)) for (const t of Object.values(v)) assert.ok(!/[€$£%]|\b(million|thousand|billion)\b/i.test(t), t);
});
test('markdown: plain-English summary comes before technical details, worst issues first', () => {
  const md = ownerReport(findings.report(complete('example.org')), { format: 'md', brand: 'Acme Security' });
  const at = s => md.indexOf(s);
  assert.ok(at('## In plain English') > 0 && at('## In plain English') < at('## Fix plan') && at('## Fix plan') < at('## Technical details'));
  assert.ok(at('Possible cash impact') > 0 && at('Possible cash impact') < at('## Technical details'));
  assert.ok(at('**1. HTTP Strict Transport Security**') > 0 || at('**1. ') > 0);
  assert.match(md, /Prepared by Acme Security/);
  assert.match(md, /not a penetration test/);
  assert.ok(md.includes('Possible cash impact names the kind of money at risk. It is not an estimate'));
});
test('markdown for a real result (our own domain): grade A is described as not urgent', () => {
  const md = ownerReport(real, { format: 'md' });
  assert.match(md, /contentum\.com is in good shape \(grade A\)/);
  assert.match(md, /None of them is urgent/);
  assert.ok(!/## Fix plan\n\n\*\*Do first\*\*/.test(md));
});
test('html is self-contained: no script, no external request, noindex', () => {
  const h = ownerReport(real, { format: 'html' });
  assert.match(h, /^<!doctype html>/); assert.match(h, /<meta name="robots" content="noindex">/);
  assert.ok(!/<script|<link |@import|src=|url\(/i.test(h));
  assert.match(h, /<h2>Technical details<\/h2>/);
  assert.ok(h.indexOf('In plain English') < h.indexOf('Technical details'));
});
test('html escapes everything that came from the remote side', () => {
  const evil = '<img src=x onerror=alert(1)>';
  const r = findings.report(raw('example.org', [mk('disclosure', 'warn', { values: [evil] }), mk('tls_cert', 'fail', { days: 10, error: '"><script>alert(1)</script>' })]));
  const h = ownerReport(r, { format: 'html', brand: '<b>x</b>', author: '"quoted"' });
  assert.ok(!h.includes('<img src=x') && !h.includes('<script>alert') && !h.includes('<b>x</b>'));
  assert.match(h, /&lt;b&gt;x&lt;\/b&gt;/);
});
test('a refused or missing domain gives a short honest report, no findings', () => {
  const m = model(findings.report(blocked('example.org')), {});
  assert.strictEqual(m.items.length, 0);
  for (const f of ['md', 'html']) { const t = ownerReport(findings.report(blocked('example.org')), { format: f }); assert.match(t, /could not be completed/); assert.ok(!/Fix plan/.test(t)); }
});
test('fix plan buckets follow severity', () => {
  const m = model(findings.report(complete('example.org')), {});
  const sev = k => m.plan[k].map(i => i.severity);
  assert.ok(sev('first').every(s => s === 'high' || s === 'critical'));
  assert.ok(sev('soon').every(s => s === 'medium')); assert.ok(sev('later').every(s => s === 'low' || s === 'info'));
  assert.strictEqual(m.plan.first.length + m.plan.soon.length + m.plan.later.length, m.items.length);
});
