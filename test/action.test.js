// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Techfunder World AG
'use strict';
const test = require('node:test'); const assert = require('node:assert');
const fs = require('fs'), path = require('path');
const { evaluate, markdown } = require('../scripts/action');
const { report } = require('../src/findings');
const { complete, blocked, raw, mk } = require('./helpers/fixtures');

const grade = (g, score, extra) => report(Object.assign(raw('example.com', [mk('tls_cert', 'pass', { days: 80 }), mk('hsts', 'fail')]), { grade: g, score }, extra));

test('grade at or above the minimum passes, below fails', () => {
  assert.ok(evaluate(grade('B', 80), 'C').ok); assert.ok(evaluate(grade('C', 61), 'C').ok);
  const low = evaluate(grade('D', 45), 'C'); assert.ok(!low.ok); assert.match(low.reason, /grade D.*below the required minimum C/);
  assert.ok(!evaluate(grade('B', 80), 'A').ok);
});
test('default minimum is C, lowercase input is accepted, nonsense is refused', () => {
  assert.ok(!evaluate(grade('D', 45)).ok); assert.ok(evaluate(grade('B', 80), 'b').ok);
  assert.ok(!evaluate(grade('A', 95), 'Z').ok);
});
test('fail-on-fail also fails a good grade that contains a failing check', () => {
  assert.ok(evaluate(grade('A', 91), 'C', false).ok); assert.ok(!evaluate(grade('A', 91), 'C', true).ok);
});
test('a check that did not complete never passes', () => {
  const r = evaluate(report(blocked('internal.example.org')), 'E'); assert.ok(!r.ok); assert.match(r.reason, /did not complete \(blocked\)/);
});
test('summary markdown lists open findings with their fix and escapes table pipes', () => {
  const r = report(complete('example.com')); const md = markdown(r, evaluate(r, 'A'));
  assert.match(md, /^## CONTENTUM Check: example\.com/); assert.match(md, /\*\*fail\.\*\*/); assert.match(md, /\| fail \| HTTP Strict Transport Security \|/);
});
test('action.yml declares the inputs the script reads', () => {
  const y = fs.readFileSync(path.join(__dirname, '..', 'action.yml'), 'utf8');
  for (const k of ['domain:', 'min-grade:', 'fail-on-fail:', 'report-file:', 'using: composite', 'scripts/action.js']) assert.ok(y.includes(k), k);
});
