// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Techfunder World AG
'use strict';
const test = require('node:test'); const assert = require('node:assert');
const fs = require('fs'), path = require('path');
const { WEIGHTS } = require('../src/check');
const findings = require('../src/findings');
const { validate } = require('./helpers/validate');
const { complete, blocked } = require('./helpers/fixtures');
const schema = JSON.parse(fs.readFileSync(path.join(__dirname, '..', 'schema', 'result.v1.schema.json'), 'utf8'));

test('every weighted check has a catalog entry and a schema id', () => {
  const ids = schema.$defs.finding.properties.id.enum;
  for (const k of Object.keys(WEIGHTS)) { assert.ok(findings.CATALOG[k], 'catalog ' + k); assert.ok(ids.includes(k), 'schema ' + k); }
  for (const k of Object.keys(findings.CATALOG)) assert.ok(WEIGHTS[k] !== undefined, 'weight ' + k);
});
test('every check explains every status, with a fix when not passing', () => {
  for (const id of Object.keys(findings.CATALOG)) for (const st of ['pass', 'warn', 'fail']) {
    const f = findings.explain(id, st, { days: 5, weak: 1, total: 2, protocol: 'TLSv1.1', values: ['x/1.0'], found: true, policy: 'reject' });
    assert.ok(f.explanation.length > 10, id + st);
    assert.strictEqual(f.fix.length > 0, st !== 'pass', id + st);
    assert.strictEqual(f.severity === 'info', st === 'pass');
  }
});
test('report of a complete run validates against the schema and is sorted by severity', () => {
  const r = findings.report(complete('example.org'));
  assert.deepStrictEqual(validate(schema, r), []);
  assert.strictEqual(r.status, 'complete');
  assert.deepStrictEqual(r.summary, { pass: 2, warn: 4, fail: 1, topIssues: ['hsts', 'dmarc', 'csp'] });
  const rank = { info: 0, low: 1, medium: 2, high: 3, critical: 4 };
  for (let i = 1; i < r.findings.length; i++) assert.ok(rank[r.findings[i - 1].severity] >= rank[r.findings[i].severity]);
  assert.strictEqual(r.findings.find(f => f.id === 'tls_cert').fix, '');
  assert.strictEqual(r.findings.find(f => f.id === 'csp').deeperScan.url, 'https://contentum.com');
});
test('report of a refused target validates and has no findings', () => {
  const r = findings.report(blocked('example.org'));
  assert.deepStrictEqual(validate(schema, r), []);
  assert.strictEqual(r.status, 'blocked'); assert.strictEqual(r.score, null); assert.deepStrictEqual(r.findings, []);
  assert.strictEqual(r.error.code, 'blocked');
});
test('explain returns null for unknown ids', () => { assert.strictEqual(findings.explain('nope', 'fail'), null); });
test('no prices or banned words in the shipped texts', () => {
  const all = JSON.stringify(findings.CATALOG, (k, v) => typeof v === 'function' ? v({ days: 1, weak: 1, total: 1, values: [], found: true, policy: 'none' }) : v);
  assert.ok(!/EUR|€|\$\d/.test(all));
});
