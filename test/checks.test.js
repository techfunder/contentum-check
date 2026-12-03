// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Techfunder World AG
'use strict';
// Contract tests for community checks (src/checks/, docs/CHECKS.md). Every check is tested through its own examples,
// so a new check needs no new test file to be covered; add one only for logic the examples cannot show.
const test = require('node:test'); const assert = require('node:assert');
const fs = require('fs'), path = require('path');
const reg = require('../src/checks');
const { WEIGHTS, GROUP, CORE_IDS, evidence, communityChecks } = require('../src/check');
const findings = require('../src/findings');
const { IMPACT } = require('../src/impact');
const { validate } = require('./helpers/validate');
const { raw, mk } = require('./helpers/fixtures');
const schema = JSON.parse(fs.readFileSync(path.join(__dirname, '..', 'schema', 'result.v1.schema.json'), 'utf8'));
const DIR = path.join(__dirname, '..', 'src', 'checks');

test('at least one community check is registered and none reuses a core id', () => {
  assert.ok(reg.CHECKS.length >= 1);
  for (const c of reg.CHECKS) assert.ok(!CORE_IDS.includes(c.id), c.id);
});
test('every community check follows the contract', () => {
  for (const c of reg.CHECKS) assert.deepStrictEqual(reg.validateCheck(c), [], c.id);
});
test('every community check returns what its examples promise', () => {
  for (const c of reg.CHECKS) for (const x of c.examples) {
    const r = reg.evaluate(c, x.evidence);
    assert.strictEqual(r ? r.status : null, x.expect, `${c.id}: ${x.name}`);
    if (r) { assert.strictEqual(r.id, c.id); assert.strictEqual(r.group, c.group); }
  }
});
test('community checks are passive: no require, no fetch, no timers, no process access', () => {
  for (const f of fs.readdirSync(DIR).filter(f => f.endsWith('.js') && f !== 'index.js')) {
    const src = fs.readFileSync(path.join(DIR, f), 'utf8');
    for (const bad of [/\brequire\s*\(/, /\bimport\s*\(/, /\bfetch\s*\(/, /\bprocess\./, /\bset(Timeout|Interval|Immediate)\s*\(/, /\beval\s*\(/, /\bFunction\s*\(/, /\bglobalThis\b/])
      assert.ok(!bad.test(src), `${f} must not use ${bad}`);
  }
});
test('community checks are wired into weights, groups, the catalog, the impact texts and the schema', () => {
  const ids = schema.$defs.finding.properties.id.enum;
  for (const c of reg.CHECKS) {
    assert.strictEqual(WEIGHTS[c.id], c.weight); assert.strictEqual(GROUP[c.id], c.group);
    assert.ok(findings.CATALOG[c.id] && findings.CATALOG[c.id].credit.name, 'catalog ' + c.id);
    assert.ok(IMPACT[c.id] && IMPACT[c.id].why, 'impact ' + c.id);
    assert.ok(ids.includes(c.id), 'add ' + c.id + ' to the id enum in schema/result.v1.schema.json');
  }
});
test('a community finding carries the author credit and validates against the schema', () => {
  const c = reg.CHECKS[0];
  const ex = c.examples.find(x => x.expect && x.expect !== 'pass');
  const r = findings.report(raw('example.org', [mk('tls_cert', 'pass', { days: 80 }), reg.evaluate(c, ex.evidence)]));
  assert.deepStrictEqual(validate(schema, r), []);
  const f = r.findings.find(x => x.id === c.id);
  assert.deepStrictEqual(f.credit, { name: c.author.name, url: c.author.url || '' });
  assert.ok(f.fix.length > 0);
  assert.strictEqual(r.findings.find(x => x.id === 'tls_cert').credit, undefined);
  assert.ok(findings.catalog().find(x => x.id === c.id).community);
});
test('the registry rejects broken definitions', () => {
  assert.ok(reg.validateCheck({}).length > 5);
  const ok = Object.assign({}, reg.CHECKS[0]);
  assert.deepStrictEqual(reg.validateCheck(ok), []);
  assert.ok(reg.validateCheck(Object.assign({}, ok, { weight: 3 })).length);
  assert.ok(reg.validateCheck(Object.assign({}, ok, { needs: ['network'] })).length);
  assert.ok(reg.validateCheck(Object.assign({}, ok, { examples: ok.examples.filter(x => x.expect === 'pass') })).length);
  assert.ok(reg.validateCheck(Object.assign({}, ok, { refs: ['http://insecure.example'] })).length);
});
test('evaluate skips checks whose evidence is missing, that throw, or that answer badly', () => {
  const base = Object.assign({}, reg.CHECKS[0]);
  assert.strictEqual(reg.evaluate(Object.assign({}, base, { needs: ['tls'] }), { headers: {} }), null);
  assert.strictEqual(reg.evaluate(Object.assign({}, base, { evaluate() { throw new Error('x'); } }), { headers: {} }), null);
  assert.strictEqual(reg.evaluate(Object.assign({}, base, { evaluate: () => ({ status: 'great' }) }), { headers: {} }), null);
  assert.strictEqual(reg.evaluate(Object.assign({}, base, { evaluate: () => null }), { headers: {} }), null);
});
test('evidence is frozen, so a check cannot change what the next check sees', () => {
  const r = reg.evaluate(Object.assign({}, reg.CHECKS[0], { evaluate(ev) { ev.headers.x = 1; return { status: 'pass' }; } }), { headers: {} });
  assert.strictEqual(r, null);
});
test('the engine builds evidence only from what the core already collected', () => {
  const ev = evidence({ domain: 'example.org', host: 'www.example.org', mx: [{ exchange: 'mx.example.org', priority: 10 }], txt: [['v=spf1 ', '-all']],
    dmarc: [['v=DMARC1; p=reject']], caa: [], mtaSts: [], tlsRpt: [], tls: { ok: true, authorized: true, protocol: 'TLSv1.3', validTo: 'x', issuer: 'CA' },
    home: { status: 200, headers: { 'permissions-policy': 'camera=()' } }, securityTxt: null });
  assert.deepStrictEqual(ev.dns.txt, ['v=spf1 -all']);
  assert.strictEqual(ev.tls.protocol, 'TLSv1.3');
  assert.strictEqual(ev.securityTxt, null);
  const out = communityChecks(ev);
  assert.deepStrictEqual(out.find(c => c.id === 'permissions_policy').status, 'pass');
  assert.strictEqual(evidence({ domain: 'example.org', home: { foreign: 'other.example' } }).headers, null);
  assert.strictEqual(evidence({ domain: 'example.org', tls: { ok: false } }).tls, null);
});
