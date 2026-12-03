// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Techfunder World AG
'use strict';
const test = require('node:test'); const assert = require('node:assert');
const fs = require('fs'), path = require('path');
const sw = require('../src/software');
const findings = require('../src/findings');

// small fixed dataset so the logic tests do not depend on the refreshed data
const DB = { products: {
  php: { cycles: [{ cycle: '8.3', eol: '2027-12-31', latest: '8.3.20' }, { cycle: '7.4', eol: '2022-11-28', latest: '7.4.33' }], kev: [{ cve: 'CVE-2024-4577', dateAdded: '2024-06-12' }, { cve: 'CVE-2019-11043', dateAdded: '2022-03-25' }] },
  nginx: { cycles: [{ cycle: '1.18', eol: true, latest: '1.18.0' }, { cycle: '1.27', eol: false, latest: '1.27.4' }], kev: [] },
  openssl: { cycles: [{ cycle: '1.0.2', eol: '2019-12-31', latest: '1.0.2u' }], kev: [{ cve: 'CVE-2014-0160', dateAdded: '2022-05-04' }] }
} };
const NOW = new Date('2026-12-03T12:00:00Z');

test('recognises versions in Server and X-Powered-By and maps them to a release cycle', () => {
  const r = sw.assess(['Apache/2.4.62 (Debian) OpenSSL/1.0.2k', 'PHP/8.3.4'], DB, NOW);
  const php = r.find(s => s.product === 'php');
  assert.strictEqual(php.version, '8.3.4'); assert.strictEqual(php.cycle, '8.3'); assert.strictEqual(php.eol, false);
  assert.strictEqual(php.outdated, true); assert.strictEqual(php.latest, '8.3.20');
  assert.deepStrictEqual(php.kev, ['CVE-2024-4577', 'CVE-2019-11043']); assert.strictEqual(php.kevCount, 2);
  const ossl = r.find(s => s.product === 'openssl');
  assert.strictEqual(ossl.cycle, '1.0.2'); assert.strictEqual(ossl.eol, true); assert.strictEqual(ossl.outdated, null);
  const ap = r.find(s => s.product === 'apache');
  assert.strictEqual(ap.cycle, null); assert.strictEqual(ap.eol, null); // product without data in this fixture
});
test('end of life: a date in the past, or true', () => {
  assert.strictEqual(sw.assess(['PHP/7.4.3'], DB, NOW)[0].eol, true);
  assert.strictEqual(sw.assess(['nginx/1.18.0'], DB, NOW)[0].eol, true);
  assert.strictEqual(sw.assess(['nginx/1.27.4'], DB, NOW)[0].eol, false);
  assert.strictEqual(sw.assess(['nginx/1.27.4'], DB, NOW)[0].outdated, false);
});
test('no version, no result; cycle prefixes do not over-match', () => {
  assert.deepStrictEqual(sw.assess(['nginx', 'cloudflare', 'Apache'], DB, NOW), []);
  assert.strictEqual(sw.cycleOf('8.30.1', [{ cycle: '8.3' }]), null);
  assert.strictEqual(sw.cmp('1.0.2k', '1.0.2u'), null);
});
test('disclosure finding: end-of-life software is a fail with a clear explanation, KEV is worded per product', () => {
  const s = sw.assess(['PHP/7.4.3'], DB, NOW);
  const f = findings.finding({ id: 'disclosure', group: 'headers', status: 'fail', data: { values: ['PHP/7.4.3'], software: s } });
  assert.strictEqual(f.severity, 'medium');
  assert.match(f.explanation, /PHP 7\.4\.3/); assert.match(f.explanation, /end of life since 2022-11-28/);
  assert.match(f.explanation, /CISA lists 2 actively exploited vulnerabilities in PHP/);
  assert.match(f.explanation, /whether this version is affected/);
  const w = findings.finding({ id: 'disclosure', group: 'headers', status: 'warn', data: { values: ['nginx/1.27.1'], software: sw.assess(['nginx/1.27.1'], DB, NOW) } });
  assert.match(w.explanation, /newer patch release \(1\.27\.4\)/);
  const old = findings.finding({ id: 'disclosure', group: 'headers', status: 'warn', data: { values: ['nginx/1.2'] } });
  assert.match(old.explanation, /helps an attacker/);
});
test('data/software.json: generated, sourced, well formed', () => {
  const d = JSON.parse(fs.readFileSync(path.join(__dirname, '..', 'data', 'software.json'), 'utf8'));
  assert.strictEqual(d.schema, 1); assert.ok(d.sources.kev.url.startsWith('https://www.cisa.gov/')); assert.ok(d.sources.eol.url.startsWith('https://endoflife.date/'));
  for (const id of Object.keys(sw.PRODUCTS)) {
    const p = d.products[id]; assert.ok(p, id);
    assert.ok(Array.isArray(p.kev), id);
    for (const k of p.kev) { assert.match(k.cve, /^CVE-\d{4}-\d{4,}$/); assert.match(k.dateAdded, /^\d{4}-\d{2}-\d{2}$/); }
    if (sw.PRODUCTS[id].eol) { assert.ok(p.cycles.length > 0, id); for (const c of p.cycles) assert.ok(typeof c.cycle === 'string' && (typeof c.eol === 'boolean' || /^\d{4}-\d{2}-\d{2}$/.test(c.eol)), id); }
  }
});
