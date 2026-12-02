// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Techfunder World AG
'use strict';
const test = require('node:test'); const assert = require('node:assert');
const fs = require('fs'), path = require('path'), cp = require('child_process'), http = require('http');
const i18n = require('../src/i18n');
const { ownerReport } = require('../src/ownerreport');
const findings = require('../src/findings');
const { serve } = require('../src/web');
const { createChecker } = require('../src/agent');
const { complete, blocked } = require('./helpers/fixtures');

const en = i18n.catalog('en');
// protocol names that read the same in every language may fall back to English
const SAME = new Set(['f.hsts.title', 'f.csp.title', 'f.xcto.title', 'f.referrer.title', 'f.security_txt.title', 'f.spf.title', 'f.dmarc.title', 'f.mta_sts.title', 'f.tls_rpt.title', 'sev.info']);
const vars = s => (String(s).match(/\{\w+\}/g) || []).sort().join();
const opts = { from: 'Alex Example', company: 'Example Security', replyTo: 'alex@example.org' };

test('26 languages: the 22 contentum.com site languages plus da, no, fi, ro; ar, fa, ur are right-to-left', () => {
  const site = ['en', 'de', 'es', 'fr', 'pt', 'it', 'nl', 'pl', 'tr', 'ru', 'uk', 'ar', 'fa', 'ur', 'hi', 'zh', 'ja', 'ko', 'vi', 'id', 'sv', 'cs'];
  for (const c of site.concat(['da', 'no', 'fi', 'ro'])) assert.ok(i18n.LANGS.includes(c), c);
  assert.strictEqual(i18n.LANGS.length, 26);
  assert.deepStrictEqual([...i18n.RTL].sort(), ['ar', 'fa', 'ur']);
});
test('every catalog is complete, keeps the placeholders, has a native name and no em dash', () => {
  for (const c of i18n.LANGS) {
    const cat = JSON.parse(fs.readFileSync(path.join(__dirname, '..', 'src', 'locales', c + '.json'), 'utf8'));
    assert.ok(cat._name, c);
    for (const k of Object.keys(en)) {
      if (!SAME.has(k)) assert.ok(Object.prototype.hasOwnProperty.call(cat, k), `${c}: missing ${k}`);
      if (cat[k] != null) assert.strictEqual(vars(cat[k]), vars(en[k]), `${c}: placeholders of ${k}`);
    }
    for (const k of Object.keys(cat)) { assert.ok(Object.prototype.hasOwnProperty.call(en, k), `${c}: unknown key ${k}`); assert.ok(!/\u2014/.test(cat[k]), `${c}: em dash in ${k}`); }
  }
});
test('resolve accepts region tags and aliases, rejects unknown codes', () => {
  assert.strictEqual(i18n.resolve('de-CH'), 'de'); assert.strictEqual(i18n.resolve('pt_BR'), 'pt'); assert.strictEqual(i18n.resolve('nb'), 'no');
  assert.strictEqual(i18n.resolve(undefined), 'en'); assert.strictEqual(i18n.resolve('xx'), null); assert.strictEqual(i18n.resolve('he'), null);
});
test('owner report: English stays the default, other languages translate the structure', () => {
  const r = findings.report(complete('example.org'));
  assert.strictEqual(ownerReport(r, { format: 'md' }), ownerReport(r, { format: 'md', lang: 'en' }));
  assert.doesNotMatch(ownerReport(r, { format: 'md' }), /only available in English/);
  const de = ownerReport(r, { format: 'md', lang: 'de' });
  assert.match(de, /^# Sicherheitscheck: example\.org/); assert.match(de, /## Maßnahmenplan/); assert.match(de, /## Technische Details/);
  assert.match(de, /kein Penetrationstest/); assert.match(de, /nur auf Englisch/);
  assert.doesNotMatch(de, /## In plain English|## Fix plan/);
});
test('owner report html: lang and dir attributes, right-to-left for ar, fa and ur', () => {
  const r = findings.report(complete('example.org'));
  for (const c of i18n.LANGS) {
    const h = ownerReport(r, { format: 'html', lang: c });
    assert.ok(h.includes(`<html lang="${c}" dir="${i18n.RTL.has(c) ? 'rtl' : 'ltr'}">`), c);
    assert.ok(!/<script/i.test(h), c);
  }
});
test('refused domain: translated error text, no English leftover', () => {
  const md = ownerReport(findings.report(blocked('localhost.example')), { format: 'md', lang: 'fr' });
  assert.match(md, /La vérification n'a pas pu aboutir\. Le domaine ne pointe que vers/);
});
test('CLI: --lang is validated before any network use', () => {
  const bin = path.join(__dirname, '..', 'bin', 'contentum-check.js');
  const run = (...a) => cp.spawnSync(process.execPath, [bin, ...a], { encoding: 'utf8', timeout: 10000 });
  let r = run('example.org', '--lang', 'xx'); assert.strictEqual(r.status, 2); assert.match(r.stderr, /unknown language "xx"/);
  r = run('example.org', '--lang'); assert.strictEqual(r.status, 2);
  r = run('--help'); assert.match(r.stderr, /--lang CODE/);
  r = run('not_a_domain', '--lang', 'de'); assert.strictEqual(r.status, 2); assert.match(r.stderr, /kein öffentlicher Domainname/);
});

function get(base, p) {
  return new Promise((resolve, reject) => {
    http.get(base + p, res => { let d = ''; res.on('data', c => d += c); res.on('end', () => resolve({ status: res.statusCode, json: (() => { try { return JSON.parse(d); } catch (e) { return null; } })() })); }).on('error', reject);
  });
}
test('web: config lists the languages, catalogs are served per language, unknown ones are 404', async () => {
  const s = await serve({ port: 0, checker: createChecker({ run: async d => complete(d) }), lang: 'fr' });
  const o = s.url.replace(/\/$/, '');
  try {
    const c = await get(o, '/api/config');
    assert.strictEqual(c.json.lang, 'fr'); assert.strictEqual(c.json.languages.length, 26);
    assert.ok(c.json.languages.some(l => l.code === 'ar' && l.dir === 'rtl' && l.name === 'العربية'));
    const de = await get(o, '/i18n/de.json');
    assert.strictEqual(de.status, 200); assert.strictEqual(de.json['web.check'], 'Domain prüfen'); assert.strictEqual(de.json._dir, 'ltr');
    assert.strictEqual(de.json['f.hsts.title'], 'HTTP Strict Transport Security');
    assert.strictEqual((await get(o, '/i18n/fa.json')).json._dir, 'rtl');
    assert.strictEqual((await get(o, '/i18n/xx.json')).status, 404);
    assert.strictEqual((await get(o, '/i18n/../package.json')).status, 404);
  } finally { await new Promise(r => s.server.close(r)); }
});
test('web page: every data-i18n key exists in the English catalog', () => {
  const html = fs.readFileSync(path.join(__dirname, '..', 'web', 'index.html'), 'utf8');
  const keys = [...html.matchAll(/data-i18n="([^"]+)"/g)].map(m => m[1]);
  assert.ok(keys.length >= 15);
  for (const k of keys) assert.ok(en[k], k);
  const js = fs.readFileSync(path.join(__dirname, '..', 'web', 'app.js'), 'utf8');
  for (const m of js.matchAll(/tr\('(web\.[\w.]+)'/g)) assert.ok(en[m[1]], m[1]);
});
