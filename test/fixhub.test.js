// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Techfunder World AG
'use strict';
const test = require('node:test'); const assert = require('node:assert');
const http = require('http');
const fs = require('fs');
const path = require('path');
const { serve } = require('../src/web');
const { createChecker } = require('../src/agent');
const { ownerReport } = require('../src/ownerreport');
const findings = require('../src/findings');
const fixhub = require('../src/fixhub');
const i18n = require('../src/i18n');
const { complete } = require('./helpers/fixtures');

const get = (base, p) => new Promise((resolve, reject) => http.get(base + p, res => { let d = ''; res.on('data', c => d += c); res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, text: d })); }).on('error', reject));
const start = async opts => serve(Object.assign({ port: 0, checker: createChecker({ run: async d => complete(d) }) }, opts));

test('--fix-url is OFF by default: config has no fix, page ships an empty hidden section, CSP unchanged', async () => {
  const s = await start({});
  try {
    const base = s.url.replace(/\/$/, '');
    assert.strictEqual(JSON.parse((await get(base, '/api/config')).text).fix, null);
    const page = await get(base, '/');
    assert.match(page.text, /<section class="fixhub" id="fixhub" hidden>/);
    assert.match(page.headers['content-security-policy'], /script-src 'self';/);
    assert.ok(!/experts/.test(page.text));
  } finally { await new Promise(r => s.server.close(r)); }
});
test('--fix-url with a same-origin path shows up in /api/config; anything else is refused', async () => {
  const s = await start({ fixUrl: '/experts/' });
  try { assert.deepStrictEqual(JSON.parse((await get(s.url.replace(/\/$/, ''), '/api/config')).text).fix, { url: '/experts' }); } finally { await new Promise(r => s.server.close(r)); }
  for (const bad of ['https://evil.example/x', '//evil.example', '/a/../b', 'experts', '/a b']) await assert.rejects(() => start({ fixUrl: bad }), /same-origin path/, bad);
});
test('the web UI only mounts the widget from config.fix and never sends anything itself', () => {
  const js = fs.readFileSync(path.join(__dirname, '..', 'web', 'app.js'), 'utf8');
  assert.match(js, /if \(!cfg \|\| !cfg\.fix \|\| !cfg\.fix\.url \|\| !open\.length\)/);
  assert.match(js, /cfg\.fix\.url \+ '\/embed\.js'/);
  assert.ok(!/fetch\([^)]*fix/.test(js));
});
test('owner report: no change without fixUrl (md and html)', () => {
  const r = findings.report(complete('example.org'));
  for (const format of ['md', 'html']) assert.ok(!/fix\?domain=|Get this fixed/.test(ownerReport(r, { format })), format);
});
test('owner report: https fixUrl adds a link with domain, open findings and groups; nothing when all pass or invalid', () => {
  const r = findings.report(complete('example.org'));
  const md = ownerReport(r, { format: 'md', fixUrl: 'https://contentum.com/experts/' });
  assert.match(md, /## Get this fixed\n\nhttps:\/\/contentum\.com\/experts\/fix\?domain=example\.org&findings=/);
  assert.match(md, /source=contentum-check-report/);
  assert.match(ownerReport(r, { format: 'html', fixUrl: 'https://contentum.com/experts' }), /<h2>Get this fixed<\/h2>\n<p><a href="https:\/\/contentum\.com\/experts\/fix\?domain=example\.org/);
  assert.match(ownerReport(r, { format: 'md', fixUrl: 'https://contentum.com/experts', lang: 'de' }), /## Jetzt beheben lassen/);
  assert.throws(() => ownerReport(r, { format: 'md', fixUrl: 'http://x.example' }), /https/);
  assert.throws(() => ownerReport(r, { format: 'md', fixUrl: '/experts' }), /https/);
});
test('report link carries only open findings', () => {
  const r = { domain: 'a.example', findings: [{ id: 'hsts', group: 'headers', status: 'fail' }, { id: 'spf', group: 'mail', status: 'pass' }, { id: 'dmarc', group: 'mail', status: 'warn' }] };
  const u = new URL(fixhub.reportLink('https://h.example/experts', r));
  assert.strictEqual(u.searchParams.get('findings'), 'hsts,dmarc');
  assert.strictEqual(u.searchParams.get('groups'), 'headers,mail');
});
test('r.getfix exists in every language', () => {
  for (const c of i18n.LANGS) assert.ok(i18n.catalog(c)['r.getfix'], c);
});
