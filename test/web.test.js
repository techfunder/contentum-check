// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Techfunder World AG
'use strict';
const test = require('node:test'); const assert = require('node:assert');
const http = require('http');
const { serve, createLimiter } = require('../src/web');
const { createChecker } = require('../src/agent');
const { complete, blocked } = require('./helpers/fixtures');
const { validate } = require('./helpers/validate');
const schema = require('../schema/result.v1.schema.json');
const pkg = require('../package.json');

function req(base, method, p, body, headers) {
  return new Promise((resolve, reject) => {
    const u = new URL(base + p);
    const r = http.request({ host: u.hostname, port: u.port, path: u.pathname + u.search, method, headers: Object.assign(body ? { 'Content-Type': 'application/json' } : {}, headers) }, res => {
      let d = ''; res.on('data', c => d += c); res.on('end', () => { let j = null; try { j = JSON.parse(d); } catch (e) { /* not json */ } resolve({ status: res.statusCode, headers: res.headers, text: d, json: j }); });
    });
    r.on('error', reject); if (body) r.write(typeof body === 'string' ? body : JSON.stringify(body)); r.end();
  });
}
const post = (b, domain) => req(b, 'POST', '/api/check', { domain });

let s, calls = [], origin;
test.before(async () => {
  const run = async d => { calls.push(d); return d.startsWith('refused') ? blocked(d) : complete(d); };
  s = await serve({ port: 0, checker: createChecker({ run }), perIp: 5, cta: { url: 'https://contentum.com/contact/', label: 'Talk to us' } });
  origin = s.url.replace(/\/$/, '');
});
test.after(() => new Promise(r => s.server.close(r)));

test('serves the page, script, style and font with strict security headers', async () => {
  for (const [p, type] of [['/', 'text/html'], ['/app.js', 'text/javascript'], ['/style.css', 'text/css'], ['/fonts/anton.woff2', 'font/woff2'], ['/favicon.svg', 'image/svg+xml']]) {
    const r = await req(origin, 'GET', p);
    assert.strictEqual(r.status, 200, p); assert.ok(r.headers['content-type'].startsWith(type), p);
    assert.strictEqual(r.headers['x-content-type-options'], 'nosniff');
    assert.match(r.headers['content-security-policy'], /default-src 'none'.*frame-ancestors 'none'/);
  }
  assert.match((await req(origin, 'GET', '/')).text, /How does your domain look from outside\?/);
});
test('does not serve files outside the whitelist', async () => {
  for (const p of ['/../package.json', '/%2e%2e/package.json', '/src/check.js', '/package.json', '/web/app.js']) assert.strictEqual((await req(origin, 'GET', p)).status, 404, p);
});
test('config exposes version and the configured CTA (https only)', async () => {
  const r = await req(origin, 'GET', '/api/config');
  assert.strictEqual(r.json.version, pkg.version); assert.deepStrictEqual(r.json.cta, { url: 'https://contentum.com/contact/', label: 'Talk to us', note: '' });
});
test('POST /api/check returns the stable result format', async () => {
  const r = await post(origin, 'Example.com');
  assert.strictEqual(r.status, 200); assert.strictEqual(r.json.domain, 'example.com');
  assert.deepStrictEqual(validate(r.json, schema), []);
  assert.strictEqual(r.headers['cache-control'], 'no-store');
});
test('GET /api/check?domain= works and a repeat is answered from cache without a second scan', async () => {
  const before = calls.filter(d => d === 'cached.com').length;
  const a = await req(origin, 'GET', '/api/check?domain=cached.com'); const b = await post(origin, 'cached.com');
  assert.strictEqual(a.status, 200); assert.strictEqual(b.headers['x-cache'], 'hit');
  assert.strictEqual(calls.filter(d => d === 'cached.com').length - before, 1);
});
test('invalid, internal and IP targets are rejected with 400, blocked targets come back as a result', async () => {
  for (const d of ['localhost', '127.0.0.1', '10.0.0.1', 'intranet.corp', 'not a domain', '', 42]) {
    const r = await post(origin, d); assert.strictEqual(r.status, 400, String(d)); assert.strictEqual(r.json.error, 'invalid_domain');
  }
  const r = await post(origin, 'refused.example.org'); assert.strictEqual(r.status, 200); assert.strictEqual(r.json.status, 'blocked');
});
test('bad requests: wrong method, content type, json, oversized body', async () => {
  assert.strictEqual((await req(origin, 'DELETE', '/api/check')).status, 405);
  assert.strictEqual((await req(origin, 'POST', '/api/check', 'domain=a.com', { 'Content-Type': 'text/plain' })).status, 415);
  assert.strictEqual((await req(origin, 'POST', '/api/check', '{nope')).status, 400);
  const big = await req(origin, 'POST', '/api/check', JSON.stringify({ domain: 'a'.repeat(5000) + '.com' }));
  assert.ok([413, 0].includes(big.status) || big.status === 400);
});
test('rate limit: a client over its budget gets 429 with Retry-After', async () => {
  const s2 = await serve({ port: 0, checker: createChecker({ run: async d => complete(d) }), perIp: 3 });
  const o2 = s2.url.replace(/\/$/, '');
  try {
    const st = []; for (let i = 0; i < 5; i++) st.push((await post(o2, `site${i}.com`)));
    assert.deepStrictEqual(st.map(r => r.status), [200, 200, 200, 429, 429]);
    assert.ok(Number(st[3].headers['retry-after']) >= 1);
    assert.strictEqual((await post(o2, 'site0.com')).status, 200);   // cached answers do not spend budget
  } finally { await new Promise(r => s2.server.close(r)); }
});
test('limiter forgets events after the window', () => {
  let t = 0; const l = createLimiter(2, 1000, () => t);
  assert.ok(l.take('a').ok); assert.ok(l.take('a').ok); assert.ok(!l.take('a').ok); assert.ok(l.take('b').ok);
  t = 1001; assert.ok(l.take('a').ok);
});
test('base path: served under /check-demo, nothing outside it; noindex header when asked', async () => {
  const s3 = await serve({ port: 0, basePath: '/check-demo', noindex: true, checker: createChecker({ run: async d => complete(d) }) });
  const o3 = `http://127.0.0.1:${s3.port}`;
  try {
    const r = await req(o3, 'GET', '/check-demo/'); assert.strictEqual(r.status, 200); assert.match(r.headers['x-robots-tag'], /noindex/);
    assert.strictEqual((await req(o3, 'GET', '/check-demo')).status, 301);
    assert.strictEqual((await req(o3, 'GET', '/')).status, 404);
    assert.strictEqual((await post(o3.replace(/$/, '/check-demo'), 'x.com')).status, 200);
  } finally { await new Promise(r => s3.server.close(r)); }
});
test('trust-proxy uses the address the proxy saw, otherwise X-Forwarded-For is ignored', async () => {
  const mk = trustProxy => serve({ port: 0, trustProxy, perIp: 1, checker: createChecker({ run: async d => complete(d) }) });
  const a = await mk(false), b = await mk(true);
  try {
    const oa = a.url.replace(/\/$/, ''), ob = b.url.replace(/\/$/, '');
    const h = ip => ({ 'X-Forwarded-For': 'spoof, ' + ip });
    assert.strictEqual((await req(oa, 'POST', '/api/check', { domain: 'p1.com' }, h('1.1.1.1'))).status, 200);
    assert.strictEqual((await req(oa, 'POST', '/api/check', { domain: 'p2.com' }, h('2.2.2.2'))).status, 429);
    assert.strictEqual((await req(ob, 'POST', '/api/check', { domain: 'p1.com' }, h('1.1.1.1'))).status, 200);
    assert.strictEqual((await req(ob, 'POST', '/api/check', { domain: 'p2.com' }, h('2.2.2.2'))).status, 200);
  } finally { await Promise.all([a, b].map(x => new Promise(r => x.server.close(r)))); }
});
