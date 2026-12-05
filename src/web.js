// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Techfunder World AG
'use strict';
// Web frontend and JSON API for the passive check, Node core only.
//   GET  <base>/                     the page (web/index.html, style.css, app.js, fonts/anton.woff2)
//   GET  <base>/api/config           { version, cta, lang, languages } for the page
//   GET  <base>/i18n/<code>.json     UI strings of one language (web.*, severities, finding titles); unknown code -> 404
//   POST <base>/api/check            body {"domain":"example.com"} -> the stable result format (schema/result.v1.schema.json)
//   GET  <base>/api/check?domain=... same, for links and curl
// Abuse limits (all in memory, all tunable): a request budget per client IP, one fresh scan per domain per cache window
// (a repeat within the window is answered from cache, so the demo cannot be used to hammer someone else's server),
// a concurrency cap and an overall timeout via createChecker. Private and internal targets are refused by check.normalize().

const http = require('http'), fs = require('fs'), path = require('path');
const pkg = require('../package.json');
const { createChecker, INVALID_DOMAIN } = require('./agent');
const check = require('./check');
const i18n = require('./i18n');
const fixhub = require('./fixhub');

const ROOT = path.join(__dirname, '..', 'web');
const STATIC = {
  '': ['index.html', 'text/html; charset=utf-8'],
  'index.html': ['index.html', 'text/html; charset=utf-8'],
  'style.css': ['style.css', 'text/css; charset=utf-8'],
  'app.js': ['app.js', 'text/javascript; charset=utf-8'],
  'favicon.svg': ['favicon.svg', 'image/svg+xml'],
  'fonts/anton.woff2': ['fonts/anton.woff2', 'font/woff2']
};
const MAX_BODY = 2048;
const CSP = "default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; connect-src 'self'; img-src 'self' data:; " +
  "base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

// at most `max` events per `windowMs` per key; bounded memory
function createLimiter(max, windowMs, now) {
  const t = now || Date.now; const hits = new Map();
  return {
    take(key) {
      const n = t(); const arr = (hits.get(key) || []).filter(x => n - x < windowMs);
      if (arr.length >= max) { hits.set(key, arr); return { ok: false, retryAfter: Math.max(1, Math.ceil((windowMs - (n - arr[0])) / 1000)) }; }
      arr.push(n); hits.set(key, arr);
      if (hits.size > 5000) for (const [k, v] of hits) if (!v.length || n - v[v.length - 1] >= windowMs) hits.delete(k);
      return { ok: true };
    }
  };
}

function createWeb(opts) {
  const o = Object.assign({
    basePath: '/', checker: null, cache: 300000, perIp: 10, perIpWindowMs: 600000, trustProxy: false, noindex: false,
    cta: null, fixUrl: null, now: Date.now, lang: 'en'
  }, opts);
  const fix = o.fixUrl ? fixhub.webPath(o.fixUrl) : null;   // OFF unless a same-origin path is configured
  if (o.fixUrl && !fix) throw new Error('fixUrl must be a same-origin path such as /experts');
  const lang = i18n.resolve(o.lang) || 'en';
  const base = ('/' + String(o.basePath || '/').replace(/^\/+|\/+$/g, '')).replace(/^\/$/, '') ; // '' or '/x'
  const checker = o.checker || createChecker({});
  const limiter = createLimiter(o.perIp, o.perIpWindowMs, o.now);
  const cache = new Map();   // domain -> { at, report }
  const pending = new Map(); // domain -> Promise (concurrent identical requests share one scan)
  const cta = o.cta && o.cta.url && /^https:\/\//i.test(o.cta.url)
    ? { url: String(o.cta.url), label: String(o.cta.label || 'Talk to a specialist'), note: o.cta.note ? String(o.cta.note) : '' } : null;
  const fileCache = new Map();

  const headers = (type, extra) => Object.assign({
    'Content-Type': type, 'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'no-referrer', 'Content-Security-Policy': CSP,
    'X-Frame-Options': 'DENY', 'Cross-Origin-Opener-Policy': 'same-origin', 'Permissions-Policy': 'camera=(), microphone=(), geolocation=()'
  }, o.noindex ? { 'X-Robots-Tag': 'noindex, nofollow' } : {}, extra);
  const send = (res, status, type, body, extra) => {
    const b = typeof body === 'string' || Buffer.isBuffer(body) ? body : JSON.stringify(body);
    res.writeHead(status, headers(type, Object.assign({ 'Content-Length': Buffer.byteLength(b) }, extra)));
    res.end(b);
  };
  const json = (res, status, body, extra) => send(res, status, 'application/json; charset=utf-8', body, Object.assign({ 'Cache-Control': 'no-store' }, extra));

  function clientIp(req) {
    if (o.trustProxy) {
      const xff = String(req.headers['x-forwarded-for'] || '').split(',').map(s => s.trim()).filter(Boolean);
      if (xff.length) return xff[xff.length - 1];   // the address the trusted proxy saw
    }
    return req.socket.remoteAddress || 'unknown';
  }

  function file(rel) {
    if (!fileCache.has(rel)) fileCache.set(rel, fs.readFileSync(path.join(ROOT, rel)));
    return fileCache.get(rel);
  }

  const failed = e => ({ status: e && e.message === 'timeout' ? 504 : 500, body: { error: 'check_failed', message: 'The check could not be completed. Try again later.' } });

  async function runCheck(input, ip) {
    const domain = check.normalize(input);
    if (!domain) return { status: 400, body: { error: 'invalid_domain', message: INVALID_DOMAIN } };
    const hit = cache.get(domain);
    if (hit && o.now() - hit.at < o.cache) return { status: 200, body: hit.report, headers: { 'X-Cache': 'hit' } };
    if (pending.has(domain)) {
      try { return { status: 200, body: await pending.get(domain), headers: { 'X-Cache': 'shared' } }; } catch (e) { return failed(e); }
    }
    const lim = limiter.take(ip);
    if (!lim.ok) return { status: 429, body: { error: 'rate_limited', message: `Too many checks from your address. Try again in ${lim.retryAfter} seconds.` }, headers: { 'Retry-After': String(lim.retryAfter) } };
    const p = checker.check(domain).then(r => r.report);
    pending.set(domain, p);
    try {
      const report = await p;
      if (report.status === 'complete') { cache.set(domain, { at: o.now(), report }); if (cache.size > 500) cache.delete(cache.keys().next().value); }
      return { status: 200, body: report, headers: { 'X-Cache': 'miss' } };
    } catch (e) { return failed(e);
    } finally { pending.delete(domain); }
  }

  function requestListener(req, res) {
    let u; try { u = new URL(req.url, 'http://localhost'); } catch (e) { return json(res, 400, { error: 'bad_url' }); }
    let p = u.pathname;
    if (base) { if (p === base) { res.writeHead(301, headers('text/plain', { Location: base + '/' + u.search })); return res.end(); } if (!p.startsWith(base + '/')) return json(res, 404, { error: 'not_found' }); p = p.slice(base.length); }
    const rel = p.replace(/^\/+/, '');

    if (rel === 'api/config' && req.method === 'GET') return json(res, 200, { name: 'CONTENTUM Check', version: pkg.version, cta, fix: fix ? { url: fix } : null, lang, languages: i18n.names() });
    const lm = /^i18n\/([a-z]{2})\.json$/.exec(rel);
    if (lm && (req.method === 'GET' || req.method === 'HEAD')) {
      if (!i18n.LANGS.includes(lm[1])) return json(res, 404, { error: 'not_found' });
      const b = JSON.stringify(i18n.webCatalog(lm[1]));
      return send(res, 200, 'application/json; charset=utf-8', req.method === 'HEAD' ? '' : b, { 'Content-Length': Buffer.byteLength(b), 'Cache-Control': 'public, max-age=3600' });
    }
    if (rel === 'api/check') {
      const ip = clientIp(req);
      if (req.method === 'GET') { runCheck(u.searchParams.get('domain'), ip).then(r => json(res, r.status, r.body, r.headers), () => json(res, 500, { error: 'internal_error' })); return undefined; }
      if (req.method !== 'POST') return json(res, 405, { error: 'method_not_allowed' }, { Allow: 'GET, POST' });
      if (!/^application\/json\b/i.test(req.headers['content-type'] || '')) return json(res, 415, { error: 'unsupported_media_type', message: 'Send Content-Type: application/json' });
      let size = 0; const chunks = [];
      req.on('data', c => { size += c.length; if (size > MAX_BODY) { json(res, 413, { error: 'payload_too_large' }); req.destroy(); } else chunks.push(c); });
      req.on('end', async () => {
        if (size > MAX_BODY || res.writableEnded) return;
        let body; try { body = JSON.parse(Buffer.concat(chunks).toString('utf8')); } catch (e) { return json(res, 400, { error: 'bad_json' }); }
        const r = await runCheck(body && body.domain, ip);
        json(res, r.status, r.body, r.headers);
      });
      return undefined;
    }
    if (req.method !== 'GET' && req.method !== 'HEAD') return json(res, 405, { error: 'method_not_allowed' }, { Allow: 'GET, HEAD' });
    const hit = Object.prototype.hasOwnProperty.call(STATIC, rel) ? STATIC[rel] : null;
    if (!hit) return json(res, 404, { error: 'not_found' });
    const b = file(hit[0]);
    return send(res, 200, hit[1], req.method === 'HEAD' ? '' : b, { 'Content-Length': b.length, 'Cache-Control': hit[1].startsWith('font/') ? 'public, max-age=31536000, immutable' : 'no-cache' });
  }
  return { requestListener, cache, base };
}

const isLoopback = h => /^(127\.\d+\.\d+\.\d+|::1|localhost)$/i.test(h);

function serve(opts) {
  const o = Object.assign({ host: '127.0.0.1', port: 8788 }, opts);
  return new Promise((resolve, reject) => {
    const web = createWeb(o);
    const server = http.createServer((req, res) => web.requestListener(req, res));
    server.requestTimeout = 90000; server.headersTimeout = 15000;
    server.on('error', reject);
    server.listen(o.port, o.host, () => {
      const port = server.address().port;
      resolve({ server, port, host: o.host, url: `http://${o.host.includes(':') ? '[' + o.host + ']' : o.host}:${port}${web.base}/`, loopback: isLoopback(o.host), web });
    });
  });
}

module.exports = { createWeb, createLimiter, serve, isLoopback };
