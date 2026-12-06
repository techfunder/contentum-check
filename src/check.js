// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Techfunder World AG
'use strict';
// CONTENTUM Check (v1.7) — passive external check of one domain. It only looks at what every visitor and every mail
// server already sees: DNS records, one TLS handshake, the response headers of the start page and security.txt.
// No port scan, no login attempt, no payloads. Node core only.
//   normalize(input) -> hostname | null
//   run(domain)      -> { domain, host, at, ms, score, grade, checks:[{ id, group, status, data }], error? }
// status: pass | warn | fail. Texts live in lib/tools.js.

const { Resolver } = require('dns').promises;
const tls = require('tls'), http = require('http'), https = require('https'), net = require('net');

const software = require('./software');
const pqc = require('./pqc');
const UA = 'CONTENTUM-Check/1.0 (+https://contentum.com/check/)';
const T = 7000;
const R = new Resolver({ timeout: 3000, tries: 2 });
const WEIGHTS = { tls_cert: 3, tls_version: 2, tls_legacy: 2, https_redirect: 2, hsts: 2, csp: 1, xfo: 1, xcto: 1, referrer: 0.5, disclosure: 1, cookies: 1,
  security_txt: 1, spf: 2, dmarc: 3, mta_sts: 1, tls_rpt: 0.5, caa: 0.5,
  // post-quantum readiness (src/pqc.js): weight 0, reported in its own section with its own score, so the main score stays comparable
  pqc_kex: 0, pqc_cert: 0, pqc_ssh: 0 };
const GROUP = { tls_cert: 'tls', tls_version: 'tls', tls_legacy: 'tls', https_redirect: 'tls', hsts: 'headers', csp: 'headers', xfo: 'headers', xcto: 'headers',
  referrer: 'headers', disclosure: 'headers', cookies: 'headers', spf: 'mail', dmarc: 'mail', mta_sts: 'mail', tls_rpt: 'mail', security_txt: 'org', caa: 'org',
  pqc_kex: 'tls', pqc_cert: 'tls', pqc_ssh: 'tls' };
const CORE_IDS = Object.freeze(Object.keys(WEIGHTS));
// community checks (src/checks/, docs/CHECKS.md) evaluate the evidence below and never make requests themselves
const community = require('./checks');
for (const c of community.CHECKS) {
  if (WEIGHTS[c.id] !== undefined) throw new Error('src/checks/' + c.id + '.js: ' + c.id + ' is a core check id');
  WEIGHTS[c.id] = c.weight; GROUP[c.id] = c.group;
}

function normalize(input) {
  let s = String(input || '').trim().toLowerCase();
  if (!s || s.length > 300) return null;
  s = s.replace(/^[a-z][a-z0-9+.-]*:\/\//, '').split(/[/?#]/)[0].replace(/^[^@]*@/, '').replace(/:\d+$/, '').replace(/\.$/, '');
  let host;
  try { host = new URL('http://' + s).hostname; } catch (e) { return null; }
  if (!host || host.length > 253 || net.isIP(host) || host.startsWith('[')) return null;
  if (!/^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$/.test(host)) return null;
  if (/(^|\.)((local|localhost|internal|lan|home|corp|intranet|test|example|invalid|onion|arpa))$/.test(host)) return null;
  return host.replace(/^www\.(?=[^.]+\.[^.]+)/, '');   // the report is about the domain; the www host is found by itself
}

// only public addresses are ever contacted (no private, loopback, link-local, CGNAT, documentation or multicast ranges)
function v4public(ip) {
  const p = ip.split('.').map(Number); const a = p[0], b = p[1], c = p[2];
  if (p.length !== 4 || p.some(x => !(x >= 0 && x <= 255))) return false;
  if (a === 0 || a === 10 || a === 127 || a >= 224) return false;
  if (a === 100 && b >= 64 && b <= 127) return false;
  if (a === 169 && b === 254) return false;
  if (a === 172 && b >= 16 && b <= 31) return false;
  if (a === 192 && b === 168) return false;
  if (a === 192 && b === 0 && (c === 0 || c === 2)) return false;
  if (a === 198 && (b === 18 || b === 19)) return false;
  if (a === 198 && b === 51 && c === 100) return false;
  if (a === 203 && b === 0 && c === 113) return false;
  return true;
}
function v6public(ip) {
  const s = String(ip).toLowerCase();
  if (s === '::' || s === '::1') return false;
  const m = s.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/); if (m) return v4public(m[1]);
  if (/^f[cd]/.test(s) || /^fe[89ab]/.test(s) || /^ff/.test(s) || /^2001:0?db8/.test(s) || /^64:ff9b/.test(s) || /^::ffff:/.test(s)) return false;
  return true;
}
async function addr(host) {
  const [a4, a6] = await Promise.all([R.resolve4(host).catch(() => []), R.resolve6(host).catch(() => [])]);
  const v4 = a4.filter(v4public), v6 = a6.filter(v6public);
  if ((a4.length || a6.length) && !v4.length && !v6.length) return { blocked: true };
  return { ip: v4[0] || v6[0] || null };
}

// MTA-STS (RFC 8461) and TLS-RPT (RFC 8460) are announced by DNS TXT records; this reads only those two records
function mtaStsRecord(txts) {
  const r = (txts || []).map(x => [].concat(x).join('')).find(x => /^v=STSv1\s*;/i.test(x.trim()));
  if (!r) return { found: false };
  return { found: true, id: /;\s*id\s*=\s*[A-Za-z0-9]{1,32}\s*(;|$)/i.test(r) };
}
function tlsRptRecord(txts) {
  const r = (txts || []).map(x => [].concat(x).join('')).find(x => /^v=TLSRPTv1\s*;/i.test(x.trim()));
  if (!r) return { found: false };
  return { found: true, rua: /;\s*rua\s*=\s*(mailto:|https:)\S+/i.test(r) };
}

function tlsProbe(ip, host, extra, withChain) {
  return new Promise(resolve => {
    let done = false, s = null;
    const fin = v => { if (done) return; done = true; resolve(v); try { if (s) s.destroy(); } catch (e) { /* closed */ } };
    try {
      s = tls.connect(Object.assign({ host: ip, port: 443, servername: host, rejectUnauthorized: false, timeout: T }, extra || {}), () => {
        const c = s.getPeerCertificate() || {};
        fin({ ok: true, authorized: s.authorized, error: s.authorizationError ? String(s.authorizationError) : '', protocol: s.getProtocol() || '',
          validTo: c.valid_to || '', issuer: String((c.issuer && (c.issuer.O || c.issuer.CN)) || '').slice(0, 80), chain: withChain ? chainDer(s) : undefined });
      });
    } catch (e) { return fin({ ok: false, local: true, error: e.code || e.message }); }
    s.on('error', e => fin({ ok: false, error: e.code || e.message }));
    s.on('timeout', () => fin({ ok: false, error: 'timeout' }));
  });
}

// DER of the certificates the handshake produced, leaf first (at most 5), for the PQC certificate check
function chainDer(sock) {
  const out = []; let c = sock.getPeerCertificate(true); const seen = new Set();
  while (c && c.raw && out.length < 5 && !seen.has(c.fingerprint256)) { seen.add(c.fingerprint256); out.push(c.raw); c = c.issuerCertificate; }
  return out;
}

function get(proto, ip, host, pathname, maxBody) {
  return new Promise(resolve => {
    let done = false; const fin = v => { if (!done) { done = true; resolve(v); } };
    const mod = proto === 'https' ? https : http;
    let req;
    try {
      req = mod.request({ host: ip, port: proto === 'https' ? 443 : 80, method: 'GET', path: pathname, servername: host, rejectUnauthorized: false, timeout: T, agent: false,
        headers: { Host: host, 'User-Agent': UA, Accept: 'text/html,text/plain;q=0.9,*/*;q=0.5', 'Accept-Encoding': 'identity', Connection: 'close' } }, res => {
        const out = { status: res.statusCode, headers: res.headers, body: '' };
        if (!maxBody) { res.destroy(); return fin(out); }
        let n = 0; res.setEncoding('utf8');
        res.on('data', c => { n += c.length; if (n <= maxBody) out.body += c; else res.destroy(); });
        res.on('end', () => fin(out)); res.on('close', () => fin(out)); res.on('error', () => fin(out));
      });
    } catch (e) { return fin({ error: e.code || e.message }); }
    req.on('timeout', () => { req.destroy(); fin({ error: 'timeout' }); });
    req.on('error', e => fin({ error: e.code || e.message }));
    req.end();
  });
}

// start page over HTTPS; follows up to two redirects, but only between the domain and its www name
async function home(ip, host, domain) {
  const same = new Set([domain, 'www.' + domain, domain.replace(/^www\./, '')]);
  let cur = { ip, host, path: '/' }, res = null;
  for (let i = 0; i < 3; i++) {
    res = await get('https', cur.ip, cur.host, cur.path, 0);
    if (res.error || !(res.status >= 300 && res.status < 400) || !res.headers.location) break;
    let u; try { u = new URL(res.headers.location, `https://${cur.host}${cur.path}`); } catch (e) { break; }
    if (u.protocol !== 'https:' || !same.has(u.hostname)) { res.foreign = u.hostname; break; }
    if (i === 2) break;
    const a = u.hostname === cur.host ? { ip: cur.ip } : await addr(u.hostname);
    if (!a.ip) break;
    cur = { ip: a.ip, host: u.hostname, path: (u.pathname + u.search).slice(0, 500) || '/' };
  }
  return res;
}

// the passive evidence handed to community checks, built only from what run() already collected
function evidence(x) {
  const flat = a => (a || []).map(r => [].concat(r).join(''));
  const t = x.tls, hm = x.home;
  return community.withDefaults({
    domain: x.domain, host: x.host || x.domain,
    dns: { mx: (x.mx || []).map(m => ({ exchange: m.exchange, priority: m.priority })), txt: flat(x.txt), dmarc: flat(x.dmarc),
      caa: (x.caa || []).map(c => Object.assign({}, c)), mtaSts: flat(x.mtaSts), tlsRpt: flat(x.tlsRpt) },
    tls: t && t.ok ? { authorized: !!t.authorized, protocol: t.protocol || '', validTo: t.validTo || '', issuer: t.issuer || '' } : null,
    headers: hm && !hm.error && !hm.foreign && hm.headers ? Object.assign({}, hm.headers) : null,
    securityTxt: typeof x.securityTxt === 'string' ? x.securityTxt : null
  });
}
const communityChecks = ev => community.CHECKS.map(c => community.evaluate(c, ev)).filter(Boolean);

// NEW helper: compute days until a validTo timestamp (returns integer days or null when missing/invalid).
function daysUntil(validTo, nowMs) {
  if (!validTo) return null;
  const parsed = Date.parse(validTo);
  if (isNaN(parsed)) return null;
  const now = typeof nowMs === 'number' ? nowMs : Date.now();
  return Math.floor((parsed - now) / 864e5);
}

// the SSH host must be the checked domain or one of its subdomains and resolve to a public address
async function sshTarget(input, domain) {
  const raw = String(input || '').trim().toLowerCase().replace(/\.$/, '');
  const h = raw === domain || raw.endsWith('.' + domain) ? raw : null;
  if (!h || !/^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$/.test(h)) return { error: 'ssh host must be the domain or one of its subdomains' };
  const a = await addr(h);
  if (a.blocked) return { error: 'blocked' };
  return a.ip ? { ip: a.ip, host: h } : { error: 'no address' };
}

// opts.ssh: a host name (the domain or one of its subdomains) whose SSH key exchange list is read; CLI opt-in only
async function run(domain, opts) {
  const o = opts || {};
  const t0 = Date.now();
  const out = { domain, host: domain, at: new Date().toISOString(), checks: [] };
  const add = (id, status, data) => out.checks.push({ id, group: GROUP[id], status, data: data || {} });
  let a = await addr(domain);
  if (a.blocked) return Object.assign(out, { error: 'blocked', ms: Date.now() - t0 });
  if (!a.ip && !domain.startsWith('www.')) { const w = await addr('www.' + domain); if (w.ip) { a = w; out.host = 'www.' + domain; } }
  const mailP = Promise.all([R.resolveMx(domain).catch(() => []), R.resolveTxt(domain).catch(() => []), R.resolveTxt('_dmarc.' + domain).catch(() => []), R.resolveCaa(domain).catch(() => []),
    R.resolveTxt('_mta-sts.' + domain).catch(() => []), R.resolveTxt('_smtp._tls.' + domain).catch(() => [])]);
  const webP = a.ip ? Promise.all([
    tlsProbe(a.ip, out.host, null, true),
    tlsProbe(a.ip, out.host, { minVersion: 'TLSv1', maxVersion: 'TLSv1.1', ciphers: 'DEFAULT:@SECLEVEL=0' }),
    get('http', a.ip, out.host, '/', 0),
    home(a.ip, out.host, domain),
    get('https', a.ip, out.host, '/.well-known/security.txt', 16384),
    pqc.kexProbe(a.ip, out.host),
  ]) : Promise.resolve(null);
  const sshP = o.ssh ? sshTarget(o.ssh, domain).then(x => x.ip ? pqc.sshProbe(x.ip, x.host) : { ok: false, error: x.error }) : Promise.resolve(null);
  const [mail, web, ssh] = await Promise.all([mailP, webP, sshP]);
  const [mx, txt, dm, caa, sts, rpt] = mail;
  if (!a.ip && !mx.length && !txt.length) return Object.assign(out, { error: 'nxdomain', ms: Date.now() - t0 });

  if (web) {
    const [t, leg, plain, hm, sec, kex] = web;
    // post-quantum readiness: its own section, never part of checks[] or the main score
    out.pqc = pqc.assess({ kex, chain: t.ok ? t.chain : null, ssh });
    if (!t.ok) add('tls_cert', 'fail', { unreachable: true });
    else {
      // compute days robustly: null when no validTo or unparsable
      const days = daysUntil(t.validTo);
      const until = t.validTo && !isNaN(Date.parse(t.validTo)) ? new Date(Date.parse(t.validTo)).toISOString().slice(0, 10) : '';
      add('tls_cert', !t.authorized || (days != null && days < 0) ? 'fail' : days != null && days < 21 ? 'warn' : 'pass', { days, until, issuer: t.issuer, error: t.authorized ? '' : t.error });
      add('tls_version', /^TLSv1\.[23]$/.test(t.protocol) ? 'pass' : 'fail', { protocol: t.protocol });
      if (leg.ok) add('tls_legacy', 'fail', { protocol: leg.protocol });
      else if (!leg.local && !/NO_PROTOCOLS_AVAILABLE|NO_CIPHERS_AVAILABLE|INVALID_PROTOCOL|ERR_TLS_PROTOCOL_VERSION_CONFLICT/.test(String(leg.error))) add('tls_legacy', 'pass');
      // plain HTTP
      if (plain.error) add('https_redirect', 'pass', { closed: true });
      else if (plain.status >= 300 && plain.status < 400) add('https_redirect', /^https:\/\//i.test(plain.headers.location || '') ? 'pass' : 'warn', { status: plain.status });
      else add('https_redirect', plain.status >= 200 && plain.status < 300 ? 'fail' : 'pass', { status: plain.status });
      // response headers of the start page
      if (hm && !hm.error && !hm.foreign) {
        const h = hm.headers;
        const st = String(h['strict-transport-security'] || ''); const ma = st.match(/max-age\s*=\s*"?(\d+)/i);
        add('hsts', !st ? 'fail' : ma && Number(ma[1]) >= 15552000 ? 'pass' : 'warn', st ? { days: ma ? Math.floor(Number(ma[1]) / 86400) : 0 } : {});
        const csp = String(h['content-security-policy'] || '');
        add('csp', csp ? 'pass' : h['content-security-policy-report-only'] ? 'warn' : 'fail', { reportOnly: !csp && !!h['content-security-policy-report-only'] });
        add('xfo', h['x-frame-options'] || /frame-ancestors/i.test(csp) ? 'pass' : 'warn');
        add('xcto', /nosniff/i.test(String(h['x-content-type-options'] || '')) ? 'pass' : 'warn');
        add('referrer', h['referrer-policy'] ? 'pass' : 'warn');
        const ver = [h.server, h['x-powered-by']].map(v => String(v || '')).filter(v => /\d+\.\d+/.test(v)).map(v => v.slice(0, 60));
        const sw = software.assess(ver);
        add('disclosure', !ver.length ? 'pass' : sw.some(s => s.eol === true) ? 'fail' : 'warn', sw.length ? { values: ver, software: sw } : { values: ver });
        const sc = [].concat(h['set-cookie'] || []);
        if (sc.length) { const weak = sc.filter(c => !/;\s*secure/i.test(c) || !/;\s*httponly/i.test(c)).length; add('cookies', weak ? 'warn' : 'pass', { weak, total: sc.length }); }
      } else if (hm && hm.foreign) out.redirect = hm.foreign;
      // security.txt (RFC 9116)
      const body = sec && !sec.error && sec.status === 200 ? String(sec.body || '') : '';
      if (/^contact:\s*\S+/im.test(body) && !/<html|<!doctype/i.test(body)) {
        const ex = body.match(/^expires:\s*(\S+)/im);
        add('security_txt', ex && Date.parse(ex[1]) > Date.now() ? 'pass' : 'warn', { found: true, expires: !!ex });
      } else add('security_txt', 'warn', { found: false });
    }
  }
  // mail: SPF and DMARC protect the domain against spoofing, also when it sends no mail
  const flat = txt.map(r => r.join(''));
  const spf = flat.find(r => /^v=spf1(\s|$)/i.test(r));
  if (!spf) add('spf', mx.length ? 'fail' : 'warn', { found: false, mx: mx.length > 0 });
  else { const al = spf.match(/(^|\s)([-~?+])all(\s|$)/i); const q = al ? al[2] : (/redirect=/i.test(spf) ? 'r' : ''); add('spf', q === '-' || q === '~' || q === 'r' ? 'pass' : q === '+' ? 'fail' : 'warn', { found: true, all: q }); }
  const dmarc = dm.map(r => r.join('')).find(r => /^v=DMARC1/i.test(r));
  if (!dmarc) add('dmarc', 'fail', { found: false });
  else { const p = (dmarc.match(/;\s*p\s*=\s*(none|quarantine|reject)/i) || [])[1] || ''; add('dmarc', /^(quarantine|reject)$/i.test(p) ? 'pass' : 'warn', { found: true, policy: p.toLowerCase() }); }
  // inbound mail transport security: only for domains that receive mail
  if (mx.length) {
    const m = mtaStsRecord(sts), r = tlsRptRecord(rpt);
    add('mta_sts', m.found && m.id ? 'pass' : 'warn', m);
    add('tls_rpt', r.found && r.rua ? 'pass' : 'warn', r);
  }
  add('caa', caa.length ? 'pass' : 'warn');
  const [wt, , , whm, wsec] = web || [];
  const secBody = wsec && !wsec.error && wsec.status === 200 ? String(wsec.body || '') : null;
  for (const c of communityChecks(evidence({ domain, host: out.host, mx, txt, dmarc: dm, caa, mtaSts: sts, tlsRpt: rpt, tls: wt, home: whm, securityTxt: secBody }))) out.checks.push(c);

  let got = 0, max = 0;
  for (const c of out.checks) { const w = WEIGHTS[c.id] !== undefined ? WEIGHTS[c.id] : 1; max += w; got += w * (c.status === 'pass' ? 1 : c.status === 'warn' ? 0.5 : 0); }
  out.score = max ? Math.round(100 * got / max) : 0;
  out.grade = out.score >= 90 ? 'A' : out.score >= 75 ? 'B' : out.score >= 60 ? 'C' : out.score >= 40 ? 'D' : 'E';
  if (!out.pqc && ssh) out.pqc = pqc.assess({ ssh });
  out.web = !!a.ip; out.mx = mx.length > 0;
  out.ms = Date.now() - t0;
  return out;
}

module.exports = { normalize, run, sshTarget, WEIGHTS, GROUP, CORE_IDS, evidence, communityChecks, v4public, v6public, mtaStsRecord, tlsRptRecord, addr, get, daysUntil };

if (require.main === module) {
  const d = normalize(process.argv[2]);
  if (!d) { console.error('not a public domain name'); process.exit(2); }
  run(d).then(r => console.log(process.argv[3] === '--json' ? JSON.stringify(r) : `${r.domain} ${r.error || r.score + ' ' + r.grade} ${r.ms}ms\n` + r.checks.map(c => `  ${c.status.padEnd(4)} ${c.id} ${JSON.stringify(c.data)}`).join('\n')));
}
