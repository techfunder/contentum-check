// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Techfunder World AG
'use strict';
// Owner contact discovery from PUBLIC sources only. It never guesses-and-probes: no SMTP verification, no login pages,
// no scraping of social networks, no paid or leaked data. Sources, best first:
//   security.txt   Contact: lines the owner published for security reports (RFC 9116)       confidence: published
//   rdap           registrant or technical e-mail, only when the registry publishes it        confidence: published
//   dmarc          rua/ruf report addresses of the domain's own DMARC record                  confidence: inferred
//   soa            DNS administrator address from the SOA record (often the DNS host)         confidence: inferred
//   convention     security@<domain> per RFC 2142, only when the domain receives mail         confidence: candidate (unverified)
// Telephone numbers are never collected. Registrar abuse contacts are not listed: they reach the registrar, not the owner.
//   discover(domain, deps?) -> { domain, at, contacts:[{ kind, value, source, confidence, note }], mail, registration, notes }
// deps (for tests): { resolver, fetchSecurityTxt(domain) -> string|null, fetchJson(url) -> object|null }

const https = require('https');
const { Resolver } = require('dns').promises;

const T = 8000, MAX = 524288;
const EMAIL = /^[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,63}$/;
const SECOND_LEVEL = new Set(['co.uk', 'org.uk', 'ac.uk', 'gov.uk', 'com.au', 'net.au', 'org.au', 'co.nz', 'co.jp', 'com.br', 'com.mx', 'com.tr', 'co.za', 'co.in', 'com.cn', 'com.ar', 'com.sg', 'com.hk']);

function registrable(host) {
  const p = String(host || '').toLowerCase().replace(/\.$/, '').split('.');
  if (p.length < 2) return p.join('.');
  const last2 = p.slice(-2).join('.');
  return SECOND_LEVEL.has(last2) && p.length >= 3 ? p.slice(-3).join('.') : last2;
}

// --- security.txt ---------------------------------------------------------------------------------------------------
function parseSecurityTxt(text) {
  const out = { contacts: [], expires: null, expired: false, policy: [] };
  for (const raw of String(text || '').split(/\r?\n/)) {
    const m = raw.match(/^\s*([A-Za-z-]+)\s*:\s*(\S.*?)\s*$/); if (!m) continue;
    const k = m[1].toLowerCase(), v = m[2];
    if (k === 'contact') {
      if (/^mailto:/i.test(v)) { const a = v.slice(7).split('?')[0]; if (EMAIL.test(a)) out.contacts.push({ kind: 'email', value: a }); }
      else if (/^https:\/\//i.test(v) && v.length <= 300) out.contacts.push({ kind: 'url', value: v });
      else if (EMAIL.test(v)) out.contacts.push({ kind: 'email', value: v });
      // tel: and anything else is dropped on purpose
    } else if (k === 'expires') { const t = Date.parse(v); if (!isNaN(t)) { out.expires = new Date(t).toISOString().slice(0, 10); out.expired = t < Date.now(); } }
    else if (k === 'policy' && /^https:\/\//i.test(v) && v.length <= 300) out.policy.push(v);
  }
  return out;
}

// --- DMARC ----------------------------------------------------------------------------------------------------------
function parseDmarcAddresses(record) {
  const out = [];
  for (const tag of ['rua', 'ruf']) {
    const m = String(record || '').match(new RegExp('(?:^|;)\\s*' + tag + '\\s*=\\s*([^;]+)', 'i')); if (!m) continue;
    for (const part of m[1].split(',')) {
      const a = part.trim().replace(/^mailto:/i, '').replace(/![0-9]+[kmgt]?$/i, '');
      if (EMAIL.test(a)) out.push({ tag, value: a.toLowerCase() });
    }
  }
  return out;
}

// SOA RNAME: first unescaped dot is the @
function soaEmail(rname) {
  const s = String(rname || '').replace(/\.$/, ''); if (!s) return null;
  let i = 0; while (i < s.length) { if (s[i] === '\\') { i += 2; continue; } if (s[i] === '.') break; i++; }
  if (i >= s.length) return null;
  const a = (s.slice(0, i).replace(/\\\./g, '.') + '@' + s.slice(i + 1)).toLowerCase();
  return EMAIL.test(a) ? a : null;
}

// --- RDAP (public registration data; most registries redact personal data, which is respected) ----------------------
function vcardEmail(entity) {
  const props = entity && entity.vcardArray && Array.isArray(entity.vcardArray[1]) ? entity.vcardArray[1] : [];
  const e = props.find(p => Array.isArray(p) && p[0] === 'email' && typeof p[3] === 'string');
  return e && EMAIL.test(e[3]) && !/redact|privacy|proxy|whoisguard|withheldforprivacy/i.test(e[3]) ? e[3].toLowerCase() : null;
}
function parseRdap(j) {
  const out = { registrar: '', registeredOn: '', expiresOn: '', emails: [] };
  if (!j || typeof j !== 'object') return out;
  for (const e of Array.isArray(j.events) ? j.events : []) {
    const d = typeof e.eventDate === 'string' ? e.eventDate.slice(0, 10) : '';
    if (e.eventAction === 'registration') out.registeredOn = d; else if (e.eventAction === 'expiration') out.expiresOn = d;
  }
  const walk = (list, depth) => {
    for (const e of Array.isArray(list) ? list : []) {
      const roles = Array.isArray(e.roles) ? e.roles : [];
      if (roles.includes('registrar')) {
        const fn = e.vcardArray && Array.isArray(e.vcardArray[1]) ? e.vcardArray[1].find(p => p[0] === 'fn') : null;
        if (fn && typeof fn[3] === 'string') out.registrar = fn[3].slice(0, 120);
        continue;                               // registrar entity (and its abuse contact) is not the owner
      }
      if (roles.some(r => r === 'registrant' || r === 'technical' || r === 'administrative')) {
        const a = vcardEmail(e); if (a) out.emails.push({ value: a, role: roles.find(r => r === 'registrant' || r === 'technical' || r === 'administrative') });
      }
      if (depth < 3) walk(e.entities, depth + 1);
    }
  };
  walk(j.entities, 0);
  return out;
}
function rdapBase(bootstrap, domain) {
  const tld = domain.split('.').pop();
  for (const s of bootstrap && Array.isArray(bootstrap.services) ? bootstrap.services : []) {
    if (Array.isArray(s[0]) && s[0].includes(tld) && Array.isArray(s[1])) {
      const u = s[1].map(x => String(x).replace(/^http:\/\//i, 'https://')).find(x => /^https:\/\/[a-z0-9.-]+\/?/i.test(x));
      if (u) return u.replace(/\/*$/, '/');
    }
  }
  return null;
}

// fixed public endpoints only: the IANA bootstrap file and the RDAP server it names for the TLD; certificates are verified
function fetchJson(url) {
  return new Promise(resolve => {
    let done = false; const fin = v => { if (!done) { done = true; resolve(v); } };
    let u; try { u = new URL(url); } catch (e) { return fin(null); }
    if (u.protocol !== 'https:') return fin(null);
    const req = https.get(u, { timeout: T, headers: { Accept: 'application/rdap+json, application/json', 'User-Agent': 'contentum-check (+https://github.com/techfunder/contentum-check)' } }, res => {
      if (res.statusCode !== 200) { res.resume(); return fin(null); }
      let n = 0, b = ''; res.setEncoding('utf8');
      res.on('data', c => { n += c.length; if (n > MAX) { res.destroy(); fin(null); } else b += c; });
      res.on('end', () => { try { fin(JSON.parse(b)); } catch (e) { fin(null); } });
      res.on('error', () => fin(null));
    });
    req.on('timeout', () => { req.destroy(); fin(null); }); req.on('error', () => fin(null));
  });
}

async function defaultSecurityTxt(domain) {
  const { addr, get } = require('./check');       // same safeguards as the check: public addresses only, capped body, short timeout
  for (const host of [domain, 'www.' + domain]) {
    const a = await addr(host); if (!a.ip) continue;
    const r = await get('https', a.ip, host, '/.well-known/security.txt', 16384);
    if (r && !r.error && r.status === 200 && !/<html|<!doctype/i.test(String(r.body))) return String(r.body);
  }
  return null;
}

async function discover(domain, deps) {
  const d = deps || {};
  const R = d.resolver || new Resolver({ timeout: 3000, tries: 2 });
  const out = { domain, at: new Date().toISOString(), contacts: [], mail: { receives: false, provider: null }, registration: null, notes: [] };
  const seen = new Set();
  const add = (kind, value, source, confidence, note) => { const k = kind + ':' + value.toLowerCase(); if (!seen.has(k)) { seen.add(k); out.contacts.push({ kind, value, source, confidence, note }); } };

  const [stxt, mx, dm, soa, boot] = await Promise.all([
    (d.fetchSecurityTxt || defaultSecurityTxt)(domain).catch(() => null),
    R.resolveMx(domain).catch(() => []),
    R.resolveTxt('_dmarc.' + domain).catch(() => []),
    R.resolveSoa(domain).catch(() => null),
    (d.fetchJson || fetchJson)('https://data.iana.org/rdap/dns.json').catch(() => null)
  ]);

  if (stxt) {
    const p = parseSecurityTxt(stxt);
    for (const c of p.contacts) add(c.kind, c.value, 'security.txt', 'published', p.expired ? 'security.txt has expired; confirm before relying on it' : 'published by the owner for security reports');
    if (!p.contacts.length) out.notes.push('security.txt exists but lists no usable Contact.');
  } else out.notes.push('No security.txt found.');

  const base = rdapBase(boot, domain);
  if (base) {
    const j = await (d.fetchJson || fetchJson)(base + 'domain/' + encodeURIComponent(domain)).catch(() => null);
    if (j) {
      const r = parseRdap(j);
      out.registration = { registrar: r.registrar || null, registeredOn: r.registeredOn || null, expiresOn: r.expiresOn || null };
      for (const e of r.emails) add('email', e.value, 'rdap', 'published', `${e.role} contact published in RDAP`);
      if (!r.emails.length) out.notes.push('RDAP publishes no owner e-mail (registries usually redact personal data).');
    } else out.notes.push('RDAP lookup returned nothing.');
  } else out.notes.push('No RDAP service known for this TLD.');

  const dmarc = dm.map(x => [].concat(x).join('')).find(x => /^v=DMARC1/i.test(x));
  if (dmarc) for (const a of parseDmarcAddresses(dmarc)) {
    const own = registrable(a.value.split('@')[1]) === registrable(domain);
    add('email', a.value, 'dmarc-' + a.tag, 'inferred', own ? `DMARC ${a.tag} report address on the owner's own domain; a person or mailbox that handles mail security` : `DMARC ${a.tag} address at a third party (${a.value.split('@')[1]}): most likely an automated report processor, not the owner. Do not use for outreach`);
  }

  if (soa && soa.hostmaster) { const a = soaEmail(soa.hostmaster); if (a) add('email', a, 'soa', 'inferred', registrable(a.split('@')[1]) === registrable(domain) ? 'DNS administrator named in the SOA record' : 'DNS administrator at the DNS provider: reaches the DNS host, not necessarily the owner'); }

  out.mail.receives = mx.length > 0;
  if (mx.length) {
    const first = mx.slice().sort((a, b) => a.priority - b.priority)[0].exchange;
    const prov = registrable(first);
    out.mail.provider = prov === registrable(domain) ? null : prov;
    if (out.mail.provider) out.notes.push(`Mail for this domain is handled by ${out.mail.provider}: fixes to SPF, DMARC and MTA-STS follow that provider's documentation.`);
    add('email', 'security@' + domain, 'convention', 'candidate', 'RFC 2142 convention; unverified, never probed. Use only if no published contact exists, and say how you found it');
  } else out.notes.push('The domain has no MX records, so no mailbox convention is suggested.');

  // recommended: a contact the owner published; else a report address on the owner's own domain; else nothing (never a guess)
  const best = out.contacts.find(c => c.confidence === 'published' && c.kind === 'email') || out.contacts.find(c => c.confidence === 'published')
    || out.contacts.find(c => c.source === 'dmarc-rua' && /own domain/.test(c.note));
  out.recommended = best ? { kind: best.kind, value: best.value, source: best.source } : null;
  return out;
}

module.exports = { discover, parseSecurityTxt, parseDmarcAddresses, soaEmail, parseRdap, rdapBase, registrable };
