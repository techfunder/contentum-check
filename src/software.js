// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Techfunder World AG
'use strict';
// Recognises software versions in the Server and X-Powered-By headers and looks them up in data/software.json
// (end-of-life cycles from endoflife.date, CISA Known Exploited Vulnerabilities per product).
// KEV entries are listed per product, not per version: a match means "check whether your version is affected",
// never "this site is vulnerable". Only the end-of-life status is a statement about the exact version.

// id -> header token, endoflife.date slug, CISA KEV [vendorProject, product] pairs
const PRODUCTS = {
  apache: { name: 'Apache HTTP Server', token: /\bApache\/(\d+\.\d+(?:\.\d+)?)/i, eol: 'apache-http-server', kev: [['Apache', 'HTTP Server']] },
  nginx: { name: 'nginx', token: /\bnginx\/(\d+\.\d+(?:\.\d+)?)/i, eol: 'nginx', kev: [['F5', 'NGINX'], ['Nginx', 'Nginx']] },
  php: { name: 'PHP', token: /\bPHP\/(\d+\.\d+(?:\.\d+)?)/i, eol: 'php', kev: [['PHP Group', 'PHP'], ['PHP', 'PHP'], ['PHP', 'FastCGI Process Manager (FPM)']] },
  openssl: { name: 'OpenSSL', token: /\bOpenSSL\/(\d+\.\d+\.\d+[a-z]?)/i, eol: 'openssl', kev: [['OpenSSL', 'OpenSSL']] },
  iis: { name: 'Microsoft IIS', token: /\bMicrosoft-IIS\/(\d+\.\d+)/i, eol: null, kev: [['Microsoft', 'Internet Information Services (IIS)']] }
};

let cache = null;
function load() {
  if (!cache) { try { cache = require('../data/software.json'); } catch { cache = { products: {} }; } }
  return cache;
}

function cmp(a, b) { // numeric dotted versions only; null when not comparable
  if (!/^\d+(\.\d+)*$/.test(a) || !/^\d+(\.\d+)*$/.test(b)) return null;
  const x = a.split('.').map(Number), y = b.split('.').map(Number);
  for (let i = 0; i < Math.max(x.length, y.length); i++) { const d = (x[i] || 0) - (y[i] || 0); if (d) return d < 0 ? -1 : 1; }
  return 0;
}

function cycleOf(version, cycles) {
  let best = null;
  for (const c of cycles || []) {
    const rest = version.startsWith(c.cycle) ? version.slice(c.cycle.length) : null;
    if (rest === null || !(rest === '' || rest[0] === '.' || /^[a-z]$/i.test(rest))) continue;
    if (!best || c.cycle.length > best.cycle.length) best = c;
  }
  return best;
}

// values: header strings; data: parsed data/software.json; now: Date
function assess(values, data, now) {
  const db = data || load(); const today = (now || new Date()).toISOString().slice(0, 10);
  const out = [];
  for (const v of values || []) {
    for (const id of Object.keys(PRODUCTS)) {
      const m = String(v).match(PRODUCTS[id].token); if (!m) continue;
      const version = m[1]; const p = (db.products || {})[id];
      if (out.some(s => s.product === id && s.version === version)) continue;
      const s = { product: id, name: PRODUCTS[id].name, version, cycle: null, eol: null, eolDate: null, latest: null, outdated: null, kevCount: 0, kev: [] };
      if (p) {
        const c = cycleOf(version, p.cycles);
        if (c) {
          s.cycle = c.cycle; s.latest = c.latest;
          s.eol = c.eol === true ? true : typeof c.eol === 'string' ? c.eol <= today : false;
          if (typeof c.eol === 'string') s.eolDate = c.eol;
          const k = c.latest ? cmp(version, c.latest) : null; s.outdated = k === null ? null : k < 0;
        }
        s.kevCount = (p.kev || []).length;
        s.kev = (p.kev || []).slice().sort((a, b) => a.dateAdded < b.dateAdded ? 1 : -1).slice(0, 5).map(k => k.cve);
      }
      out.push(s);
    }
  }
  return out;
}

module.exports = { PRODUCTS, assess, cycleOf, cmp, load };
