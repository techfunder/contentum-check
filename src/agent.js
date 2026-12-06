// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Techfunder World AG
'use strict';
// Shared entry for the agent interfaces (MCP, A2A): validate the input, run the passive check with a concurrency
// limit and an overall timeout, return the stable report. Private, loopback and internal targets are refused
// because normalize() rejects them and run() never contacts non-public addresses.

const check = require('./check');
const findings = require('./findings');

function createChecker(opts) {
  const o = Object.assign({ run: check.run, limit: 3, timeoutMs: 60000 }, opts);
  let active = 0; const queue = [];
  const acquire = () => new Promise(res => { if (active < o.limit) { active++; res(); } else queue.push(res); });
  const release = () => { const n = queue.shift(); if (n) n(); else active--; };
  return {
    // -> { invalid: true } | { report }
    async check(input) {
      const domain = check.normalize(input);
      if (!domain) return { invalid: true };
      await acquire();
      let timer;
      try {
        const raw = await Promise.race([
          o.run(domain),
          new Promise((_, rej) => { timer = setTimeout(() => rej(new Error('timeout')), o.timeoutMs); })
        ]);
        return { report: findings.report(raw) };
      } finally { clearTimeout(timer); release(); }
    }
  };
}

const INVALID_DOMAIN = 'Not a public domain name. Pass a registered domain such as "example.com". IP addresses, localhost and internal names are refused by design.';

function summaryText(r) {
  if (r.error) return `${r.domain}: ${r.status}. ${r.error.message}`;
  const top = r.findings.filter(f => f.status !== 'pass').slice(0, 3).map(f => `${f.id} (${f.severity})`);
  const pq = r.pqc && r.pqc.score != null ? ` PQC readiness ${r.pqc.score}/100, grade ${r.pqc.grade}${r.pqc.keyExchange && r.pqc.keyExchange.group ? ` (key exchange ${r.pqc.keyExchange.group})` : ''}.` : '';
  return `${r.domain}:${pq} score ${r.pqc ? 'of all checks ' : ''}${r.score}/100, grade ${r.grade}. ${r.summary.fail} fail, ${r.summary.warn} warn, ${r.summary.pass} pass.` +
    (top.length ? ` Top issues: ${top.join(', ')}.` : ' No open issues.');
}

module.exports = { createChecker, INVALID_DOMAIN, summaryText };
