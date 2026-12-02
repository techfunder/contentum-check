#!/usr/bin/env node
// Copyright (c) 2026 Techfunder World AG
// SPDX-License-Identifier: MIT
'use strict';
const { normalize, run } = require('../src/check');
const args = process.argv.slice(2);
const json = args.includes('--json');
const input = args.find((a) => !a.startsWith('--'));
if (!input || args.includes('--help')) {
  console.error('usage: contentum-check <domain> [--json]\n  Passive check of one domain you own or may check. No port scan, no login attempts, no payloads.');
  process.exit(input ? 0 : 2);
}
const domain = normalize(input);
if (!domain) { console.error('not a public domain name'); process.exit(2); }
run(domain).then((r) => {
  if (json) return console.log(JSON.stringify(r, null, 2));
  if (r.error) return console.log(`${r.domain}: ${r.error}`);
  console.log(`${r.domain}  score ${r.score}/100  grade ${r.grade}  (${r.ms} ms)`);
  for (const c of r.checks) console.log(`  ${c.status.toUpperCase().padEnd(4)} ${c.group.padEnd(7)} ${c.id}`);
  console.log('\nHosted deep scans at contentum.com');
  process.exitCode = r.checks.some((c) => c.status === 'fail') ? 1 : 0;
}).catch((e) => { console.error('error:', e.message); process.exit(3); });
