#!/usr/bin/env node
// Copyright (c) 2026 Techfunder World AG
// SPDX-License-Identifier: MIT
'use strict';
const pkg = require('../package.json');
const args = process.argv.slice(2);
const flag = n => args.includes(n);
const opt = n => { const i = args.indexOf(n); return i >= 0 ? args[i + 1] : undefined; };

const USAGE = `contentum-check ${pkg.version}
usage:
  contentum-check <domain> [--json]     passive check of one domain you own or may check
  contentum-check --mcp                 MCP server on stdio (tools: check_domain, explain_finding, list_checks)
  contentum-check --serve [--port N] [--host H] [--public-url URL]
                                        A2A agent on HTTP (default 127.0.0.1:8787), agent card at /.well-known/agent-card.json
  contentum-check --web [--port N] [--host H] [--base-path /x] [--trust-proxy] [--noindex]
                        [--cta-url URL --cta-label TEXT --cta-note TEXT] [--rate N] [--cache-seconds N]
                                        web frontend + JSON API (default 127.0.0.1:8788), with rate limiting
  contentum-check --schema              print the JSON Schema of the --json output
  contentum-check --version
No port scan, no login attempts, no payloads. Private and internal targets are refused.`;

if (flag('--version')) { console.log(pkg.version); process.exit(0); }

if (flag('--schema')) {
  process.stdout.write(require('fs').readFileSync(require('path').join(__dirname, '..', 'schema', 'result.v1.schema.json'), 'utf8'));
  process.exit(0);
}

if (flag('--mcp')) {
  // stdout is the protocol channel: nothing else may be printed to it
  require('../src/mcp').serveStdio(process.stdin, process.stdout).then(() => process.exit(0));
} else if (flag('--web')) {
  const port = opt('--port') === undefined ? 8788 : Number(opt('--port'));
  if (!Number.isInteger(port) || port < 0 || port > 65535) { console.error('invalid --port'); process.exit(2); }
  const num = (n, d) => { const v = opt(n); if (v === undefined) return d; const x = Number(v); if (!(x >= 0)) { console.error('invalid ' + n); process.exit(2); } return x; };
  const ctaUrl = opt('--cta-url');
  if (ctaUrl && !/^https:\/\/[^\s]+$/i.test(ctaUrl)) { console.error('invalid --cta-url (https only)'); process.exit(2); }
  require('../src/web').serve({
    host: opt('--host') || '127.0.0.1', port, basePath: opt('--base-path') || '/', trustProxy: flag('--trust-proxy'), noindex: flag('--noindex'),
    perIp: num('--rate', 10), cache: num('--cache-seconds', 300) * 1000,
    cta: ctaUrl ? { url: ctaUrl, label: opt('--cta-label'), note: opt('--cta-note') } : null
  }).then(s => {
    console.error(`CONTENTUM Check web UI listening on ${s.url}`);
    if (!s.loopback) console.error('warning: bound to a non-loopback address; anyone who can reach it can run checks (rate limited per IP). Put it behind a reverse proxy and pass --trust-proxy only if one really sets X-Forwarded-For.');
  }).catch(e => { console.error('error:', e.message); process.exit(3); });
} else if (flag('--serve')) {
  const port = opt('--port') === undefined ? 8787 : Number(opt('--port'));
  if (!Number.isInteger(port) || port < 0 || port > 65535) { console.error('invalid --port'); process.exit(2); }
  const publicUrl = opt('--public-url');
  if (publicUrl && !/^https?:\/\/[^\s]+$/i.test(publicUrl)) { console.error('invalid --public-url'); process.exit(2); }
  require('../src/a2a').serve({ host: opt('--host') || '127.0.0.1', port, publicUrl }).then(s => {
    console.error(`CONTENTUM Check A2A agent listening on ${s.url}`);
    console.error(`agent card: ${(publicUrl || s.url).replace(/\/+$/, '')}/.well-known/agent-card.json`);
    if (!s.loopback) console.error('warning: bound to a non-loopback address; anyone who can reach it can run checks. Put it behind authentication or a firewall.');
  }).catch(e => { console.error('error:', e.message); process.exit(3); });
} else {
  const { normalize, run } = require('../src/check');
  const { report } = require('../src/findings');
  const json = flag('--json');
  const input = args.find((a) => !a.startsWith('--'));
  if (!input || flag('--help')) {
    console.error(USAGE);
    process.exit(input ? 0 : 2);
  }
  const domain = normalize(input);
  if (!domain) { console.error('not a public domain name'); process.exit(2); }
  run(domain).then((raw) => {
    const r = report(raw);
    if (json) { console.log(JSON.stringify(r, null, 2)); process.exitCode = r.findings.some((f) => f.status === 'fail') ? 1 : 0; return; }
    if (r.error) return console.log(`${r.domain}: ${r.status}. ${r.error.message}`);
    console.log(`${r.domain}  score ${r.score}/100  grade ${r.grade}  (${r.durationMs} ms)`);
    for (const f of r.findings) console.log(`  ${f.status.toUpperCase().padEnd(4)} ${f.severity.padEnd(8)} ${f.group.padEnd(7)} ${f.id}`);
    console.log('\nUse --json for explanations and fix hints. Hosted deep scans at contentum.com');
    process.exitCode = r.findings.some((f) => f.status === 'fail') ? 1 : 0;
  }).catch((e) => { console.error('error:', e.message); process.exit(3); });
}
