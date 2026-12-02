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

  owner workflow (passive, nothing is ever sent):
  contentum-check <domain> --report md|html [--out FILE] [--brand NAME] [--author NAME] [--contact TEXT]
                                        owner-facing report: plain-English summary first, technical details after
  contentum-check <domain> --contacts [--json]
                                        public owner contacts: security.txt, RDAP (only if published), DMARC, SOA
  contentum-check <domain> --outreach [--from NAME] [--company NAME] [--reply-to ADDRESS] [--json]
                                        draft of one first message to the owner (never sent)
  contentum-check <domain> --pack DIR   result.json, report.md, report.html, contacts.json and outreach-draft.txt in DIR
                                        (refuses to overwrite existing files)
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
  const VALUE = new Set(['--report', '--out', '--brand', '--author', '--contact', '--from', '--company', '--reply-to', '--pack']);
  const input = args.find((a, i) => !a.startsWith('--') && !(i > 0 && VALUE.has(args[i - 1])));
  if (!input || flag('--help')) {
    console.error(USAGE);
    process.exit(input ? 0 : 2);
  }
  const domain = normalize(input);
  if (!domain) { console.error('not a public domain name'); process.exit(2); }
  const modes = ['--report', '--contacts', '--outreach', '--pack'].filter(flag);
  if (modes.length > 1) { console.error(`choose one of ${modes.join(', ')}`); process.exit(2); }
  for (const n of VALUE) if (flag(n) && (!opt(n) || opt(n).startsWith('--'))) { console.error(`${n} needs a value`); process.exit(2); }
  if (flag('--report') && !['md', 'html'].includes(opt('--report'))) { console.error('--report takes md or html'); process.exit(2); }
  if (flag('--out') && !modes.length) { console.error('--out needs --report, --contacts or --outreach'); process.exit(2); }
  const wopts = { brand: opt('--brand'), author: opt('--author'), contact: opt('--contact'), from: opt('--from'), company: opt('--company'), replyTo: opt('--reply-to') };
  const fs = require('fs');
  const emit = (text) => {                      // stdout, or a new file given with --out (never overwrites)
    if (!opt('--out')) return process.stdout.write(text.endsWith('\n') ? text : text + '\n');
    try { fs.writeFileSync(opt('--out'), text.endsWith('\n') ? text : text + '\n', { flag: 'wx' }); console.error('written: ' + opt('--out')); }
    catch (e) { console.error('error: ' + (e.code === 'EEXIST' ? `${opt('--out')} exists; refusing to overwrite` : e.message)); process.exit(3); }
  };
  const exitOf = (r) => { process.exitCode = r.findings.some((f) => f.status === 'fail') ? 1 : 0; };

  if (flag('--pack')) {
    const pack = require('../src/pack');
    pack.build(domain, wopts).then((b) => {
      const written = pack.write(opt('--pack'), b.files);
      console.log(`${domain}: ${b.report.status}${b.report.grade ? ', grade ' + b.report.grade : ''}. Wrote:`);
      written.forEach((p) => console.log('  ' + p));
      if (b.outreach.status === 'draft') console.log('\nThe outreach draft has NOT been sent. Read it, edit it, send it yourself.'); else console.log(`\nNo outreach draft: ${b.outreach.warnings[0]}`);
      exitOf(b.report);
    }).catch((e) => { console.error('error:', e.message); process.exit(3); });
  } else if (flag('--contacts')) {
    require('../src/contacts').discover(domain).then((c) => {
      if (json) return emit(JSON.stringify(c, null, 2));
      const lines = [`${c.domain}: public contacts (nothing is probed or guessed beyond RFC 2142 candidates)`];
      for (const x of c.contacts) lines.push(`  ${x.confidence.padEnd(9)} ${x.source.padEnd(12)} ${x.value}\n      ${x.note}`);
      if (!c.contacts.length) lines.push('  none found');
      if (c.registration) lines.push(`registrar: ${c.registration.registrar || 'unknown'}, registered ${c.registration.registeredOn || 'unknown'}`);
      for (const n of c.notes) lines.push('note: ' + n);
      lines.push(c.recommended ? `recommended: ${c.recommended.value} (${c.recommended.source})` : 'recommended: none. Use the contact page on the owner\'s own website; do not guess addresses.');
      emit(lines.join('\n'));
    }).catch((e) => { console.error('error:', e.message); process.exit(3); });
  } else {
    run(domain).then(async (raw) => {
      const r = report(raw);
      if (flag('--report')) { emit(require('../src/ownerreport').ownerReport(r, Object.assign({ format: opt('--report') }, wopts))); return exitOf(r); }
      if (flag('--outreach')) {
        const c = r.status === 'complete' ? await require('../src/contacts').discover(domain).catch(() => null) : null;
        const d = require('../src/outreach').outreach(r, c, wopts);
        if (json) emit(JSON.stringify(d, null, 2)); else { if (d.status === 'draft') emit(d.text); d.warnings.forEach((w) => console.error('note: ' + w)); }
        return exitOf(r);
      }
      if (json) { console.log(JSON.stringify(r, null, 2)); process.exitCode = r.findings.some((f) => f.status === 'fail') ? 1 : 0; return; }
      if (r.error) return console.log(`${r.domain}: ${r.status}. ${r.error.message}`);
      console.log(`${r.domain}  score ${r.score}/100  grade ${r.grade}  (${r.durationMs} ms)`);
      for (const f of r.findings) console.log(`  ${f.status.toUpperCase().padEnd(4)} ${f.severity.padEnd(8)} ${f.group.padEnd(7)} ${f.id}`);
      console.log('\nUse --json for explanations and fix hints, --report for an owner report. Hosted deep scans at contentum.com');
      process.exitCode = r.findings.some((f) => f.status === 'fail') ? 1 : 0;
    }).catch((e) => { console.error('error:', e.message); process.exit(3); });
  }
}
