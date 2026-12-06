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
  [--lang CODE]                         language of human-readable output (default en): ${require('../src/i18n').LANGS.join(' ')}
                                        (CLI text, owner report, web UI; --json stays English)
  contentum-check <domain> [--json]     passive PQC Security Check of one domain you own or may check:
                                        post-quantum readiness first, then all security checks
  contentum-check <domain> --ssh HOST   also read the SSH key exchange list of HOST (the domain or a subdomain, port 22)
  contentum-check --mcp                 MCP server on stdio (tools: check_domain, explain_finding, list_checks)
  contentum-check --serve [--port N] [--host H] [--public-url URL]
                                        A2A agent on HTTP (default 127.0.0.1:8787), agent card at /.well-known/agent-card.json
  contentum-check --web [--port N] [--host H] [--base-path /x] [--trust-proxy] [--noindex]
                        [--cta-url URL --cta-label TEXT --cta-note TEXT] [--fix-url /PATH] [--rate N] [--cache-seconds N]
                                        web frontend + JSON API (default 127.0.0.1:8788), with rate limiting
  contentum-check --schema              print the JSON Schema of the --json output

  owner workflow (passive, nothing is ever sent):
  contentum-check <domain> --report md|html [--out FILE] [--brand NAME] [--author NAME] [--contact TEXT] [--fix-url https://...]
                                        owner-facing report: plain-English summary first, technical details after
  contentum-check <domain> --pack DIR   result.json, report.md and report.html in DIR
                                        (refuses to overwrite existing files)
  Owner contact discovery and outreach drafts are not part of this open source tool. They are a partner service at contentum.com (business@contentum.com).
  contentum-check --version
No port scan, no login attempts, no payloads. Private and internal targets are refused.`;

const i18n = require('../src/i18n');
if (flag('--lang') && (!opt('--lang') || !i18n.resolve(opt('--lang')))) { console.error(`unknown language "${opt('--lang') || ''}"; available: ${i18n.LANGS.join(', ')}`); process.exit(2); }
const lang = i18n.resolve(opt('--lang')) || 'en';
const t = i18n.translator(lang);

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
  const fixUrl = opt('--fix-url');
  if (fixUrl && !require('../src/fixhub').webPath(fixUrl)) { console.error('invalid --fix-url (same-origin path such as /experts)'); process.exit(2); }
  if (ctaUrl && !/^https:\/\/[^\s]+$/i.test(ctaUrl)) { console.error('invalid --cta-url (https only)'); process.exit(2); }
  require('../src/web').serve({
    host: opt('--host') || '127.0.0.1', port, basePath: opt('--base-path') || '/', trustProxy: flag('--trust-proxy'), noindex: flag('--noindex'),
    perIp: num('--rate', 10), lang, cache: num('--cache-seconds', 300) * 1000,
    cta: ctaUrl ? { url: ctaUrl, label: opt('--cta-label'), note: opt('--cta-note') } : null,
    fixUrl: fixUrl || null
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
  const VALUE = new Set(['--report', '--out', '--brand', '--author', '--contact', '--pack', '--lang', '--fix-url', '--ssh']);
  const input = args.find((a, i) => !a.startsWith('--') && !(i > 0 && VALUE.has(args[i - 1])));
  if (!input || flag('--help')) {
    console.error(USAGE);
    process.exit(input ? 0 : 2);
  }
  const domain = normalize(input);
  if (!domain) { console.error(t('cli.notpublic')); process.exit(2); }
  if (['--contacts', '--outreach', '--from', '--company', '--reply-to'].some(flag)) { console.error('Owner contact discovery and outreach drafts moved to the Contentum partner service on contentum.com (apply via business@contentum.com). This tool keeps the check, --report and --pack.'); process.exit(2); }
  const modes = ['--report', '--pack'].filter(flag);
  if (modes.length > 1) { console.error(`choose one of ${modes.join(', ')}`); process.exit(2); }
  for (const n of VALUE) if (flag(n) && (!opt(n) || opt(n).startsWith('--'))) { console.error(`${n} needs a value`); process.exit(2); }
  if (flag('--report') && !['md', 'html'].includes(opt('--report'))) { console.error('--report takes md or html'); process.exit(2); }
  if (flag('--out') && !modes.length) { console.error('--out needs --report'); process.exit(2); }
  const fixOpt = opt('--fix-url');
  if (fixOpt && !require('../src/fixhub').reportUrl(fixOpt)) { console.error('invalid --fix-url (https URL for reports)'); process.exit(2); }
  const wopts = { brand: opt('--brand'), author: opt('--author'), contact: opt('--contact'), lang, fixUrl: fixOpt };
  const fs = require('fs');
  const emit = (text) => {                      // stdout, or a new file given with --out (never overwrites)
    if (!opt('--out')) return process.stdout.write(text.endsWith('\n') ? text : text + '\n');
    try { fs.writeFileSync(opt('--out'), text.endsWith('\n') ? text : text + '\n', { flag: 'wx' }); console.error(t('cli.written', { path: opt('--out') })); }
    catch (e) { console.error('error: ' + (e.code === 'EEXIST' ? `${opt('--out')} exists; refusing to overwrite` : e.message)); process.exit(3); }
  };
  const pqcDetail = (f) => {
    const d = f.data || {};
    if (f.id === 'pqc_kex') return `${d.version || ''}${d.group ? ' ' + d.group : ''}`.trim();
    if (f.id === 'pqc_cert' && d.leaf) return `${d.leaf.keyAlg}${d.leaf.curve ? ' ' + d.leaf.curve : d.leaf.keyBits ? ' ' + d.leaf.keyBits : ''}, ${d.leaf.sigAlg}`;
    if (f.id === 'pqc_ssh') return (d.pqKex || []).join(', ') || 'classical only';
    return '';
  };
  const exitOf = (r) => { process.exitCode = r.findings.some((f) => f.status === 'fail') ? 1 : 0; };

  if (flag('--pack')) {
    const pack = require('../src/pack');
    pack.build(domain, wopts).then((b) => {
      const written = pack.write(opt('--pack'), b.files);
      console.log(t('cli.wrote', { domain, result: `${b.report.status}${b.report.grade ? `, ${t('cli.grade')} ${b.report.grade}` : ''}` }));
      written.forEach((p) => console.log('  ' + p));
      exitOf(b.report);
    }).catch((e) => { console.error('error:', e.message); process.exit(3); });
  } else {
    run(domain, { ssh: opt('--ssh') }).then((raw) => {
      const r = report(raw);
      if (flag('--report')) { emit(require('../src/ownerreport').ownerReport(r, Object.assign({ format: opt('--report') }, wopts))); return exitOf(r); }
      if (json) { console.log(JSON.stringify(r, null, 2)); process.exitCode = r.findings.some((f) => f.status === 'fail') ? 1 : 0; return; }
      if (r.error) return console.log(`${r.domain}: ${r.status}. ${lang === 'en' ? r.error.message : t('err.' + (r.error.code === 'blocked' || r.error.code === 'nxdomain' ? r.error.code : 'error'))}`);
      if (r.pqc) {                                  // PQC readiness first, then every existing check as before
        console.log(`${r.domain}  ${r.pqc.score == null ? 'PQC' : t('cli.pqc', { score: r.pqc.score, grade: r.pqc.grade })}`);
        for (const f of r.pqc.findings) console.log(`  ${f.status.toUpperCase().padEnd(4)} ${f.severity.padEnd(8)} ${'pqc'.padEnd(7)} ${f.id.padEnd(9)} ${pqcDetail(f)}`);
        console.log('');
      }
      console.log(`${r.domain}  ${t('cli.score')} ${r.score}/100  ${t('cli.grade')} ${r.grade}  (${r.durationMs} ms)`);
      for (const f of r.findings) console.log(`  ${f.status.toUpperCase().padEnd(4)} ${f.severity.padEnd(8)} ${f.group.padEnd(7)} ${f.id}`);
      console.log('\n' + t('cli.hint'));
      process.exitCode = r.findings.some((f) => f.status === 'fail') ? 1 : 0;
    }).catch((e) => { console.error('error:', e.message); process.exit(3); });
  }
}
