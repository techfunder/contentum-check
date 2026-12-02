// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Techfunder World AG
'use strict';
// Entry point of the GitHub Action (see ../action.yml): check one domain, write outputs and a job summary,
// fail the step when the grade is below the minimum. Node core only. Reads INPUT_* variables set by the runner.
const fs = require('fs'), path = require('path');
const { normalize, run } = require('../src/check');
const { report } = require('../src/findings');

const ORDER = ['A', 'B', 'C', 'D', 'E'];

// -> { ok, reason }. A result that is not complete (blocked, nxdomain, error) never passes: CI must not go green on a check that did not run.
function evaluate(r, minGrade, failOnFail) {
  const min = String(minGrade || 'C').trim().toUpperCase();
  if (!ORDER.includes(min)) return { ok: false, reason: `invalid min-grade "${minGrade}", use one of A, B, C, D, E` };
  if (r.status !== 'complete') return { ok: false, reason: `${r.domain}: check did not complete (${r.status}). ${r.error ? r.error.message : ''}`.trim() };
  if (ORDER.indexOf(r.grade) > ORDER.indexOf(min)) return { ok: false, reason: `${r.domain} has grade ${r.grade} (${r.score}/100), below the required minimum ${min}` };
  if (failOnFail && r.summary.fail > 0) return { ok: false, reason: `${r.domain} has ${r.summary.fail} failing check(s) and fail-on-fail is set` };
  return { ok: true, reason: `${r.domain} has grade ${r.grade} (${r.score}/100), minimum is ${min}` };
}

function markdown(r, verdict) {
  const lines = [`## CONTENTUM Check: ${r.domain}`, ''];
  if (r.status !== 'complete') { lines.push(`**Not completed:** ${r.status}. ${r.error ? r.error.message : ''}`, ''); return lines.join('\n'); }
  lines.push(`**Grade ${r.grade}** · ${r.score}/100 · ${r.summary.fail} fail · ${r.summary.warn} warn · ${r.summary.pass} pass`, '', verdict.ok ? `Result: pass. ${verdict.reason}.` : `Result: **fail.** ${verdict.reason}.`, '');
  const open = r.findings.filter(f => f.status !== 'pass');
  if (open.length) {
    lines.push('| Status | Check | Severity | Fix |', '|---|---|---|---|');
    for (const f of open) lines.push(`| ${f.status} | ${f.title} | ${f.severity} | ${String(f.fix).replace(/\|/g, '\\|')} |`);
  } else lines.push('No open findings.');
  lines.push('', '_Passive check: DNS, one TLS handshake, response headers. Not a penetration test._');
  return lines.join('\n') + '\n';
}

async function main(env) {
  const domain = normalize(env.INPUT_DOMAIN);
  if (!domain) { console.error('::error::input "domain" is not a public domain name'); return 2; }
  const r = report(await run(domain));
  const verdict = evaluate(r, env['INPUT_MIN-GRADE'], /^true$/i.test(env['INPUT_FAIL-ON-FAIL'] || ''));
  const file = path.resolve(env['INPUT_REPORT-FILE'] || 'contentum-check-report.json');
  fs.writeFileSync(file, JSON.stringify(r, null, 2) + '\n');
  const out = { grade: r.grade || '', score: r.score == null ? '' : String(r.score), failures: String(r.summary.fail), warnings: String(r.summary.warn), 'report-file': file, passed: String(verdict.ok) };
  if (env.GITHUB_OUTPUT) fs.appendFileSync(env.GITHUB_OUTPUT, Object.entries(out).map(([k, v]) => `${k}=${v}\n`).join(''));
  if (env.GITHUB_STEP_SUMMARY) fs.appendFileSync(env.GITHUB_STEP_SUMMARY, markdown(r, verdict));
  console.log(verdict.reason);
  for (const f of r.findings.filter(x => x.status === 'fail')) console.log(`::error title=${f.title}::${f.explanation} Fix: ${f.fix}`.replace(/\n/g, ' '));
  for (const f of r.findings.filter(x => x.status === 'warn')) console.log(`::warning title=${f.title}::${f.explanation}`.replace(/\n/g, ' '));
  if (!verdict.ok) { console.log(`::error::${verdict.reason}`); return 1; }
  return 0;
}

module.exports = { evaluate, markdown, main, ORDER };
if (require.main === module) main(process.env).then(c => { process.exitCode = c; }).catch(e => { console.error('::error::' + e.message); process.exitCode = 3; });
