// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Techfunder World AG
'use strict';
// Owner-facing report: turns a report() result (schema 1.0) into a document a non-technical owner can read and act on.
// Order: plain-English summary first (what we found, why it matters, worst case, possible cash impact), then the fix plan,
// then the technical details. Formats: Markdown and one self-contained HTML file (inline CSS, no script, no external requests).
// Passive checks only: the report says so and never claims more than the check saw.

const { impact } = require('./impact');

const RANK = { info: 0, low: 1, medium: 2, high: 3, critical: 4 };
const LABEL = { critical: 'Critical', high: 'High', medium: 'Medium', low: 'Low', info: 'Info' };
const STATUS = { fail: 'Open', warn: 'Needs attention', pass: 'In order' };
const one = s => String(s == null ? '' : s).replace(/\s+/g, ' ').trim();

function overview(r) {
  const open = r.findings.filter(f => f.status !== 'pass');
  const n = open.length;
  if (!n) return `From the outside, ${r.domain} is in good shape. The passive check found no open points.`;
  const tail = `${n} point${n === 1 ? '' : 's'} could be improved.`;
  const g = r.grade;
  if (g === 'A') return `From the outside, ${r.domain} is in good shape (grade A). ${tail} None of them is urgent.`;
  if (g === 'B') return `${r.domain} is mostly solid (grade B). ${tail} They are inexpensive to close and worth doing.`;
  if (g === 'C') return `${r.domain} is average (grade C): the basics are there, but ${n} gap${n === 1 ? '' : 's'} could be used against it or would show up in a customer's security review.`;
  return `${r.domain} has important gaps (grade ${g}). ${tail} The most serious ones should be fixed soon, because they are visible to anyone, including attackers.`;
}

function model(r, opts) {
  const o = opts || {};
  const m = {
    domain: r.domain, date: String(r.checkedAt || '').slice(0, 10), grade: r.grade, score: r.score, status: r.status,
    brand: one(o.brand), author: one(o.author), contact: one(o.contact), tool: `${r.tool.name} ${r.tool.version}`,
    scope: r.scope, error: r.error, counts: r.summary
  };
  if (r.status !== 'complete') { m.overview = `The check could not be completed. ${r.error ? r.error.message : ''}`.trim(); m.items = []; m.technical = []; m.passed = []; return m; }
  m.overview = overview(r);
  const open = r.findings.filter(f => f.status !== 'pass')
    .sort((a, b) => RANK[b.severity] - RANK[a.severity] || (a.status === b.status ? 0 : a.status === 'fail' ? -1 : 1));
  m.items = open.map(f => Object.assign({ id: f.id, title: f.title, severity: f.severity, status: f.status, found: f.explanation, fix: f.fix, refs: f.references }, impact(f.id)));
  m.plan = {
    first: m.items.filter(i => RANK[i.severity] >= RANK.high),
    soon: m.items.filter(i => i.severity === 'medium'),
    later: m.items.filter(i => RANK[i.severity] <= RANK.low)
  };
  m.passed = r.findings.filter(f => f.status === 'pass').map(f => f.title);
  m.technical = r.findings;
  return m;
}

const PLAN_TITLES = [['first', 'Do first'], ['soon', 'Do soon'], ['later', 'When convenient']];
const LIMITS = 'This is a passive, outside-in check: it reads public DNS records, one TLS handshake, the response headers of the start page and security.txt. Nothing was accessed, tested or changed on your systems. It is not a penetration test or a certified audit, and it cannot see inside your network, your applications or your staff accounts.';

function markdown(m) {
  const L = [];
  L.push(`# Security check: ${m.domain}`, '');
  L.push(`Checked ${m.date}${m.grade ? ` · Grade **${m.grade}** · Score ${m.score}/100` : ''}${m.brand ? ` · Prepared by ${m.brand}` : ''}`, '');
  L.push('## In plain English', '', m.overview, '');
  if (m.items.length) {
    L.push(`${m.counts.fail} open, ${m.counts.warn} needing attention, ${m.counts.pass} in order.`, '');
    L.push('### What we found, why it matters, and what it could cost', '');
    m.items.slice(0, 5).forEach((i, n) => {
      L.push(`**${n + 1}. ${i.title}** (${LABEL[i.severity]})`, '');
      L.push(`- **What we found:** ${one(i.found)}`, `- **Why it matters:** ${i.why}`, `- **Worst case:** ${i.worst}`, `- **Possible cash impact:** ${i.cash}`, `- **What to do:** ${one(i.fix)}`, '');
    });
    if (m.items.length > 5) L.push(`${m.items.length - 5} further point${m.items.length - 5 === 1 ? ' is' : 's are'} listed in the fix plan and the technical details.`, '');
    L.push('Possible cash impact names the kind of money at risk. It is not an estimate of an amount: that depends on what the domain is used for.', '');
    L.push('## Fix plan', '');
    for (const [k, t] of PLAN_TITLES) if (m.plan[k].length) { L.push(`**${t}**`, ''); m.plan[k].forEach(i => L.push(`- ${i.title}: ${one(i.fix)}`)); L.push(''); }
  }
  if (m.passed.length) L.push('## Already in order', '', m.passed.join(', ') + '.', '');
  if (m.technical.length) {
    L.push('## Technical details', '');
    L.push('| Check | Status | Severity | Finding |', '|---|---|---|---|');
    for (const f of m.technical) L.push(`| ${f.title} (\`${f.id}\`) | ${STATUS[f.status]} | ${LABEL[f.severity]} | ${one(f.explanation).replace(/\|/g, '\\|')} |`);
    L.push('');
    for (const f of m.technical.filter(x => x.status !== 'pass')) {
      L.push(`### ${f.title} (\`${f.id}\`)`, '', `Fix: ${one(f.fix)}`, '');
      if (f.references.length) L.push('References: ' + f.references.join(', '), '');
    }
  }
  L.push('## Scope and limits', '', LIMITS, '');
  if (m.error) L.push(`Result: ${m.error.code}. ${m.error.message}`, '');
  L.push(`Generated by ${m.tool} (open source, MIT). ${m.author ? 'Contact: ' + m.author + (m.contact ? ', ' + m.contact : '') + '.' : (m.contact ? 'Contact: ' + m.contact + '.' : '')}`.trim(), '');
  return L.join('\n');
}

const esc = s => String(s == null ? '' : s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const code = s => esc(s).replace(/`([^`]+)`/g, '<code>$1</code>');
const CSS = 'body{font:16px/1.55 system-ui,-apple-system,Segoe UI,Roboto,sans-serif;color:#15151a;max-width:820px;margin:2rem auto;padding:0 1rem}' +
  'h1{font-size:1.7rem;margin:.2rem 0}h2{margin:2rem 0 .6rem;border-bottom:2px solid #15151a;padding-bottom:.2rem}h3{margin:1.2rem 0 .3rem}' +
  '.meta{color:#555}.grade{display:inline-block;min-width:2.2rem;text-align:center;font-weight:700;background:#15151a;color:#fff;border-radius:6px;padding:0 .5rem}' +
  '.card{border:1px solid #d6d6dc;border-radius:8px;padding:.8rem 1rem;margin:.8rem 0;break-inside:avoid}.card h3{margin-top:0}' +
  '.sev{font-size:.75rem;font-weight:700;text-transform:uppercase;letter-spacing:.04em;padding:.1rem .45rem;border-radius:4px;background:#eee;margin-left:.4rem}' +
  '.sev.high,.sev.critical{background:#fbd5d5}.sev.medium{background:#fde9c4}.sev.low{background:#e4eefc}' +
  'dl{margin:.4rem 0}dt{font-weight:600;margin-top:.4rem}dd{margin:0}table{border-collapse:collapse;width:100%;font-size:.9rem}th,td{border:1px solid #d6d6dc;padding:.35rem .5rem;text-align:left;vertical-align:top}' +
  'code{background:#f1f1f4;padding:0 .25rem;border-radius:3px;font-size:.9em}.note{color:#555;font-size:.9rem}footer{margin-top:2.5rem;color:#555;font-size:.85rem}' +
  '@media print{body{margin:0;max-width:none}a{color:inherit}}';

function html(m) {
  const H = [];
  H.push('<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">',
    `<title>Security check: ${esc(m.domain)}</title><meta name="robots" content="noindex"><style>${CSS}</style></head><body>`);
  H.push(`<h1>Security check: ${esc(m.domain)}</h1>`,
    `<p class="meta">Checked ${esc(m.date)}${m.grade ? ` · Grade <span class="grade">${esc(m.grade)}</span> · Score ${esc(m.score)}/100` : ''}${m.brand ? ` · Prepared by ${esc(m.brand)}` : ''}</p>`);
  H.push('<h2>In plain English</h2>', `<p>${esc(m.overview)}</p>`);
  if (m.items.length) {
    H.push(`<p class="note">${esc(m.counts.fail)} open, ${esc(m.counts.warn)} needing attention, ${esc(m.counts.pass)} in order.</p>`);
    H.push('<h3>What we found, why it matters, and what it could cost</h3>');
    m.items.slice(0, 5).forEach((i, n) => {
      H.push(`<div class="card"><h3>${n + 1}. ${esc(i.title)}<span class="sev ${esc(i.severity)}">${esc(LABEL[i.severity])}</span></h3><dl>`,
        `<dt>What we found</dt><dd>${code(one(i.found))}</dd><dt>Why it matters</dt><dd>${esc(i.why)}</dd>`,
        `<dt>Worst case</dt><dd>${esc(i.worst)}</dd><dt>Possible cash impact</dt><dd>${esc(i.cash)}</dd><dt>What to do</dt><dd>${code(one(i.fix))}</dd></dl></div>`);
    });
    if (m.items.length > 5) H.push(`<p>${m.items.length - 5} further point${m.items.length - 5 === 1 ? ' is' : 's are'} listed in the fix plan and the technical details.</p>`);
    H.push('<p class="note">Possible cash impact names the kind of money at risk. It is not an estimate of an amount: that depends on what the domain is used for.</p>');
    H.push('<h2>Fix plan</h2>');
    for (const [k, t] of PLAN_TITLES) if (m.plan[k].length) H.push(`<h3>${esc(t)}</h3><ul>${m.plan[k].map(i => `<li><b>${esc(i.title)}:</b> ${code(one(i.fix))}</li>`).join('')}</ul>`);
  }
  if (m.passed.length) H.push('<h2>Already in order</h2>', `<p>${esc(m.passed.join(', '))}.</p>`);
  if (m.technical.length) {
    H.push('<h2>Technical details</h2><table><thead><tr><th>Check</th><th>Status</th><th>Severity</th><th>Finding</th></tr></thead><tbody>');
    for (const f of m.technical) H.push(`<tr><td>${esc(f.title)} <code>${esc(f.id)}</code></td><td>${esc(STATUS[f.status])}</td><td>${esc(LABEL[f.severity])}</td><td>${code(one(f.explanation))}</td></tr>`);
    H.push('</tbody></table>');
    for (const f of m.technical.filter(x => x.status !== 'pass')) {
      H.push(`<h3>${esc(f.title)} <code>${esc(f.id)}</code></h3><p>Fix: ${code(one(f.fix))}</p>`);
      if (f.references.length) H.push('<p class="note">References: ' + f.references.map(u => /^https:\/\//.test(u) ? `<a href="${esc(u)}" rel="noopener">${esc(u)}</a>` : esc(u)).join(', ') + '</p>');
    }
  }
  H.push('<h2>Scope and limits</h2>', `<p>${esc(LIMITS)}</p>`);
  if (m.error) H.push(`<p>Result: ${esc(m.error.code)}. ${esc(m.error.message)}</p>`);
  H.push(`<footer>Generated by ${esc(m.tool)} (open source, MIT).${m.author ? ' Contact: ' + esc(m.author) + (m.contact ? ', ' + esc(m.contact) : '') + '.' : (m.contact ? ' Contact: ' + esc(m.contact) + '.' : '')}</footer></body></html>`);
  return H.join('\n');
}

// ownerReport(report, { format: 'md' | 'html', brand, author, contact }) -> string
function ownerReport(r, opts) {
  const o = opts || {};
  const format = o.format === 'html' ? 'html' : 'md';
  const m = model(r, o);
  return format === 'html' ? html(m) : markdown(m);
}

module.exports = { ownerReport, model };
