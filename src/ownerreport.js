// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Techfunder World AG
'use strict';
// Owner-facing report: turns a report() result (schema 1.0) into a document a non-technical owner can read and act on.
// Order: plain-English summary first (what we found, why it matters, worst case, possible cash impact), then the fix plan,
// then the technical details. Formats: Markdown and one self-contained HTML file (inline CSS, no script, no external requests).
// Passive checks only: the report says so and never claims more than the check saw.

const { impact } = require('./impact');
const { translator } = require('./i18n');
const fixhub = require('./fixhub');

const RANK = { info: 0, low: 1, medium: 2, high: 3, critical: 4 };
const one = s => String(s == null ? '' : s).replace(/\s+/g, ' ').trim();

function overview(r, t) {
  const open = r.findings.filter(f => f.status !== 'pass');
  const n = open.length, v = { domain: r.domain, n, grade: r.grade };
  if (!n) return t('r.ov.none', v);
  const g = r.grade;
  if (g === 'A') return t('r.ov.a', v);
  if (g === 'B') return t('r.ov.b', v);
  if (g === 'C') return t('r.ov.c', v);
  return t('r.ov.d', v);
}

// localized text of a finding or impact field: the catalog entry if the language has one, else the English source
// (marked, so the report can say that some technical text is English only)
function localizer(t) {
  const st = { english: false };
  const pick = (key, en) => { if (t.lang === 'en') return en; if (t.has(key)) return t(key); if (en) st.english = true; return en; };
  return { st, title: f => pick(`f.${f.id}.title`, f.title), fix: f => pick(`f.${f.id}.fix`, f.fix), imp: (id, k, en) => pick(`im.${id}.${k}`, en) };
}

function model(r, opts) {
  const o = opts || {};
  const t = translator(o.lang);
  const loc = localizer(t);
  const m = {
    domain: r.domain, date: String(r.checkedAt || '').slice(0, 10), grade: r.grade, score: r.score, status: r.status,
    brand: one(o.brand), author: one(o.author), contact: one(o.contact), tool: `${r.tool.name} ${r.tool.version}`,
    scope: r.scope, error: r.error, counts: r.summary, t, lang: t.lang, dir: t.dir, fixLink: null
  };
  // optional hand-off to an experts service; only when the operator passes an https fixUrl and something is open
  const fixBase = o.fixUrl ? fixhub.reportUrl(o.fixUrl) : null;
  if (o.fixUrl && !fixBase) throw new Error('fixUrl must be an https URL');
  if (fixBase && r.status === 'complete' && (r.findings || []).some(f => f.status !== 'pass')) m.fixLink = fixhub.reportLink(fixBase, r);
  if (r.status !== 'complete') {
    const code = r.error && r.error.code;
    m.errorText = t.lang === 'en' || !code ? (r.error ? r.error.message : '') : (t.has('err.' + code) && code !== 'error' ? t('err.' + code) : '');
    m.overview = `${t('err.error')} ${m.errorText}`.trim(); m.items = []; m.technical = []; m.passed = []; return m;
  }
  m.overview = overview(r, t);
  // post-quantum readiness section, shown first; finding texts come from the English result format like the rest
  if (r.pqc) {
    m.pqc = { score: r.pqc.score, grade: r.pqc.grade, refs: r.pqc.references || [],
      items: (r.pqc.findings || []).map(f => ({ id: f.id, title: loc.title(f), status: f.status, severity: f.severity, found: f.explanation, fix: f.status === 'pass' ? '' : f.fix })) };
    if (t.lang !== 'en' && m.pqc.items.length) loc.st.english = true;
  }
  const open = r.findings.filter(f => f.status !== 'pass')
    .sort((a, b) => RANK[b.severity] - RANK[a.severity] || (a.status === b.status ? 0 : a.status === 'fail' ? -1 : 1));
  m.items = open.map(f => {
    const im = impact(f.id);
    return { id: f.id, title: loc.title(f), severity: f.severity, status: f.status, found: loc.imp(f.id, 'found', f.explanation), fix: loc.fix(f), refs: f.references,
      why: loc.imp(f.id, 'why', im.why), worst: loc.imp(f.id, 'worst', im.worst), cash: loc.imp(f.id, 'cash', im.cash) };
  });
  m.plan = {
    first: m.items.filter(i => RANK[i.severity] >= RANK.high),
    soon: m.items.filter(i => i.severity === 'medium'),
    later: m.items.filter(i => RANK[i.severity] <= RANK.low)
  };
  m.passed = r.findings.filter(f => f.status === 'pass').map(loc.title);
  m.technical = r.findings.map(f => Object.assign({}, f, { title: loc.title(f), fix: loc.fix(f) }));
  if (t.lang !== 'en' && r.findings.length) loc.st.english = true; // explanations come from the English result format
  m.englishNote = loc.st.english;
  return m;
}

const PLAN = ['first', 'soon', 'later'];
const footer = m => {
  const t = m.t;
  const who = m.author ? m.author + (m.contact ? ', ' + m.contact : '') : m.contact;
  return (t('r.gen', { tool: m.tool }) + (who ? ' ' + t('r.contact', { contact: who }) : '')).trim();
};
const metaParts = (m, gradeHtml) => {
  const t = m.t; const p = [t('r.checked', { date: m.date })];
  if (m.grade) p.push(`${t('r.grade')} ${gradeHtml(m.grade)}`, t('r.score', { score: m.score }));
  if (m.brand) p.push(t('r.by', { brand: m.brand }));
  return p;
};

function markdown(m) {
  const t = m.t, L = [];
  L.push(`# ${t('r.title', { domain: m.domain })}`, '');
  L.push(metaParts(m, g => `**${g}**`).join(' · '), '');
  if (m.pqc) {
    L.push(`## ${t('r.pqc')}`, '');
    if (m.pqc.score != null) L.push(`**${t('cli.pqc', { score: m.pqc.score, grade: m.pqc.grade })}**`, '');
    for (const i of m.pqc.items) {
      L.push(`- **${i.title}** (${t('st.' + i.status)}, ${t('sev.' + i.severity)}): ${one(i.found)}`);
      if (i.fix) L.push(`  ${t('r.f.todo')}: ${one(i.fix)}`);
    }
    L.push('', t('r.pqc.note'), '', `${t('r.refs')}: ` + m.pqc.refs.join(', '), '');
  }
  L.push(`## ${t('r.plain')}`, '', m.overview, '');
  if (m.items.length) {
    L.push(t('r.counts', m.counts), '');
    L.push(`### ${t('r.found')}`, '');
    m.items.slice(0, 5).forEach((i, n) => {
      L.push(`**${n + 1}. ${i.title}** (${t('sev.' + i.severity)})`, '');
      L.push(`- **${t('r.f.found')}:** ${one(i.found)}`, `- **${t('r.f.why')}:** ${i.why}`, `- **${t('r.f.worst')}:** ${i.worst}`, `- **${t('r.f.cash')}:** ${i.cash}`, `- **${t('r.f.todo')}:** ${one(i.fix)}`, '');
    });
    if (m.items.length > 5) L.push(t('r.more', { n: m.items.length - 5 }), '');
    L.push(t('r.cashnote'), '');
    L.push(`## ${t('r.plan')}`, '');
    for (const k of PLAN) if (m.plan[k].length) { L.push(`**${t('r.plan.' + k)}**`, ''); m.plan[k].forEach(i => L.push(`- ${i.title}: ${one(i.fix)}`)); L.push(''); }
  }
  if (m.passed.length) L.push(`## ${t('r.passed')}`, '', m.passed.join(', ') + '.', '');
  if (m.technical.length) {
    L.push(`## ${t('r.tech')}`, '');
    L.push(`| ${t('r.th.check')} | ${t('r.th.status')} | ${t('r.th.sev')} | ${t('r.th.finding')} |`, '|---|---|---|---|');
    for (const f of m.technical) L.push(`| ${f.title} (\`${f.id}\`) | ${t('st.' + f.status)} | ${t('sev.' + f.severity)} | ${one(f.explanation).replace(/\|/g, '\\|')} |`);
    L.push('');
    for (const f of m.technical.filter(x => x.status !== 'pass')) {
      L.push(`### ${f.title} (\`${f.id}\`)`, '', `${t('r.fix')}: ${one(f.fix)}`, '');
      if (f.references.length) L.push(`${t('r.refs')}: ` + f.references.join(', '), '');
    }
  }
  if (m.fixLink) L.push(`## ${t('r.getfix')}`, '', m.fixLink, '');
  L.push(`## ${t('r.scope')}`, '', t('r.limits'), '');
  if (m.englishNote) L.push(t('r.entext'), '');
  if (m.error) L.push(t('r.result', { code: m.error.code, message: m.errorText }), '');
  L.push(footer(m), '');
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
  'dl{margin:.4rem 0}dt{font-weight:600;margin-top:.4rem}dd{margin:0}table{border-collapse:collapse;width:100%;font-size:.9rem}th,td{border:1px solid #d6d6dc;padding:.35rem .5rem;text-align:start;vertical-align:top}' +
  'code{background:#f1f1f4;padding:0 .25rem;border-radius:3px;font-size:.9em}.note{color:#555;font-size:.9rem}footer{margin-top:2.5rem;color:#555;font-size:.85rem}' +
  '@media print{body{margin:0;max-width:none}a{color:inherit}}';

function html(m) {
  const t = m.t, H = [];
  H.push(`<!doctype html><html lang="${esc(m.lang)}" dir="${esc(m.dir)}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">`,
    `<title>${esc(t('r.title', { domain: m.domain }))}</title><meta name="robots" content="noindex"><style>${CSS}</style></head><body>`);
  H.push(`<h1>${esc(t('r.title', { domain: m.domain }))}</h1>`,
    `<p class="meta">${metaParts({ t, date: esc(m.date), grade: m.grade, score: esc(m.score), brand: m.brand && esc(m.brand) }, g => `<span class="grade">${esc(g)}</span>`).join(' · ')}</p>`);
  if (m.pqc) {
    H.push(`<h2>${esc(t('r.pqc'))}</h2>`);
    if (m.pqc.score != null) H.push(`<p><span class="grade">${esc(m.pqc.grade)}</span> ${esc(t('cli.pqc', { score: m.pqc.score, grade: m.pqc.grade }))}</p>`);
    for (const i of m.pqc.items) {
      H.push(`<div class="card"><h3>${esc(i.title)}<span class="sev ${esc(i.status === 'pass' ? 'info' : i.severity)}">${esc(t('st.' + i.status))} · ${esc(t('sev.' + i.severity))}</span></h3><p>${code(one(i.found))}</p>` +
        (i.fix ? `<p><b>${esc(t('r.f.todo'))}:</b> ${code(one(i.fix))}</p>` : '') + '</div>');
    }
    H.push(`<p class="note">${esc(t('r.pqc.note'))}</p>`, `<p class="note">${esc(t('r.refs'))}: ` + m.pqc.refs.map(u => `<a href="${esc(u)}" rel="noopener">${esc(u)}</a>`).join(', ') + '</p>');
  }
  H.push(`<h2>${esc(t('r.plain'))}</h2>`, `<p>${esc(m.overview)}</p>`);
  if (m.items.length) {
    H.push(`<p class="note">${esc(t('r.counts', m.counts))}</p>`);
    H.push(`<h3>${esc(t('r.found'))}</h3>`);
    m.items.slice(0, 5).forEach((i, n) => {
      H.push(`<div class="card"><h3>${n + 1}. ${esc(i.title)}<span class="sev ${esc(i.severity)}">${esc(t('sev.' + i.severity))}</span></h3><dl>`,
        `<dt>${esc(t('r.f.found'))}</dt><dd>${code(one(i.found))}</dd><dt>${esc(t('r.f.why'))}</dt><dd>${esc(i.why)}</dd>`,
        `<dt>${esc(t('r.f.worst'))}</dt><dd>${esc(i.worst)}</dd><dt>${esc(t('r.f.cash'))}</dt><dd>${esc(i.cash)}</dd><dt>${esc(t('r.f.todo'))}</dt><dd>${code(one(i.fix))}</dd></dl></div>`);
    });
    if (m.items.length > 5) H.push(`<p>${esc(t('r.more', { n: m.items.length - 5 }))}</p>`);
    H.push(`<p class="note">${esc(t('r.cashnote'))}</p>`);
    H.push(`<h2>${esc(t('r.plan'))}</h2>`);
    for (const k of PLAN) if (m.plan[k].length) H.push(`<h3>${esc(t('r.plan.' + k))}</h3><ul>${m.plan[k].map(i => `<li><b>${esc(i.title)}:</b> ${code(one(i.fix))}</li>`).join('')}</ul>`);
  }
  if (m.passed.length) H.push(`<h2>${esc(t('r.passed'))}</h2>`, `<p>${esc(m.passed.join(', '))}.</p>`);
  if (m.technical.length) {
    H.push(`<h2>${esc(t('r.tech'))}</h2><table><thead><tr><th>${esc(t('r.th.check'))}</th><th>${esc(t('r.th.status'))}</th><th>${esc(t('r.th.sev'))}</th><th>${esc(t('r.th.finding'))}</th></tr></thead><tbody>`);
    for (const f of m.technical) H.push(`<tr><td>${esc(f.title)} <code>${esc(f.id)}</code></td><td>${esc(t('st.' + f.status))}</td><td>${esc(t('sev.' + f.severity))}</td><td>${code(one(f.explanation))}</td></tr>`);
    H.push('</tbody></table>');
    for (const f of m.technical.filter(x => x.status !== 'pass')) {
      H.push(`<h3>${esc(f.title)} <code>${esc(f.id)}</code></h3><p>${esc(t('r.fix'))}: ${code(one(f.fix))}</p>`);
      if (f.references.length) H.push(`<p class="note">${esc(t('r.refs'))}: ` + f.references.map(u => /^https:\/\//.test(u) ? `<a href="${esc(u)}" rel="noopener">${esc(u)}</a>` : esc(u)).join(', ') + '</p>');
    }
  }
  if (m.fixLink) H.push(`<h2>${esc(t('r.getfix'))}</h2>`, `<p><a href="${esc(m.fixLink)}" rel="noopener">${esc(m.fixLink)}</a></p>`);
  H.push(`<h2>${esc(t('r.scope'))}</h2>`, `<p>${esc(t('r.limits'))}</p>`);
  if (m.englishNote) H.push(`<p class="note">${esc(t('r.entext'))}</p>`);
  if (m.error) H.push(`<p>${esc(t('r.result', { code: m.error.code, message: m.errorText }))}</p>`);
  H.push(`<footer>${esc(footer(m))}</footer></body></html>`);
  return H.join('\n');
}

// ownerReport(report, { format: 'md' | 'html', brand, author, contact, lang }) -> string
function ownerReport(r, opts) {
  const o = opts || {};
  const format = o.format === 'html' ? 'html' : 'md';
  const m = model(r, o);
  return format === 'html' ? html(m) : markdown(m);
}

module.exports = { ownerReport, model };
