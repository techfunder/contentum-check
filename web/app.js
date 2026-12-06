// CONTENTUM Check web UI. Vanilla JS, no dependencies, no external requests. All text is set with textContent.
'use strict';
(function () {
  const $ = id => document.getElementById(id);
  const form = $('form'), input = $('domain'), go = $('go'), err = $('error');
  let last = null;
  // UI language: ?lang= > saved choice > server default > browser > en. Strings come from i18n/<code>.json (same origin).
  let T = {};
  const tr = (k, v, fb) => String(Object.prototype.hasOwnProperty.call(T, k) ? T[k] : (fb != null ? fb : k)).replace(/\{(\w+)\}/g, (m, n) => (v && v[n] != null ? v[n] : m));
  let lang = 'en';

  const el = (tag, cls, text) => { const n = document.createElement(tag); if (cls) n.className = cls; if (text != null) n.textContent = text; return n; };
  // `code` spans in fix texts: split on backticks, odd parts are code
  function fillRich(node, text) {
    String(text || '').split('`').forEach((part, i) => { if (!part) return; node.appendChild(i % 2 ? el('code', null, part) : document.createTextNode(part)); });
  }

  function setBusy(b) { go.disabled = b; go.textContent = b ? tr('web.checking', null, 'Checking…') : tr('web.check', null, 'Check domain'); input.readOnly = b; }
  function showError(msg) { err.textContent = msg; err.hidden = !msg; }

  function row(f, withFix) {
    const r = el('div', 'f ' + f.status);
    r.appendChild(el('span', 'st', tr('web.' + f.status, null, f.status)));
    const ti = el('div', 'ti'); ti.appendChild(el('b', null, tr('f.' + f.id + '.title', null, f.title))); ti.appendChild(el('small', null, f.group + (f.status === 'pass' ? '' : ' · ' + tr('sev.' + f.severity, null, f.severity))));
    r.appendChild(ti);
    const tx = el('div', 'tx'); tx.appendChild(el('span', null, f.explanation));
    let fix = null;
    if (f.status !== 'pass' && f.fix) {
      fix = el('div', 'fixline'); fix.appendChild(document.createTextNode(tr('web.fix', null, 'Fix') + ': ')); fillRich(fix, f.fix.charAt(0).toLowerCase() + f.fix.slice(1));
      tx.appendChild(fix); fix.hidden = !withFix;
    }
    r.appendChild(tx);
    if (fix && !withFix) {
      const tg = el('div', 'tg'); const b = el('button', null, tr('web.fix', null, 'Fix')); b.type = 'button'; b.setAttribute('aria-expanded', 'false');
      b.addEventListener('click', () => { fix.hidden = !fix.hidden; b.setAttribute('aria-expanded', String(!fix.hidden)); b.textContent = fix.hidden ? tr('web.fix', null, 'Fix') : tr('web.hide', null, 'Hide'); });
      tg.appendChild(b); r.appendChild(tg);
    }
    return r;
  }

  function group(cls, title, items, withFix) {
    if (!items.length) return null;
    const g = el('section', 'fgroup ' + cls); g.appendChild(el('h3', null, title + ' · ' + items.length));
    items.forEach(f => g.appendChild(row(f, withFix)));
    return g;
  }

  function render(r) {
    last = r;
    $('r-domain').textContent = r.domain;
    const g = $('r-grade'); g.textContent = r.grade; g.className = 'letter' + (r.grade === 'A' || r.grade === 'B' ? ' good' : '');
    $('r-score').textContent = r.score;
    $('n-fail').textContent = r.summary.fail; $('n-warn').textContent = r.summary.warn; $('n-pass').textContent = r.summary.pass;
    const when = new Date(r.checkedAt);
    $('r-meta').textContent = tr('web.checked', { when: when.toISOString().slice(0, 16).replace('T', ', ') }, 'Checked {when} UTC') + '\n' + r.durationMs + ' ms · ' + tr('web.passive', null, 'passive');
    $('r-meta').style.whiteSpace = 'pre-line';
    const box = $('findings'); box.textContent = '';
    const by = s => r.findings.filter(f => f.status === s);
    if (r.pqc && r.pqc.findings && r.pqc.findings.length) {   // post-quantum readiness first, then every existing check
      const pg = group('pqc', tr('web.pqc', null, 'PQC readiness') + (r.pqc.score != null ? ' ' + r.pqc.score + '/100 · ' + r.pqc.grade : ''), r.pqc.findings, true);
      if (pg) { pg.querySelector('h3').textContent = pg.querySelector('h3').textContent.replace(/ · \d+$/, ''); box.appendChild(pg); }
    }
    [group('fail', tr('web.fixfirst', null, 'Fix first'), by('fail'), true), group('warn', tr('web.worth', null, 'Worth fixing'), by('warn'), false), group('pass', tr('web.passing', null, 'Passing'), by('pass'), false)].forEach(n => n && box.appendChild(n));
    $('intro').hidden = true; $('result').hidden = false; $('entext').hidden = lang === 'en'; document.title = tr('web.gradeof', { domain: r.domain, grade: r.grade }, '{domain}: grade {grade}') + ' · CONTENTUM Check';
    showFix(r);
    window.scrollTo(0, 0);
  }

  async function run(raw) {
    showError('');
    const domain = String(raw || '').trim();
    if (!domain) { showError(tr('web.err.empty', null, 'Enter a domain such as example.com.')); input.focus(); return; }
    setBusy(true);
    try {
      const res = await fetch('api/check', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ domain }) });
      let body = null; try { body = await res.json(); } catch (e) { /* not json */ }
      if (!res.ok) { showError((body && body.message) || tr('web.err.failed', null, 'The check failed. Try again in a moment.')); return; }
      if (body.status !== 'complete') { showError((body.error && body.error.message) || tr('web.err.failed', null, 'The check could not be completed.')); return; }
      history.replaceState(null, '', '?d=' + encodeURIComponent(body.domain) + (lang !== 'en' ? '&lang=' + lang : ''));
      render(body);
    } catch (e) { showError(tr('web.err.unreach', null, 'Could not reach the check service. Try again in a moment.')); } finally { setBusy(false); }
  }

  form.addEventListener('submit', e => { e.preventDefault(); run(input.value); });
  $('again').addEventListener('click', () => {
    $('result').hidden = true; $('intro').hidden = false; history.replaceState(null, '', location.pathname); document.title = tr('web.title', null, 'CONTENTUM Check: how does your domain look from outside?');
    input.value = ''; input.focus();
  });
  $('copy').addEventListener('click', async () => {
    if (!last) return; const b = $('copy');
    try { await navigator.clipboard.writeText(JSON.stringify(last, null, 2)); b.textContent = tr('web.copied', null, 'Copied'); } catch (e) { b.textContent = tr('web.copyfail', null, 'Copy failed'); }
    setTimeout(() => { b.textContent = tr('web.copy', null, 'Copy result as JSON'); }, 1800);
  });

  // Optional "Get this fixed" widget from a same-origin experts service. Only when the operator started the UI with --fix-url.
  let fixScript = null;
  function showFix(r) {
    const sec = $('fixhub'); const open = (r.findings || []).filter(f => f.status !== 'pass');
    if (!cfg || !cfg.fix || !cfg.fix.url || !open.length) { sec.hidden = true; return; }
    const host = $('fixhub-in'); host.textContent = '';
    const d = el('div', null); d.setAttribute('data-brnz-experts', ''); d.setAttribute('data-mode', 'get-fix'); d.setAttribute('data-theme', 'light'); d.setAttribute('data-lang', lang);
    d.setAttribute('data-domain', r.domain); d.setAttribute('data-findings', open.map(f => f.id).join(','));
    d.setAttribute('data-groups', [...new Set(open.map(f => f.group).filter(Boolean))].join(',')); d.setAttribute('data-source', 'contentum-check-web');
    host.appendChild(d); sec.hidden = false;
    if (window.BRNZExperts) window.BRNZExperts.scan();
    else if (!fixScript) { fixScript = document.createElement('script'); fixScript.src = cfg.fix.url + '/embed.js'; fixScript.defer = true; document.head.appendChild(fixScript); }
  }
  let cfg = null;
  function applyCta() {
    if (!cfg || !cfg.cta || !cfg.cta.url) return;
    const a = $('cta-link'); a.href = cfg.cta.url; a.textContent = cfg.cta.label;
    if (cfg.cta.note) $('cta-text').textContent += ' ' + cfg.cta.note;
  }
  function pick(list, want) {
    const ok = c => c && list.some(l => l.code === c);
    const norm = c => String(c || '').toLowerCase().split(/[-_]/)[0].replace(/^n[bn]$/, 'no');
    let saved = null; try { saved = localStorage.getItem('cc-lang'); } catch (e) { /* storage blocked */ }
    for (const c of [norm(want), norm(saved), cfg && cfg.lang !== 'en' ? cfg.lang : null, norm(navigator.language)]) if (ok(c)) return c;
    return 'en';
  }
  async function setLang(code) {
    try { T = await (await fetch('i18n/' + code + '.json')).json(); lang = code; } catch (e) { T = {}; lang = 'en'; }
    document.documentElement.lang = lang; document.documentElement.dir = T._dir || 'ltr';
    document.querySelectorAll('[data-i18n]').forEach(n => { const k = n.getAttribute('data-i18n'); if (Object.prototype.hasOwnProperty.call(T, k)) n.textContent = T[k]; });
    if (T['web.title']) document.title = T['web.title'];
    const md = document.querySelector('meta[name=description]'); if (md && T['web.desc']) md.setAttribute('content', T['web.desc']);
    $('lang').value = lang; applyCta();
    if (last) render(last);
  }

  const d = new URLSearchParams(location.search).get('d');
  const ready = fetch('api/config').then(r => r.json()).then(c => {
    cfg = c; $('ver').textContent = 'v' + c.version;
    const sel = $('lang');
    (c.languages || []).forEach(l => { const o = el('option', null, l.name); o.value = l.code; sel.appendChild(o); });
    if (c.languages && c.languages.length > 1) sel.hidden = false;
    sel.addEventListener('change', () => { try { localStorage.setItem('cc-lang', sel.value); } catch (e) { /* storage blocked */ } setLang(sel.value); });
    return setLang(pick(c.languages || [], new URLSearchParams(location.search).get('lang')));
  }).catch(() => { /* the page works without it, in English */ });

  if (d) { input.value = d; ready.then(() => run(d)); }
})();
