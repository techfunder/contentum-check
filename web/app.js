// CONTENTUM Check web UI. Vanilla JS, no dependencies, no external requests. All text is set with textContent.
'use strict';
(function () {
  const $ = id => document.getElementById(id);
  const form = $('form'), input = $('domain'), go = $('go'), err = $('error');
  let last = null;

  const el = (tag, cls, text) => { const n = document.createElement(tag); if (cls) n.className = cls; if (text != null) n.textContent = text; return n; };
  // `code` spans in fix texts: split on backticks, odd parts are code
  function fillRich(node, text) {
    String(text || '').split('`').forEach((part, i) => { if (!part) return; node.appendChild(i % 2 ? el('code', null, part) : document.createTextNode(part)); });
  }

  function setBusy(b) { go.disabled = b; go.textContent = b ? 'Checking…' : 'Check domain'; input.readOnly = b; }
  function showError(msg) { err.textContent = msg; err.hidden = !msg; }

  function row(f, withFix) {
    const r = el('div', 'f ' + f.status);
    r.appendChild(el('span', 'st', f.status));
    const ti = el('div', 'ti'); ti.appendChild(el('b', null, f.title)); ti.appendChild(el('small', null, f.group + (f.status === 'pass' ? '' : ' · ' + f.severity)));
    r.appendChild(ti);
    const tx = el('div', 'tx'); tx.appendChild(el('span', null, f.explanation));
    let fix = null;
    if (f.status !== 'pass' && f.fix) {
      fix = el('div', 'fixline'); fix.appendChild(document.createTextNode('Fix: ')); fillRich(fix, f.fix.charAt(0).toLowerCase() + f.fix.slice(1));
      tx.appendChild(fix); fix.hidden = !withFix;
    }
    r.appendChild(tx);
    if (fix && !withFix) {
      const tg = el('div', 'tg'); const b = el('button', null, 'Fix'); b.type = 'button'; b.setAttribute('aria-expanded', 'false');
      b.addEventListener('click', () => { fix.hidden = !fix.hidden; b.setAttribute('aria-expanded', String(!fix.hidden)); b.textContent = fix.hidden ? 'Fix' : 'Hide'; });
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
    $('r-meta').textContent = 'Checked ' + when.toISOString().slice(0, 16).replace('T', ', ') + ' UTC\n' + r.durationMs + ' ms · passive';
    $('r-meta').style.whiteSpace = 'pre-line';
    const box = $('findings'); box.textContent = '';
    const by = s => r.findings.filter(f => f.status === s);
    [group('fail', 'Fix first', by('fail'), true), group('warn', 'Worth fixing', by('warn'), false), group('pass', 'Passing', by('pass'), false)].forEach(n => n && box.appendChild(n));
    $('intro').hidden = true; $('result').hidden = false; document.title = r.domain + ': grade ' + r.grade + ' · CONTENTUM Check';
    window.scrollTo(0, 0);
  }

  async function run(raw) {
    showError('');
    const domain = String(raw || '').trim();
    if (!domain) { showError('Enter a domain such as example.com.'); input.focus(); return; }
    setBusy(true);
    try {
      const res = await fetch('api/check', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ domain }) });
      let body = null; try { body = await res.json(); } catch (e) { /* not json */ }
      if (!res.ok) { showError((body && body.message) || 'The check failed. Try again in a moment.'); return; }
      if (body.status !== 'complete') { showError((body.error && body.error.message) || 'The check could not be completed.'); return; }
      history.replaceState(null, '', '?d=' + encodeURIComponent(body.domain));
      render(body);
    } catch (e) { showError('Could not reach the check service. Try again in a moment.'); } finally { setBusy(false); }
  }

  form.addEventListener('submit', e => { e.preventDefault(); run(input.value); });
  $('again').addEventListener('click', () => {
    $('result').hidden = true; $('intro').hidden = false; history.replaceState(null, '', location.pathname); document.title = 'CONTENTUM Check: how does your domain look from outside?';
    input.value = ''; input.focus();
  });
  $('copy').addEventListener('click', async () => {
    if (!last) return; const b = $('copy');
    try { await navigator.clipboard.writeText(JSON.stringify(last, null, 2)); b.textContent = 'Copied'; } catch (e) { b.textContent = 'Copy failed'; }
    setTimeout(() => { b.textContent = 'Copy result as JSON'; }, 1800);
  });

  fetch('api/config').then(r => r.json()).then(c => {
    $('ver').textContent = 'v' + c.version;
    if (c.cta && c.cta.url) {
      const a = $('cta-link'); a.href = c.cta.url; a.textContent = c.cta.label;
      if (c.cta.note) $('cta-text').textContent += ' ' + c.cta.note;
    }
  }).catch(() => { /* the page works without it */ });

  const d = new URLSearchParams(location.search).get('d');
  if (d) { input.value = d; run(d); }
})();
