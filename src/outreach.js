// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Techfunder World AG
'use strict';
// Outreach draft generator. It writes ONE short, honest first message to a domain owner and nothing else:
// no sending code, no mail client, no network. A person reads, edits and sends it. Responsible-disclosure tone:
// says what was looked at (public surface only), shares nothing with third parties, offers help, makes opting out easy.
//   outreach(report, contacts?, { from, company, replyTo }) -> { status, to, subject, body, text, placeholders, warnings }
// status: draft | nothing-to-offer | no-draft (the check did not complete)

const { impact } = require('./impact');

const RANK = { info: 0, low: 1, medium: 2, high: 3, critical: 4 };
const clean = (s, n) => String(s == null ? '' : s).replace(/[\r\n\t]+/g, ' ').replace(/\s+/g, ' ').trim().slice(0, n || 100);
const sentence = s => { const t = clean(s, 400); return /[.!?]$/.test(t) ? t : t + '.'; };

function outreach(r, contacts, opts) {
  const o = opts || {};
  const res = { status: 'draft', to: null, subject: '', body: '', text: '', placeholders: [], warnings: [] };
  if (!r || r.status !== 'complete') { res.status = 'no-draft'; res.warnings.push('The check did not complete, so there is nothing to write about.'); return res; }
  const open = r.findings.filter(f => f.status !== 'pass');
  if (!open.length) { res.status = 'nothing-to-offer'; res.warnings.push('No open points: do not write to this owner about security.'); return res; }

  const slot = (v, ph) => { const c = clean(v); if (c) return c; res.placeholders.push(ph); return ph; };
  const from = slot(o.from, '[YOUR NAME]'), company = slot(o.company, '[YOUR COMPANY]'), reply = slot(o.replyTo, '[YOUR EMAIL]');

  const top = open.slice().sort((a, b) => RANK[b.severity] - RANK[a.severity]).slice(0, 3);
  const domain = r.domain;
  const L = [];
  L.push('Hello,', '');
  L.push(`I'm ${from} from ${company}. I help businesses close security gaps. I looked at the publicly visible setup of ${domain}, the same things any visitor or mail server sees: DNS records, one encrypted connection and the headers of your home page. I did not log in, scan ports or touch anything inside your systems, and I have not shared this with anyone.`, '');
  L.push(top.length === 1 ? 'One point stood out:' : `${top.length} points stood out:`, '');
  top.forEach((f, i) => {
    const im = impact(f.id);
    L.push(`${i + 1}. ${f.title}: ${sentence(f.explanation)}`, `   Why it matters: ${sentence(im.why)} ${sentence(im.worst)}`);
  });
  L.push('');
  L.push('I would like to help you fix this. For the first 30 days I will be your external security helper at no cost: I walk you or whoever looks after your website and email through each fix, check the result again from the outside, and send you a before and after report. After the 30 days you decide whether you want ongoing help. Nothing is charged automatically.', '');
  L.push('If that is useful, reply "yes" and tell me who looks after your website and email. I will then send the full report, with a plain-English summary first. If you would rather not hear from me, reply "no" and I will not write again.', '');
  L.push('Kind regards,', from, `${company} · ${reply}`);
  res.body = L.join('\n');
  res.subject = `A quick security note about ${domain}`;

  const rec = contacts && contacts.recommended;
  if (rec) {
    res.to = { kind: rec.kind, value: rec.value, source: rec.source };
    const full = (contacts.contacts || []).find(c => c.kind === rec.kind && c.value === rec.value);
    if (full && full.confidence !== 'published') res.warnings.push('The recipient was inferred, not published as a security contact. Confirm it belongs to the owner before sending.');
    if (rec.kind === 'url') res.warnings.push('The owner published a web form or page, not an e-mail address: paste the text there.');
  } else if (contacts) res.warnings.push('No published contact was found. Do not guess addresses: use the contact page on the owner\'s own website.');
  if (!top.some(f => RANK[f.severity] >= RANK.medium)) res.warnings.push('Only low-severity points. A first message on these alone will probably read as noise: consider waiting for a stronger reason.');
  res.warnings.push('Draft only. contentum-check never sends mail. Read it, edit it, and send it yourself. Check the rules for unsolicited business e-mail where you and the recipient are (for example GDPR and UWG in the EU, CAN-SPAM in the US); a published security contact is the safest recipient. Send one message, not a sequence.');
  if (res.placeholders.length) res.warnings.push('Fill in: ' + res.placeholders.join(', ') + ' (or pass --from, --company, --reply-to).');

  res.text = `DRAFT, NOT SENT\nTo: ${res.to ? res.to.value : '[no recipient found]'}\nSubject: ${res.subject}\n\n${res.body}\n`;
  return res;
}

module.exports = { outreach };
