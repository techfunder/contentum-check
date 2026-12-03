// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Techfunder World AG
'use strict';
// Community check registry. A check is one file in src/checks/ that exports one plain object (contract: docs/CHECKS.md).
// Checks never touch the network. The engine (src/check.js) collects passive evidence once per run, freezes it, and every
// check only evaluates that evidence and returns { status, data } or null when it does not apply. New evidence (another
// DNS record, another header) is a change to the engine and goes through its own review.

const fs = require('fs'), path = require('path');

const GROUPS = ['tls', 'headers', 'mail', 'org'];
const NEEDS = ['dns', 'tls', 'headers', 'securityTxt'];
const SEVS = ['low', 'medium', 'high', 'critical'];
const STATUSES = ['pass', 'warn', 'fail'];
const ID = /^[a-z][a-z0-9_]{2,39}$/;
const MAX_WEIGHT = 1;

const isStr = (v, min) => typeof v === 'string' && v.trim().length >= (min || 1);
const isFn = v => typeof v === 'function';

// returns a list of problems, empty when the definition follows the contract
function validateCheck(c) {
  const e = [];
  if (!c || typeof c !== 'object') return ['not an object'];
  if (!ID.test(String(c.id || ''))) e.push('id: lower case letters, digits and _, 3 to 40 characters, starting with a letter');
  if (!isStr(c.title, 3)) e.push('title: required');
  if (!GROUPS.includes(c.group)) e.push('group: one of ' + GROUPS.join(', '));
  if (typeof c.weight !== 'number' || !(c.weight >= 0 && c.weight <= MAX_WEIGHT)) e.push('weight: number from 0 to ' + MAX_WEIGHT);
  if (!Array.isArray(c.needs) || !c.needs.length || c.needs.some(n => !NEEDS.includes(n))) e.push('needs: non-empty list from ' + NEEDS.join(', '));
  if (!c.severity || !SEVS.includes(c.severity.warn) || !SEVS.includes(c.severity.fail)) e.push('severity: { warn, fail } each one of ' + SEVS.join(', '));
  if (c.deeper !== undefined && typeof c.deeper !== 'boolean') e.push('deeper: boolean');
  if (!Array.isArray(c.refs) || !c.refs.length || c.refs.some(r => !/^https:\/\/\S+$/.test(String(r)))) e.push('refs: at least one https:// reference');
  if (!isStr(c.fix, 10)) e.push('fix: a concrete remediation hint');
  if (!c.text || !STATUSES.every(s => isFn(c.text[s]))) e.push('text: { pass, warn, fail } functions (data) -> string');
  if (!c.impact || !['why', 'worst', 'cash'].every(k => isStr(c.impact[k], 20))) e.push('impact: { why, worst, cash } plain-language strings');
  if (!isFn(c.evaluate)) e.push('evaluate: function (evidence) -> { status, data } | null');
  if (!c.author || !isStr(c.author.name, 2) || (c.author.url !== undefined && !/^https:\/\/\S+$/.test(String(c.author.url)))) e.push('author: { name, url? } for the credit line');
  const ex = Array.isArray(c.examples) ? c.examples : [];
  if (!ex.some(x => x && x.expect === 'pass') || !ex.some(x => x && (x.expect === 'warn' || x.expect === 'fail'))) e.push('examples: at least one passing and one non-passing example');
  if (ex.some(x => !x || !isStr(x.name) || !x.evidence || typeof x.evidence !== 'object' || ![...STATUSES, null].includes(x.expect))) e.push('examples: each { name, evidence, expect: pass|warn|fail|null }');
  return e;
}

function deepFreeze(o) {
  if (o && typeof o === 'object' && !Object.isFrozen(o)) { Object.freeze(o); for (const k of Object.keys(o)) deepFreeze(o[k]); }
  return o;
}

// evidence with every key present, so a check (and an example) never meets undefined
function withDefaults(ev) {
  const e = ev || {};
  const d = e.dns || {};
  return {
    domain: e.domain || 'example.org', host: e.host || e.domain || 'example.org',
    dns: { mx: d.mx || [], txt: d.txt || [], dmarc: d.dmarc || [], caa: d.caa || [], mtaSts: d.mtaSts || [], tlsRpt: d.tlsRpt || [] },
    tls: e.tls === undefined ? null : e.tls,
    headers: e.headers === undefined ? null : e.headers,
    securityTxt: e.securityTxt === undefined ? null : e.securityTxt
  };
}

// one check against frozen evidence: null when it does not apply, its evidence is missing, it throws or it answers badly
function evaluate(check, evidence) {
  const ev = deepFreeze(withDefaults(evidence));
  if (check.needs.some(n => ev[n] == null)) return null;
  let r;
  try { r = check.evaluate(ev); } catch (err) { return null; }
  if (r == null || typeof r !== 'object' || !STATUSES.includes(r.status)) return null;
  const data = r.data && typeof r.data === 'object' && !Array.isArray(r.data) ? r.data : {};
  return { id: check.id, group: check.group, status: r.status, data: JSON.parse(JSON.stringify(data)) };
}

function load(dir) {
  const files = fs.readdirSync(dir).filter(f => f.endsWith('.js') && f !== 'index.js').sort();
  const seen = new Set(), out = [];
  for (const f of files) {
    const c = require(path.join(dir, f));
    const errs = validateCheck(c);
    if (errs.length) throw new Error(`src/checks/${f}: ${errs.join('; ')}`);
    if (seen.has(c.id)) throw new Error(`src/checks/${f}: duplicate id ${c.id}`);
    if (f !== c.id + '.js') throw new Error(`src/checks/${f}: file name must be ${c.id}.js`);
    seen.add(c.id); out.push(c);
  }
  return Object.freeze(out);
}

const CHECKS = load(__dirname);

module.exports = { CHECKS, GROUPS, NEEDS, SEVS, MAX_WEIGHT, validateCheck, evaluate, withDefaults, load };
