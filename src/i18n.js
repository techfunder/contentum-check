// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Techfunder World AG
'use strict';
// Message catalogs for human-facing output (CLI text, owner report, outreach draft, web UI).
// The JSON result format (schema 1.0) stays English on purpose: agents and CI parse it.
// One flat JSON file per language in src/locales/<code>.json. A key missing in a language falls back to English,
// so a partial catalog never breaks output; has() lets callers leave out English-only text where mixing would read badly.

const fs = require('fs'), path = require('path');

const LANGS = ['en', 'de', 'es', 'fr', 'pt', 'it', 'nl', 'pl', 'tr', 'ru', 'uk', 'ar', 'fa', 'ur', 'hi', 'zh', 'ja', 'ko', 'vi', 'id', 'sv', 'cs',
  'da', 'no', 'fi', 'ro'];
const RTL = new Set(['ar', 'fa', 'ur']);
const DIR = path.join(__dirname, 'locales');
const cache = new Map();

function catalog(lang) {
  if (!cache.has(lang)) {
    let c = {};
    try { c = JSON.parse(fs.readFileSync(path.join(DIR, lang + '.json'), 'utf8')); } catch (e) { if (lang === 'en') throw e; }
    cache.set(lang, c);
  }
  return cache.get(lang);
}

// 'de-CH', 'pt_BR', 'NB' -> 'de', 'pt', 'no'; null when unsupported
function resolve(input) {
  if (input == null || input === '') return 'en';
  const s = String(input).trim().toLowerCase().replace('_', '-');
  const base = s.split('-')[0];
  const alias = { nb: 'no', nn: 'no', iw: 'he', in: 'id' }[base] || base;
  return LANGS.includes(alias) ? alias : null;
}

const fill = (s, v) => String(s).replace(/\{(\w+)\}/g, (m, k) => (v && v[k] != null ? String(v[k]) : m));

// translator for one language: t(key, vars), t.has(key), t.lang, t.dir
function translator(lang) {
  const code = resolve(lang) || 'en';
  const cat = catalog(code), en = catalog('en');
  const t = (key, vars) => fill(Object.prototype.hasOwnProperty.call(cat, key) ? cat[key] : (Object.prototype.hasOwnProperty.call(en, key) ? en[key] : key), vars);
  t.has = key => code === 'en' ? Object.prototype.hasOwnProperty.call(en, key) : Object.prototype.hasOwnProperty.call(cat, key);
  t.lang = code;
  t.dir = RTL.has(code) ? 'rtl' : 'ltr';
  return t;
}

// subset of a catalog for the browser (web.* plus finding titles), English filled in for missing keys
function webCatalog(lang) {
  const code = resolve(lang) || 'en';
  const out = { _lang: code, _dir: RTL.has(code) ? 'rtl' : 'ltr' };
  const en = catalog('en'), cat = catalog(code);
  for (const k of Object.keys(en)) if (/^(web\.|sev\.|_name$)/.test(k) || /^f\.[a-z_]+\.title$/.test(k)) out[k] = Object.prototype.hasOwnProperty.call(cat, k) ? cat[k] : en[k];
  return out;
}

const names = () => LANGS.filter(c => catalog(c)._name).map(c => ({ code: c, name: catalog(c)._name, dir: RTL.has(c) ? 'rtl' : 'ltr' }));

module.exports = { LANGS, RTL, resolve, translator, catalog, webCatalog, names };
