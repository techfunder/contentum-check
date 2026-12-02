// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Techfunder World AG
'use strict';
// Tiny JSON Schema validator for the subset used by schema/result.v1.schema.json (tests only).
// Returns a list of error strings, empty when valid.
function validate(schema, value, root, at) {
  root = root || schema; at = at || '$';
  const errs = [];
  if (schema.$ref) {
    const t = schema.$ref.replace(/^#\//, '').split('/').reduce((o, k) => o[k], root);
    return validate(t, value, root, at);
  }
  const typeOf = v => v === null ? 'null' : Array.isArray(v) ? 'array' : Number.isInteger(v) ? 'integer' : typeof v;
  if ('const' in schema && value !== schema.const) errs.push(`${at}: expected ${JSON.stringify(schema.const)}`);
  if (schema.enum && !schema.enum.includes(value)) errs.push(`${at}: ${JSON.stringify(value)} not in enum`);
  if (schema.type) {
    const ts = [].concat(schema.type), t = typeOf(value);
    if (!ts.some(x => x === t || (x === 'number' && t === 'integer'))) { errs.push(`${at}: expected ${ts.join('|')}, got ${t}`); return errs; }
  }
  if (schema.oneOf) {
    const ok = schema.oneOf.filter(s => validate(s, value, root, at).length === 0).length;
    if (ok !== 1) errs.push(`${at}: matches ${ok} of oneOf`);
  }
  if (typeof value === 'string' && schema.pattern && !new RegExp(schema.pattern).test(value)) errs.push(`${at}: pattern`);
  if (typeof value === 'number') {
    if (schema.minimum !== undefined && value < schema.minimum) errs.push(`${at}: below minimum`);
    if (schema.maximum !== undefined && value > schema.maximum) errs.push(`${at}: above maximum`);
  }
  if (Array.isArray(value) && schema.items) value.forEach((v, i) => errs.push(...validate(schema.items, v, root, `${at}[${i}]`)));
  if (value && typeof value === 'object' && !Array.isArray(value)) {
    for (const k of schema.required || []) if (!(k in value)) errs.push(`${at}: missing ${k}`);
    for (const [k, s] of Object.entries(schema.properties || {})) if (k in value) errs.push(...validate(s, value[k], root, `${at}.${k}`));
  }
  return errs;
}
module.exports = { validate };
