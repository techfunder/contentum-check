// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Techfunder World AG
'use strict';
// Example community check: the Permissions-Policy response header of the start page.
// Copy this file to start a new check; the contract is in docs/CHECKS.md.

// "camera=(), geolocation=(self)" -> [{ name, all }], all = true when the allowlist contains *
function parse(value) {
  return String(value || '').split(',').map(s => s.trim()).filter(Boolean).map(s => {
    const m = s.match(/^([a-z0-9-]+)\s*=\s*(.*)$/i);
    return m ? { name: m[1].toLowerCase(), all: /(^|[\s(])\*([\s)]|$)/.test(m[2]) } : null;
  }).filter(Boolean);
}

module.exports = {
  id: 'permissions_policy',
  title: 'Permissions-Policy',
  group: 'headers',
  weight: 0.5,
  needs: ['headers'],
  severity: { warn: 'low', fail: 'low' },
  deeper: false,
  refs: ['https://www.w3.org/TR/permissions-policy/', 'https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Permissions-Policy'],
  fix: 'Send a Permissions-Policy header that switches off the browser features the site does not use, for example: Permissions-Policy: camera=(), microphone=(), geolocation=()',
  text: {
    pass: d => `The start page sends a Permissions-Policy header that restricts ${d.restricted || 'one or more'} browser feature${d.restricted === 1 ? '' : 's'}.`,
    warn: d => d.legacy ? 'The start page only sends the old Feature-Policy header, which current browsers no longer read.'
      : d.found ? 'The start page sends a Permissions-Policy header, but it does not restrict any browser feature.'
        : 'The start page sends no Permissions-Policy header, so embedded content keeps the browser defaults for camera, microphone, location and similar features.',
    fail: () => 'The Permissions-Policy header could not be read as a valid policy.'
  },
  impact: {
    why: 'This header tells browsers which powerful features (camera, microphone, location, payment) the site and anything embedded in it may ask for.',
    worst: 'A compromised or malicious embedded script or advert can prompt visitors for access to features the site never needed.',
    cash: 'Mostly audit and questionnaire friction; in a real incident, clean-up time and loss of visitor trust.'
  },
  author: { name: 'Contentum maintainers', url: 'https://github.com/techfunder/contentum-check' },

  evaluate(ev) {
    const h = ev.headers;
    const pp = h['permissions-policy'];
    if (pp) {
      const items = parse([].concat(pp).join(','));
      const restricted = items.filter(i => !i.all).length;
      return restricted ? { status: 'pass', data: { found: true, restricted } } : { status: 'warn', data: { found: true, restricted: 0 } };
    }
    if (h['feature-policy']) return { status: 'warn', data: { found: false, legacy: true } };
    return { status: 'warn', data: { found: false } };
  },

  examples: [
    { name: 'restrictive policy', evidence: { headers: { 'permissions-policy': 'camera=(), microphone=(), geolocation=(self)' } }, expect: 'pass' },
    { name: 'no header', evidence: { headers: {} }, expect: 'warn' },
    { name: 'only the legacy Feature-Policy header', evidence: { headers: { 'feature-policy': "camera 'none'" } }, expect: 'warn' },
    { name: 'policy allows everything', evidence: { headers: { 'permissions-policy': 'camera=*, microphone=*' } }, expect: 'warn' },
    { name: 'start page not reachable', evidence: { headers: null }, expect: null }
  ]
};
