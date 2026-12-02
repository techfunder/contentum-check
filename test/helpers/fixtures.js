// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Techfunder World AG
'use strict';
// Raw run() results used to test the report format and the agent interfaces without network access.
const { GROUP } = require('../../src/check');
const mk = (id, status, data) => ({ id, group: GROUP[id], status, data: data || {} });
const raw = (domain, checks, extra) => Object.assign({ domain, host: domain, at: '2026-01-01T00:00:00.000Z', ms: 12, checks, score: 61, grade: 'C', web: true, mx: true }, extra);
const complete = domain => raw(domain, [
  mk('tls_cert', 'pass', { days: 80, until: '2026-03-22', issuer: 'Test CA', error: '' }),
  mk('hsts', 'fail'), mk('csp', 'warn', { reportOnly: true }), mk('dmarc', 'warn', { found: true, policy: 'none' }),
  mk('spf', 'pass', { found: true, all: '-' }), mk('mta_sts', 'warn', { found: false }), mk('caa', 'warn')
]);
const blocked = domain => ({ domain, host: domain, at: '2026-01-01T00:00:00.000Z', checks: [], error: 'blocked', ms: 1 });
module.exports = { complete, blocked, raw, mk };
