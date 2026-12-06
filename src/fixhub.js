// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Techfunder World AG
'use strict';
// Optional "Get this fixed" hand-off to an experts service. OFF unless --fix-url is given: nothing is rendered, fetched or sent by default.
// The tool itself never sends anything: it only links to (report) or mounts a widget from (web UI) the service the operator configured.
// Web UI: same-origin path such as /experts (the page CSP allows scripts only from 'self'). Owner report: absolute https URL.

const PATH = /^\/[A-Za-z0-9/_.-]*$/;
const HTTPS = /^https:\/\/[^\s?#]+$/i;
const trim = s => String(s).replace(/\/+$/, '');

// returns the normalised value, or null when empty/invalid
function webPath(v) { return typeof v === 'string' && PATH.test(v) && !v.includes('..') && !v.startsWith('//') ? trim(v) : null; }
function reportUrl(v) { return typeof v === 'string' && HTTPS.test(v) ? trim(v) : null; }

// link used in the owner report: <fix-url>/fix?domain=...&findings=...&groups=...&source=contentum-check-report
function reportLink(base, r) {
  const open = (r.findings || []).filter(f => f.status !== 'pass');
  const q = new URLSearchParams({ domain: r.domain, findings: open.map(f => f.id).join(','), groups: [...new Set(open.map(f => f.group).filter(Boolean))].join(','), source: 'contentum-check-report' });
  return base + '/fix?' + q.toString();
}

// New helper: produce a small, structured summary of open findings for callers that need to construct
// hand-off payloads or links. Returns { open: [findingObject], ids: [id,...], groups: [group,...], count: N }
function summarizeReport(r) {
  if (!r || !Array.isArray(r.findings)) return { open: [], ids: [], groups: [], count: 0 };
  const open = (r.findings || []).filter(f => f && f.status !== 'pass');
  const ids = open.map(f => f.id);
  const groups = [...new Set(open.map(f => f.group).filter(Boolean))];
  return { open, ids, groups, count: open.length };
}

module.exports = { webPath, reportUrl, reportLink, summarizeReport };
