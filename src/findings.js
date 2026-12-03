// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Techfunder World AG
'use strict';
// Finding catalog and the stable report format (schema 1.0, see schema/result.v1.schema.json).
// run() in check.js returns raw checks; report() turns them into what agents and CI consume:
// every finding carries id, status, severity, a plain-English explanation, a fix hint and references.

const pkg = require('../package.json');

const SCHEMA_VERSION = '1.0';
const SEVERITIES = ['info', 'low', 'medium', 'high', 'critical'];
const RANK = { info: 0, low: 1, medium: 2, high: 3, critical: 4 };
const ST = { pass: 0, warn: 1, fail: 2 };
const DEEPER = {
  url: 'https://contentum.com',
  reason: 'This check sees one request from outside. Confirming it holds across all hosts, subdomains and services needs a permission-based scan.'
};
const RFC = n => 'https://www.rfc-editor.org/rfc/rfc' + n;
const MDN = h => 'https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/' + h;

// detail sentences from data/software.json (end of life, newer patch, CISA KEV per product)
function swText(d) {
  const L = [];
  for (const s of (d && d.software) || []) {
    const n = `${s.name} ${s.version}`;
    if (s.eol === true) L.push(`${n} is past its end of life${s.eolDate ? ` since ${s.eolDate}` : ''} and gets no security fixes.`);
    else if (s.outdated === true && s.latest) L.push(`${n} is behind its release line; a newer patch release (${s.latest}) is available.`);
    if (s.kevCount) L.push(`CISA lists ${s.kevCount} actively exploited vulnerabilit${s.kevCount === 1 ? 'y' : 'ies'} in ${s.name}${s.kev && s.kev.length ? ` (${s.kev.join(', ')}${s.kevCount > s.kev.length ? ', ...' : ''})` : ''}; check whether this version is affected.`);
  }
  return L.length ? ' ' + L.join(' ') : '';
}

// sev: severity when the check is warn / fail. deeper: whether a permission-based scan adds real information.
const CATALOG = {
  tls_cert: {
    group: 'tls', title: 'TLS certificate', sev: { warn: 'medium', fail: 'high' }, deeper: true,
    refs: [RFC(5280)],
    fix: 'Renew or replace the certificate before it expires, serve the full chain, and automate renewal (for example ACME with a 60 to 90 day lifetime).',
    text: {
      pass: d => `The certificate is trusted and valid${d.days != null ? ` for another ${d.days} days` : ''}.`,
      warn: d => `The certificate is valid but expires in ${d.days} days, which is close enough that a missed renewal would cause an outage.`,
      fail: d => d.unreachable ? 'No TLS connection could be made on port 443, so the site cannot be reached securely.'
        : d.days != null && d.days < 0 ? 'The certificate has expired. Browsers show a full-page warning and API clients refuse to connect.'
          : `The certificate is not trusted (${d.error || 'verification failed'}). Visitors see a security warning.`
    }
  },
  tls_version: {
    group: 'tls', title: 'TLS protocol version', sev: { warn: 'medium', fail: 'high' }, deeper: true,
    refs: [RFC(8446)],
    fix: 'Enable TLS 1.2 and TLS 1.3 only and make TLS 1.3 the preferred version.',
    text: {
      pass: d => `The server negotiates a modern protocol (${d.protocol || 'TLS 1.2 or 1.3'}).`,
      warn: () => 'The negotiated TLS version is acceptable but not current.',
      fail: d => `The server negotiated ${d.protocol || 'an outdated protocol'}, which is below TLS 1.2 and has known weaknesses.`
    }
  },
  tls_legacy: {
    group: 'tls', title: 'Legacy TLS 1.0 and 1.1', sev: { warn: 'low', fail: 'medium' }, deeper: true,
    refs: [RFC(8996)],
    fix: 'Disable TLS 1.0 and TLS 1.1 on the web server or load balancer (RFC 8996 deprecates them).',
    text: {
      pass: () => 'The server refuses TLS 1.0 and 1.1.',
      warn: () => 'Support for TLS 1.0 and 1.1 could not be ruled out.',
      fail: d => `The server still accepts a legacy protocol (${d.protocol || 'TLS 1.0 or 1.1'}), which allows downgrade to weak encryption.`
    }
  },
  https_redirect: {
    group: 'tls', title: 'HTTP redirects to HTTPS', sev: { warn: 'low', fail: 'medium' }, deeper: false,
    refs: [RFC(6797)],
    fix: 'Answer plain HTTP on port 80 with a 301 redirect to the https:// version of the same URL, or close port 80.',
    text: {
      pass: d => d.closed ? 'Plain HTTP is not served at all.' : 'Plain HTTP requests are redirected to HTTPS.',
      warn: () => 'Plain HTTP is redirected, but not to an https:// address.',
      fail: () => 'The site answers on plain HTTP with content instead of redirecting, so visitors can be served unencrypted pages and downgraded.'
    }
  },
  hsts: {
    group: 'headers', title: 'HTTP Strict Transport Security', sev: { warn: 'low', fail: 'medium' }, deeper: false,
    refs: [RFC(6797), MDN('Strict-Transport-Security')],
    fix: 'Send `Strict-Transport-Security: max-age=31536000; includeSubDomains` on every HTTPS response (start with a short max-age while testing).',
    text: {
      pass: d => `HSTS is set with a long lifetime${d.days ? ` (${d.days} days)` : ''}.`,
      warn: d => `HSTS is set but the lifetime is short${d.days != null ? ` (${d.days} days)` : ''}; at least 180 days is recommended.`,
      fail: () => 'No HSTS header. Browsers do not remember to use HTTPS, which leaves the first visit open to downgrade attacks.'
    }
  },
  csp: {
    group: 'headers', title: 'Content-Security-Policy', sev: { warn: 'low', fail: 'medium' }, deeper: true,
    refs: [MDN('Content-Security-Policy')],
    fix: 'Add a Content-Security-Policy header. Start with `Content-Security-Policy-Report-Only`, review the reports, then enforce it; avoid `unsafe-inline` where possible.',
    text: {
      pass: () => 'A Content-Security-Policy is enforced, which limits the damage of script injection.',
      warn: () => 'A policy exists only in report-only mode, so nothing is blocked yet.',
      fail: () => 'No Content-Security-Policy. If an attacker injects a script into a page, nothing limits what it can load or send.'
    }
  },
  xfo: {
    group: 'headers', title: 'Clickjacking protection', sev: { warn: 'low', fail: 'low' }, deeper: false,
    refs: [MDN('X-Frame-Options')],
    fix: 'Send `Content-Security-Policy: frame-ancestors \'self\'` (or `X-Frame-Options: SAMEORIGIN`) so other sites cannot embed your pages in a frame.',
    text: {
      pass: () => 'Framing by other sites is restricted.',
      warn: () => 'Neither X-Frame-Options nor a CSP frame-ancestors rule is set, so other sites can embed the page in a frame (clickjacking).',
      fail: () => 'Framing by other sites is not restricted.'
    }
  },
  xcto: {
    group: 'headers', title: 'X-Content-Type-Options', sev: { warn: 'low', fail: 'low' }, deeper: false,
    refs: [MDN('X-Content-Type-Options')],
    fix: 'Send `X-Content-Type-Options: nosniff`.',
    text: {
      pass: () => 'Browsers are told not to guess content types.',
      warn: () => 'Without `nosniff` browsers may interpret a file as a different type than declared, which can turn an upload into a script.',
      fail: () => 'Content type sniffing is not disabled.'
    }
  },
  referrer: {
    group: 'headers', title: 'Referrer-Policy', sev: { warn: 'low', fail: 'low' }, deeper: false,
    refs: [MDN('Referrer-Policy')],
    fix: 'Send `Referrer-Policy: strict-origin-when-cross-origin` (or stricter).',
    text: {
      pass: () => 'A Referrer-Policy limits what URL information leaves the site.',
      warn: () => 'No Referrer-Policy. Full page URLs, which may contain tokens or identifiers, can be sent to other sites.',
      fail: () => 'No Referrer-Policy.'
    }
  },
  disclosure: {
    group: 'headers', title: 'Software version disclosure', sev: { warn: 'low', fail: 'medium' }, deeper: true,
    refs: [MDN('Server'), 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog', 'https://endoflife.date'],
    fix: 'Upgrade software that is past its end of life or behind on patches, then remove version numbers from the `Server` and `X-Powered-By` headers (for example `server_tokens off;` in nginx, `ServerTokens Prod` in Apache, `expose_php = Off` in PHP).',
    text: {
      pass: () => 'The response headers do not reveal software versions.',
      warn: d => `The headers reveal software and version${d.values && d.values.length ? ` (${d.values.join(', ')})` : ''}, which helps an attacker pick known exploits.${swText(d)}`,
      fail: d => `The headers reveal software versions${d.values && d.values.length ? ` (${d.values.join(', ')})` : ''}.${swText(d)}`
    }
  },
  cookies: {
    group: 'headers', title: 'Cookie flags', sev: { warn: 'low', fail: 'medium' }, deeper: true,
    refs: [MDN('Set-Cookie')],
    fix: 'Set `Secure` and `HttpOnly` (and `SameSite=Lax` or `Strict`) on every cookie that is not meant to be read by scripts.',
    text: {
      pass: () => 'Cookies set on the start page carry Secure and HttpOnly.',
      warn: d => `${d.weak} of ${d.total} cookies on the start page lack Secure or HttpOnly, so they can be sent over plain HTTP or read by injected scripts.`,
      fail: () => 'Cookies lack Secure and HttpOnly.'
    }
  },
  security_txt: {
    group: 'org', title: 'security.txt', sev: { warn: 'low', fail: 'low' }, deeper: false,
    refs: [RFC(9116)],
    fix: 'Publish /.well-known/security.txt with a `Contact:` and a future `Expires:` field so researchers know where to report problems.',
    text: {
      pass: () => 'A valid security.txt with contact and expiry is published.',
      warn: d => d.found ? 'security.txt exists but has no future Expires date, which RFC 9116 requires.' : 'No security.txt. Researchers who find a problem have no documented way to reach you.',
      fail: () => 'No security.txt.'
    }
  },
  spf: {
    group: 'mail', title: 'SPF', sev: { warn: 'low', fail: 'high' }, deeper: false,
    refs: [RFC(7208)],
    fix: 'Publish one TXT record starting with `v=spf1`, list only your real senders and end with `-all` (or `~all` while testing). A domain that sends no mail should use `v=spf1 -all`.',
    text: {
      pass: () => 'An SPF record restricts which servers may send mail for the domain.',
      warn: d => d.found === false ? 'No SPF record, but the domain does not appear to receive mail. Add `v=spf1 -all` to block spoofing.' : 'An SPF record exists but ends in a weak rule, so spoofed mail is not clearly rejected.',
      fail: d => d.found === false ? 'No SPF record on a domain that receives mail. Anyone can send mail that claims to come from you.' : 'The SPF record allows any sender (`+all`).'
    }
  },
  dmarc: {
    group: 'mail', title: 'DMARC', sev: { warn: 'medium', fail: 'high' }, deeper: false,
    refs: [RFC(7489)],
    fix: 'Publish a TXT record at `_dmarc.<domain>`: start with `v=DMARC1; p=none; rua=mailto:<your reporting address>`, review the reports, then move to `p=quarantine` and `p=reject`.',
    text: {
      pass: d => `DMARC is published with an enforcing policy (${d.policy}).`,
      warn: () => 'DMARC is published with `p=none`, which only monitors. Spoofed mail is still delivered.',
      fail: () => 'No DMARC record. Receivers have no instruction for mail that fails SPF or DKIM, so spoofing the domain is easy.'
    }
  },
  mta_sts: {
    group: 'mail', title: 'MTA-STS', sev: { warn: 'low', fail: 'low' }, deeper: false,
    refs: [RFC(8461)],
    fix: 'Publish a TXT record `_mta-sts.<domain>` with `v=STSv1; id=<unique string>` and serve the policy file at `https://mta-sts.<domain>/.well-known/mta-sts.txt`; start with `mode: testing`.',
    text: {
      pass: () => 'MTA-STS is announced, so sending servers can require encrypted delivery.',
      warn: d => d.found ? 'An MTA-STS record exists but has no valid `id`.' : 'No MTA-STS record. Mail to this domain can be downgraded to unencrypted delivery by an attacker on the network path.',
      fail: () => 'No MTA-STS record.'
    }
  },
  tls_rpt: {
    group: 'mail', title: 'TLS-RPT', sev: { warn: 'low', fail: 'low' }, deeper: false,
    refs: [RFC(8460)],
    fix: 'Publish a TXT record `_smtp._tls.<domain>` with `v=TLSRPTv1; rua=mailto:<your reporting address>` to receive reports about failed encrypted deliveries.',
    text: {
      pass: () => 'TLS-RPT is announced, so you receive reports about failed encrypted mail delivery.',
      warn: d => d.found ? 'A TLS-RPT record exists but has no `rua` reporting address.' : 'No TLS-RPT record, so delivery problems with encrypted mail go unnoticed.',
      fail: () => 'No TLS-RPT record.'
    }
  },
  caa: {
    group: 'org', title: 'CAA records', sev: { warn: 'low', fail: 'low' }, deeper: false,
    refs: [RFC(8659)],
    fix: 'Add CAA records naming the certificate authorities allowed to issue for the domain, for example `0 issue "letsencrypt.org"`.',
    text: {
      pass: () => 'CAA records limit which certificate authorities may issue certificates.',
      warn: () => 'No CAA records, so any certificate authority may issue a certificate for the domain.',
      fail: () => 'No CAA records.'
    }
  }
};

function severity(id, status) {
  if (status === 'pass') return 'info';
  const c = CATALOG[id];
  return (c && c.sev[status]) || (status === 'fail' ? 'medium' : 'low');
}

// community checks (src/checks/) join the catalog with a credit line for their author
for (const c of require('./checks').CHECKS) {
  if (CATALOG[c.id]) throw new Error('src/checks/' + c.id + '.js: ' + c.id + ' is a core check id');
  CATALOG[c.id] = { group: c.group, title: c.title, sev: { warn: c.severity.warn, fail: c.severity.fail }, deeper: !!c.deeper, refs: c.refs.slice(),
    fix: c.fix, text: c.text, credit: { name: c.author.name, url: c.author.url || '' } };
}

// one finding in the stable format
function finding(check) {
  const c = CATALOG[check.id];
  const d = check.data || {};
  const status = check.status;
  const sev = severity(check.id, status);
  const out = {
    id: check.id,
    group: check.group,
    status,
    severity: sev,
    title: c ? c.title : check.id,
    explanation: c ? c.text[status](d) : '',
    fix: status === 'pass' ? '' : (c ? c.fix : ''),
    references: c ? c.refs.slice() : [],
    deeperScan: status !== 'pass' && c && c.deeper ? { url: DEEPER.url, reason: DEEPER.reason } : null,
    data: d
  };
  if (c && c.credit) out.credit = Object.assign({}, c.credit);
  return out;
}

// explain one check without a scan (explain_finding tool)
function explain(id, status, data) {
  if (!Object.prototype.hasOwnProperty.call(CATALOG, id)) return null;
  const st = ['pass', 'warn', 'fail'].includes(status) ? status : 'fail';
  const c = CATALOG[id];
  return finding({ id, group: c.group, status: st, data: data && typeof data === 'object' ? data : {} });
}

function catalog() {
  return Object.keys(CATALOG).map(id => ({
    id, group: CATALOG[id].group, title: CATALOG[id].title,
    severityIfWarn: CATALOG[id].sev.warn, severityIfFail: CATALOG[id].sev.fail, references: CATALOG[id].refs.slice(),
    community: !!CATALOG[id].credit, credit: CATALOG[id].credit ? Object.assign({}, CATALOG[id].credit) : null
  }));
}

function report(r) {
  const base = {
    schemaVersion: SCHEMA_VERSION,
    tool: { name: pkg.name, version: pkg.version },
    domain: r.domain,
    host: r.host,
    checkedAt: r.at,
    durationMs: r.ms,
    passive: true,
    status: 'complete',
    score: null,
    grade: null,
    summary: { pass: 0, warn: 0, fail: 0, topIssues: [] },
    findings: [],
    error: null,
    deeperScans: { provider: 'CONTENTUM by Techfunder World AG', url: DEEPER.url,
      note: 'This is a free passive check of the public surface. Permission-based deeper scans are offered at contentum.com.' },
    scope: 'DNS records, one TLS handshake, the response headers of the start page and security.txt. No port scan, no login attempts, no payloads.'
  };
  if (r.error) {
    const msg = {
      blocked: 'The domain resolves only to private, loopback or otherwise non-public addresses (or the resolver returned placeholder addresses). The check refuses to contact such targets.',
      nxdomain: 'The domain does not exist in DNS and has no web or mail records.'
    };
    base.status = r.error === 'blocked' || r.error === 'nxdomain' ? r.error : 'error';
    base.error = { code: r.error, message: msg[r.error] || 'The check could not be completed.' };
    return base;
  }
  const findings = r.checks.map(finding);
  base.score = r.score; base.grade = r.grade;
  base.web = !!r.web; base.mx = !!r.mx;
  if (r.redirect) base.redirectsTo = r.redirect;
  for (const f of findings) base.summary[f.status]++;
  base.findings = findings.slice().sort((a, b) => RANK[b.severity] - RANK[a.severity] || ST[b.status] - ST[a.status]);
  base.summary.topIssues = base.findings.filter(f => f.status !== 'pass').slice(0, 3).map(f => f.id);
  return base;
}

module.exports = { SCHEMA_VERSION, SEVERITIES, CATALOG, report, finding, explain, catalog, severity };
