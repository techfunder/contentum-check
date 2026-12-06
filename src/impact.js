// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Techfunder World AG
'use strict';
// Business-language impact of every finding, for the owner report (src/ownerreport.js). Honest by design: no invented
// figures. "cash" names the kind of money at risk; it never promises or estimates an amount.
//   IMPACT[id] = { why: what it means for the business, worst: realistic worst case, cash: what could cost money }

const IMPACT = {
  pqc_kex: {
    why: 'Key exchange decides who can read the encrypted traffic later. Attackers can record traffic today and decrypt it once a large quantum computer exists.',
    worst: 'Customer data, logins and business documents sent to the site today become readable years later, when they may still be confidential.',
    cash: 'Exposure of long-lived confidential data with notification and legal costs; growing pressure in audits, tenders and customer questionnaires as the 2030 deadlines of NIST and the EU approach.'
  },
  pqc_cert: {
    why: 'The certificate proves the site is genuine. RSA and ECDSA signatures can be forged by a large quantum computer and are scheduled for retirement.',
    worst: 'Without an inventory and automated renewal, the forced switch to post-quantum certificates becomes a rushed project across every server and device.',
    cash: 'Migration cost that grows with every unmanaged certificate; audit findings under NIS2-style rules that expect cryptographic asset management.'
  },
  pqc_ssh: {
    why: 'SSH protects administrator access to servers. Recorded SSH sessions can be decrypted later if the key exchange is classical.',
    worst: 'Recorded administrator sessions, including commands and the secrets typed into them, become readable once a large quantum computer exists.',
    cash: 'Leaked credentials and configuration can lead to a later breach; usually a cheap fix through a software update.'
  },
  tls_cert: {
    why: 'The certificate is what lets a visitor\'s browser trust that it is talking to your site and nobody else.',
    worst: 'Browsers show a full-page warning or refuse to connect, so customers and partners cannot reach the site or its APIs until it is fixed.',
    cash: 'Lost orders and enquiries while the site is down or flagged; support time; damage to trust that is slow to rebuild.'
  },
  tls_version: {
    why: 'The protocol version decides how well the connection resists eavesdropping.',
    worst: 'Traffic between visitors and the site is protected by an outdated protocol that has known weaknesses.',
    cash: 'Mostly compliance and audit friction (payment and customer-data rules expect modern TLS); a failed customer security questionnaire can stall a deal.'
  },
  tls_legacy: {
    why: 'Very old protocol versions (TLS 1.0 and 1.1) are retired because they can be attacked.',
    worst: 'An attacker on the same network can push a visitor onto the weak version and read or alter the traffic.',
    cash: 'Failed security reviews and audits; in the worst case exposure of customer data with notification and clean-up costs.'
  },
  https_redirect: {
    why: 'Visitors who type the plain http:// address should be moved to the encrypted version automatically.',
    worst: 'A visitor on public Wi-Fi is served an unencrypted page that someone in between can read or change.',
    cash: 'Hijacked sessions or altered content can turn into fraud against customers, with refunds and reputational damage.'
  },
  hsts: {
    why: 'HSTS tells browsers to always use the encrypted connection to your site, even if a link says otherwise.',
    worst: 'Without it, the first connection of a visitor can be downgraded to unencrypted by someone on the same network.',
    cash: 'Low direct cost; it is one of the cheap fixes that auditors and customers\' security questionnaires ask about.'
  },
  csp: {
    why: 'A Content-Security-Policy limits which scripts may run on your pages.',
    worst: 'If an attacker manages to inject a script (for example through a plugin or third-party tag), nothing stops it from stealing form data or sessions.',
    cash: 'Stolen customer data or card details on a checkout page leads to notification duties, chargebacks and lost customers.'
  },
  xfo: {
    why: 'This setting stops other websites from embedding your pages invisibly in a frame.',
    worst: 'Your page can be hidden inside a malicious page so visitors click buttons they cannot see (clickjacking).',
    cash: 'Usually small; relevant for sites with logins, payments or account settings.'
  },
  xcto: {
    why: 'This header stops browsers from guessing file types, which can turn an uploaded file into running code.',
    worst: 'A carefully crafted file served from your site is treated as a script by some browsers.',
    cash: 'Small on its own; it removes one way a bigger incident can start.'
  },
  referrer: {
    why: 'This controls how much of your page address is passed on to other sites when a visitor clicks away.',
    worst: 'Internal page addresses (which can contain tokens or customer identifiers) leak to third parties.',
    cash: 'Small; a privacy hygiene point that matters more under data-protection rules.'
  },
  disclosure: {
    why: 'The server announces its exact software and version to everyone.',
    worst: 'Attackers look up known flaws for that exact version and aim at you first.',
    cash: 'It does not break anything by itself, but it makes you a cheaper target and shortens the time between a new vulnerability and an attack.'
  },
  cookies: {
    why: 'Cookies without the Secure and HttpOnly flags are easier to steal.',
    worst: 'A stolen session cookie lets someone act as the logged-in customer or employee.',
    cash: 'Account takeover leads to fraud, support work and, for shops, refunds.'
  },
  security_txt: {
    why: 'security.txt is the standard place that tells a researcher or customer whom to contact about a security problem.',
    worst: 'Someone who finds a real problem has no safe way to tell you, and may go public or say nothing.',
    cash: 'Small; it shortens the time to hear about problems before they become incidents.'
  },
  spf: {
    why: 'SPF lists which servers may send email in your name.',
    worst: 'Anyone can send an email that looks like it comes from your domain, for example a fake invoice or payment-change request to your customers or your own finance team.',
    cash: 'Invoice and payment-redirect fraud is the typical loss; legitimate mail landing in spam costs sales and follow-ups.'
  },
  dmarc: {
    why: 'DMARC tells receiving mail servers what to do with email that pretends to be you, and sends you reports about it.',
    worst: 'Spoofed mail in your name is delivered to customers and partners, and you do not even see it happening.',
    cash: 'Fraud against customers and suppliers using your name, lost trust, and your own genuine mail ending up in spam folders.'
  },
  mta_sts: {
    why: 'MTA-STS makes other mail servers deliver your mail over encrypted connections only.',
    worst: 'Someone in the path can downgrade the connection and read mail that is sent to you.',
    cash: 'Low for most small businesses; relevant if you receive contracts, invoices or personal data by email.'
  },
  tls_rpt: {
    why: 'TLS-RPT sends you reports when other mail servers fail to deliver to you securely.',
    worst: 'Mail delivery problems and attacks on mail encryption go unnoticed.',
    cash: 'Low; an early-warning signal, only useful together with MTA-STS.'
  },
  caa: {
    why: 'A CAA record restricts which certificate authorities may issue certificates for your domain.',
    worst: 'A mistaken or malicious request to another authority could produce a valid certificate for your name.',
    cash: 'Low; a cheap safeguard for brands that rely heavily on their web presence.'
  }
};

for (const c of require('./checks').CHECKS) if (!IMPACT[c.id]) IMPACT[c.id] = { why: c.impact.why, worst: c.impact.worst, cash: c.impact.cash };

const FALLBACK = {
  why: 'This is a point where the public setup differs from common good practice.',
  worst: 'It may make an attack or an audit finding more likely.',
  cash: 'Depends on what the domain is used for.'
};
const impact = id => (Object.prototype.hasOwnProperty.call(IMPACT, id) ? IMPACT[id] : FALLBACK);

module.exports = { IMPACT, impact };
