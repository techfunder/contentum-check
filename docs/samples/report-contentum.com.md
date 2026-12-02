# Security check: contentum.com

Checked 2026-12-02 · Grade **A** · Score 93/100 · Prepared by Your Security Practice

## In plain English

From the outside, contentum.com is in good shape (grade A). 4 points could be improved. None of them is urgent.

0 open, 4 needing attention, 12 in order.

### What we found, why it matters, and what it could cost

**1. Content-Security-Policy** (Low)

- **What we found:** A policy exists only in report-only mode, so nothing is blocked yet.
- **Why it matters:** A Content-Security-Policy limits which scripts may run on your pages.
- **Worst case:** If an attacker manages to inject a script (for example through a plugin or third-party tag), nothing stops it from stealing form data or sessions.
- **Possible cash impact:** Stolen customer data or card details on a checkout page leads to notification duties, chargebacks and lost customers.
- **What to do:** Add a Content-Security-Policy header. Start with `Content-Security-Policy-Report-Only`, review the reports, then enforce it; avoid `unsafe-inline` where possible.

**2. Clickjacking protection** (Low)

- **What we found:** Neither X-Frame-Options nor a CSP frame-ancestors rule is set, so other sites can embed the page in a frame (clickjacking).
- **Why it matters:** This setting stops other websites from embedding your pages invisibly in a frame.
- **Worst case:** Your page can be hidden inside a malicious page so visitors click buttons they cannot see (clickjacking).
- **Possible cash impact:** Usually small; relevant for sites with logins, payments or account settings.
- **What to do:** Send `Content-Security-Policy: frame-ancestors 'self'` (or `X-Frame-Options: SAMEORIGIN`) so other sites cannot embed your pages in a frame.

**3. MTA-STS** (Low)

- **What we found:** No MTA-STS record. Mail to this domain can be downgraded to unencrypted delivery by an attacker on the network path.
- **Why it matters:** MTA-STS makes other mail servers deliver your mail over encrypted connections only.
- **Worst case:** Someone in the path can downgrade the connection and read mail that is sent to you.
- **Possible cash impact:** Low for most small businesses; relevant if you receive contracts, invoices or personal data by email.
- **What to do:** Publish a TXT record `_mta-sts.<domain>` with `v=STSv1; id=<unique string>` and serve the policy file at `https://mta-sts.<domain>/.well-known/mta-sts.txt`; start with `mode: testing`.

**4. TLS-RPT** (Low)

- **What we found:** No TLS-RPT record, so delivery problems with encrypted mail go unnoticed.
- **Why it matters:** TLS-RPT sends you reports when other mail servers fail to deliver to you securely.
- **Worst case:** Mail delivery problems and attacks on mail encryption go unnoticed.
- **Possible cash impact:** Low; an early-warning signal, only useful together with MTA-STS.
- **What to do:** Publish a TXT record `_smtp._tls.<domain>` with `v=TLSRPTv1; rua=mailto:<your reporting address>` to receive reports about failed encrypted deliveries.

Possible cash impact names the kind of money at risk. It is not an estimate of an amount: that depends on what the domain is used for.

## Fix plan

**When convenient**

- Content-Security-Policy: Add a Content-Security-Policy header. Start with `Content-Security-Policy-Report-Only`, review the reports, then enforce it; avoid `unsafe-inline` where possible.
- Clickjacking protection: Send `Content-Security-Policy: frame-ancestors 'self'` (or `X-Frame-Options: SAMEORIGIN`) so other sites cannot embed your pages in a frame.
- MTA-STS: Publish a TXT record `_mta-sts.<domain>` with `v=STSv1; id=<unique string>` and serve the policy file at `https://mta-sts.<domain>/.well-known/mta-sts.txt`; start with `mode: testing`.
- TLS-RPT: Publish a TXT record `_smtp._tls.<domain>` with `v=TLSRPTv1; rua=mailto:<your reporting address>` to receive reports about failed encrypted deliveries.

## Already in order

TLS certificate, TLS protocol version, Legacy TLS 1.0 and 1.1, HTTP redirects to HTTPS, HTTP Strict Transport Security, X-Content-Type-Options, Referrer-Policy, Software version disclosure, security.txt, SPF, DMARC, CAA records.

## Technical details

| Check | Status | Severity | Finding |
|---|---|---|---|
| Content-Security-Policy (`csp`) | Needs attention | Low | A policy exists only in report-only mode, so nothing is blocked yet. |
| Clickjacking protection (`xfo`) | Needs attention | Low | Neither X-Frame-Options nor a CSP frame-ancestors rule is set, so other sites can embed the page in a frame (clickjacking). |
| MTA-STS (`mta_sts`) | Needs attention | Low | No MTA-STS record. Mail to this domain can be downgraded to unencrypted delivery by an attacker on the network path. |
| TLS-RPT (`tls_rpt`) | Needs attention | Low | No TLS-RPT record, so delivery problems with encrypted mail go unnoticed. |
| TLS certificate (`tls_cert`) | In order | Info | The certificate is trusted and valid for another 63 days. |
| TLS protocol version (`tls_version`) | In order | Info | The server negotiates a modern protocol (TLSv1.3). |
| Legacy TLS 1.0 and 1.1 (`tls_legacy`) | In order | Info | The server refuses TLS 1.0 and 1.1. |
| HTTP redirects to HTTPS (`https_redirect`) | In order | Info | Plain HTTP requests are redirected to HTTPS. |
| HTTP Strict Transport Security (`hsts`) | In order | Info | HSTS is set with a long lifetime (365 days). |
| X-Content-Type-Options (`xcto`) | In order | Info | Browsers are told not to guess content types. |
| Referrer-Policy (`referrer`) | In order | Info | A Referrer-Policy limits what URL information leaves the site. |
| Software version disclosure (`disclosure`) | In order | Info | The response headers do not reveal software versions. |
| security.txt (`security_txt`) | In order | Info | A valid security.txt with contact and expiry is published. |
| SPF (`spf`) | In order | Info | An SPF record restricts which servers may send mail for the domain. |
| DMARC (`dmarc`) | In order | Info | DMARC is published with an enforcing policy (reject). |
| CAA records (`caa`) | In order | Info | CAA records limit which certificate authorities may issue certificates. |

### Content-Security-Policy (`csp`)

Fix: Add a Content-Security-Policy header. Start with `Content-Security-Policy-Report-Only`, review the reports, then enforce it; avoid `unsafe-inline` where possible.

References: https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Content-Security-Policy

### Clickjacking protection (`xfo`)

Fix: Send `Content-Security-Policy: frame-ancestors 'self'` (or `X-Frame-Options: SAMEORIGIN`) so other sites cannot embed your pages in a frame.

References: https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Frame-Options

### MTA-STS (`mta_sts`)

Fix: Publish a TXT record `_mta-sts.<domain>` with `v=STSv1; id=<unique string>` and serve the policy file at `https://mta-sts.<domain>/.well-known/mta-sts.txt`; start with `mode: testing`.

References: https://www.rfc-editor.org/rfc/rfc8461

### TLS-RPT (`tls_rpt`)

Fix: Publish a TXT record `_smtp._tls.<domain>` with `v=TLSRPTv1; rua=mailto:<your reporting address>` to receive reports about failed encrypted deliveries.

References: https://www.rfc-editor.org/rfc/rfc8460

## Scope and limits

This is a passive, outside-in check: it reads public DNS records, one TLS handshake, the response headers of the start page and security.txt. Nothing was accessed, tested or changed on your systems. It is not a penetration test or a certified audit, and it cannot see inside your network, your applications or your staff accounts.

Generated by contentum-check 1.9.0 (open source, MIT). Contact: Your Name, you@your-domain.example.

