# Security policy

## Report a vulnerability in CONTENTUM Check

Please report vulnerabilities in CONTENTUM Check privately through GitHub: open the **Security** tab of this
repository and choose **Report a vulnerability**. Do not open a public issue or discussion.

In scope: the check engine and the community checks in `src/checks/`, the CLI, the MCP and A2A servers, the web UI and
API (for example SSRF, bypass of the private-target refusal, request smuggling, XSS, rate-limit bypass, a check that
makes the scanner contact anything beyond its passive scope).

Out of scope: findings about third-party domains that you checked with the tool, and the hosted service at
contentum.com (report those to the address on the site).

We aim to answer within 7 days, fix confirmed issues in the next release, and credit you in the release notes unless
you prefer not to be named. Only the latest release is supported.

## Responsible use

CONTENTUM Check is passive: DNS records, one TLS handshake, the start-page headers and `security.txt`. Run it only
against domains you own or have permission to check. If a scan shows a weakness in someone else's domain, tell the owner
privately (their `security.txt` contact if they have one) and give them time to fix it. Do not post it in public.

Contributions that add active testing, payloads, login attempts or contact discovery are not accepted.
