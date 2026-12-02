# CONTENTUM Check

A passive, outside-in security check of one domain. It looks only at what every visitor and every mail server already sees:
DNS records, one TLS handshake, the response headers of the start page, and `security.txt`.

No port scan. No login attempts. No payloads. No exploitation. Node core only, zero dependencies.

> Not a penetration test, not a certified audit, not a compliance certificate. It is a quick public-surface check.
> Run it only against domains you own or have permission to check.

## What it checks

| Group | Checks |
|---|---|
| TLS | certificate validity and expiry, TLS version, legacy TLS 1.0/1.1 accepted, plain HTTP redirects to HTTPS |
| Headers | HSTS, Content-Security-Policy, X-Frame-Options / frame-ancestors, X-Content-Type-Options, Referrer-Policy, version disclosure in `Server` / `X-Powered-By`, cookie flags (Secure, HttpOnly) |
| Mail | SPF (present, single record, sane `all`), DMARC (present, policy) |
| Org | `security.txt` (RFC 9116), CAA records |

Each check is `pass`, `warn` or `fail`. A weighted score (0 to 100) maps to a grade A to E (A is 90 and up, B 75, C 60, D 40).

Safety rules built in: only public IP addresses are ever contacted (private, loopback, link-local, CGNAT, documentation and
multicast ranges are refused), IP literals and internal-looking names are rejected, redirects are followed only between the
domain and its `www` name, and response bodies are capped.

## Run locally

Requires Node 18 or newer.

```bash
git clone <repo-url> && cd contentum-check
node bin/contentum-check.js example.com          # human-readable
node bin/contentum-check.js example.com --json   # full result as JSON
npm test                                         # unit tests
```

Exit code is 1 when at least one check fails, 2 for an invalid domain, 3 for an error.

Use as a library:

```js
const { normalize, run } = require('./src/check');
const domain = normalize('https://www.example.com/');
run(domain).then((result) => console.log(result.score, result.grade, result.checks));
```

## Hosted deep scans at contentum.com

This repository is the free, passive check. Deeper, permission-based scans, written reports and fix tracking are offered
as a hosted service at contentum.com.

## License

MIT, see `LICENSE`. Copyright (c) 2026 Techfunder World AG.

The names CONTENTUM and CONTENTUM Check and their logos are trademarks of Techfunder World AG and are not licensed under MIT.
