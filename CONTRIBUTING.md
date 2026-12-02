# Contributing to CONTENTUM Check

Thanks for helping. This is a small, passive, zero-dependency tool; the rules below keep it that way.

## Ground rules
- Passive only: DNS records, one TLS handshake, the start-page headers, `security.txt`. No port scans, no login attempts, no payloads. A check that needs more belongs in a permission-based scan, not here.
- Owner workflow (`--report`, `--contacts`, `--outreach`, `--pack`): public sources only (the one extra request is RDAP at the TLD registry), no telephone numbers, no guessed addresses beyond the RFC 2142 candidate, and no code that sends mail. A draft is always a draft for a human to send.
- Node core only. No runtime or dev dependencies (a test enforces it).
- Every finding has an id, a severity, a plain-English explanation and a fix.
- Never weaken the refusal of private, loopback and internal targets.

## Setup
Node 18 or newer. No install step.
```bash
git clone https://github.com/techfunder/contentum-check && cd contentum-check
npm test                 # must be green
node bin/contentum-check.js example.com
node bin/contentum-check.js --web   # web UI on http://127.0.0.1:8788/
```

## Changing things
- New or changed check: `src/check.js` (the probe), `src/findings.js` (catalog text), a test in `test/`, and a line in `CHANGELOG.md`.
- Result format changes must stay compatible with schema 1.x (`schema/result.v1.schema.json`): add optional fields only.
- Version bump: keep `package.json`, `server.json` (twice) and the agent card in sync (`npm run card`).
- Web UI: `web/` is plain HTML, CSS and JS. Set text with `textContent`, never `innerHTML`. No external requests; the CSP forbids them.

## Pull requests
Small and focused, tests included, `npm test` green. By contributing you agree your work is released under the MIT license.

Security issues: see [SECURITY.md](SECURITY.md), not a public issue.
