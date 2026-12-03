# Contributing to CONTENTUM Check

Thanks for helping. CONTENTUM Check is a small, passive, zero-dependency scanner, and the fastest way to make it better
is a new check. Every accepted check carries its author's name in every report that shows it.

## Ways to help

- **Write a check.** One file in `src/checks/`, no engine knowledge needed. Guide: [docs/CHECKS.md](docs/CHECKS.md).
- **Propose a check.** Open a **New check proposal** issue with the standard behind it and what a pass and a fail look like.
- **Report a false positive.** Open a **False positive** issue with the domain (only if you own it or have permission to
  name it), the check id and what you expected.
- **Improve texts and translations.** Finding texts in `src/findings.js` and `src/checks/`, translations in `src/locales/`.

## Ground rules

- **Passive only.** DNS records, one TLS handshake, the start-page headers, `security.txt`. No port scans, no login
  attempts, no payloads, no exploitation. A check that needs more belongs in a permission-based scan, not here.
- **Authorized targets only.** Test your work on domains you own or have written permission to check.
- **No contacts, no outreach.** Contact discovery and outreach drafts are not part of this repository (they are a
  partner service at contentum.com). Please do not add them back. No code that sends mail or messages.
- **Node core only.** No runtime or dev dependencies (a test enforces it).
- **Every finding** has an id, a severity, a plain-English explanation, a fix and references.
- **Never weaken** the refusal of private, loopback and internal targets.
- **No secrets, no personal data** in code, tests, fixtures or issues.

## Setup

Node 18 or newer. No install step.
```bash
git clone https://github.com/techfunder/contentum-check && cd contentum-check
npm test                 # must be green
node bin/contentum-check.js example.com
node bin/contentum-check.js --web   # web UI on http://127.0.0.1:8788/
```

## Changing things

- **New community check:** `src/checks/<id>.js` with examples, the id in the schema enum, a line in `CHANGELOG.md`
  under *Unreleased*. See [docs/CHECKS.md](docs/CHECKS.md).
- **Core check or new evidence:** `src/check.js` (the probe), `src/findings.js` (catalog text), `src/impact.js`,
  a test in `test/`, and a line in `CHANGELOG.md`. Open an issue first.
- Result format changes must stay compatible with schema 1.x (`schema/result.v1.schema.json`): add optional fields
  and new check ids only.
- Version bumps are done by the maintainers at release time.
- Web UI: `web/` is plain HTML, CSS and JS. Set text with `textContent`, never `innerHTML`. No external requests; the
  CSP forbids them.

## Review

- A maintainer reviews every pull request. We look at: passive scope, false-positive risk, severity, texts, tests.
- CI runs `npm test` on Node 18, 20 and 22. It must be green.
- We may ask to change the weight or severity. The final call on scoring is with the maintainers, so scores stay
  comparable across releases.
- Small and focused pull requests are merged fastest.

## Credit

- Your `author` name and link appear in the `credit` field of every finding your check produces, in the owner report
  data, and in the README list of check authors.
- Release notes name the author of each new check.

By contributing you agree that your work is released under the MIT license and you follow the
[Code of Conduct](CODE_OF_CONDUCT.md).

Security issues in the tool itself: see [SECURITY.md](SECURITY.md), not a public issue.
