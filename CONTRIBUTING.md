# Contributing to CONTENTUM Check

Thanks for helping. CONTENTUM Check is a small, passive, zero-dependency scanner, and the fastest way to make it better
is a new check. Every accepted check carries its author's name in every report that shows it.

## Ways to help

- **Write a check.** One file in `src/checks/`, no engine knowledge needed. Guide: [docs/CHECKS.md](docs/CHECKS.md).
- **Improve the PQC checks.** The core post-quantum readiness checks (`pqc_kex`, `pqc_cert`, `pqc_ssh`) live in `src/pqc.js`.
  Guide: [docs/PQC.md](docs/PQC.md) and the section below.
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

## Post-quantum (PQC) checks

Post-quantum readiness is a featured track, documented in [docs/PQC.md](docs/PQC.md). Every run already reports a PQC
section first, scored on its own, then all other security checks unchanged. The community stays open to checks in every
area; PQC does not replace them.

The shipped PQC checks live in `src/pqc.js`, not in `src/checks/`:

| Id | What | When it runs |
|---|---|---|
| `pqc_kex` | TLS key exchange the server picks when a client offers ML-KEM first | every run |
| `pqc_cert` | signature and public-key algorithm, key size and expiry of the certificates the server sent | every run |
| `pqc_ssh` | SSH key exchange list | only with `--ssh HOST` (CLI) |

Their findings go in the `pqc` result object and the PQC score. They are not part of `findings`, the main score or the exit
code. Do not add PQC readiness findings as community checks in `src/checks/`: those are scored with the main checks.

- **Same ground rules.** Passive and authorized targets only. The PQC evidence is: one extra TLS ClientHello with an empty
  `key_share` (the connection is closed after the first reply; no key is exchanged), the certificate chain from the normal
  handshake, and, when the user opts in, the SSH server's KEXINIT list. No login, no new ports beyond that SSH probe, no
  dependencies.
- **Improving or adding a PQC check.** Open a **New check proposal** issue first. Changes go in `src/pqc.js`, tests in
  `test/pqc.test.js`, titles and texts (all 26 languages), `docs/PQC.md`, and the id enum in `schema/result.v1.schema.json`.
  Use a `pqc_` prefix for new ids.
- **New evidence first.** If the check needs something the module does not collect yet (for example more of the TLS
  handshake, or another service), say so in the proposal. New evidence is reviewed on its own, before any check that uses it.
- **References.** Cite the standard: NIST [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) (ML-KEM),
  [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) (ML-DSA), [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final)
  (SLH-DSA), [IR 8547](https://csrc.nist.gov/pubs/ir/8547/final), or the relevant IETF draft or RFC, with an `https://` link.
  A rule without a primary source is not merged.
- **Say only what the evidence shows.** A passive scan can show what one host offered or picked on one handshake. It cannot
  show that a system is "quantum safe" or "PQC compliant", and findings must never claim that.
- **Severity and weight.** The current weights are in [docs/PQC.md](docs/PQC.md). Maintainers decide any change so the PQC
  score stays comparable across releases.
- **False positives.** Use a **False positive** issue and name the check id (`pqc_kex`, `pqc_cert` or `pqc_ssh`).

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
- **PQC check:** `src/pqc.js` and `test/pqc.test.js`, plus `docs/PQC.md`. See the section above. Open an issue first.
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
