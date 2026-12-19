# Changelog

## 1.13.5
- Data refresh of `data/software.json` (CISA KEV catalog 2026.12.18, endoflife.date):
  - PHP 8.6: latest patch release 8.6.0 -> 8.6.1.
  - PHP 8.5: latest patch release 8.5.13 -> 8.5.14.
  - PHP 8.4: latest patch release 8.4.28 -> 8.4.29.
  - PHP 8.3: latest patch release 8.3.37 -> 8.3.38.
  - PHP 8.2: latest patch release 8.2.36 -> 8.2.37.

## 1.13.4
- Data refresh of `data/software.json` (CISA KEV catalog 2026.12.16, endoflife.date):
  - Apache HTTP Server: newly on the CISA KEV list: CVE-2024-38474.

## 1.13.3
- Data refresh of `data/software.json` (CISA KEV catalog 2026.12.11, endoflife.date):
  - Apache HTTP Server 2.4: latest patch release 2.4.71 -> 2.4.72.

## 1.13.2
- Data refresh of `data/software.json` (CISA KEV catalog 2026.12.09, endoflife.date):
  - nginx 1.31: latest patch release 1.31.10 -> 1.31.11.
  - nginx 1.30: latest patch release 1.30.8 -> 1.30.9.

## 1.13.1
- fixhub: add helper to summarise open findings for hand-off (#22)

## Unreleased
- CONTRIBUTING.md: how to extend the PQC readiness checks (`pqc_kex`, `pqc_cert`, `pqc_ssh` in `src/pqc.js`).
  Docs only; see [docs/PQC.md](docs/PQC.md).

## 1.13.0
- PQC Security Check: every result now starts with a post-quantum readiness section (`pqc` in the JSON, before `findings`; first in the CLI, owner report and web UI), with its own score and grade. All existing checks, the main score, `findings`, `summary` counts, `topIssues` and exit codes are unchanged.
- `pqc_kex`: one passive TLS ClientHello that offers ML-KEM first (X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, pure ML-KEM, then the pre-standard X25519Kyber768Draft00 and classical groups) with an empty key_share; the HelloRetryRequest shows the group the server picks. Pass for ML-KEM, warn for classical-only TLS 1.3 or the Kyber draft, fail without TLS 1.3. Works on Node 18 and newer, independent of the local OpenSSL.
- `pqc_cert`: signature and public-key algorithm, key size and expiry of every certificate the server sent (RSA, RSA-PSS, ECDSA, Ed25519, ML-DSA, SLH-DSA). Warn for classical algorithms (the normal state today), fail for SHA-1/MD5 signatures or keys below RSA 2048 / ECDSA 256.
- `pqc_ssh` (CLI only, opt-in `--ssh HOST`, host must be the domain or a subdomain): reads the SSH server's key exchange list; pass for mlkem768x25519-sha256 or sntrup761x25519-sha512.
- References: NIST FIPS 203, 204, 205, NIST IR 8547, the IETF hybrid ML-KEM draft for TLS and the EU PQC roadmap. New docs: `docs/PQC.md`. PQC titles and section texts in all 26 languages. Schema 1.x stays compatible: optional `pqc` and `summary.pqc`, three new ids.

## 1.12.4
- Handle invalid TLS validTo dates and expose helper (#17)

## 1.12.3
- Optional Get this fixed hand-off (--fix-url), OFF by default (#14)

## 1.12.1
- Community checks: src/checks/ plugin contract, permissions_policy example, contributor docs (#11)

## Unreleased
- Optional "Get this fixed" hand-off to an experts service, OFF unless configured: `--fix-url /experts` (web UI, same-origin path) mounts the experts widget below the result; `--fix-url https://...` with `--report` adds a link section to the owner report (all 26 languages). Without the flag nothing is rendered, requested or sent, and the page CSP is unchanged. The tool never sends anything itself.
- Community checks: a check is now one file in `src/checks/` with a documented contract (`docs/CHECKS.md`). The engine collects passive evidence once, freezes it and runs every check against it; checks cannot make requests, and a test enforces that. Each check ships its own pass and non-pass examples, which CI runs.
- New community check `permissions_policy` (headers, weight 0.5, low): the start page should send a Permissions-Policy header that restricts at least one browser feature. Scores of sites without the header can drop slightly.
- Findings from community checks carry an optional `credit` field (`{ name, url }`); `list_checks` / `catalog()` add `community` and `credit`. Schema 1.x stays compatible: one new id and one optional field.
- Community files: new `CODE_OF_CONDUCT.md`, rewritten `CONTRIBUTING.md`, `SECURITY.md` with responsible-use rules, issue forms "New check proposal" and "False positive", a pull request template, and the README section "Community: build checks with us".

## 1.12.0
- Software data layer: when the `Server` or `X-Powered-By` header reveals Apache HTTP Server, nginx, PHP, OpenSSL or Microsoft IIS with a version, the `disclosure` finding now says whether that release line is past its end of life, whether a newer patch release exists, and how many vulnerabilities in that product are on the CISA Known Exploited Vulnerabilities list (with the newest CVE IDs). KEV entries are per product, so the text asks the owner to check whether their version is affected; it never claims the site is vulnerable.
- End-of-life software is now a `fail` with severity `medium` (was `warn`, `low`). `data.software` carries the details per product.
- New `data/software.json`, generated by `scripts/update-data.js` (`npm run update-data`) from the CISA KEV catalog (cisa.gov, with the official cisagov/kev-data mirror as fallback) and endoflife.date. Only the products above are kept, and the file changes only when their data changes. It is refreshed automatically every 4 hours and a patch release follows when it changes.
- Internal: `src/software.js`, `test/software.test.js`. Docker image and npm package include `data/`.

## 1.11.1
- Web UI: the language menu no longer forces horizontal scrolling on narrow screens. The closed control is capped at 11em (9em below 640px), nav links do not wrap, and the "For agents" link hides below 640px, the same pattern as "Docs" below 900px.

## 1.11.0
- Owner contact discovery and outreach drafts moved to the Contentum partner service on contentum.com (a personal key per partner; apply via business@contentum.com). This open source tool keeps the check, `--report`, `--pack`, MCP, A2A and the web UI.
- Removed: `--contacts`, `--outreach` and the options `--from`, `--company`, `--reply-to`, with `src/contacts.js`, `src/outreach.js`, their tests and the outreach sample. Using the removed flags now exits with code 2 and a message that names the partner service.
- `--pack DIR` writes `result.json`, `report.md` and `report.html` (no `contacts.json`, no `outreach-draft.txt`).
- Docs, README, ROADMAP, llms.txt and AGENTS.md updated. 1.10.0 stays available in the git history and on npm/GitHub for anyone who needs the old behaviour.
- Languages: `--lang CODE` for CLI text, the owner report (md/html), `--pack` and the web UI in 26 languages (the 22 contentum.com languages plus da, no, fi, ro). HTML output carries `lang` and `dir`; ar, fa and ur are right-to-left. The web UI gets a language menu and serves catalogs at `i18n/<code>.json`. JSON output stays English. See `docs/i18n.md`.
- Internal: `src/i18n.js`, `src/locales/*.json`, `test/i18n.test.js`.

## 1.10.0
- Owner workflow: from a scan to helping the owner. Passive only, nothing is ever sent.
- `--report md|html` (`--out FILE`, `--brand`, `--author`, `--contact`): owner-facing report with the plain-English summary first (what we found, why it matters, worst case, possible cash impact, what to do), then fix plan and technical details. HTML is self-contained, no script, no external requests, all remote-side values escaped. The cash impact names the kind of money at risk and never states an amount.
- `--contacts [--json]`: owner contact discovery from public sources, each with source and confidence: `security.txt` contacts, RDAP registrant, technical or administrative e-mail when the registry publishes it (registrar abuse contacts are never listed), DMARC `rua`/`ruf` addresses (third-party processors are labelled), SOA administrator, and the unverified RFC 2142 `security@` candidate for domains that receive mail. Never probes, never guesses beyond that candidate, never collects telephone numbers. Adds one RDAP lookup at the TLD registry (IANA bootstrap, TLS verified).
- `--outreach [--from --company --reply-to]`: a short first-message draft (what was looked at, up to three findings in plain words, free external help for the first 30 days, reply "yes", easy "no"). Marked `DRAFT, NOT SENT`; there is no sending code. Warns about placeholders, inferred recipients and findings that are too minor to justify a message.
- `--pack DIR`: `result.json`, `report.md`, `report.html`, `contacts.json` and `outreach-draft.txt` in one run. Refuses to overwrite existing files.
- New docs: `docs/owner-workflow.md`, `ROADMAP.md`, samples built from a real scan of contentum.com in `docs/samples/`. README repositioned around the loop scan, find, reach, fix, get paid.
- Internal: `src/ownerreport.js`, `src/impact.js`, `src/contacts.js`, `src/outreach.js`, `src/pack.js`; `check.js` exports `addr` and `get`. 32 new tests (89 in total), no dependencies.

## 1.9.0
- Web frontend: `contentum-check --web` serves a single-page UI and a JSON API (`POST /api/check`, `GET /api/check?domain=`, `GET /api/config`) on 127.0.0.1:8788. Grade, per-check rows with plain-English fixes, a link to deeper scans. No external requests, strict CSP, vanilla JS.
- Abuse limits for public hosting: per-IP budget (`--rate`, default 10 per 10 minutes), per-domain result cache (`--cache-seconds`, default 300) so a hosted instance cannot be used to hammer a third party, concurrency cap and timeout. `--base-path`, `--trust-proxy`, `--noindex`, `--cta-url/--cta-label/--cta-note` for hosting behind a reverse proxy.
- GitHub Action (`action.yml`): check a domain in CI, fail below a minimum grade (`min-grade`, default C), optional `fail-on-fail`, outputs and a job summary.
- Dockerfile exposes the web UI (`docker run -p 8788:8788 ... --web --host 0.0.0.0`); a workflow publishes the image to GHCR on version tags.
- New: CONTRIBUTING.md, SECURITY.md, issue templates.

## 1.8.0
- Agent interfaces. MCP server over stdio (`contentum-check --mcp` or the `contentum-check-mcp` bin, hand-rolled JSON-RPC 2.0, no SDK) with the tools `check_domain`, `explain_finding`, `list_checks` and the schema as a resource. Speaks both the stateless 2026-07-28 revision (`server/discover`) and the handshake revisions 2024-11-05 to 2025-11-25.
- A2A 1.0 agent: `contentum-check --serve` (127.0.0.1:8787 by default, `--port`, `--host`, `--public-url`). Agent card at `/.well-known/agent-card.json`, JSON-RPC at `/a2a`, HTTP+JSON at `/a2a/v1`, skills `check-domain` and `explain-finding`. Card committed in `.well-known/agent-card.json`.
- Stable, versioned result format (`schemaVersion` 1.0, `schema/result.v1.schema.json`): every finding has id, status, severity, plain-English explanation, fix hint, references and a pointer to deeper scans where a passive check cannot confirm the full picture. `--schema` prints the schema.
- Changed: `--json` now prints the result format above (findings with explanations) instead of the raw check list. The human-readable output also shows severity.
- New: `--version`, `AGENTS.md`, `llms.txt`, `docs/agents.md`, `server.json` (MCP registry), `smithery.yaml`, `Dockerfile`.

## 1.7.0
- New passive checks `mta_sts` and `tls_rpt`: read the MTA-STS (RFC 8461) and TLS-RPT (RFC 8460) DNS TXT records, only for domains that receive mail. Two DNS lookups, nothing else is contacted.
- README: usage via `npx github:techfunder/contentum-check <domain>` (becomes `npx contentum-check <domain>` once published on npm), test badge.
- GitHub Actions workflow running the tests on Node 18, 20 and 22.
- package.json: repository, homepage, bugs, keywords, files.

## 1.6.0
- Initial public release.
