# CONTENTUM Check: PQC Security Check

[![Contentum Check MCP server – quality and maintenance score on Glama](https://glama.ai/mcp/servers/techfunder/contentum-check/badges/score.svg)](https://glama.ai/mcp/servers/techfunder/contentum-check)


[![test](https://github.com/techfunder/contentum-check/actions/workflows/test.yml/badge.svg)](https://github.com/techfunder/contentum-check/actions/workflows/test.yml)
[![license: MIT](https://img.shields.io/badge/license-MIT-0a0a0b.svg)](LICENSE)
[![node >=18](https://img.shields.io/badge/node-%3E%3D18-0a0a0b.svg)](package.json)
[![dependencies: 0](https://img.shields.io/badge/dependencies-0-0b7a4b.svg)](package.json)

<a href="https://contentum.com/check-demo/">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/img/hero-dark.png">
    <img src="docs/img/hero-light.png" alt="CONTENTUM Check web UI for example.com: grade D, 59 out of 100, with Fix-first findings and the owner report">
  </picture>
</a>

## Post-quantum readiness first (new in 1.13)

Every run now starts with a **post-quantum (PQC) readiness** section, then all existing checks unchanged. It shows whether the
server picks the hybrid ML-KEM key exchange (X25519MLKEM768, NIST FIPS 203) when a client offers it, and which signature and
key algorithms the certificate chain uses (RSA, ECDSA, ML-DSA), with its own score. NIST IR 8547 deprecates RSA and ECC after
2030 and disallows them after 2035; the EU roadmap asks to start the transition by the end of 2026. Passive: one extra
ClientHello, closed after the server's first reply. Details: [docs/PQC.md](docs/PQC.md).

```
cloudflare.com  PQC readiness 88/100, grade B
  WARN low      pqc     pqc_cert  ECDSA P-256, ecdsa-with-SHA256
  PASS info     pqc     pqc_kex   TLSv1.3 X25519MLKEM768

github.com  PQC readiness 50/100, grade D
  WARN medium   pqc     pqc_kex   TLSv1.3 x25519
  WARN low      pqc     pqc_cert  ECDSA P-256, ecdsa-with-SHA256
```

Optional, CLI only: `--ssh HOST` also reads the SSH key exchange list of a host of the domain (mlkem768x25519-sha256,
sntrup761x25519-sha512).

## Find the security gaps. Help the owner fix them. Get paid.

**Start and run your own security services business with an open-source toolkit.** Scan a domain from the outside, turn what you find into a report the owner understands, and prove the fix with a rescan. Finding the right person to tell and drafting the first message are a partner service at contentum.com. For freelancers, MSPs and agencies. Passive checks only, no exploitation, MIT, zero dependencies.

**Every business has gaps like these, and almost none of their owners know.** A missing DMARC record lets anyone send invoices in their name. An expired certificate takes the shop offline. A forgotten header leaves the checkout open to script injection. They are not experts, so nobody tells them; and you, as a security freelancer or MSP, rarely have a respectable reason to start the conversation. Cold outreach with nothing concrete is noise. Fear-selling is worse.

**We built this for the first conversation.** CONTENTUM Check is a passive, outside-in check that looks only at what every visitor and mail server already sees. It is built by Techfunder World AG and ships with the part most scanners skip: the owner side. Plain-English reports with the worst case and the kind of money at risk. Owner contact discovery and first-message drafts are offered separately as a partner service.

**Scan, report, fix.** Three steps, one command each:

```bash
npx github:techfunder/contentum-check <domain> --pack ./acme-report   # 1. scan: grade and owner report (md + html)
# 2. report: send the report to the owner yourself (contact search is a partner service, see below)
npx github:techfunder/contentum-check <domain>                        # 3. fix: after the owner changes DNS or headers, rescan to confirm
```

**Start now:** run it on your own domain first, then read [the owner workflow](docs/owner-workflow.md). Nothing is ever sent for you.

**If you wait,** the first conversation stays a cold email with nothing in it, and the owners stay exposed until an attacker is the first to tell them. **If you use it,** you start every conversation with something true and useful, and a short path from "yes, please help" to a recurring engagement and a domain that is measurably safer.

**[Live demo](https://contentum.com/check-demo/)** · [Launch post](https://contentum.com/blog/contentum-check-open-source/) · [Owner workflow](docs/owner-workflow.md) · [Roadmap](ROADMAP.md) · [Quick start](#quick-start) · [Web UI](#web-ui) · [Use with Claude, Cursor, n8n](#use-with-claude-cursor-and-n8n) · [GitHub Action](#github-action) · [Docker](#docker)

## Owner workflow

Everything below is passive and nothing is sent for you. Details, rules and examples: [`docs/owner-workflow.md`](docs/owner-workflow.md).

| Step | Command | You get |
|---|---|---|
| Scan | `contentum-check <domain>` | grade A to E and a plain-English fix for every open point |
| Report | `contentum-check <domain> --report html --out report.html` | an owner-facing report: what we found, why it matters, worst case, possible cash impact, then the technical details (`--report md` for Markdown) |
| Everything | `contentum-check <domain> --pack DIR` | `result.json`, `report.md`, `report.html` (never overwrites existing files) |

Samples built from a real scan of contentum.com (our own domain): [`docs/samples/`](docs/samples/).

**Partner service.** Owner contact discovery and first-message drafts are a partner service at [contentum.com](https://contentum.com/agents/), with a personal key per partner. Apply via business@contentum.com.

Ground rules: check domains you own, manage, or have a legitimate reason to look at from the outside; send one message, not a sequence (if you use the partner service, you are the sender and you are responsible for it); stop when the answer is no; never publish what you found; follow the rules for unsolicited business e-mail where you and the recipient are.

## Languages

CLI text, owner report and web UI in 26 languages with `--lang CODE` (default `en`): en, de, es, fr, pt, it, nl, pl, tr, ru, uk, ar, fa, ur, hi, zh, ja, ko, vi, id, sv, cs, da, no, fi, ro. Arabic, Persian and Urdu are right-to-left. The JSON result stays English. Details: [docs/i18n.md](docs/i18n.md).

## Quick start

```bash
npx github:techfunder/contentum-check example.com
```

No install, no dependencies, Node 18 or newer. Add `--json` for the full result ([schema](schema/result.v1.schema.json)). Once the package is on npm this becomes `npx contentum-check example.com`.

## Web UI

```bash
npx github:techfunder/contentum-check --web          # http://127.0.0.1:8788/
```

The page and a JSON API (`POST /api/check` with `{"domain":"example.com"}`, `GET /api/check?domain=`) come from the same process. Rate limited per IP (`--rate`, default 10 per 10 minutes), results cached per domain (`--cache-seconds`, default 300), strict CSP, no external requests. To host it behind a reverse proxy use `--host`, `--base-path /check`, `--trust-proxy` (only if the proxy sets `X-Forwarded-For`) and `--noindex`.

## Use with Claude, Cursor and n8n

**Claude Desktop** (`claude_desktop_config.json`) and **Cursor** (`.cursor/mcp.json`):

```json
{
  "mcpServers": {
    "contentum-check": { "command": "npx", "args": ["-y", "github:techfunder/contentum-check", "--mcp"] }
  }
}
```

**Claude Code:** `claude mcp add contentum-check -- npx -y github:techfunder/contentum-check --mcp`

**n8n:** run the web UI/API on your own host (`--web`, or the Docker image below) and add an HTTP Request node: method `POST`, URL `http://<your-host>:8788/api/check`, body type JSON, body `{"domain": "{{ $json.domain }}"}`. The response is the result format; branch on `grade` or `summary.fail`. Do not point automation at a shared demo instance.

## GitHub Action

Fail a workflow when your domain's grade drops:

```yaml
- uses: techfunder/contentum-check@main
  with:
    domain: example.com
    min-grade: B          # A to E, default C
    fail-on-fail: false   # also fail on any single failing check
```

Outputs: `grade`, `score`, `failures`, `warnings`, `passed`, `report-file`. A job summary lists every open finding with its fix. A check that could not run (blocked, NXDOMAIN, error) fails the step.

## Docker

```bash
docker build -t contentum-check .
docker run --rm -p 8788:8788 contentum-check --web --host 0.0.0.0   # web UI
docker run --rm -i contentum-check --mcp                            # MCP over stdio (default)
docker run --rm contentum-check example.com --json                  # CLI
```

Tagged releases are published to `ghcr.io/techfunder/contentum-check`.

## About

A passive, outside-in security check of one domain, for people, businesses and AI agents: CLI, web UI, MCP server and A2A agent, plus the owner workflow above. It looks only at what every visitor and every mail server already sees:
DNS records, one TLS handshake, the response headers of the start page, and `security.txt`, plus one TLS ClientHello that shows which key exchange the server picks (post-quantum readiness). The contact discovery adds one public RDAP lookup at the registry of the domain's TLD (not at the domain itself).

No port scan. No login attempts. No payloads. No exploitation. Node core only, zero dependencies.

> Not a penetration test, not a certified audit, not a compliance certificate. It is a quick public-surface check.
> Run it only against domains you own or have permission to check.

## What it checks

| Group | Checks |
|---|---|
| PQC (own score, shown first) | post-quantum key exchange in TLS (ML-KEM hybrids, Kyber draft, TLS 1.3 support), certificate chain algorithms, key sizes and expiry (RSA, ECDSA, ML-DSA, SLH-DSA), SSH key exchange with `--ssh HOST`. See [docs/PQC.md](docs/PQC.md) |
| TLS | certificate validity and expiry, TLS version, legacy TLS 1.0/1.1 accepted, plain HTTP redirects to HTTPS |
| Headers | HSTS, Content-Security-Policy, X-Frame-Options / frame-ancestors, X-Content-Type-Options, Referrer-Policy, version disclosure in `Server` / `X-Powered-By`, cookie flags (Secure, HttpOnly), Permissions-Policy (community check) |
| Mail | SPF (present, single record, sane `all`), DMARC (present, policy), MTA-STS and TLS-RPT announcement records (only for domains that receive mail) |
| Org | `security.txt` (RFC 9116), CAA records |

Each check is `pass`, `warn` or `fail`. A weighted score (0 to 100) maps to a grade A to E (A is 90 and up, B 75, C 60, D 40).

Safety rules built in: only public IP addresses are ever contacted (private, loopback, link-local, CGNAT, documentation and
multicast ranges are refused), IP literals and internal-looking names are rejected, redirects are followed only between the
domain and its `www` name, and response bodies are capped.

## Run

Requires Node 18 or newer. No install step and no dependencies.

```bash
npx github:techfunder/contentum-check example.com          # straight from GitHub, works today
npx github:techfunder/contentum-check example.com --json   # full result as JSON (schema/result.v1.schema.json)
```

Once the package is on npm this becomes `npx contentum-check example.com`.

From a clone:

```bash
git clone https://github.com/techfunder/contentum-check && cd contentum-check
node bin/contentum-check.js example.com
npm test
```

Exit code is 1 when at least one check fails, 2 for an invalid domain, 3 for an error.

Use as a library:

```js
const { normalize, run } = require('./src/check');
const domain = normalize('https://www.example.com/');
run(domain).then((result) => console.log(result.score, result.grade, result.checks));
```

## Use from AI agents

Any agent can discover it, run it and read the result. One result format (JSON Schema in `schema/result.v1.schema.json`) with,
for every finding, `status`, `severity`, a plain-English `explanation` and a `fix`.

**MCP server (stdio)**: `npx contentum-check --mcp`. Tools: `check_domain`, `explain_finding`, `list_checks`.

Claude Desktop (`claude_desktop_config.json`) and Cursor (`.cursor/mcp.json`):

```json
{
  "mcpServers": {
    "contentum-check": { "command": "npx", "args": ["-y", "contentum-check", "--mcp"] }
  }
}
```

Claude Code: `claude mcp add contentum-check -- npx -y contentum-check --mcp`

Any other MCP client: command `npx`, arguments `-y contentum-check --mcp`, stdio transport, no environment variables, no secrets.
Until the npm package is live, use `npx -y github:techfunder/contentum-check --mcp`.

**A2A agent (HTTP)**: `npx contentum-check --serve` starts an [A2A](https://a2a-protocol.org) 1.0 agent on `127.0.0.1:8787`.
The agent card is at `/.well-known/agent-card.json` (a copy is in `.well-known/`), skills `check-domain` and `explain-finding`.

**CLI for scripts and CI**: `npx contentum-check example.com --json`, schema via `--schema`.

Details, call examples and the stability promise for the format: [`docs/agents.md`](docs/agents.md). Agents that want to
contribute: [`AGENTS.md`](AGENTS.md). Machine-readable summary: [`llms.txt`](llms.txt).

## Community: build checks with us

CONTENTUM Check grows through the people who use it: pentesters, freelance security consultants, MSPs and bug bounty
hunters. If you know a passive signal that tells a domain owner something real, turn it into a check.

- **One file, no engine knowledge.** A check is a plain object in `src/checks/` that reads evidence the engine already
  collected (DNS, one TLS handshake, start-page headers, `security.txt`) and returns pass, warn or fail. Checks cannot
  make requests, so the scanner stays passive. Guide and contract: [docs/CHECKS.md](docs/CHECKS.md). Example:
  [`src/checks/permissions_policy.js`](src/checks/permissions_policy.js).
- **Your name in every report.** Each finding from your check carries a `credit` field with your name and link, in the
  JSON result, in the MCP and A2A answers, and in the list below.
- **Tested by its own examples.** Every check ships pass and non-pass examples, and CI runs them on Node 18, 20 and 22.
- **Rules.** Passive and authorized only, no contact discovery or outreach, no dependencies. See
  [CONTRIBUTING.md](CONTRIBUTING.md), [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) and [SECURITY.md](SECURITY.md).

Start with an issue: **New check proposal** for an idea, **False positive** when a check is wrong for your own domain.

### Experts network

Domain owners who run Contentum Check can ask for help fixing what it found. Independent security experts can join the network and receive those requests: https://contentum.com/experts/ . Official operator profiles (Alex Galert and Contentum) are listed and do not take referred fix work. Terms (version 2026-12-06) set the referral fee at 20% of the net amount (excluding VAT) of the first invoice to an owner who reached you through the network: https://contentum.com/experts/terms . PQC (post-quantum) skills are a featured track; see [docs/PQC.md](docs/PQC.md) and the PQC section in [CONTRIBUTING.md](CONTRIBUTING.md). A free 10-module PQC Security Course is at https://contentum.com/pqccourse/ . The scanner itself stays passive and never sends anything.

### Check authors

| Check | Author |
|---|---|
| `permissions_policy` | Contentum maintainers |

## Hosted deep scans at contentum.com

This repository is the free, passive check. Deeper, permission-based scans, written reports and fix tracking are offered
as a hosted service at contentum.com.

## License

MIT, see `LICENSE`. Copyright (c) 2026 Techfunder World AG.

The names CONTENTUM and CONTENTUM Check and their logos are trademarks of Techfunder World AG and are not licensed under MIT.

