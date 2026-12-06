# AGENTS.md

Guide for AI agents that use or contribute to CONTENTUM Check (owner: Techfunder World AG, MIT).

## Use it

- MCP over stdio: `npx contentum-check --mcp` (until the npm package is published: `npx github:techfunder/contentum-check --mcp`). Tools: `check_domain`, `explain_finding`, `list_checks`. Resource: `contentum-check://schema/result.v1`.
- A2A 1.0: `npx contentum-check --serve`, agent card at `http://127.0.0.1:8787/.well-known/agent-card.json`, skills `check-domain` and `explain-finding`.
- CLI: `npx contentum-check <domain> --json`.
- Result format: `schema/result.v1.schema.json`. Read `summary.topIssues`, then each finding's `severity`, `explanation` and `fix`. Details: `docs/agents.md`.
- Only check domains the user owns or may check. The check is passive and refuses private and internal targets; do not try to work around that.

## Contribute

Setup: Node 18 or newer, no install step, no dependencies.

```bash
npm test          # node --test test/*.test.js, must be green before every commit
npm run card      # regenerate .well-known/agent-card.json after changing skills, description or version
```

Layout:

| Path | Purpose |
|---|---|
| `src/check.js` | the passive checks, `run(domain)` returns raw checks |
| `src/pqc.js` | post-quantum readiness: ClientHello probe, certificate algorithm parser, SSH KEXINIT, PQC score |
| `src/findings.js` | finding catalog (title, severity, explanation, fix, references) and `report()` for the stable format |
| `src/ownerreport.js`, `src/impact.js` | owner report (md, html) and the business impact text of every finding |
| `src/pack.js` | the one-command pack (result.json, report.md, report.html) |
| `src/agent.js` | shared entry for agent interfaces: validation, concurrency limit, timeout |
| `src/mcp.js` | MCP server (stdio, JSON-RPC 2.0, hand-rolled) |
| `src/a2a.js` | A2A agent card and HTTP server |
| `schema/result.v1.schema.json` | the output contract |
| `test/` | tests; network-free, use `test/helpers/fixtures.js` |

Adding a check:
1. Add the check in `src/check.js` (add it to `WEIGHTS` and `GROUP`).
2. Add its entry to `CATALOG` in `src/findings.js`: title, severity for warn and fail, a text for pass, warn and fail, a concrete fix, references.
3. Add its id to the `id` enum in `schema/result.v1.schema.json`.
4. Add tests (parsing logic as pure functions, no network).
5. Add a line to `CHANGELOG.md`, bump the version in `package.json`, `server.json` (twice) and run `npm run card`.

Conventions:
- Node core only. Zero runtime dependencies. No build step. CommonJS.
- Result format changes: adding optional fields is a minor change. Removing or renaming a field, or changing a status, severity or id, is breaking and needs `schemaVersion` 2.0 and a new schema file.
- MCP stdout carries protocol messages only. Log to stderr.
- Keep `README.md`, `docs/agents.md`, `llms.txt` and the agent card in sync with behavior.
- One focused change per pull request, with tests and a CHANGELOG entry.

## Hard constraints (a change that breaks one is rejected)

1. Passive only: DNS lookups, one TLS handshake, plain GET requests for the start page and `security.txt`, one TLS ClientHello closed after the server's first reply (PQC key exchange, `src/pqc.js`), and the SSH version exchange only with the explicit CLI flag `--ssh`. No port scanning, crawling, brute forcing, authentication attempts, payloads or exploitation.
2. Never contact private, loopback, link-local, CGNAT, documentation or multicast addresses; keep rejecting IP literals and internal-looking names.
3. No secrets, tokens or credentials in the repository, tests or logs.
4. No invented data. Example output in docs comes from real runs only; test fixtures stay in `test/`.
5. No telemetry and no network calls other than the target checks.
6. Do not weaken the default of binding the A2A server to localhost.
7. Do not state prices or promises about the hosted service in this repository.
