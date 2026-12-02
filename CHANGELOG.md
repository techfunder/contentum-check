# Changelog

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
