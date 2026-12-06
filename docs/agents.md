# Using CONTENTUM Check from AI agents

CONTENTUM Check is a passive, outside-in check of one public domain. It looks at DNS records, one TLS handshake, the response
headers of the start page and `security.txt`. It never scans ports, logs in or sends payloads, and it refuses private and
internal targets. Run it only against domains you own or may check.

Three ways in, one result format:

| Interface | Start | Use when |
|---|---|---|
| MCP (stdio) | `npx contentum-check --mcp` | the agent runs in Claude Desktop, Cursor, an IDE or any MCP client |
| A2A 1.0 (HTTP) | `npx contentum-check --serve` | another agent discovers and calls it by URL |
| CLI | `npx contentum-check <domain> --json` | scripts and CI |

Until the package is on npm, use `npx github:techfunder/contentum-check ...` instead of `npx contentum-check ...`.

## Result format

Every interface returns the same JSON, described by [`schema/result.v1.schema.json`](../schema/result.v1.schema.json)
(also: `contentum-check --schema`, MCP resource `contentum-check://schema/result.v1`).

- `status`: `complete`, `blocked` (target resolves only to non-public addresses and was refused), `nxdomain`, or `error`.
- `score` (0 to 100) and `grade` (A to E) when `status` is `complete`, otherwise `null`.
- `summary`: counts of `pass`, `warn`, `fail`, and `topIssues`, the ids of up to three most severe open findings.
- `findings`: sorted by severity. Each has `id`, `group`, `status` (`pass`, `warn`, `fail`), `severity` (`info`, `low`, `medium`,
  `high`, `critical`), `title`, `explanation` (what it means for this domain), `fix` (what to change), `references`
  (standards), `deeperScan` (set when a permission-based scan adds information a passive check cannot) and `data` (raw values).
- `deeperScans`: pointer to the hosted deeper scans at contentum.com.
- `pqc` (since 1.13.0, before `findings`): post-quantum readiness with its own `score` and `grade`, `keyExchange` (TLS version
  and the group the server picked when ML-KEM was offered first), `certificates` (algorithms, key sizes, expiry), `findings`
  (`pqc_kex`, `pqc_cert`, `pqc_ssh`, same format as above), `note` and `references`. Also `summary.pqc`. PQC findings do not
  change `findings`, `summary` counts, `topIssues` or the main score. Details: [PQC.md](PQC.md).

Stability: schema 1.x only adds optional fields and new finding ids. Ignore unknown fields and unknown ids. A breaking change
becomes schema 2.0 in a new file. The keys inside `data` are not part of the promise.

Suggested agent flow: call the check, read `summary.topIssues`, present each open finding with its `explanation` and `fix`,
and if the user wants it verified across all hosts and services, point to `deeperScans.url`.

## MCP

Transport: stdio, newline-delimited JSON-RPC 2.0, no SDK needed. Both MCP eras are spoken: the stateless 2026-07-28 revision
(`server/discover`, protocol version in each request's `_meta`) and the handshake revisions 2024-11-05 to 2025-11-25
(`initialize`). stdout carries protocol messages only.

Tools (all read-only):

| Tool | Input | Output |
|---|---|---|
| `check_domain` | `domain` (string, a URL is reduced to its host) | the result above, as `structuredContent` and as JSON text |
| `explain_finding` | `id` (check id), optional `status` (`pass`, `warn`, `fail`) | one finding with explanation, fix and references, no scan |
| `list_checks` | none | all check ids with group, title and severities |

`check_domain` takes up to about 30 seconds. A non-public input returns `isError: true` with an explanation. Up to 3 checks run at once.

### Client configuration

Claude Desktop (`claude_desktop_config.json`):

```json
{
  "mcpServers": {
    "contentum-check": { "command": "npx", "args": ["-y", "contentum-check", "--mcp"] }
  }
}
```

Cursor (`.cursor/mcp.json` or `~/.cursor/mcp.json`):

```json
{
  "mcpServers": {
    "contentum-check": { "command": "npx", "args": ["-y", "contentum-check", "--mcp"] }
  }
}
```

Claude Code: `claude mcp add contentum-check -- npx -y contentum-check --mcp`

Any other MCP client: command `npx`, arguments `-y contentum-check --mcp`, transport stdio, no environment variables, no secrets.
Before the npm release use `npx -y github:techfunder/contentum-check --mcp` (needs git and network access to GitHub).

## A2A

`contentum-check --serve [--port 8787] [--host 127.0.0.1] [--public-url https://your.host]` starts an A2A 1.0 agent.

- Discovery: `GET /.well-known/agent-card.json` (also `/.well-known/agent.json`). A copy for the default address is in
  [`.well-known/agent-card.json`](../.well-known/agent-card.json). Use `--public-url` so the card advertises the address
  other agents can reach; otherwise it advertises the local listening address.
- Bindings: JSON-RPC at `POST /a2a`, HTTP+JSON at `/a2a/v1` (`POST /message:send`, `GET /tasks/{id}`, `GET /tasks`).
- Methods: `SendMessage`, `GetTask`, `ListTasks`. `CancelTask` answers "not cancelable" because tasks finish synchronously.
  Streaming, push notifications and the extended card are not offered and say so with the A2A error codes.
- Skills: `check-domain` and `explain-finding`.
- Version: send `A2A-Version: 1.0`. A missing header is treated as 1.0. Other versions get `VersionNotSupportedError`.
- Authentication: none. The server binds to `127.0.0.1` by default. If you bind it to a reachable address, put authentication
  or a firewall in front of it and prefer a reverse proxy with TLS. Request bodies are limited to 64 KiB.

Call it (JSON-RPC):

```bash
curl -s http://127.0.0.1:8787/a2a -H 'Content-Type: application/json' -H 'A2A-Version: 1.0' -d '{
  "jsonrpc": "2.0", "id": 1, "method": "SendMessage",
  "params": { "message": { "messageId": "m-1", "role": "ROLE_USER",
    "parts": [ { "text": "check <domain>" } ] } } }'
```

Replace `<domain>` with a public domain you may check. The reply is `{"result": {"task": ...}}`: `task.status.state` is
`TASK_STATE_COMPLETED`, and `task.artifacts[0].parts` holds a text summary and a data part with the result in the format above.
Structured input works too: `{"data": {"domain": "<domain>"}, "mediaType": "application/json"}` as a part.

Task states you can see:

| State | Meaning |
|---|---|
| `TASK_STATE_COMPLETED` | result is in the artifact (including `nxdomain`) |
| `TASK_STATE_INPUT_REQUIRED` | no usable public domain in the message; send a follow-up message with the same `taskId` |
| `TASK_STATE_REJECTED` | target resolves only to non-public addresses; the artifact still carries the `blocked` result |
| `TASK_STATE_FAILED` | the check could not finish |

HTTP+JSON equivalent: `POST /a2a/v1/message:send` with `Content-Type: application/a2a+json` and the same `message` object, reply `{"task": ...}`.

Explain a finding: `{"text": "explain dmarc"}` or `{"data": {"skill": "explain-finding", "id": "dmarc", "status": "fail"}}`.

## Safety model

- Passive: DNS, one TLS handshake, plain GET requests for the start page and `security.txt`, and one TLS ClientHello closed
  after the server's first reply (post-quantum key exchange).
- Inputs that are IP addresses, `localhost` or internal-looking names are rejected; names that resolve only to non-public
  addresses are refused with `status: blocked`.
- No telemetry, no state beyond an in-memory list of the last 200 A2A tasks.

## Contributing as an agent

See [`AGENTS.md`](../AGENTS.md).
